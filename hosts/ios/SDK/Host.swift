// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
import Foundation
import Darwin

public final class Host: @unchecked Sendable {
    public enum Failure: Error { case load(String), incompatible, boot, session }
    private enum Exit: Int32 { case failed = -1, poweroff = 0, reboot = 2 }

    private let api: UKHostAPI
    private let root: String
    private let control = DispatchQueue(label: "unkernel.control", qos: .userInitiated)
    private let input = DispatchQueue(label: "unkernel.input", qos: .userInitiated)
    @MainActor private var vm: UInt64 = 0
    @MainActor private var pty: UInt64 = 0
    @MainActor private var queued = 0
    @MainActor public var isRunning: Bool { vm != 0 }
    @MainActor public private(set) var isStopping = false

    // Static initialization serializes the two loads. Never dlclose Go or the arena.
    public static let shared = Result { try Host() }

    private init() throws {
        root = Bundle.main.bundlePath
        func load(_ name: String) throws -> UnsafeMutableRawPointer {
            let path = Bundle.main.privateFrameworksPath! + "/\(name).framework/\(name)"
            guard let handle = dlopen(path, RTLD_NOW | RTLD_LOCAL) else {
                throw Failure.load(String(cString: dlerror()))
            }
            print("LOADED", name)
            return handle
        }
        _ = try load("Kernel")
        let handle = try load("UKHost")
        typealias Getter = @convention(c) () -> UnsafePointer<UKHostAPI>
        guard let symbol = dlsym(handle, "uk_ios_api") else { throw Failure.incompatible }
        let table = unsafeBitCast(symbol, to: Getter.self)()
        guard table.pointee.version == 3 else { throw Failure.incompatible }
        api = table.pointee
    }

    public func runCheck(disk: String, mode: String) -> Int32 {
        api.check(root, disk, mode)
    }

    // The control queue may be blocked reading a shell or opening its
    // replacement. Wait independently, once per VM, across all PTY sessions.
    @MainActor private func watch(_ id: UInt64, stopped: @escaping (Bool) -> Void,
                                  reboot: (() -> Void)?) {
        vm = id
        DispatchQueue.global(qos: .utility).async { [self] in
            api.wait(id)
            DispatchQueue.main.async { [self] in
                guard vm == id else { return } // Explicit stop already owns cleanup.
                finish(stop: true) { reason in
                    if reason == .reboot, let reboot {
                        reboot()
                    } else {
                        stopped(reason == .poweroff)
                    }
                }
            }
        }
    }

    // Main-thread front end. Waiting for the guest and PTY I/O never block UIKit.
    @MainActor public func open(disk: String, memory: UInt32, cpus: UInt32,
                                rows: UInt16, cols: UInt16,
                                output: @escaping ([UInt8]) -> Void,
                                stopped: @escaping (Bool) -> Void = { _ in },
                                reboot: (() -> Void)? = nil,
                                changed: @escaping (Result<Bool, Error>) -> Void) {
        let existing = vm
        control.async { [self] in
            let id = existing == 0 ? api.start(root, disk, memory, cpus) : existing
            guard id != 0 else {
                DispatchQueue.main.async { changed(.failure(Failure.boot)) }
                return
            }
            if existing == 0 {
                DispatchQueue.main.async { self.watch(id, stopped: stopped, reboot: reboot) }
            }
            let fd = api.open_pty(id, rows, cols)
            guard fd != UInt64.max else { return } // VM exited during open.
            let accepted = DispatchQueue.main.sync {
                guard self.vm == id else { return false }
                self.pty = fd
                guard fd != 0 else {
                    changed(.failure(Failure.session))
                    return false
                }
                changed(.success(true))
                return true
            }
            guard accepted else {
                if fd != 0 { api.close_pty(fd) }
                return
            }
            var buffer = [UInt8](repeating: 0, count: 16384)
            while true {
                let n = buffer.withUnsafeMutableBytes { api.read(fd, $0.baseAddress, Int32($0.count)) }
                if n <= 0 { break }
                let bytes = Array(buffer.prefix(Int(n)))
                // One outstanding output block, with back pressure all the way to kwtty.
                DispatchQueue.main.sync { if self.pty == fd { output(bytes) } }
            }
            api.close_pty(fd)
            DispatchQueue.main.async {
                if self.pty == fd {
                    self.pty = 0
                    changed(.success(false))
                }
            }
        }
    }

    @MainActor public func send(_ bytes: [UInt8]) -> Bool {
        let fd = pty
        guard fd != 0, !bytes.isEmpty, bytes.count <= 65536 - queued else { return false }
        queued += bytes.count
        input.async { [self] in
            _ = bytes.withUnsafeBytes { api.write(fd, $0.baseAddress, Int32($0.count)) }
            DispatchQueue.main.async { self.queued -= bytes.count }
        }
        return true
    }

    @MainActor public func resize(rows: UInt16, cols: UInt16) {
        let fd = pty
        if fd != 0 { input.async { _ = self.api.resize(fd, rows, cols) } }
    }

    @MainActor public func close(stop: Bool, completion: @escaping (Bool) -> Void) {
        finish(stop: stop) { completion($0 == .poweroff) }
    }

    @MainActor private func finish(stop: Bool, completion: @escaping (Exit) -> Void) {
        let fd = pty, id = vm
        pty = 0
        if stop {
            isStopping = true
            vm = 0
        }
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            if fd != 0 { api.close_pty(fd) }
            control.async {
                let result = stop && id != 0 ? self.api.stop(id) : 0
                DispatchQueue.main.async {
                    if stop { self.isStopping = false }
                    completion(Exit(rawValue: result) ?? .failed)
                }
            }
        }
    }
}
