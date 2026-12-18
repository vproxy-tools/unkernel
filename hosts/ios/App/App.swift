// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
import UIKit
import SwiftTerm

@main
final class App: UIResponder, UIApplicationDelegate {
    var window: UIWindow?
    func applicationDidEnterBackground(_ application: UIApplication) {
        print("BACKGROUND")
        if ProcessInfo.processInfo.environment["CHECK"] == "background",
           let c = window?.rootViewController as? Console, c.running && !c.busy {
            c.power()
        }
    }

    func applicationWillEnterForeground(_ application: UIApplication) {
        print("FOREGROUND")
    }

    func application(_ application: UIApplication, didFinishLaunchingWithOptions opts: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        setbuf(stdout, nil)
        var u = utsname()
        uname(&u)
        let model = withUnsafeBytes(of: &u.machine) { String(cString: $0.baseAddress!.assumingMemoryBound(to: CChar.self)) }
        print("START model=\(model) os=\(UIDevice.current.systemVersion) page=\(getpagesize())")
        let window = UIWindow(frame: UIScreen.main.bounds)
        let controller = Console()
        window.rootViewController = controller
        self.window = window
        window.makeKeyAndVisible()
        return true
    }
}

final class Console: UIViewController, TerminalViewDelegate {
    let terminal = TerminalView(frame: UIScreen.main.bounds)
    let state = UILabel()
    let toggle = UIButton(type: .system)
    let settings = UIButton(type: .system)
    var host: Host?
    var memory: UInt32 = 128
    var cpus: UInt32 = 1
    var rows: UInt16 = 24
    var cols: UInt16 = 80
    var running: Bool { host?.isRunning == true }
    var attached = false
    var busy = false
    var disk = ""

    override func viewDidLoad() {
        super.viewDidLoad()
        overrideUserInterfaceStyle = .dark
        let background = UIColor(red: 0.048, green: 0.065, blue: 0.09, alpha: 1)
        view.backgroundColor = background
        view.tintColor = UIColor(red: 0.46, green: 0.87, blue: 0.78, alpha: 1)
        state.font = .systemFont(ofSize: 14, weight: .semibold)
        state.text = "unkernel"
        state.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        terminal.terminalDelegate = self
        terminal.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        terminal.nativeBackgroundColor = background
        terminal.nativeForegroundColor = UIColor(white: 0.93, alpha: 1)
        toggle.addTarget(self, action: #selector(power), for: .touchUpInside)
        settings.showsMenuAsPrimaryAction = true
        settings.titleLabel?.font = .monospacedDigitSystemFont(ofSize: 13, weight: .medium)
        let bar = UIStackView(arrangedSubviews: [state, settings, toggle])
        bar.spacing = 14
        for item in [bar, terminal] {
            item.translatesAutoresizingMaskIntoConstraints = false
            view.addSubview(item)
        }
        let safe = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            bar.topAnchor.constraint(equalTo: safe.topAnchor),
            bar.leadingAnchor.constraint(equalTo: safe.leadingAnchor, constant: 14),
            bar.trailingAnchor.constraint(equalTo: safe.trailingAnchor, constant: -14),
            bar.heightAnchor.constraint(equalToConstant: 46),
            terminal.topAnchor.constraint(equalTo: bar.bottomAnchor),
            terminal.leadingAnchor.constraint(equalTo: safe.leadingAnchor, constant: 6),
            terminal.trailingAnchor.constraint(equalTo: safe.trailingAnchor, constant: -6),
            terminal.bottomAnchor.constraint(equalTo: view.keyboardLayoutGuide.topAnchor)
        ])
        update("加载中", busy: true)
        do {
            let dir = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                   appropriateFor: nil, create: true)
            let mode = ProcessInfo.processInfo.environment["CHECK"]
            if mode == "background" {
                memory = 512
                cpus = 2
            }
            disk = dir.appendingPathComponent(mode == nil ? "linux.img" : "regression.img").path
            let path = disk
            UIApplication.shared.isIdleTimerDisabled = mode != nil
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let host = try Host.shared.get()
                    if let mode, mode != "ui" && mode != "background" {
                        let rc = host.runCheck(disk: path, mode: mode)
                        print("RESULT", rc)
                        exit(rc)
                    }
                    DispatchQueue.main.async {
                        self.host = host
                        self.open()
                        if mode == "ui" || mode == "background" {
                            Task { await self.verify(background: mode == "background") }
                        }
                    }
                } catch {
                    DispatchQueue.main.async { self.fail(error) }
                }
            }
        } catch { fail(error) }
    }

    func update(_ title: String, busy: Bool = false) {
        self.busy = busy
        state.text = title
        toggle.setTitle(running ? "关机" : "启动", for: .normal)
        toggle.isEnabled = !busy && host != nil
        settings.setTitle("\(memory)M · \(cpus) CPU", for: .normal)
        settings.isEnabled = !busy && !running
        let ram = [64, 128, 256, 512, 1024, 2048, 4096].map { value in
            UIAction(title: "\(value) MiB", state: memory == value ? .on : .off) { [weak self] _ in
                self?.memory = UInt32(value)
                self?.update("已停止")
            }
        }
        let cpu = [1, 2].map { value in
            UIAction(title: "\(value) CPU", state: cpus == value ? .on : .off) { [weak self] _ in
                self?.cpus = UInt32(value)
                self?.update("已停止")
            }
        }
        settings.menu = UIMenu(children: [UIMenu(options: .displayInline, children: ram),
                                          UIMenu(options: .displayInline, children: cpu)])
    }

    func fail(_ error: Error) {
        update(running ? "终端连接失败" : "启动失败")
        terminal.feed(text: "\r\n\(error)\r\n")
    }

    func open(rebooting: Bool = false) {
        if rebooting {
            attached = false
            update("重启中", busy: true)
            toggle.setTitle("重启中", for: .normal)
            terminal.clearSelection()
            terminal.resetToInitialState()
        } else {
            update(running ? "连接中" : "启动中", busy: true)
        }
        host?.open(disk: disk, memory: memory, cpus: cpus, rows: rows, cols: cols,
                   output: { [weak self] in self?.terminal.feed(byteArray: $0[...]) },
                   stopped: { [weak self] clean in self?.stopped(clean ? "已停止" : "异常停止") },
                   reboot: { [weak self] in self?.open(rebooting: true) },
                   changed: { [weak self] result in
            guard let self else { return }
            switch result {
            case .success(let connected):
                attached = connected
                // Host suppresses the EOF callback when we close the PTY for shutdown.
                guard connected else {
                    terminal.feed(text: "\r\n")
                    open()
                    return
                }
                update("Alpine")
                host?.resize(rows: rows, cols: cols)
                _ = terminal.becomeFirstResponder()
            case .failure(let error):
                fail(error)
            }
        })
    }

    func stopped(_ title: String) {
        attached = false
        if terminal.terminalInputStateSnapshot()?.isAlternateBuffer == true {
            // A full-screen program may have lost its PTY before restoring the terminal.
            terminal.clearSelection()
            terminal.resetToInitialState()
        } else if terminal.terminalStateSnapshot().cursor.col != 0 {
            terminal.feed(text: "\r\n")
        }
        _ = terminal.resignFirstResponder()
        update(title)
    }

    @objc func power() {
        guard !busy, host?.isStopping == false else { return }
        if !running { open(); return }
        attached = false
        update("关机中", busy: true)
        _ = terminal.resignFirstResponder()
        let task = UIApplication.shared.beginBackgroundTask(withName: "Linux shutdown")
        host?.close(stop: true) { [weak self] ok in
            if task != .invalid { UIApplication.shared.endBackgroundTask(task) }
            self?.stopped(ok ? "已停止" : "已强制停止")
        }
    }

    func sizeChanged(source: TerminalView, newCols: Int, newRows: Int) {
        guard newCols > 0, newRows > 0 else { return }
        rows = UInt16(clamping: newRows)
        cols = UInt16(clamping: newCols)
        host?.resize(rows: rows, cols: cols)
    }

    func send(source: TerminalView, data: ArraySlice<UInt8>) {
        // SwiftTerm can still report focus changes after the PTY closes.
        guard attached, !data.isEmpty, let host, !host.isStopping else { return }
        if !host.send(Array(data)) { state.text = "输入过长" }
    }

    func setTerminalTitle(source: TerminalView, title: String) {}
    func hostCurrentDirectoryUpdate(source: TerminalView, directory: String?) {}
    func scrolled(source: TerminalView, position: Double) {}
    func requestOpenLink(source: TerminalView, request: TerminalLinkRequest) {}
    func bell(source: TerminalView) {}
    func clipboardCopy(source: TerminalView, content: Data) {}
    func clipboardRead(source: TerminalView) -> Data? { nil }
    func iTermContent(source: TerminalView, content: ArraySlice<UInt8>) {}
    func rangeChanged(source: TerminalView, startY: Int, endY: Int) {}
}
