// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
import UIKit
import SwiftTerm

// Exercise the installed view, input delegate, screen buffer and public SDK.
extension Console {
    private func pause(_ ms: Int = 250) async {
        try? await Task.sleep(for: .milliseconds(ms))
    }

    private func screen() -> String {
        terminal.visibleRowsText(0..<terminal.terminalDimensions.rows).joined(separator: "\n")
    }

    private func expect(_ name: String, _ matches: () -> Bool) async {
        for _ in 0..<150 {
            if matches() {
                print("OK", name)
                return
            }
            await pause(100)
        }
        print("FAIL", name, screen())
        exit(1)
    }

    private func text(_ data: String) {
        for c in data { terminal.insertText(String(c)) }
    }

    private func line(_ cmd: String) {
        terminal.send(txt: cmd + "\r")
    }

    private func dimensions() async {
        let d = terminal.terminalDimensions
        let size = "\(d.rows) \(d.cols)"
        line("stty size")
        await expect("stty " + size) { screen().contains(size) }
    }

    private func checkReboot() async {
        let ram = memory, cores = cpus
        line("cat /proc/sys/kernel/random/boot_id >~/.old-boot && sync && echo before''Reboot")
        await expect("boot ID saved") { screen().contains("beforeReboot") }
        line("sudo reboot")
        await expect("automatic reboot") {
            running && attached && !busy && state.text == "Alpine" &&
            memory == ram && cpus == cores && toggle.isEnabled && toggle.currentTitle == "关机" &&
            terminal.isFirstResponder && !screen().contains("beforeReboot") && screen().contains("⇒")
        }
        // Let SwiftTerm answer the fresh login shell's cursor-position query.
        await pause()
        line("test -s ~/.old-boot && test \"$(cat ~/.old-boot)\" != \"$(cat /proc/sys/kernel/random/boot_id)\" && " +
             "test $(nproc) = \(cores) && rm ~/.old-boot && echo after''Reboot")
        await expect("new boot, same disk") { screen().contains("afterReboot") }
        await dimensions()
    }

    private func checkBackground() async {
        let cases = [
            ("idle", "echo id''leOK"),
            ("cpu", "echo cp''uOK; yes >/dev/null"),
            ("io", "echo i''oOK; while :; do dd if=/dev/zero of=$HOME/load bs=1M count=4 conv=fsync 2>/dev/null; done")
        ]
        for (name, command) in cases {
            await expect("ready") { attached && !busy }
            line(command)
            await expect(name) { screen().contains(name + "OK") }
            print("SWITCH", name)
            await expect("returned") { !busy && !running && UIApplication.shared.applicationState == .active }
            guard state.text == "已停止" else { exit(1) }
            power()
            await expect("restarted") { attached && !busy }
            line("cat /data/ios-check && echo disk''OK")
            await expect("disk") { screen().contains("diskOK") && screen().contains("ios-persistent") }
            line("clear")
            await pause()
        }
    }

    private func checkVimShutdown() async {
        memory = 64
        cpus = 1
        toggle.sendActions(for: .touchUpInside)
        await expect("low-memory restart") { attached && !busy && running && screen().contains("⇒") }
        await pause()
        // Keep the test file and any swap left by an interrupted Vim in a temporary home.
        line("HOME=$(mktemp -d) && echo '# example' > ~/.bashrc && vim ~/.bashrc")
        await expect("vim bashrc") {
            terminal.terminalInputStateSnapshot()?.isAlternateBuffer == true && screen().contains("# example")
        }
        text("A edited")
        await expect("vim input") { screen().contains("# example edited") }
        terminal.send([27])
        await pause()
        text(":wq\n")
        await expect("vim exit") { terminal.terminalInputStateSnapshot()?.isAlternateBuffer == false }
        await pause()
        line("vim ~/.bashrc")
        await expect("vim reopen") {
            terminal.terminalInputStateSnapshot()?.isAlternateBuffer == true && screen().contains("# example edited")
        }
        toggle.sendActions(for: .touchUpInside)
        terminal.send(txt: "\u{1b}[O") // Late focus-out report.
        await expect("shutdown status") { !attached && state.text == "关机中" }
        await expect("shutdown in vim") {
            !busy && !running && state.text == "已停止" && toggle.currentTitle == "启动" &&
            terminal.terminalInputStateSnapshot()?.isAlternateBuffer == false
        }
    }

    func verify(background: Bool) async {
        await expect("boot") { attached && !busy }
        await pause(700)
        if background {
            await checkBackground()
        } else {
            await expect("default configuration") { memory == 128 && cpus == 1 }
            line("echo CPUs=$(nproc); grep -E '^Mem(Total|Available):' /proc/meminfo")
            await expect("one CPU") { screen().contains("CPUs=1") && screen().contains("MemAvailable:") }
            let stats = screen().split(separator: "\n").filter { $0.hasPrefix("Mem") }
            for stat in stats { print(stat) }
            guard let total = stats.first(where: { $0.hasPrefix("MemTotal:") }),
                  let kib = total.split(separator: " ").dropFirst().first.flatMap({ Int($0) }),
                  kib > 64 * 1024 && kib <= 128 * 1024 else { exit(1) }
            #if targetEnvironment(simulator)
            // Simulator can forward the Mac keyboard without presenting a software keyboard.
            let softwareKeyboard = view.keyboardLayoutGuide.layoutFrame.height > 80
            #else
            let softwareKeyboard = true
            #endif
            await expect("keyboard") {
                terminal.isFirstResponder && (!softwareKeyboard || view.keyboardLayoutGuide.layoutFrame.height > 80)
            }
            await dimensions()
            text("echo ui")
            terminal.sendKeyLeft()
            text("4")
            terminal.sendKeyRight()
            text("ok\n")
            await expect("left and right") { screen().contains("u4iok") }
            terminal.sendKeyUp()
            await pause()
            terminal.sendKeyDown()
            await pause()
            text("echo ")
            terminal.pasteText("中''文")
            await pause()
            text("\n")
            await expect("paste") { screen().contains("中文") }
            text("cat /etc/alpine-rel")
            terminal.send([9, 13])
            await expect("tab") { screen().contains("3.24.") }
            line("sleep 30")
            await pause()
            terminal.send([3])
            await pause()
            line("echo ctrl=$?")
            await expect("ctrl-c") { screen().contains("ctrl=130") }
            line("rm -f /tmp/ui; vi /tmp/ui")
            await pause(500)
            text("ihello")
            await expect("vi input") { screen().contains("hello") }
            terminal.send([27])
            await pause()
            text(":wq\n")
            await pause()
            line("cat /tmp/ui; echo shell''OK")
            await expect("vi save and restore") {
                screen().contains("hello") && screen().contains("shellOK") &&
                terminal.terminalInputStateSnapshot()?.isAlternateBuffer == false
            }
            let cursor = terminal.terminalStateSnapshot().cursor
            text("x")
            await expect("cursor") { terminal.terminalStateSnapshot().cursor.col == cursor.col + 1 }
            terminal.deleteBackward()
            let old = terminal.terminalDimensions
            _ = terminal.resignFirstResponder()
            await pause(700)
            if softwareKeyboard {
                await expect("keyboard dismissed") { terminal.terminalDimensions.rows > old.rows }
            }
            await dimensions()
            line("echo $$ >/tmp/old-pid; echo leaving''OK; exit")
            await expect("exit") { screen().contains("leavingOK") }
            await expect("reattached") {
                !busy && attached && running &&
                screen().components(separatedBy: "leavingOK").last?.contains("⇒") == true
            }
            line("test -f /tmp/ui && test \"$(cat /tmp/old-pid)\" != $$ && echo same''VM")
            await expect("new shell, same VM") { screen().contains("sameVM") }
            await checkReboot()
        }
        await expect("power button while running") { toggle.isEnabled && toggle.currentTitle == "关机" }
        toggle.sendActions(for: .touchUpInside)
        await expect("shutdown") {
            !busy && !running && !attached && state.text == "已停止" &&
            toggle.isEnabled && toggle.currentTitle == "启动" && settings.isEnabled
        }
        if !background {
            memory = 256
            cpus = 2
            toggle.sendActions(for: .touchUpInside)
            await expect("restart") { attached && !busy && running && toggle.currentTitle == "关机" }
            await expect("prompt on a new line") { screen().contains("\n~ ⇒ \n~ ⇒ ") }
            await pause()
            line("echo CPUs=$(nproc)")
            await expect("config") { screen().contains("CPUs=2") }
            await checkReboot()
            line("sudo poweroff")
            await expect("shutdown") {
                !busy && !running && !attached && state.text == "已停止" &&
                toggle.isEnabled && toggle.currentTitle == "启动" && settings.isEnabled
            }
            await checkVimShutdown()
        }
        print("PASS", background ? "background" : "ui")
        print("RESULT 0")
        exit(0)
    }
}
