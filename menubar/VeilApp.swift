import AppKit
import SwiftUI

@main
@MainActor
final class Veil: NSObject, NSApplicationDelegate, NSPopoverDelegate {
    private let model = DashboardModel()
    private let popover = NSPopover()
    private var statusItem: NSStatusItem?
    private let statusDot = CALayer()
    private var globalClickMonitor: Any?
    private var localKeyMonitor: Any?
    private var activeAppObserver: NSObjectProtocol?
    private var resignActiveObserver: NSObjectProtocol?

    static func main() {
        let app = NSApplication.shared
        let delegate = Veil()
        app.delegate = delegate
        withExtendedLifetime(delegate) { app.run() }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        statusItem = item
        item.button?.target = self
        item.button?.action = #selector(togglePopover(_:))
        item.button?.sendAction(on: [.leftMouseUp, .rightMouseUp])
        if let button = item.button {
            button.wantsLayer = true
            statusDot.frame = CGRect(x: button.bounds.width - 6, y: 4, width: 4, height: 4)
            statusDot.cornerRadius = 2
            statusDot.autoresizingMask = [.layerMinXMargin, .layerMaxYMargin]
            button.layer?.addSublayer(statusDot)
        }
        popover.behavior = .transient
        popover.delegate = self
        let host = NSHostingController(rootView: Dashboard(model: model))
        host.sizingOptions = [.preferredContentSize]
        popover.contentViewController = host
        popover.contentSize = NSSize(width: 360, height: 461)

        model.onOllamaChange = { [weak self] state in self?.setIcon(state) }
        setIcon(.checking)
        model.setVisible(false)
    }

    private func setIcon(_ state: OllamaState) {
        let symbol: String
        let label: String
        switch state {
        case .checking: (symbol, label) = ("shield", "正在检查 Ollama")
        case .loaded: (symbol, label) = ("checkmark.shield.fill", "模型已驻留")
        case .sleeping: (symbol, label) = ("lock.shield", "模型已休眠")
        case .offline: (symbol, label) = ("exclamationmark.shield.fill", "Ollama 离线")
        case .missing: (symbol, label) = ("exclamationmark.shield", "脱敏模型未安装")
        case .residencyUnknown: (symbol, label) = ("questionmark.diamond", "模型驻留状态暂不可用")
        }
        let color: NSColor?
        switch state {
        case .checking: color = nil
        case .loaded: color = .systemGreen
        case .offline: color = .systemRed
        default: color = .systemOrange
        }
        statusDot.isHidden = color == nil
        statusDot.backgroundColor = color?.cgColor
        let image = NSImage(systemSymbolName: symbol, accessibilityDescription: label)
        image?.isTemplate = true
        statusItem?.button?.image = image
        statusItem?.button?.toolTip = "Veil · \(label)"
        statusItem?.button?.setAccessibilityLabel("Veil · \(label)")
    }

    @objc private func togglePopover(_ sender: NSStatusBarButton) {
        if NSApp.currentEvent?.type == .rightMouseUp {
            popover.performClose(nil)
            let menu = NSMenu()
            let quit = menu.addItem(withTitle: "退出", action: #selector(NSApplication.terminate(_:)),
                                    keyEquivalent: "q")
            quit.target = NSApp
            menu.popUp(positioning: nil, at: NSPoint(x: 0, y: sender.bounds.minY), in: sender)
        } else if popover.isShown {
            closePopover(sender)
        } else {
            popover.show(relativeTo: sender.bounds, of: sender, preferredEdge: .minY)
            NSApp.activate(ignoringOtherApps: true)
            popover.contentViewController?.view.window?.makeKey()
        }
    }

    private func closePopover(_ sender: Any? = nil) {
        guard popover.isShown else { return }
        popover.performClose(sender)
    }

    private func installDismissMonitors() {
        removeDismissMonitors()
        // Global mouse-down monitors only fire for clicks targeting other apps (including other menu bar items).
        globalClickMonitor = NSEvent.addGlobalMonitorForEvents(
            matching: [.leftMouseDown, .rightMouseDown, .otherMouseDown]
        ) { [weak self] _ in
            Task { @MainActor in self?.closePopover() }
        }
        localKeyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            if event.keyCode == 53 {
                self?.closePopover()
                return nil
            }
            return event
        }
        resignActiveObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didResignActiveNotification,
            object: NSApp,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.closePopover() }
        }
        activeAppObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didActivateApplicationNotification,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            let activated = notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
            if activated?.processIdentifier != ProcessInfo.processInfo.processIdentifier {
                Task { @MainActor in self?.closePopover() }
            }
        }
    }

    private func removeDismissMonitors() {
        if let monitor = globalClickMonitor {
            NSEvent.removeMonitor(monitor)
            globalClickMonitor = nil
        }
        if let monitor = localKeyMonitor {
            NSEvent.removeMonitor(monitor)
            localKeyMonitor = nil
        }
        if let observer = resignActiveObserver {
            NotificationCenter.default.removeObserver(observer)
            resignActiveObserver = nil
        }
        if let observer = activeAppObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(observer)
            activeAppObserver = nil
        }
    }

    func popoverDidShow(_ notification: Notification) {
        model.setVisible(true)
        installDismissMonitors()
    }

    func popoverDidClose(_ notification: Notification) {
        removeDismissMonitors()
        model.setVisible(false)
    }

    func applicationWillTerminate(_ notification: Notification) {
        removeDismissMonitors()
    }
}
