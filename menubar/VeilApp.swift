import AppKit
import QuartzCore
import SwiftUI

@MainActor
private let menuBarSymbolConfig = NSImage.SymbolConfiguration(pointSize: 15, weight: .regular)

private final class ShieldOutlineBackdropView: NSView {
    override var isFlipped: Bool { true }
    override func hitTest(_ point: NSPoint) -> NSView? { nil }

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
    }

    required init?(coder: NSCoder) { nil }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        needsDisplay = true
    }

    override func draw(_ dirtyRect: NSRect) {
        let isDark = effectiveAppearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
        let ink = isDark ? NSColor.white : NSColor.black
        let fillColor = ink.withAlphaComponent(isDark ? 0.12 : 0.09)
        let strokeColor = ink.withAlphaComponent(isDark ? 0.94 : 0.86)

        if let fillImage = NSImage(systemSymbolName: "shield.fill", accessibilityDescription: nil)?
            .withSymbolConfiguration(menuBarSymbolConfig.applying(.init(paletteColors: [fillColor]))) {
            fillImage.isTemplate = false
            let size = fillImage.size
            let rect = NSRect(
                x: (bounds.width - size.width) / 2,
                y: (bounds.height - size.height) / 2,
                width: size.width,
                height: size.height
            )
            fillImage.draw(in: rect, from: .zero, operation: .sourceOver, fraction: 1.0, respectFlipped: true, hints: nil)
        }

        if let outlineImage = NSImage(systemSymbolName: "shield", accessibilityDescription: nil)?
            .withSymbolConfiguration(menuBarSymbolConfig.applying(.init(paletteColors: [strokeColor]))) {
            outlineImage.isTemplate = false
            let size = outlineImage.size
            let rect = NSRect(
                x: (bounds.width - size.width) / 2,
                y: (bounds.height - size.height) / 2,
                width: size.width,
                height: size.height
            )
            outlineImage.draw(in: rect, from: .zero, operation: .sourceOver, fraction: 1.0, respectFlipped: true, hints: nil)
        }
    }
}

private final class FlippedPassthroughView: NSView {
    override var isFlipped: Bool { true }
    override func hitTest(_ point: NSPoint) -> NSView? { nil }
}

@MainActor
private final class ShieldActivityView: NSView {
    private let backdropView = ShieldOutlineBackdropView(frame: .zero)
    private let barsView = FlippedPassthroughView(frame: .zero)
    private let barLayers: [CALayer] = [CALayer(), CALayer(), CALayer()]
    private let barWidths: [CGFloat] = [6.6, 6.6, 4.6]
    private var activeKind: BadgeKind?
    private var fadeGeneration = 0

    override var isFlipped: Bool { true }
    override func hitTest(_ point: NSPoint) -> NSView? { nil }

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        isHidden = true
        autoresizingMask = [.width, .height]

        backdropView.frame = bounds
        backdropView.autoresizingMask = [.width, .height]
        addSubview(backdropView)

        barsView.frame = bounds
        barsView.autoresizingMask = [.width, .height]
        barsView.wantsLayer = true
        addSubview(barsView)

        for bar in barLayers {
            bar.anchorPoint = CGPoint(x: 0, y: 0.5)
            bar.cornerRadius = 0.625
            bar.allowsEdgeAntialiasing = true
            barsView.layer?.addSublayer(bar)
        }
        applyMonochromeColor()
    }

    required init?(coder: NSCoder) { nil }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        applyMonochromeColor()
        backdropView.needsDisplay = true
    }

    override func layout() {
        super.layout()
        backdropView.frame = bounds
        barsView.frame = bounds
        layoutBars()
    }

    private func applyMonochromeColor() {
        let isDark = effectiveAppearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
        let ink = (isDark ? NSColor.white.withAlphaComponent(0.94) : NSColor.black.withAlphaComponent(0.86)).cgColor
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        for bar in barLayers {
            bar.backgroundColor = ink
        }
        CATransaction.commit()
    }

    private func layoutBars() {
        let scale = window?.backingScaleFactor ?? NSScreen.main?.backingScaleFactor ?? 2.0
        let barHeight: CGFloat = 1.25
        let spacing: CGFloat = 2.45
        let leftX = bounds.midX - 3.3
        // Optical center sits slightly above geometric center because the shield tapers downward.
        let centerY = bounds.midY - 0.5

        CATransaction.begin()
        CATransaction.setDisableActions(true)
        for (index, bar) in barLayers.enumerated() {
            let offsetY = CGFloat(index - 1) * spacing
            bar.contentsScale = scale
            bar.bounds = CGRect(x: 0, y: 0, width: barWidths[index], height: barHeight)
            bar.position = CGPoint(x: leftX, y: centerY + offsetY)
        }
        CATransaction.commit()
    }

    func show(kind: BadgeKind) {
        let wasHidden = isHidden
        let kindChanged = activeKind != kind
        fadeGeneration += 1
        activeKind = kind

        layoutBars()
        applyMonochromeColor()

        layer?.removeAnimation(forKey: "veil.activity.fadeOut")
        isHidden = false
        layer?.opacity = 1

        if wasHidden {
            let fadeIn = CABasicAnimation(keyPath: "opacity")
            fadeIn.fromValue = 0
            fadeIn.toValue = 1
            fadeIn.duration = 0.18
            fadeIn.timingFunction = CAMediaTimingFunction(name: .easeOut)
            layer?.add(fadeIn, forKey: "veil.activity.fadeIn")
        }

        if wasHidden || kindChanged {
            installBarAnimations(for: kind)
        }
    }

    func fadeOut(completion: @escaping @MainActor () -> Void) {
        guard !isHidden else {
            activeKind = nil
            completion()
            return
        }
        fadeGeneration += 1
        let generation = fadeGeneration

        CATransaction.begin()
        CATransaction.setCompletionBlock { [weak self] in
            Task { @MainActor in
                guard let self, self.fadeGeneration == generation else { return }
                self.stopBarAnimations()
                self.isHidden = true
                self.activeKind = nil
                self.layer?.opacity = 1
                completion()
            }
        }

        let fade = CABasicAnimation(keyPath: "opacity")
        fade.fromValue = layer?.presentation()?.opacity ?? 1
        fade.toValue = 0
        fade.duration = 0.26
        fade.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)

        layer?.opacity = 0
        layer?.add(fade, forKey: "veil.activity.fadeOut")
        CATransaction.commit()
    }

    private func installBarAnimations(for kind: BadgeKind) {
        let duration: CFTimeInterval = 1.28
        let stagger: CFTimeInterval = 0.20
        let now = CACurrentMediaTime()
        let ease = CAMediaTimingFunction(name: .easeInEaseOut)

        for (index, bar) in barLayers.enumerated() {
            bar.removeAnimation(forKey: "veil.bar.wave")

            let scaleAnim = CAKeyframeAnimation(keyPath: "transform.scale.x")
            let opacityAnim = CAKeyframeAnimation(keyPath: "opacity")

            // Redact cascades top-to-bottom (0 -> 1 -> 2); restore cascades bottom-to-top (2 -> 1 -> 0).
            let orderIndex: Int
            switch kind {
            case .redact:
                orderIndex = index
                scaleAnim.values = [0.35, 1.0, 1.0, 0.35]
                scaleAnim.keyTimes = [0.0, 0.45, 0.75, 1.0]
                scaleAnim.timingFunctions = [ease, ease, ease]
                opacityAnim.values = [0.26, 0.96, 0.44, 0.26]
                opacityAnim.keyTimes = [0.0, 0.45, 0.75, 1.0]
                opacityAnim.timingFunctions = [ease, ease, ease]
            case .restore:
                orderIndex = (barLayers.count - 1) - index
                scaleAnim.values = [1.0, 0.30, 1.0]
                scaleAnim.keyTimes = [0.0, 0.50, 1.0]
                scaleAnim.timingFunctions = [ease, ease]
                opacityAnim.values = [0.95, 0.24, 0.95]
                opacityAnim.keyTimes = [0.0, 0.50, 1.0]
                opacityAnim.timingFunctions = [ease, ease]
            }

            let group = CAAnimationGroup()
            group.animations = [scaleAnim, opacityAnim]
            group.duration = duration
            group.repeatCount = .infinity
            group.isRemovedOnCompletion = false
            // Negative phase offsets put the wave immediately in motion from frame 1.
            group.beginTime = now - CFTimeInterval(barLayers.count - 1 - orderIndex) * stagger
            bar.add(group, forKey: "veil.bar.wave")
        }
    }

    private func stopBarAnimations() {
        for bar in barLayers {
            bar.removeAnimation(forKey: "veil.bar.wave")
        }
    }
}

@main
@MainActor
final class Veil: NSObject, NSApplicationDelegate, NSPopoverDelegate {
    private let model = DashboardModel()
    private let quick = QuickActionController()
    private let v2 = V2ControlModel()
    private let ui = DashboardUIState()
    private let lookup = PublicLookupModel()
    private let popover = NSPopover()
    private var statusItem: NSStatusItem?
    private let activityView = ShieldActivityView(frame: .zero)
    private let badgePlaceholderImage: NSImage = {
        let image = NSImage(size: NSSize(width: 22, height: 22))
        image.isTemplate = false
        return image
    }()
    private var currentOllamaState: OllamaState = .checking
    private var currentBadge: BadgeSnapshot?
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
        // Accessory apps have no default Edit menu for the query fields.
        let menu = NSMenu()
        let edit = NSMenu(title: "编辑")
        edit.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "复制", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        let editItem = NSMenuItem()
        menu.addItem(editItem)
        editItem.submenu = edit
        NSApp.mainMenu = menu
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        statusItem = item
        item.button?.target = self
        item.button?.action = #selector(togglePopover(_:))
        item.button?.sendAction(on: [.leftMouseUp, .rightMouseUp])
        if let button = item.button {
            // Keep vertical hugging below NSStatusBarButton's container height constraint (priority 250)
            // so the button never collapses below 22pt on macOS 26/27 when swapping images.
            button.setContentHuggingPriority(.init(249), for: .vertical)
            button.wantsLayer = true
            activityView.frame = button.bounds
            button.addSubview(activityView)
        }
        popover.behavior = .transient
        popover.delegate = self
        let host = NSHostingController(rootView: Dashboard(model: model, quick: quick, v2: v2, ui: ui, lookup: lookup))
        host.sizingOptions = [.preferredContentSize]
        popover.contentViewController = host
        popover.contentSize = NSSize(width: 360, height: 420)

        model.onOllamaChange = { [weak self] state in self?.setIcon(state) }
        model.onBadgeChange = { [weak self] badge in self?.setBadge(badge) }
        quick.onVaultMutation = { [weak self] in self?.model.refresh() }
        quick.onModeChange = { [weak self] in
            guard let self else { return }
            self.setIcon(self.currentOllamaState)
        }
        setIcon(.checking)
        model.startMonitoring()
        model.setVisible(false)
        v2.refresh()
        quick.start()
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        for url in urls {
            quick.handleIncomingURL(url)
        }
    }

    private lazy var sleepingShieldImage: NSImage = {
        let outline = NSImage(systemSymbolName: "shield", accessibilityDescription: "模型已休眠")?
            .withSymbolConfiguration(menuBarSymbolConfig.applying(.init(paletteColors: [.black])))
        outline?.isTemplate = false
        let size = outline?.size ?? NSSize(width: 17, height: 18)
        let image = NSImage(size: size, flipped: true) { rect in
            if let outline {
                outline.draw(in: rect, from: .zero, operation: .sourceOver, fraction: 0.80, respectFlipped: true, hints: nil)
            }
            let barHeight: CGFloat = 1.15
            let spacing: CGFloat = 2.45
            let leftX = rect.midX - 3.3
            let centerY = rect.midY - 0.5
            let widths: [CGFloat] = [6.6, 6.6, 4.6]
            NSColor.black.withAlphaComponent(0.45).setFill()
            for (index, width) in widths.enumerated() {
                let y = centerY + CGFloat(index - 1) * spacing - barHeight / 2
                let barRect = NSRect(x: leftX, y: y, width: width, height: barHeight)
                NSBezierPath(roundedRect: barRect, xRadius: barHeight / 2, yRadius: barHeight / 2).fill()
            }
            return true
        }
        if let outline {
            image.alignmentRect = outline.alignmentRect
        }
        image.isTemplate = true
        image.accessibilityDescription = "模型已休眠"
        return image
    }()

    private func ollamaAppearance(_ state: OllamaState) -> (symbol: String?, label: String, alpha: CGFloat) {
        switch state {
        case .checking: ("shield", "正在检查 Ollama", 0.55)
        case .loaded: ("checkmark.shield", "模型已驻留", 1.0)
        case .sleeping: (nil, "模型已休眠", 1.0)
        case .offline: ("exclamationmark.shield", "Ollama 离线", 1.0)
        case .missing: ("exclamationmark.shield", "脱敏模型未安装", 0.85)
        case .residencyUnknown: ("exclamationmark.shield", "模型驻留状态暂不可用", 0.85)
        }
    }

    private func applyBaseSymbol(_ state: OllamaState, applyAlpha: Bool = true) {
        let appearance = ollamaAppearance(state)
        let image: NSImage?
        if quick.pasteMode == .analysis {
            let symbol = appearance.symbol == "exclamationmark.shield" ? "exclamationmark.magnifyingglass" : "magnifyingglass"
            let magnifier = NSImage(systemSymbolName: symbol, accessibilityDescription: "分析模式")
                ?? NSImage(systemSymbolName: "magnifyingglass", accessibilityDescription: "分析模式")
            image = magnifier?.withSymbolConfiguration(menuBarSymbolConfig)
            image?.isTemplate = true
        } else if state == .sleeping {
            image = sleepingShieldImage
        } else if let symbol = appearance.symbol {
            let symbolImage = NSImage(systemSymbolName: symbol, accessibilityDescription: appearance.label)?
                .withSymbolConfiguration(menuBarSymbolConfig)
            symbolImage?.isTemplate = true
            image = symbolImage
        } else {
            image = nil
        }
        if let button = statusItem?.button {
            button.image = image
            if applyAlpha {
                button.alphaValue = appearance.alpha
            }
            button.layoutSubtreeIfNeeded()
        }
    }

    private func setIcon(_ state: OllamaState) {
        currentOllamaState = state
        if currentBadge == nil {
            applyBaseSymbol(state)
        }
        updateAccessibilityAndTooltip()
    }

    private func updateAccessibilityAndTooltip() {
        let label = ollamaAppearance(currentOllamaState).label
        let text: String
        if let badge = currentBadge {
            text = "Veil · \(label) · 实时\(badge.kind.verb) \(badge.targetCount) 个实体"
        } else {
            text = "Veil · \(label)"
        }
        statusItem?.button?.toolTip = text
        statusItem?.button?.setAccessibilityLabel(text)
    }

    private func setBadge(_ badge: BadgeSnapshot?) {
        let previous = currentBadge
        currentBadge = badge
        updateAccessibilityAndTooltip()

        guard let button = statusItem?.button else { return }
        guard let badge else {
            guard previous != nil else { return }
            // Restore the base symbol underneath so the monochrome activity shield cross-dissolves back smoothly.
            applyBaseSymbol(currentOllamaState, applyAlpha: false)
            activityView.frame = button.bounds
            activityView.layoutSubtreeIfNeeded()
            activityView.fadeOut { [weak self] in
                guard let self, self.currentBadge == nil else { return }
                self.statusItem?.button?.alphaValue = self.ollamaAppearance(self.currentOllamaState).alpha
            }
            return
        }

        // Use a transparent 22x22 placeholder instead of nil so NSStatusBarButton retains its full height.
        button.alphaValue = 1.0
        button.image = badgePlaceholderImage
        button.layoutSubtreeIfNeeded()
        activityView.frame = button.bounds
        activityView.layoutSubtreeIfNeeded()
        activityView.show(kind: badge.kind)
    }

    @objc private func togglePopover(_ sender: NSStatusBarButton) {
        if NSApp.currentEvent?.type == .rightMouseUp {
            popover.performClose(nil)
            quick.refreshPermissionStatus()
            let menu = NSMenu()
            let openV2 = menu.addItem(withTitle: "客户端防护设置", action: #selector(menuOpenV2), keyEquivalent: "")
            openV2.target = self
            if v2.snapshot.restoredFilesCount > 0 {
                let openRestored = menu.addItem(
                    withTitle: "打开已还原文件 (\(v2.snapshot.restoredFilesCount))",
                    action: #selector(menuOpenV2Restored),
                    keyEquivalent: ""
                )
                openRestored.target = self
            }
            menu.addItem(.separator())
            let hotkeys = menu.addItem(withTitle: "快捷键 ⌥V 智能脱敏 / 还原", action: #selector(menuToggleHotkeys), keyEquivalent: "")
            hotkeys.target = self
            hotkeys.state = quick.hotkeysEnabled ? .on : .off
            let accessTitle = quick.accessibilityTrusted ? "辅助功能权限：已授权" : "开启辅助功能权限…"
            let access = menu.addItem(withTitle: accessTitle, action: #selector(menuOpenAccessibility), keyEquivalent: "")
            access.target = self
            menu.addItem(.separator())
            let quit = menu.addItem(withTitle: "退出 Veil", action: #selector(NSApplication.terminate(_:)),
                                    keyEquivalent: "q")
            quit.target = NSApp
            menu.popUp(positioning: nil, at: NSPoint(x: 0, y: sender.bounds.minY), in: sender)
        } else if popover.isShown {
            closePopover(sender)
        } else {
            quick.refreshPermissionStatus()
            popover.show(relativeTo: sender.bounds, of: sender, preferredEdge: .minY)
            NSApp.activate(ignoringOtherApps: true)
            popover.contentViewController?.view.window?.makeKey()
        }
    }

    @objc private func menuOpenV2() {
        ui.tab = .attach
        if let button = statusItem?.button {
            quick.refreshPermissionStatus()
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            NSApp.activate(ignoringOtherApps: true)
            popover.contentViewController?.view.window?.makeKey()
        }
    }

    @objc private func menuOpenV2Restored() {
        v2.openRestoredDirectory()
    }

    @objc private func menuToggleHotkeys() {
        quick.hotkeysEnabled.toggle()
    }

    @objc private func menuOpenAccessibility() {
        quick.requestAccessibilityPermission()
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
        v2.refresh()
        installDismissMonitors()
    }

    func popoverDidClose(_ notification: Notification) {
        quick.showingQuery = false
        lookup.reset()
        removeDismissMonitors()
        model.setVisible(false)
    }

    func applicationWillTerminate(_ notification: Notification) {
        removeDismissMonitors()
        quick.stop()
        model.stopMonitoring()
    }
}
