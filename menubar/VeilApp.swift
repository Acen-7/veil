import AppKit
import QuartzCore
import SwiftUI

private final class ShieldBackdropView: NSView {
    override var isFlipped: Bool { true }
    override func hitTest(_ point: NSPoint) -> NSView? { nil }

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
    }

    required init?(coder: NSCoder) { nil }

    override func draw(_ dirtyRect: NSRect) {
        let isDark = effectiveAppearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
        let sizeConfig = NSImage.SymbolConfiguration(pointSize: 16, weight: .regular)
        let fillColor = NSColor.white.withAlphaComponent(isDark ? 0.96 : 1.0)
        let fillConfig = sizeConfig.applying(.init(paletteColors: [fillColor]))

        if let fillImage = NSImage(systemSymbolName: "shield.fill", accessibilityDescription: nil)?
            .withSymbolConfiguration(fillConfig) {
            fillImage.isTemplate = false
            let size = fillImage.size
            let rect = NSRect(
                x: (bounds.width - size.width) / 2,
                y: (bounds.height - size.height) / 2,
                width: size.width,
                height: size.height
            )
            fillImage.draw(in: rect, from: .zero, operation: .sourceOver, fraction: 1.0, respectFlipped: true, hints: nil)

            if !isDark {
                let strokeConfig = sizeConfig.applying(.init(paletteColors: [NSColor.black.withAlphaComponent(0.75)]))
                if let outline = NSImage(systemSymbolName: "shield", accessibilityDescription: nil)?
                    .withSymbolConfiguration(strokeConfig) {
                    outline.isTemplate = false
                    outline.draw(in: rect, from: .zero, operation: .sourceOver, fraction: 1.0, respectFlipped: true, hints: nil)
                }
            }
        }
    }
}

private final class ShieldDigitView: NSView {
    private var text = ""
    private var color: NSColor = .systemBlue

    override var isFlipped: Bool { true }
    override func hitTest(_ point: NSPoint) -> NSView? { nil }

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
    }

    required init?(coder: NSCoder) { nil }

    func configure(text: String, color: NSColor) {
        self.text = text
        self.color = color
        needsDisplay = true
    }

    override func draw(_ dirtyRect: NSRect) {
        guard !text.isEmpty else { return }
        let fontSize: CGFloat
        let kern: CGFloat
        let weight: NSFont.Weight
        switch text.count {
        case 1:
            fontSize = 9.5
            kern = 0
            weight = .heavy
        case 2:
            fontSize = 7.4
            kern = -0.35
            weight = .heavy
        default:
            fontSize = 5.8
            kern = -0.45
            weight = .bold
        }
        let font = NSFont.monospacedDigitSystemFont(ofSize: fontSize, weight: weight)
        var attributes: [NSAttributedString.Key: Any] = [
            .font: font,
            .foregroundColor: color,
        ]
        if kern != 0 {
            attributes[.kern] = kern
        }
        let attributed = NSAttributedString(string: text, attributes: attributes)
        let size = attributed.size()
        // Optical center sits slightly above geometric center because the shield tapers downward.
        let drawPoint = NSPoint(
            x: (bounds.width - size.width) / 2,
            y: (bounds.height - size.height) / 2 - 0.6
        )
        attributed.draw(at: drawPoint)
    }
}

private final class FlippedPassthroughView: NSView {
    override var isFlipped: Bool { true }
    override func hitTest(_ point: NSPoint) -> NSView? { nil }
}

private final class StatusDotView: NSView {
    var color: NSColor? {
        didSet { needsDisplay = true }
    }

    override var isFlipped: Bool { true }
    override func hitTest(_ point: NSPoint) -> NSView? { nil }

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        autoresizingMask = [.width, .height]
    }

    required init?(coder: NSCoder) { nil }

    override func draw(_ dirtyRect: NSRect) {
        guard let color else { return }
        // Position relative to the centered shield so it stays in the top-right corner at any menu bar height.
        let dotRect = NSRect(x: bounds.midX + 5.0, y: bounds.midY - 8.0, width: 4, height: 4)
        color.setFill()
        NSBezierPath(ovalIn: dotRect).fill()
    }
}

@MainActor
private final class ShieldCounterView: NSView {
    private let backdropView = ShieldBackdropView(frame: .zero)
    private let digitContainer = FlippedPassthroughView(frame: .zero)
    private let shieldMaskLayer = CALayer()
    private let activeDigitView = ShieldDigitView(frame: .zero)
    private var ghostViews: [ShieldDigitView] = []
    private var displayedText = ""
    private var displayedColor: NSColor = .systemBlue
    private var lastChangeTime: CFTimeInterval = 0
    private var fadeGeneration = 0
    private var lastMaskSize: CGSize = .zero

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

        digitContainer.frame = bounds
        digitContainer.autoresizingMask = [.width, .height]
        digitContainer.wantsLayer = true
        digitContainer.layer?.masksToBounds = true
        digitContainer.layer?.mask = shieldMaskLayer
        addSubview(digitContainer)

        activeDigitView.frame = digitContainer.bounds
        activeDigitView.autoresizingMask = [.width, .height]
        digitContainer.addSubview(activeDigitView)
    }

    required init?(coder: NSCoder) { nil }

    override func layout() {
        super.layout()
        updateShieldMask()
    }

    private func updateShieldMask() {
        let size = digitContainer.bounds.size
        guard size.width > 0, size.height > 0, size != lastMaskSize else { return }
        lastMaskSize = size
        let scale = window?.backingScaleFactor ?? NSScreen.main?.backingScaleFactor ?? 2.0
        let config = NSImage.SymbolConfiguration(pointSize: 16, weight: .regular)
            .applying(.init(paletteColors: [.white]))
        guard let symbol = NSImage(systemSymbolName: "shield.fill", accessibilityDescription: nil)?
            .withSymbolConfiguration(config) else { return }
        symbol.isTemplate = false

        let maskImage = NSImage(size: size, flipped: false) { rect in
            let s = symbol.size
            let drawRect = NSRect(
                x: (rect.width - s.width) / 2,
                y: (rect.height - s.height) / 2,
                width: s.width,
                height: s.height
            )
            symbol.draw(in: drawRect, from: .zero, operation: .sourceOver, fraction: 1.0, respectFlipped: true, hints: nil)
            return true
        }
        var proposed = NSRect(origin: .zero, size: size)
        shieldMaskLayer.frame = CGRect(origin: .zero, size: size)
        shieldMaskLayer.contentsScale = scale
        shieldMaskLayer.contents = maskImage.cgImage(forProposedRect: &proposed, context: nil, hints: nil)
    }

    func show(text: String, color: NSColor, animatedFromHidden: Bool) {
        updateShieldMask()
        fadeGeneration += 1
        let now = CACurrentMediaTime()
        let dt = now - lastChangeTime
        let wasVisible = !isHidden && !animatedFromHidden && !displayedText.isEmpty

        backdropView.layer?.removeAllAnimations()
        activeDigitView.layer?.removeAllAnimations()
        isHidden = false
        backdropView.layer?.opacity = 1
        activeDigitView.layer?.opacity = 1
        activeDigitView.layer?.transform = CATransform3DIdentity

        if !wasVisible {
            clearGhosts()
            displayedText = text
            displayedColor = color
            activeDigitView.configure(text: text, color: color)

            let backdropFade = CABasicAnimation(keyPath: "opacity")
            backdropFade.fromValue = 0.2
            backdropFade.toValue = 1
            backdropFade.duration = 0.16
            backdropFade.timingFunction = CAMediaTimingFunction(name: .easeOut)
            backdropView.layer?.add(backdropFade, forKey: "veil.shield.fadeIn")

            let digitFade = CABasicAnimation(keyPath: "opacity")
            digitFade.fromValue = 0
            digitFade.toValue = 1
            digitFade.duration = 0.20
            digitFade.timingFunction = CAMediaTimingFunction(name: .easeOut)

            let digitRise = CABasicAnimation(keyPath: "transform")
            digitRise.fromValue = CATransform3DMakeTranslation(0, 2.2, 0)
            digitRise.toValue = CATransform3DIdentity
            digitRise.duration = 0.20
            digitRise.timingFunction = CAMediaTimingFunction(name: .easeOut)

            activeDigitView.layer?.add(digitFade, forKey: "veil.digit.fadeIn")
            activeDigitView.layer?.add(digitRise, forKey: "veil.digit.riseIn")
            lastChangeTime = now
            return
        }

        if text != displayedText || color != displayedColor {
            let isFast = dt < 0.28
            spawnGhost(text: displayedText, color: displayedColor, fast: isFast)
            displayedText = text
            displayedColor = color
            activeDigitView.configure(text: text, color: color)

            let duration: CFTimeInterval = isFast ? 0.085 : 0.16
            let enterFade = CABasicAnimation(keyPath: "opacity")
            enterFade.fromValue = isFast ? 0.42 : 0.1
            enterFade.toValue = 1
            enterFade.duration = duration
            enterFade.timingFunction = CAMediaTimingFunction(name: .easeOut)

            let enterSlide = CABasicAnimation(keyPath: "transform")
            enterSlide.fromValue = CATransform3DMakeTranslation(0, isFast ? 2.8 : 2.0, 0)
            enterSlide.toValue = CATransform3DIdentity
            enterSlide.duration = duration
            enterSlide.timingFunction = CAMediaTimingFunction(name: .easeOut)

            activeDigitView.layer?.add(enterFade, forKey: "veil.digit.enterFade")
            activeDigitView.layer?.add(enterSlide, forKey: "veil.digit.enterSlide")
            lastChangeTime = now
        }
    }

    func fadeOut(completion: @escaping @MainActor () -> Void) {
        guard !isHidden else {
            completion()
            return
        }
        fadeGeneration += 1
        let generation = fadeGeneration

        CATransaction.begin()
        CATransaction.setCompletionBlock { [weak self] in
            Task { @MainActor in
                guard let self, self.fadeGeneration == generation else { return }
                self.isHidden = true
                self.displayedText = ""
                self.clearGhosts()
                self.backdropView.layer?.opacity = 1
                self.activeDigitView.layer?.opacity = 1
                self.activeDigitView.layer?.transform = CATransform3DIdentity
                completion()
            }
        }

        let digitFade = CABasicAnimation(keyPath: "opacity")
        digitFade.fromValue = activeDigitView.layer?.presentation()?.opacity ?? 1
        digitFade.toValue = 0
        digitFade.duration = 0.22
        digitFade.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)

        let digitLift = CABasicAnimation(keyPath: "transform")
        digitLift.fromValue = CATransform3DIdentity
        digitLift.toValue = CATransform3DMakeTranslation(0, -2.0, 0)
        digitLift.duration = 0.22
        digitLift.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)

        activeDigitView.layer?.opacity = 0
        activeDigitView.layer?.transform = CATransform3DMakeTranslation(0, -2.0, 0)
        activeDigitView.layer?.add(digitFade, forKey: "veil.digit.fadeOut")
        activeDigitView.layer?.add(digitLift, forKey: "veil.digit.liftOut")

        let backdropFade = CABasicAnimation(keyPath: "opacity")
        backdropFade.fromValue = backdropView.layer?.presentation()?.opacity ?? 1
        backdropFade.toValue = 0
        backdropFade.duration = 0.28
        backdropFade.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)

        backdropView.layer?.opacity = 0
        backdropView.layer?.add(backdropFade, forKey: "veil.shield.fadeOut")
        CATransaction.commit()
    }

    private func spawnGhost(text: String, color: NSColor, fast: Bool) {
        guard !text.isEmpty else { return }
        while ghostViews.count >= 5 {
            ghostViews.removeFirst().removeFromSuperview()
        }
        let ghost = ShieldDigitView(frame: digitContainer.bounds)
        ghost.autoresizingMask = [.width, .height]
        ghost.configure(text: text, color: color)
        digitContainer.addSubview(ghost, positioned: .below, relativeTo: activeDigitView)
        ghostViews.append(ghost)

        let startOpacity: Float = fast ? 0.56 : 0.38
        let driftY: CGFloat = fast ? -4.5 : -3.2
        let duration: CFTimeInterval = fast ? 0.28 : 0.20

        let cx = ghost.bounds.width / 2
        let cy = ghost.bounds.height / 2
        var endTransform = CATransform3DIdentity
        endTransform = CATransform3DTranslate(endTransform, 0, driftY, 0)
        endTransform = CATransform3DTranslate(endTransform, cx, cy, 0)
        endTransform = CATransform3DScale(endTransform, 0.88, 0.88, 1)
        endTransform = CATransform3DTranslate(endTransform, -cx, -cy, 0)

        CATransaction.begin()
        CATransaction.setCompletionBlock { [weak self, weak ghost] in
            Task { @MainActor in
                guard let self, let ghost else { return }
                ghost.removeFromSuperview()
                self.ghostViews.removeAll { $0 === ghost }
            }
        }
        let fade = CABasicAnimation(keyPath: "opacity")
        fade.fromValue = startOpacity
        fade.toValue = 0
        fade.duration = duration
        fade.timingFunction = CAMediaTimingFunction(name: .easeOut)

        let drift = CABasicAnimation(keyPath: "transform")
        drift.fromValue = CATransform3DIdentity
        drift.toValue = endTransform
        drift.duration = duration
        drift.timingFunction = CAMediaTimingFunction(name: .easeOut)

        ghost.layer?.opacity = 0
        ghost.layer?.transform = endTransform
        ghost.layer?.add(fade, forKey: "veil.ghost.fade")
        ghost.layer?.add(drift, forKey: "veil.ghost.drift")
        CATransaction.commit()
    }

    private func clearGhosts() {
        for ghost in ghostViews {
            ghost.layer?.removeAllAnimations()
            ghost.removeFromSuperview()
        }
        ghostViews.removeAll()
    }
}

@main
@MainActor
final class Veil: NSObject, NSApplicationDelegate, NSPopoverDelegate {
    private let model = DashboardModel()
    private let popover = NSPopover()
    private var statusItem: NSStatusItem?
    private let statusDot = StatusDotView(frame: .zero)
    private let counterView = ShieldCounterView(frame: .zero)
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
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        statusItem = item
        item.button?.target = self
        item.button?.action = #selector(togglePopover(_:))
        item.button?.sendAction(on: [.leftMouseUp, .rightMouseUp])
        if let button = item.button {
            button.wantsLayer = true
            statusDot.frame = button.bounds
            button.addSubview(statusDot)
            counterView.frame = button.bounds
            button.addSubview(counterView)
        }
        popover.behavior = .transient
        popover.delegate = self
        let host = NSHostingController(rootView: Dashboard(model: model))
        host.sizingOptions = [.preferredContentSize]
        popover.contentViewController = host
        popover.contentSize = NSSize(width: 360, height: 461)

        model.onOllamaChange = { [weak self] state in self?.setIcon(state) }
        model.onBadgeChange = { [weak self] badge in self?.setBadge(badge) }
        setIcon(.checking)
        model.startMonitoring()
        model.setVisible(false)
    }

    private func ollamaAppearance(_ state: OllamaState) -> (symbol: String, label: String, dotColor: NSColor?) {
        switch state {
        case .checking: ("shield", "正在检查 Ollama", nil)
        case .loaded: ("checkmark.shield.fill", "模型已驻留", .systemGreen)
        case .sleeping: ("lock.shield", "模型已休眠", .systemOrange)
        case .offline: ("exclamationmark.shield.fill", "Ollama 离线", .systemRed)
        case .missing: ("exclamationmark.shield", "脱敏模型未安装", .systemOrange)
        case .residencyUnknown: ("questionmark.diamond", "模型驻留状态暂不可用", .systemOrange)
        }
    }

    private func applyBaseSymbol(_ state: OllamaState) {
        let appearance = ollamaAppearance(state)
        let image = NSImage(systemSymbolName: appearance.symbol, accessibilityDescription: appearance.label)
        image?.isTemplate = true
        statusItem?.button?.image = image
    }

    private func setIcon(_ state: OllamaState) {
        currentOllamaState = state
        let appearance = ollamaAppearance(state)
        statusDot.color = appearance.dotColor
        statusDot.isHidden = currentBadge != nil || appearance.dotColor == nil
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

    private func digitColor(for kind: BadgeKind) -> NSColor {
        switch kind {
        case .redact: NSColor(srgbRed: 0.0, green: 0.44, blue: 0.96, alpha: 1.0)
        case .restore: NSColor(srgbRed: 0.08, green: 0.62, blue: 0.28, alpha: 1.0)
        }
    }

    private func setBadge(_ badge: BadgeSnapshot?) {
        let previous = currentBadge
        currentBadge = badge
        updateAccessibilityAndTooltip()

        guard let button = statusItem?.button else { return }
        guard let badge else {
            guard previous != nil else { return }
            // Restore the base symbol underneath so the white shield backdrop cross-dissolves back smoothly.
            applyBaseSymbol(currentOllamaState)
            counterView.fadeOut { [weak self] in
                guard let self, self.currentBadge == nil else { return }
                self.statusDot.isHidden = self.ollamaAppearance(self.currentOllamaState).dotColor == nil
            }
            return
        }

        statusDot.isHidden = true
        button.image = nil
        counterView.frame = button.bounds
        counterView.show(
            text: badge.text,
            color: digitColor(for: badge.kind),
            animatedFromHidden: previous == nil
        )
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
        model.stopMonitoring()
    }
}
