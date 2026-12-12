import AppKit
import ApplicationServices
import Carbon.HIToolbox
import Foundation
import SwiftUI

enum HotKeyAction: UInt32, Sendable {
    case smartPaste = 1
}

@MainActor
final class GlobalHotKeyManager {
    private static let signature: OSType = 0x5645_494C // 'VEIL'
    private var eventHandler: EventHandlerRef?
    private var hotKeyRefs: [EventHotKeyRef] = []
    private let onTrigger: @MainActor (HotKeyAction) -> Void

    init(onTrigger: @escaping @MainActor (HotKeyAction) -> Void) {
        self.onTrigger = onTrigger
    }

    func register() {
        unregister()
        var eventSpec = EventTypeSpec(
            eventClass: OSType(kEventClassKeyboard),
            eventKind: UInt32(kEventHotKeyPressed)
        )
        let selfPtr = Unmanaged.passUnretained(self).toOpaque()
        let status = InstallEventHandler(
            GetApplicationEventTarget(),
            { _, event, userData -> OSStatus in
                guard let event, let userData else { return noErr }
                var hotKeyID = EventHotKeyID()
                let err = GetEventParameter(
                    event,
                    EventParamName(kEventParamDirectObject),
                    EventParamType(typeEventHotKeyID),
                    nil,
                    MemoryLayout<EventHotKeyID>.size,
                    nil,
                    &hotKeyID
                )
                guard err == noErr,
                      hotKeyID.signature == GlobalHotKeyManager.signature,
                      let action = HotKeyAction(rawValue: hotKeyID.id) else {
                    return noErr
                }
                let manager = Unmanaged<GlobalHotKeyManager>.fromOpaque(userData).takeUnretainedValue()
                Task { @MainActor in
                    manager.onTrigger(action)
                }
                return noErr
            },
            1,
            &eventSpec,
            selfPtr,
            &eventHandler
        )
        guard status == noErr else { return }

        // Single smart shortcut: Option+V auto-detects redact vs restore.
        var ref: EventHotKeyRef?
        let id = EventHotKeyID(signature: Self.signature, id: HotKeyAction.smartPaste.rawValue)
        if RegisterEventHotKey(UInt32(kVK_ANSI_V), UInt32(optionKey), id, GetApplicationEventTarget(), 0, &ref) == noErr,
           let ref {
            hotKeyRefs.append(ref)
        }
    }

    func unregister() {
        for ref in hotKeyRefs {
            UnregisterEventHotKey(ref)
        }
        hotKeyRefs.removeAll()
        if let eventHandler {
            RemoveEventHandler(eventHandler)
            self.eventHandler = nil
        }
    }
}

enum AccessibilityHelper {
    static func isTrusted(prompt: Bool = false) -> Bool {
        let options = ["AXTrustedCheckOptionPrompt" as CFString: prompt as CFBoolean] as CFDictionary
        return AXIsProcessTrustedWithOptions(options)
    }

    @MainActor
    static func openSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility") {
            NSWorkspace.shared.open(url)
        }
    }
}

enum KeySimulator {
    private static let keyV: CGKeyCode = CGKeyCode(kVK_ANSI_V)

    static func waitForModifiersRelease(timeoutMs: Int = 240) async {
        let deadline = Date().addingTimeInterval(Double(timeoutMs) / 1000.0)
        while Date() < deadline {
            let flags = CGEventSource.flagsState(.combinedSessionState)
            if flags.intersection([.maskAlternate, .maskShift]).isEmpty {
                break
            }
            try? await Task.sleep(for: .milliseconds(15))
        }
        try? await Task.sleep(for: .milliseconds(15))
    }

    static func postCommandV() {
        let source = CGEventSource(stateID: .privateState)
        guard let down = CGEvent(keyboardEventSource: source, virtualKey: keyV, keyDown: true),
              let up = CGEvent(keyboardEventSource: source, virtualKey: keyV, keyDown: false) else {
            return
        }
        down.flags = .maskCommand
        up.flags = .maskCommand
        down.post(tap: .cghidEventTap)
        up.post(tap: .cghidEventTap)
    }
}

struct VeilCLIResult: Decodable, Sendable {
    let mode: String?
    let text: String
    let files: [String]?
    let `case`: String
    let counts: [String: Int]
    let total: Int
    let unmatched: Int?
}

enum VeilCLIError: Error, Sendable {
    case binaryMissing
    case failed(String)

    var displayMessage: String {
        switch self {
        case .binaryMissing:
            return "未找到 veil-redact，请先运行安装脚本"
        case let .failed(raw):
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix("OLLAMA_") {
                return "Ollama 未就绪，已拦截（未粘贴原文）"
            }
            if trimmed.hasPrefix("INPUT_TOKEN") {
                return "内容已含占位符，无需重复脱敏"
            }
            if trimmed.hasPrefix("INPUT_EMPTY") {
                return "内容为空，未执行操作"
            }
            if trimmed.hasPrefix("INPUT_VAULT") {
                return "拒绝读取映射库内文件"
            }
            if trimmed.hasPrefix("INPUT_FORMAT") {
                return "不支持该文件格式"
            }
            if trimmed.hasPrefix("MIXED_INPUT") {
                return "同时包含已脱敏和未脱敏文件，请分开操作"
            }
            if trimmed.hasPrefix("CLIP_MAP_MISSING") || trimmed.hasPrefix("MAP_MISSING") {
                return "未找到可用的临时脱敏映射（已拦截）"
            }
            if trimmed.hasPrefix("UNMATCHED") {
                return "存在无法还原的占位符，已拦截粘贴"
            }
            if let space = trimmed.firstIndex(of: " ") {
                let tail = trimmed[trimmed.index(after: space)...].trimmingCharacters(in: .whitespaces)
                if !tail.isEmpty { return tail }
            }
            return trimmed.isEmpty ? "操作失败，请检查本机 Veil 配置" : trimmed
        }
    }
}

enum VeilCLIRunner {
    private static let safePath = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

    private static func resolveInvocation(arguments: [String]) -> (URL, [String])? {
        let fm = FileManager.default
        if let envCLI = ProcessInfo.processInfo.environment["VEIL_CLI"], !envCLI.isEmpty,
           fm.isExecutableFile(atPath: envCLI) {
            return (URL(fileURLWithPath: envCLI), arguments)
        }
        let installed = fm.homeDirectoryForCurrentUser.appendingPathComponent(".local/bin/veil-redact")
        if fm.isExecutableFile(atPath: installed.path) {
            return (installed, arguments)
        }
        if let repoPath = Bundle.main.object(forInfoDictionaryKey: "VeilRepoPath") as? String {
            let script = URL(fileURLWithPath: repoPath).appendingPathComponent("local_redact.py")
            if fm.isReadableFile(atPath: script.path) {
                let python = ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"]
                    .first { fm.isExecutableFile(atPath: $0) } ?? "/usr/bin/python3"
                return (URL(fileURLWithPath: python), ["-B", script.path] + arguments)
            }
        }
        return nil
    }

    static func runJSON(arguments: [String], stdinText: String? = nil, vaultRoot: URL) async throws -> VeilCLIResult {
        let (code, stdout, stderr) = try await runRaw(arguments: arguments, stdinText: stdinText, vaultRoot: vaultRoot)
        guard code == 0 else {
            let errText = String(data: stderr, encoding: .utf8) ?? ""
            throw VeilCLIError.failed(errText)
        }
        do {
            return try JSONDecoder().decode(VeilCLIResult.self, from: stdout)
        } catch {
            throw VeilCLIError.failed("返回数据解析失败")
        }
    }

    @discardableResult
    static func runRaw(arguments: [String], stdinText: String? = nil, vaultRoot: URL) async throws -> (Int32, Data, Data) {
        guard let (executable, fullArgs) = resolveInvocation(arguments: arguments) else {
            throw VeilCLIError.binaryMissing
        }
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = executable
                process.arguments = fullArgs
                var env = ProcessInfo.processInfo.environment
                env["VEIL_HOME"] = vaultRoot.path
                let existingPath = env["PATH"] ?? ""
                env["PATH"] = existingPath.isEmpty ? safePath : "\(safePath):\(existingPath)"
                env["PYTHONUTF8"] = "1"
                process.environment = env

                let stdoutPipe = Pipe()
                let stderrPipe = Pipe()
                process.standardOutput = stdoutPipe
                process.standardError = stderrPipe

                let stdinPipe: Pipe?
                if stdinText != nil {
                    let pipe = Pipe()
                    process.standardInput = pipe
                    stdinPipe = pipe
                } else {
                    process.standardInput = FileHandle.nullDevice
                    stdinPipe = nil
                }

                do {
                    try process.run()
                } catch {
                    continuation.resume(throwing: VeilCLIError.failed(error.localizedDescription))
                    return
                }

                final class PipeBox: @unchecked Sendable {
                    var stdout = Data()
                    var stderr = Data()
                }
                let box = PipeBox()
                let group = DispatchGroup()

                if let stdinPipe, let stdinText {
                    group.enter()
                    DispatchQueue.global(qos: .userInitiated).async {
                        if let data = stdinText.data(using: .utf8) {
                            try? stdinPipe.fileHandleForWriting.write(contentsOf: data)
                        }
                        try? stdinPipe.fileHandleForWriting.close()
                        group.leave()
                    }
                }

                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    box.stdout = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
                    group.leave()
                }

                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    box.stderr = stderrPipe.fileHandleForReading.readDataToEndOfFile()
                    group.leave()
                }

                process.waitUntilExit()
                group.wait()
                continuation.resume(returning: (process.terminationStatus, box.stdout, box.stderr))
            }
        }
    }
}

enum PublicLookup {
    static let fields = ["企业名称", "统一社会信用代码", "公开姓名", "公开地址"]

    static func generate(_ input: [String: String]) async throws -> String {
        let values = input.mapValues { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.value.isEmpty }
        guard !values.isEmpty, values.allSatisfy({ fields.contains($0.key) && $0.value.count <= 100 }) else {
            throw VeilCLIError.failed("请检查公开字段")
        }
        let json = try JSONEncoder().encode(values)
        let (code, output, _) = try await VeilCLIRunner.runRaw(
            arguments: ["query"], stdinText: String(decoding: json, as: UTF8.self),
            vaultRoot: VaultReader.configuredRoot
        )
        let terms = String(decoding: output, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard code == 0, !terms.isEmpty, !terms.contains("\n") else {
            throw VeilCLIError.failed("请检查公开字段")
        }
        return terms
    }
}

enum HUDTone {
    case working
    case success
    case restore
    case warning
    case error

    var symbol: String {
        switch self {
        case .working: "shield.lefthalf.filled"
        case .success: "checkmark.shield.fill"
        case .restore: "arrow.uturn.backward.circle.fill"
        case .warning: "exclamationmark.triangle.fill"
        case .error: "xmark.shield.fill"
        }
    }

    var color: Color {
        switch self {
        case .working: .accentColor
        case .success: .blue
        case .restore: .green
        case .warning: .orange
        case .error: .red
        }
    }
}

private struct VeilHUDView: View {
    let symbol: String
    let tint: Color
    let text: String
    let spinning: Bool

    var body: some View {
        HStack(spacing: 8) {
            if spinning {
                ProgressView()
                    .controlSize(.small)
                    .frame(width: 15, height: 15)
            } else {
                Image(systemName: symbol)
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(tint)
            }
            Text(text)
                .font(.system(size: 12.5, weight: .medium))
                .foregroundStyle(.primary)
                .lineLimit(1)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .background(.ultraThinMaterial, in: Capsule())
        .overlay(Capsule().strokeBorder(.primary.opacity(0.12), lineWidth: 0.75))
        .shadow(color: .black.opacity(0.14), radius: 10, x: 0, y: 4)
        .fixedSize()
    }
}

@MainActor
final class VeilHUD {
    private var panel: NSPanel?
    private var hideTimer: Timer?
    private var generation = 0

    func show(_ message: String, tone: HUDTone, autoHideAfter: TimeInterval? = nil) {
        hideTimer?.invalidate()
        hideTimer = nil
        generation += 1
        let currentGen = generation

        let content = VeilHUDView(
            symbol: tone.symbol,
            tint: tone.color,
            text: message,
            spinning: tone == .working
        )
        let hosting = NSHostingView(rootView: content)
        let fitting = hosting.fittingSize
        let size = NSSize(width: max(120, fitting.width + 8), height: max(36, fitting.height + 8))

        let activePanel: NSPanel
        if let existing = panel {
            activePanel = existing
        } else {
            let created = NSPanel(
                contentRect: NSRect(origin: .zero, size: size),
                styleMask: [.borderless, .nonactivatingPanel],
                backing: .buffered,
                defer: false
            )
            created.isOpaque = false
            created.backgroundColor = .clear
            created.hasShadow = false
            created.level = .statusBar
            created.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
            created.ignoresMouseEvents = true
            panel = created
            activePanel = created
        }

        hosting.frame = NSRect(origin: .zero, size: size)
        activePanel.contentView = hosting
        let screen = NSScreen.main ?? NSScreen.screens.first
        if let visible = screen?.visibleFrame {
            let x = visible.midX - size.width / 2
            let y = visible.maxY - size.height - 16
            activePanel.setFrame(NSRect(x: x, y: y, width: size.width, height: size.height), display: true)
        }
        activePanel.alphaValue = 1
        activePanel.orderFrontRegardless()

        if let delay = autoHideAfter {
            let timer = Timer(timeInterval: delay, repeats: false) { [weak self] _ in
                Task { @MainActor in
                    self?.fadeOut(expectedGeneration: currentGen)
                }
            }
            RunLoop.main.add(timer, forMode: .common)
            hideTimer = timer
        }
    }

    private func fadeOut(expectedGeneration: Int) {
        guard generation == expectedGeneration, let panel else { return }
        NSAnimationContext.runAnimationGroup({ context in
            context.duration = 0.24
            panel.animator().alphaValue = 0
        }, completionHandler: { [weak self] in
            Task { @MainActor in
                guard let self, self.generation == expectedGeneration else { return }
                self.panel?.orderOut(nil)
            }
        })
    }

    func hide() {
        hideTimer?.invalidate()
        hideTimer = nil
        generation += 1
        panel?.orderOut(nil)
    }
}

@MainActor
final class QuickActionController: ObservableObject {
    private static let hotkeysEnabledKey = "veil.quick.hotkeysEnabled"
    private static let transientType = NSPasteboard.PasteboardType("org.nspasteboard.TransientType")
    private static let autoGeneratedType = NSPasteboard.PasteboardType("org.nspasteboard.AutoGeneratedType")
    private static let concealedType = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
    private static let clipboardClearDelay: TimeInterval = 60.0
    private static let stagedRetentionSeconds: TimeInterval = 600.0

    @Published var hotkeysEnabled: Bool {
        didSet {
            UserDefaults.standard.set(hotkeysEnabled, forKey: Self.hotkeysEnabledKey)
            if hotkeysEnabled {
                hotKeyManager?.register()
            } else {
                hotKeyManager?.unregister()
            }
        }
    }
    @Published private(set) var accessibilityTrusted = false
    @Published private(set) var isBusy = false

    // Session-only. Never change the environment or the MCP default.
    @Published private(set) var pasteMode: PasteMode = .strict
    @Published var showingQuery = false
    var onModeChange: (() -> Void)?
    private var lastOutputMode: PasteMode?

    func selectMode(_ mode: PasteMode) {
        guard !isBusy, mode != pasteMode else { return }
        pasteMode = mode
        onModeChange?()
    }

    var onVaultMutation: (() -> Void)?

    private let vaultRoot = VaultReader.configuredRoot
    private let stagedDirectory = FileManager.default.temporaryDirectory.appendingPathComponent("veil-staged", isDirectory: true)
    private let hud = VeilHUD()
    private var hotKeyManager: GlobalHotKeyManager?
    private var clipboardClearTimer: Timer?
    private var cleanupTimer: Timer?
    private var managedChangeCount: Int?
    private var lastRedactedChangeCount: Int?

    init() {
        if UserDefaults.standard.object(forKey: Self.hotkeysEnabledKey) == nil {
            self.hotkeysEnabled = true
        } else {
            self.hotkeysEnabled = UserDefaults.standard.bool(forKey: Self.hotkeysEnabledKey)
        }
        self.accessibilityTrusted = AccessibilityHelper.isTrusted(prompt: false)
    }

    func start() {
        let manager = GlobalHotKeyManager { [weak self] action in
            self?.handleHotKey(action)
        }
        hotKeyManager = manager
        if hotkeysEnabled {
            manager.register()
        }
        refreshPermissionStatus()
        cleanupStagedFiles(olderThan: 0)
        schedulePeriodicTempCleanup()
        Task { await purgeExpiredTempMappingsSilently() }
    }

    func stop() {
        hotKeyManager?.unregister()
        hotKeyManager = nil
        clipboardClearTimer?.invalidate()
        clipboardClearTimer = nil
        cleanupTimer?.invalidate()
        cleanupTimer = nil
        cleanupStagedFiles(olderThan: 0)
        hud.hide()
    }

    func refreshPermissionStatus() {
        accessibilityTrusted = AccessibilityHelper.isTrusted(prompt: false)
    }

    func requestAccessibilityPermission() {
        accessibilityTrusted = AccessibilityHelper.isTrusted(prompt: true)
        if !accessibilityTrusted {
            AccessibilityHelper.openSettings()
        }
    }

    func handleIncomingURL(_ url: URL) {
        let files = QuickActionSupport.parseRedactURLs(from: url)
        guard !files.isEmpty else { return }
        redactFilesToClipboard(files)
    }

    func redactFilesToClipboard(_ urls: [URL]) {
        guard !isBusy else { return }
        let supported = urls.filter { QuickActionSupport.isSupportedFile($0) }
        guard !supported.isEmpty else {
            hud.show("该文件格式不支持脱敏（支持 md/txt/docx/ofd/xlsx/csv）", tone: .warning, autoHideAfter: 2.6)
            return
        }
        isBusy = true
        hud.show("正在本机脱敏文档…", tone: .working)
        Task {
            defer { self.isBusy = false }
            do {
                cleanupStagedFiles(olderThan: Self.stagedRetentionSeconds)
                let args = ["clip-redact", "--json", "--to-dir", stagedDirectory.path] + pasteMode.arguments + supported.map(\.path)
                let result = try await VeilCLIRunner.runJSON(arguments: args, vaultRoot: vaultRoot)
                let outputURLs = (result.files ?? []).map { URL(fileURLWithPath: $0) }
                guard !outputURLs.isEmpty else {
                    hud.show("未生成脱敏文档", tone: .error, autoHideAfter: 2.4)
                    return
                }
                writeFilesToClipboard(outputURLs, concealed: false, clearAfter: Self.clipboardClearDelay, isRedactedOutput: true)
                let message = result.total > 0
                    ? "已脱敏复制文档 · 替换 \(result.total) 处（60秒后清剪贴板）"
                    : "已脱敏复制文档 · 未检出敏感词"
                hud.show(message, tone: .success, autoHideAfter: 2.0)
                onVaultMutation?()
            } catch let error as VeilCLIError {
                hud.show(error.displayMessage, tone: .error, autoHideAfter: 2.8)
            } catch {
                hud.show("脱敏失败，请检查本机环境", tone: .error, autoHideAfter: 2.8)
            }
        }
    }

    func restoreClipboardOnly() {
        guard !isBusy else { return }
        let pasteboard = NSPasteboard.general
        if let rawURLs = readClipboardFileURLs(from: pasteboard), !rawURLs.isEmpty {
            let restorable = rawURLs.filter { QuickActionSupport.isRestorableFile($0) }
            guard !restorable.isEmpty else {
                hud.show("该文件格式不支持还原（支持 md/txt/csv/docx/xlsx）", tone: .warning, autoHideAfter: 2.4)
                return
            }
            isBusy = true
            hud.show("正在本机还原文档…", tone: .working)
            Task {
                defer { self.isBusy = false }
                do {
                    cleanupStagedFiles(olderThan: Self.stagedRetentionSeconds)
                    let args = ["clip-restore", "--json", "--to-dir", stagedDirectory.path] + restorable.map(\.path)
                    let result = try await VeilCLIRunner.runJSON(arguments: args, vaultRoot: vaultRoot)
                    let outputURLs = (result.files ?? []).map { URL(fileURLWithPath: $0) }
                    guard !outputURLs.isEmpty else {
                        hud.show("还原未生成输出文档", tone: .error, autoHideAfter: 2.4)
                        return
                    }
                    writeFilesToClipboard(outputURLs, concealed: true, clearAfter: 30.0, isRedactedOutput: false)
                    hud.show("已还原文档到剪贴板 · 还原 \(result.total) 处（可直接 ⌘V）", tone: .restore, autoHideAfter: 2.2)
                    onVaultMutation?()
                } catch let error as VeilCLIError {
                    hud.show(error.displayMessage, tone: .error, autoHideAfter: 2.8)
                } catch {
                    hud.show("还原失败，请核对临时映射", tone: .error, autoHideAfter: 2.8)
                }
            }
            return
        }

        guard let current = pasteboard.string(forType: .string),
              QuickActionSupport.containsVeilToken(current) else {
            hud.show("剪贴板中没有待还原的占位符或文档", tone: .warning, autoHideAfter: 2.0)
            return
        }
        isBusy = true
        hud.show("正在本机还原…", tone: .working)
        Task {
            defer { self.isBusy = false }
            do {
                let result = try await VeilCLIRunner.runJSON(
                    arguments: ["clip-restore", "--json"],
                    stdinText: current,
                    vaultRoot: vaultRoot
                )
                writeRestoredTextToClipboard(result.text, clearAfter: 30.0)
                hud.show("已还原到剪贴板 · 还原 \(result.total) 处（可直接 ⌘V）", tone: .restore, autoHideAfter: 2.2)
                onVaultMutation?()
            } catch let error as VeilCLIError {
                hud.show(error.displayMessage, tone: .error, autoHideAfter: 2.8)
            } catch {
                hud.show("还原失败，请核对临时映射", tone: .error, autoHideAfter: 2.8)
            }
        }
    }

    func purgeAllTempMappings() {
        guard !isBusy else { return }
        isBusy = true
        cleanupStagedFiles(olderThan: 0)
        Task {
            defer { self.isBusy = false }
            do {
                let (code, _, stderr) = try await VeilCLIRunner.runRaw(
                    arguments: ["purge", "--all-clip"],
                    vaultRoot: vaultRoot
                )
                if code == 0 {
                    hud.show("已清空临时映射与暂存文件", tone: .success, autoHideAfter: 1.8)
                    onVaultMutation?()
                } else {
                    let message = String(data: stderr, encoding: .utf8) ?? ""
                    hud.show(VeilCLIError.failed(message).displayMessage, tone: .error, autoHideAfter: 2.6)
                }
            } catch let error as VeilCLIError {
                hud.show(error.displayMessage, tone: .error, autoHideAfter: 2.6)
            } catch {
                hud.show("清理失败", tone: .error, autoHideAfter: 2.4)
            }
        }
    }

    private func handleHotKey(_ action: HotKeyAction) {
        switch action {
        case .smartPaste:
            performSmartPaste()
        }
    }

    private var isFrontmostFinder: Bool {
        NSWorkspace.shared.frontmostApplication?.bundleIdentifier == "com.apple.finder"
    }

    private func readClipboardFileURLs(from pasteboard: NSPasteboard) -> [URL]? {
        let urls = pasteboard.readObjects(
            forClasses: [NSURL.self],
            options: [.urlReadingFileURLsOnly: true]
        ) as? [URL]
        return (urls?.isEmpty == false) ? urls : nil
    }

    private func performSmartPaste() {
        guard !isBusy, !showingQuery else { return }
        let trusted = AccessibilityHelper.isTrusted(prompt: true)
        accessibilityTrusted = trusted
        guard trusted else {
            hud.show("请先在「系统设置 → 辅助功能」勾选 Veil", tone: .warning, autoHideAfter: 3.0)
            return
        }

        let targetIsFinder = isFrontmostFinder
        let pasteboard = NSPasteboard.general
        let currentChangeCount = pasteboard.changeCount
        let fileURLs = readClipboardFileURLs(from: pasteboard)

        // Double-tap / self-written guard: if the clipboard still holds Veil's own just-redacted
        // output from within the last 60s, re-paste it as redacted without ever restoring.
        if let lastRedacted = lastRedactedChangeCount, currentChangeCount == lastRedacted {
            // Never re-paste a less restrictive result or auto-restore it after a switch.
            guard lastOutputMode == pasteMode else {
                hud.show("模式已切换，请重新复制原文或文件", tone: .warning, autoHideAfter: 2.5)
                return
            }
            isBusy = true
            Task {
                defer { self.isBusy = false }
                await KeySimulator.waitForModifiersRelease()
                if fileURLs != nil {
                    KeySimulator.postCommandV()
                    hud.show("已重复粘贴脱敏文档", tone: .success, autoHideAfter: 1.7)
                } else if targetIsFinder, let text = pasteboard.string(forType: .string), !text.isEmpty {
                    if let fileURL = stagePlainText(text, prefix: "veil-safe", ext: "md") {
                        writeFilesToClipboard([fileURL], concealed: false, clearAfter: Self.clipboardClearDelay, isRedactedOutput: true)
                        KeySimulator.postCommandV()
                        hud.show("已粘贴脱敏文档", tone: .success, autoHideAfter: 1.7)
                    } else {
                        hud.show("创建暂存文档失败", tone: .error, autoHideAfter: 2.2)
                    }
                } else {
                    KeySimulator.postCommandV()
                    hud.show("已重复粘贴脱敏内容", tone: .success, autoHideAfter: 1.7)
                }
            }
            return
        }

        // 1. File URLs in clipboard -> always produce and paste complete files (same type in, same type out).
        if let fileURLs {
            let supported = fileURLs.filter { QuickActionSupport.isSupportedFile($0) }
            guard !supported.isEmpty else {
                hud.show("该文件格式不支持（支持 md/txt/docx/ofd/xlsx/csv）", tone: .warning, autoHideAfter: 2.6)
                return
            }
            isBusy = true
            hud.show("正在识别并处理完整文档…", tone: .working)
            Task {
                defer { self.isBusy = false }
                do {
                    cleanupStagedFiles(olderThan: Self.stagedRetentionSeconds)
                    let args = ["clip-smart", "--json", "--to-dir", stagedDirectory.path] + pasteMode.arguments + supported.map(\.path)
                    let result = try await VeilCLIRunner.runJSON(arguments: args, vaultRoot: vaultRoot)
                    let outputURLs = (result.files ?? []).map { URL(fileURLWithPath: $0) }

                    if result.mode == "restore" {
                        guard !outputURLs.isEmpty else {
                            hud.show("未生成还原文档", tone: .error, autoHideAfter: 2.4)
                            return
                        }
                        await KeySimulator.waitForModifiersRelease()
                        let changeCount = writeFilesToClipboard(outputURLs, concealed: true, clearAfter: nil, isRedactedOutput: false)
                        KeySimulator.postCommandV()
                        try? await Task.sleep(for: .milliseconds(1500))
                        if NSPasteboard.general.changeCount == changeCount {
                            NSPasteboard.general.clearContents()
                            managedChangeCount = nil
                        }
                        hud.show("已还原粘贴文档 · 还原 \(result.total) 处", tone: .restore, autoHideAfter: 2.0)
                    } else {
                        guard !outputURLs.isEmpty else {
                            hud.show("未生成脱敏文档", tone: .error, autoHideAfter: 2.4)
                            return
                        }
                        await KeySimulator.waitForModifiersRelease()
                        writeFilesToClipboard(outputURLs, concealed: false, clearAfter: Self.clipboardClearDelay, isRedactedOutput: true)
                        KeySimulator.postCommandV()
                        let msg = result.total > 0
                            ? "已脱敏粘贴文档 · 替换 \(result.total) 处"
                            : "已脱敏粘贴文档 · 未检出敏感词"
                        hud.show(msg, tone: .success, autoHideAfter: 2.0)
                    }
                    onVaultMutation?()
                } catch let error as VeilCLIError {
                    hud.show(error.displayMessage, tone: .error, autoHideAfter: 2.8)
                } catch {
                    hud.show("处理失败，请检查本机环境", tone: .error, autoHideAfter: 2.8)
                }
            }
            return
        }

        // 2. Plain text in clipboard -> contains Veil token => auto-restore; otherwise => auto-redact.
        guard let text = pasteboard.string(forType: .string),
              !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            hud.show("剪贴板为空，请先 ⌘C 复制文字或文件", tone: .warning, autoHideAfter: 2.0)
            return
        }

        if QuickActionSupport.containsVeilToken(text) {
            isBusy = true
            hud.show(targetIsFinder ? "正在还原为 Word 文档…" : "正在本机还原…", tone: .working)
            Task {
                defer { self.isBusy = false }
                do {
                    if targetIsFinder {
                        cleanupStagedFiles(olderThan: Self.stagedRetentionSeconds)
                        let result = try await VeilCLIRunner.runJSON(
                            arguments: ["clip-restore", "--json", "--to-dir", stagedDirectory.path],
                            stdinText: text,
                            vaultRoot: vaultRoot
                        )
                        let outputURLs = (result.files ?? []).map { URL(fileURLWithPath: $0) }
                        guard !outputURLs.isEmpty else {
                            hud.show("未生成还原文档", tone: .error, autoHideAfter: 2.4)
                            return
                        }
                        await KeySimulator.waitForModifiersRelease()
                        let changeCount = writeFilesToClipboard(outputURLs, concealed: true, clearAfter: nil, isRedactedOutput: false)
                        KeySimulator.postCommandV()
                        try? await Task.sleep(for: .milliseconds(1500))
                        if NSPasteboard.general.changeCount == changeCount {
                            NSPasteboard.general.clearContents()
                            managedChangeCount = nil
                        }
                        hud.show("已还原为 Word 文档并粘贴 · 还原 \(result.total) 处", tone: .restore, autoHideAfter: 2.1)
                    } else {
                        let result = try await VeilCLIRunner.runJSON(
                            arguments: ["clip-restore", "--json"],
                            stdinText: text,
                            vaultRoot: vaultRoot
                        )
                        await KeySimulator.waitForModifiersRelease()
                        let plaintextChangeCount = writeRestoredTextToClipboard(result.text, clearAfter: nil)
                        KeySimulator.postCommandV()
                        try? await Task.sleep(for: .milliseconds(350))
                        if NSPasteboard.general.changeCount == plaintextChangeCount {
                            NSPasteboard.general.clearContents()
                            managedChangeCount = nil
                        }
                        hud.show("已还原粘贴 · 还原 \(result.total) 处", tone: .restore, autoHideAfter: 1.9)
                    }
                    onVaultMutation?()
                } catch let error as VeilCLIError {
                    hud.show(error.displayMessage, tone: .error, autoHideAfter: 2.8)
                } catch {
                    hud.show("还原失败，请核对临时映射", tone: .error, autoHideAfter: 2.8)
                }
            }
            return
        }

        isBusy = true
        hud.show(targetIsFinder ? "正在生成脱敏文档…" : "正在本机脱敏…", tone: .working)
        Task {
            defer { self.isBusy = false }
            do {
                if targetIsFinder {
                    cleanupStagedFiles(olderThan: Self.stagedRetentionSeconds)
                    let result = try await VeilCLIRunner.runJSON(
                        arguments: ["clip-redact", "--json", "--to-dir", stagedDirectory.path] + pasteMode.arguments,
                        stdinText: text,
                        vaultRoot: vaultRoot
                    )
                    let outputURLs = (result.files ?? []).map { URL(fileURLWithPath: $0) }
                    guard !outputURLs.isEmpty else {
                        hud.show("未生成脱敏文档", tone: .error, autoHideAfter: 2.4)
                        return
                    }
                    await KeySimulator.waitForModifiersRelease()
                    writeFilesToClipboard(outputURLs, concealed: false, clearAfter: Self.clipboardClearDelay, isRedactedOutput: true)
                    KeySimulator.postCommandV()
                    let msg = result.total > 0
                        ? "已脱敏粘贴文档 · 替换 \(result.total) 处"
                        : "已脱敏粘贴文档 · 未检出敏感词"
                    hud.show(msg, tone: .success, autoHideAfter: 2.0)
                } else {
                    let result = try await VeilCLIRunner.runJSON(
                        arguments: ["clip-redact", "--json"] + pasteMode.arguments,
                        stdinText: text,
                        vaultRoot: vaultRoot
                    )
                    await KeySimulator.waitForModifiersRelease()
                    writeRedactedTextToClipboard(result.text)
                    KeySimulator.postCommandV()
                    let msg = result.total > 0
                        ? "已脱敏粘贴 · 替换 \(result.total) 处"
                        : "已脱敏粘贴 · 未检出敏感词"
                    hud.show(msg, tone: .success, autoHideAfter: 2.0)
                }
                onVaultMutation?()
            } catch let error as VeilCLIError {
                hud.show(error.displayMessage, tone: .error, autoHideAfter: 2.8)
            } catch {
                hud.show("脱敏失败，请检查本机环境", tone: .error, autoHideAfter: 2.8)
            }
        }
    }

    private func stagePlainText(_ text: String, prefix: String, ext: String) -> URL? {
        do {
            try FileManager.default.createDirectory(
                at: stagedDirectory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            let formatter = DateFormatter()
            formatter.dateFormat = "HHmmss"
            let name = "\(prefix)-\(formatter.string(from: Date()))-\(UUID().uuidString.prefix(4).lowercased()).\(ext)"
            let url = stagedDirectory.appendingPathComponent(name)
            try text.write(to: url, atomically: true, encoding: .utf8)
            return url
        } catch {
            return nil
        }
    }

    private func cleanupStagedFiles(olderThan maxAge: TimeInterval) {
        let fm = FileManager.default
        guard let items = try? fm.contentsOfDirectory(
            at: stagedDirectory,
            includingPropertiesForKeys: [.contentModificationDateKey]
        ) else { return }
        let cutoff = Date().addingTimeInterval(-maxAge)
        for item in items {
            if maxAge <= 0 {
                try? fm.removeItem(at: item)
                continue
            }
            let modified = (try? item.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            if modified < cutoff {
                try? fm.removeItem(at: item)
            }
        }
    }

    private func writeRedactedTextToClipboard(_ text: String) {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        let item = NSPasteboardItem()
        item.setString(text, forType: .string)
        item.setData(Data(), forType: Self.transientType)
        item.setData(Data(), forType: Self.autoGeneratedType)
        pasteboard.writeObjects([item])

        let count = pasteboard.changeCount
        managedChangeCount = count
        lastRedactedChangeCount = count
        lastOutputMode = pasteMode
        scheduleClipboardClear(expectedChangeCount: count, delay: Self.clipboardClearDelay)
    }

    @discardableResult
    private func writeRestoredTextToClipboard(_ text: String, clearAfter delay: TimeInterval?) -> Int {
        clipboardClearTimer?.invalidate()
        clipboardClearTimer = nil
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        let item = NSPasteboardItem()
        item.setString(text, forType: .string)
        item.setData(Data(), forType: Self.transientType)
        item.setData(Data(), forType: Self.concealedType)
        item.setData(Data(), forType: Self.autoGeneratedType)
        pasteboard.writeObjects([item])

        let count = pasteboard.changeCount
        managedChangeCount = count
        lastRedactedChangeCount = nil
        if let delay {
            scheduleClipboardClear(expectedChangeCount: count, delay: delay)
        }
        return count
    }

    @discardableResult
    private func writeFilesToClipboard(_ urls: [URL], concealed: Bool, clearAfter delay: TimeInterval?, isRedactedOutput: Bool) -> Int {
        clipboardClearTimer?.invalidate()
        clipboardClearTimer = nil
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        // Write native NSURL objects (matching Finder) so browsers, web chats, Mail, WeChat and Finder all accept file paste.
        pasteboard.writeObjects(urls as [NSURL])
        var markers: [NSPasteboard.PasteboardType] = [Self.transientType, Self.autoGeneratedType]
        if concealed {
            markers.append(Self.concealedType)
        }
        pasteboard.addTypes(markers, owner: nil)
        for marker in markers {
            pasteboard.setData(Data(), forType: marker)
        }

        let count = pasteboard.changeCount
        managedChangeCount = count
        lastRedactedChangeCount = isRedactedOutput ? count : nil
        lastOutputMode = isRedactedOutput ? pasteMode : nil
        if let delay {
            scheduleClipboardClear(expectedChangeCount: count, delay: delay)
        }
        if concealed {
            scheduleStagedFileDeletion(urls, delay: Self.clipboardClearDelay)
        }
        return count
    }

    private func scheduleStagedFileDeletion(_ urls: [URL], delay: TimeInterval) {
        let basePath = stagedDirectory.standardizedFileURL.path + "/"
        let targets = urls.filter { $0.standardizedFileURL.path.hasPrefix(basePath) }
        guard !targets.isEmpty else { return }
        let timer = Timer(timeInterval: delay, repeats: false) { _ in
            for url in targets {
                try? FileManager.default.removeItem(at: url)
            }
        }
        RunLoop.main.add(timer, forMode: .common)
    }

    private func scheduleClipboardClear(expectedChangeCount: Int, delay: TimeInterval) {
        clipboardClearTimer?.invalidate()
        let timer = Timer(timeInterval: delay, repeats: false) { [weak self] _ in
            Task { @MainActor in
                guard let self,
                      self.managedChangeCount == expectedChangeCount,
                      NSPasteboard.general.changeCount == expectedChangeCount else {
                    return
                }
                NSPasteboard.general.clearContents()
                self.managedChangeCount = nil
                if self.lastRedactedChangeCount == expectedChangeCount {
                    self.lastRedactedChangeCount = nil
                }
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        clipboardClearTimer = timer
    }

    private func schedulePeriodicTempCleanup() {
        cleanupTimer?.invalidate()
        let timer = Timer(timeInterval: 6 * 3600, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.cleanupStagedFiles(olderThan: Self.stagedRetentionSeconds)
                await self?.purgeExpiredTempMappingsSilently()
            }
        }
        timer.tolerance = 300
        RunLoop.main.add(timer, forMode: .common)
        cleanupTimer = timer
    }

    private func purgeExpiredTempMappingsSilently() async {
        _ = try? await VeilCLIRunner.runRaw(arguments: ["purge", "--expired-clip"], vaultRoot: vaultRoot)
    }
}
