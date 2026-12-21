import AppKit
import Foundation
import SwiftUI

struct V2AdapterInfo: Decodable, Identifiable, Sendable, Equatable {
    let adapter_id: String
    let label: String
    let surfaces: [String]
    let protocols: [String]
    let authentication: [String]
    let available: Bool
    let enforcement: String
    let native_attach: String
    let install_hint: String

    var id: String { adapter_id }

    var statusLabel: String {
        switch enforcement {
        case "sidecar_and_hooks": return "Hook + 旁路"
        case "native_hooks": return "Hook 已启用"
        case "sidecar_profile": return "旁路已配"
        case "model_provider": return "已接入"
        case "protocol_proxy": return "需显式启动"
        case "extension_pending": return "待装扩展"
        case "loopback_adapter_active": return "扩展已就绪"
        case "workspace_only": return "未接入"
        default: return available ? enforcement : "未安装"
        }
    }

    var isProtected: Bool {
        enforcement == "sidecar_and_hooks" || enforcement == "native_hooks" || enforcement == "sidecar_profile"
    }
}

struct V2AdapterReport: Decodable, Sendable {
    let adapters: [V2AdapterInfo]
    let policy: String
}

struct V2AuditSummary: Decodable, Sendable, Equatable {
    let events: [String: Int]
    let entity_counts: [String: Int]
    let blocked: Int
    let average_latency_ms: Double?
    let p95_latency_ms: Double?

    init(events: [String: Int] = [:], entity_counts: [String: Int] = [:], blocked: Int = 0,
         average_latency_ms: Double? = nil, p95_latency_ms: Double? = nil) {
        self.events = events
        self.entity_counts = entity_counts
        self.blocked = blocked
        self.average_latency_ms = average_latency_ms
        self.p95_latency_ms = p95_latency_ms
    }

    var allowed: Int { events["EGRESS_ALLOW", default: 0] }
    var sinkDenied: Int { events["SINK_DENIED", default: 0] }
    var totalEntities: Int { entity_counts.values.reduce(0, +) }
}

struct V2GatewayHealth: Decodable, Sendable, Equatable {
    let ok: Bool
    let policy_epoch: Int
}

struct V2AdapterHealth: Decodable, Sendable, Equatable {
    let ok: Bool
    let ner_enabled: Bool?
}

struct V2Snapshot: Sendable, Equatable {
    var adapters: [V2AdapterInfo] = []
    var codexHooksInstalled = false
    var claudeHooksInstalled = false
    var codexSidecarInstalled = false
    var chromeAdapterOnline = false
    var gatewayOnline = false
    var gatewayEpoch: Int?
    var sensitiveRoots: [String] = []
    var audit = V2AuditSummary()
    var restoredFilesCount = 0
    var repoAvailable = false
}

enum V2Runner {
    private static let safePath = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

    static var gatewayURLString: String {
        if let raw = ProcessInfo.processInfo.environment["VEIL_V2_GATEWAY_URL"], !raw.isEmpty {
            return raw
        }
        return "http://127.0.0.1:8787"
    }

    static var vaultDir: URL {
        if let raw = ProcessInfo.processInfo.environment["VEIL_V2_VAULT_DIR"], !raw.isEmpty {
            return URL(fileURLWithPath: (raw as NSString).expandingTildeInPath, isDirectory: true)
        }
        return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/state/veil/v2", isDirectory: true)
    }

    static var restoredDir: URL {
        vaultDir.appendingPathComponent("hook-restored", isDirectory: true)
    }

    static func resolveRepoRoot() -> URL? {
        let fm = FileManager.default
        let env = ProcessInfo.processInfo.environment
        if let explicit = env["VEIL_V2_REPO"], !explicit.isEmpty {
            let url = URL(fileURLWithPath: (explicit as NSString).expandingTildeInPath, isDirectory: true)
            if fm.isExecutableFile(atPath: url.appendingPathComponent("scripts/veil-v2").path) {
                return url
            }
        }
        if let repoPath = Bundle.main.object(forInfoDictionaryKey: "VeilRepoPath") as? String, !repoPath.isEmpty {
            let url = URL(fileURLWithPath: repoPath, isDirectory: true)
            if fm.isExecutableFile(atPath: url.appendingPathComponent("scripts/veil-v2").path) {
                return url
            }
        }
        let installed = fm.homeDirectoryForCurrentUser.appendingPathComponent(".local/bin/veil-v2")
        if fm.fileExists(atPath: installed.path) {
            let resolved = installed.resolvingSymlinksInPath()
            let candidate = resolved.deletingLastPathComponent().deletingLastPathComponent()
            if fm.isExecutableFile(atPath: candidate.appendingPathComponent("scripts/veil-v2").path) {
                return candidate
            }
        }
        return nil
    }

    static func runScript(relativePath: String, arguments: [String]) async -> (Int32, String, String) {
        guard let repo = resolveRepoRoot() else {
            return (127, "", "未找到 Veil V2 脚本目录")
        }
        let script = repo.appendingPathComponent(relativePath)
        guard FileManager.default.isExecutableFile(atPath: script.path) else {
            return (127, "", "脚本不可执行：\(relativePath)")
        }
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = script
                process.arguments = arguments
                process.currentDirectoryURL = repo
                var env = ProcessInfo.processInfo.environment
                let existing = env["PATH"] ?? ""
                env["PATH"] = existing.isEmpty ? safePath : "\(safePath):\(existing)"
                env["PYTHONUTF8"] = "1"
                process.environment = env

                let outPipe = Pipe()
                let errPipe = Pipe()
                process.standardOutput = outPipe
                process.standardError = errPipe

                do {
                    try process.run()
                    let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
                    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                    process.waitUntilExit()
                    let outStr = String(data: outData, encoding: .utf8) ?? ""
                    let errStr = String(data: errData, encoding: .utf8) ?? ""
                    continuation.resume(returning: (process.terminationStatus, outStr, errStr))
                } catch {
                    continuation.resume(returning: (1, "", error.localizedDescription))
                }
            }
        }
    }

    static func probeGatewayHealth() async -> V2GatewayHealth? {
        guard let url = URL(string: gatewayURLString + "/healthz") else { return nil }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 1.2
        config.timeoutIntervalForResource = 1.2
        config.connectionProxyDictionary = [:]
        config.urlCache = nil
        config.httpCookieStorage = nil
        let session = URLSession(configuration: config, delegate: LocalHTTPDelegate(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        guard let (data, response) = try? await session.data(from: url),
              (response as? HTTPURLResponse)?.statusCode == 200 else {
            return nil
        }
        return try? JSONDecoder().decode(V2GatewayHealth.self, from: data)
    }

    static func probeChromeAdapterHealth() async -> V2AdapterHealth? {
        guard let url = URL(string: "http://127.0.0.1:8788/healthz") else { return nil }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 1.0
        config.timeoutIntervalForResource = 1.2
        config.connectionProxyDictionary = [:]
        let session = URLSession(configuration: config, delegate: LocalHTTPDelegate(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        guard let (data, response) = try? await session.data(from: url),
              (response as? HTTPURLResponse)?.statusCode == 200 else {
            return nil
        }
        return try? JSONDecoder().decode(V2AdapterHealth.self, from: data)
    }

    static func loadSensitiveRoots() -> [String] {
        let fm = FileManager.default
        var roots: [String] = []
        let rootsFile = vaultDir.appendingPathComponent("roots.json")
        if let data = try? Data(contentsOf: rootsFile),
           let decoded = try? JSONDecoder().decode([String].self, from: data) {
            roots.append(contentsOf: decoded)
        }
        if let rawEnv = ProcessInfo.processInfo.environment["VEIL_V2_DEFAULT_ROOTS"], !rawEnv.isEmpty {
            for item in rawEnv.split(separator: ":") {
                let expanded = NSString(string: String(item)).expandingTildeInPath
                if fm.fileExists(atPath: expanded), !roots.contains(expanded) {
                    roots.append(expanded)
                }
            }
        }
        return roots
    }

    static func countRestoredFiles() -> Int {
        let fm = FileManager.default
        guard let items = try? fm.contentsOfDirectory(atPath: restoredDir.path) else { return 0 }
        return items.filter { !$0.hasPrefix(".") }.count
    }

    static func parseHookStatus(_ output: String, target: String) -> Bool {
        for line in output.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("\(target): installed") {
                return true
            }
        }
        return false
    }

    static func parseSidecarStatus(_ output: String) -> Bool {
        output.contains("SidecarProfile: installed")
    }
}

@MainActor
final class V2ControlModel: ObservableObject {
    @Published private(set) var snapshot = V2Snapshot()
    @Published private(set) var busy = false
    @Published var statusNotice: String?

    private var refreshTask: Task<Void, Never>?
    private static let lastAutoPurgeKey = "VeilLastAutoPurgeAt"
    private static let autoPurgeInterval: TimeInterval = 6 * 3600

    var badgeText: String? {
        if snapshot.gatewayOnline { return "网关在线" }
        if snapshot.codexHooksInstalled || snapshot.claudeHooksInstalled { return "防护已开" }
        if snapshot.codexSidecarInstalled { return "旁路就绪" }
        return nil
    }

    func refresh() {
        guard refreshTask == nil else { return }
        refreshTask = Task {
            let next = await Self.collectSnapshot()
            snapshot = next
            refreshTask = nil
            scheduleSilentAutoPurgeIfNeeded(repoAvailable: next.repoAvailable)
        }
    }

    private func scheduleSilentAutoPurgeIfNeeded(repoAvailable: Bool) {
        guard repoAvailable else { return }
        let now = Date().timeIntervalSince1970
        let last = UserDefaults.standard.double(forKey: Self.lastAutoPurgeKey)
        guard now - last >= Self.autoPurgeInterval else { return }
        UserDefaults.standard.set(now, forKey: Self.lastAutoPurgeKey)
        Task.detached(priority: .utility) {
            _ = await V2Runner.runScript(
                relativePath: "scripts/veil-v2",
                arguments: ["purge", "--vault-dir", V2Runner.vaultDir.path]
            )
        }
    }

    nonisolated private static func collectSnapshot() async -> V2Snapshot {
        var next = V2Snapshot()
        next.repoAvailable = V2Runner.resolveRepoRoot() != nil
        next.sensitiveRoots = V2Runner.loadSensitiveRoots()
        next.restoredFilesCount = V2Runner.countRestoredFiles()

        async let health = V2Runner.probeGatewayHealth()
        async let chromeHealth = V2Runner.probeChromeAdapterHealth()
        async let scanRes = V2Runner.runScript(relativePath: "scripts/veil-v2", arguments: ["adapters", "scan"])
        async let hookRes = V2Runner.runScript(relativePath: "scripts/veil-hooks-install", arguments: ["status", "--target", "all"])
        async let sidecarRes = V2Runner.runScript(relativePath: "scripts/veil-codex-native-attach-v2", arguments: ["status"])
        async let auditRes = V2Runner.runScript(relativePath: "scripts/veil-v2", arguments: ["audit", "--vault-dir", V2Runner.vaultDir.path])

        if let h = await health, h.ok {
            next.gatewayOnline = true
            next.gatewayEpoch = h.policy_epoch
        }
        if let ch = await chromeHealth, ch.ok {
            next.chromeAdapterOnline = true
        }
        let (scanCode, scanOut, _) = await scanRes
        if scanCode == 0, let data = scanOut.data(using: .utf8),
           let report = try? JSONDecoder().decode(V2AdapterReport.self, from: data) {
            next.adapters = report.adapters
        }
        let (hookCode, hookOut, _) = await hookRes
        if hookCode == 0 {
            next.codexHooksInstalled = V2Runner.parseHookStatus(hookOut, target: "codex")
            next.claudeHooksInstalled = V2Runner.parseHookStatus(hookOut, target: "claude")
        }
        let (sidecarCode, sidecarOut, _) = await sidecarRes
        if sidecarCode == 0 {
            next.codexSidecarInstalled = V2Runner.parseSidecarStatus(sidecarOut)
        }
        let (auditCode, auditOut, _) = await auditRes
        if auditCode == 0, let data = auditOut.data(using: .utf8),
           let summary = try? JSONDecoder().decode(V2AuditSummary.self, from: data) {
            next.audit = summary
        }
        return next
    }

    func toggleAllHooks() {
        let anyInstalled = snapshot.codexHooksInstalled || snapshot.claudeHooksInstalled
        let action = anyInstalled ? "uninstall" : "install"
        runAction(label: anyInstalled ? "关闭自动拦截" : "开启自动拦截") {
            await V2Runner.runScript(
                relativePath: "scripts/veil-hooks-install",
                arguments: [action, "--target", "all"]
            )
        }
    }

    func toggleHooks(target: String, currentlyInstalled: Bool) {
        let action = currentlyInstalled ? "uninstall" : "install"
        let display = target == "codex" ? "Codex" : "Claude Code"
        runAction(label: currentlyInstalled ? "关闭 \(display) 防护" : "开启 \(display) 防护") {
            await V2Runner.runScript(
                relativePath: "scripts/veil-hooks-install",
                arguments: [action, "--target", target]
            )
        }
    }

    func toggleCodexSidecar() {
        let remove = snapshot.codexSidecarInstalled
        let args = remove ? ["uninstall"] : ["install", "--config-only"]
        runAction(label: remove ? "关闭独立旁路" : "开启独立旁路") {
            await V2Runner.runScript(relativePath: "scripts/veil-codex-native-attach-v2", arguments: args)
        }
    }

    func toggleChromeAdapter() {
        let stop = snapshot.chromeAdapterOnline
        let action = stop ? "stop" : "start"
        runAction(label: stop ? "关闭网页 AI 服务" : "开启网页 AI 服务") {
            await V2Runner.runScript(
                relativePath: "scripts/veil-chrome-adapter",
                arguments: [action, "--state-dir", V2Runner.vaultDir.path]
            )
        }
    }

    func copyChromeAdapterConfig() {
        guard !busy else { return }
        busy = true
        statusNotice = "正在导出扩展配置…"
        Task {
            let (code, out, _) = await V2Runner.runScript(
                relativePath: "scripts/veil-chrome-adapter",
                arguments: ["config", "--state-dir", V2Runner.vaultDir.path]
            )
            busy = false
            if code == 0, !out.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                let pb = NSPasteboard.general
                pb.clearContents()
                pb.setString(out.trimmingCharacters(in: .whitespacesAndNewlines), forType: .string)
                statusNotice = "已复制扩展 JSON，打开 Chrome 扩展设置粘贴即可"
            } else {
                statusNotice = "导出扩展配置失败"
            }
        }
    }

    func openChromeExtensionFolder() {
        guard let root = V2Runner.resolveRepoRoot() else { return }
        let extDir = root.appendingPathComponent("adapters/chrome", isDirectory: true)
        NSWorkspace.shared.open(extDir)
    }

    func pickAndRegisterSensitiveRoot() {
        let panel = NSOpenPanel()
        panel.title = "选择要受 Veil 保护的高敏目录"
        panel.prompt = "登记目录"
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = false
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let url = panel.url else { return }
        runAction(label: "添加受保护目录") {
            await V2Runner.runScript(
                relativePath: "scripts/veil-v2",
                arguments: ["workspace", "register-root", url.path, "--state-dir", V2Runner.vaultDir.path]
            )
        }
    }

    func purgeExpiredVault() {
        runAction(label: "清理过期映射") {
            await V2Runner.runScript(
                relativePath: "scripts/veil-v2",
                arguments: ["purge", "--vault-dir", V2Runner.vaultDir.path]
            )
        }
    }

    func revokeGatewayEpoch() {
        runAction(label: "重置旁路会话") {
            await V2Runner.runScript(
                relativePath: "scripts/veil-v2",
                arguments: ["revoke", "--url", V2Runner.gatewayURLString, "--vault-dir", V2Runner.vaultDir.path]
            )
        }
    }

    func openRestoredDirectory() {
        let dir = V2Runner.restoredDir
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        NSWorkspace.shared.open(dir)
    }

    private func runAction(label: String, work: @escaping @Sendable () async -> (Int32, String, String)) {
        guard !busy else { return }
        busy = true
        statusNotice = "正在\(label)…"
        Task {
            let (code, _, err) = await work()
            let updated = await Self.collectSnapshot()
            snapshot = updated
            busy = false
            if code == 0 {
                statusNotice = "\(label)已完成"
            } else {
                let detail = err.trimmingCharacters(in: .whitespacesAndNewlines)
                statusNotice = detail.isEmpty ? "\(label)失败" : "\(label)失败：\(detail.prefix(80))"
            }
        }
    }
}

struct V2Panel: View {
    @ObservedObject var v2: V2ControlModel

    var body: some View {
        let snap = v2.snapshot
        VStack(alignment: .leading, spacing: 8) {
            hooksAndSidecarCard(snap)
            rootsCard(snap)
            if snap.gatewayOnline {
                onlineGatewayCard(snap)
            }
            if snap.restoredFilesCount > 0 {
                restoredFilesRow(snap.restoredFilesCount)
            }
            if let notice = v2.statusNotice, !notice.isEmpty {
                Text(notice)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func hooksAndSidecarCard(_ snap: V2Snapshot) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            Text("客户端")
                .font(.caption.weight(.semibold))
            switchRow(
                title: "Codex",
                subtitle: "对话与文件自动脱敏",
                isOn: snap.codexHooksInstalled,
                disabled: v2.busy || !snap.repoAvailable
            ) {
                v2.toggleHooks(target: "codex", currentlyInstalled: snap.codexHooksInstalled)
            }
            Divider()
            switchRow(
                title: "Claude Code",
                subtitle: "对话与文件自动脱敏",
                isOn: snap.claudeHooksInstalled,
                disabled: v2.busy || !snap.repoAvailable
            ) {
                v2.toggleHooks(target: "claude", currentlyInstalled: snap.claudeHooksInstalled)
            }
            Divider()
            switchRow(
                title: "网页 AI（Chrome）",
                subtitle: snap.chromeAdapterOnline ? "127.0.0.1:8788 已就绪" : "保护网页发送、拖拽与截图上传",
                isOn: snap.chromeAdapterOnline,
                disabled: v2.busy || !snap.repoAvailable
            ) {
                v2.toggleChromeAdapter()
            }
            if snap.chromeAdapterOnline {
                HStack(spacing: 6) {
                    Button {
                        v2.copyChromeAdapterConfig()
                    } label: {
                        Text("复制扩展配置")
                            .font(.system(size: 10.5, weight: .medium))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                    }
                    .buttonStyle(.plain)
                    .disabled(v2.busy)
                    Button {
                        v2.openChromeExtensionFolder()
                    } label: {
                        Text("打开扩展目录")
                            .font(.system(size: 10.5, weight: .medium))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                    }
                    .buttonStyle(.plain)
                    .disabled(v2.busy)
                    Spacer()
                }
                .padding(.top, 2)
            }
        }
        .padding(10)
        .background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 10))
    }

    private func rootsCard(_ snap: V2Snapshot) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("隔离目录 (\(snap.sensitiveRoots.count))")
                    .font(.caption.weight(.semibold))
                Spacer()
                Button {
                    v2.pickAndRegisterSensitiveRoot()
                } label: {
                    Label("添加", systemImage: "folder.badge.plus")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(Color.accentColor)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 3)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(v2.busy || !snap.repoAvailable)
            }
            if snap.sensitiveRoots.isEmpty {
                Text("可选 · 目录内额外禁止脚本绕过与 PDF 直读")
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
            } else {
                ForEach(snap.sensitiveRoots.prefix(4), id: \.self) { path in
                    HStack(spacing: 5) {
                        Image(systemName: "lock.doc")
                            .font(.system(size: 10))
                            .foregroundStyle(Color.accentColor)
                        Text(abbreviateHome(path))
                            .font(.system(size: 11))
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .help(path)
                    }
                }
                Text("文档默认全局识别；此目录额外禁止脚本与 PDF 直读")
                    .font(.system(size: 10))
                    .foregroundStyle(.tertiary)
                    .padding(.top, 1)
            }
        }
        .padding(10)
        .background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 10))
    }

    private func onlineGatewayCard(_ snap: V2Snapshot) -> some View {
        HStack(spacing: 6) {
            Circle().fill(Color.green).frame(width: 6, height: 6)
            Text("旁路网关运行中")
                .font(.caption.weight(.medium))
            Spacer()
            Button {
                v2.revokeGatewayEpoch()
            } label: {
                Text("重置会话")
                    .font(.system(size: 10.5, weight: .medium))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                    .contentShape(RoundedRectangle(cornerRadius: 6))
            }
            .buttonStyle(.plain)
            .disabled(v2.busy)
        }
        .padding(10)
        .background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 10))
    }

    private func restoredFilesRow(_ count: Int) -> some View {
        Button {
            v2.openRestoredDirectory()
        } label: {
            HStack(spacing: 6) {
                Image(systemName: "doc.text")
                    .font(.system(size: 11))
                    .foregroundStyle(Color.accentColor)
                Text("已自动还原 \(count) 份本地结果")
                    .font(.caption.weight(.medium))
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.secondary)
            }
            .padding(10)
            .background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 10))
            .contentShape(RoundedRectangle(cornerRadius: 10))
        }
        .buttonStyle(.plain)
    }

    private func switchRow(title: String, subtitle: String, isOn: Bool, disabled: Bool, action: @escaping () -> Void) -> some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.caption.weight(.medium))
                Text(subtitle)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 4)
            Toggle("", isOn: Binding(
                get: { isOn },
                set: { _ in action() }
            ))
            .labelsHidden()
            .toggleStyle(.switch)
            .controlSize(.mini)
            .disabled(disabled)
        }
    }

    private func abbreviateHome(_ path: String) -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        if path.hasPrefix(home) {
            return "~" + path.dropFirst(home.count)
        }
        return path
    }
}
