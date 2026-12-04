import AppKit
import Foundation
import SwiftUI

enum OllamaState: Equatable, Sendable {
    case checking
    case offline
    case missing
    case sleeping
    case residencyUnknown
    case loaded(bytes: Int64, expires: Date?)
}

final class LocalHTTPDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

actor OllamaProbe {
    static let model = "has-4.0-0.6b"

    private struct ModelList: Decodable {
        let models: [Model]
    }

    private struct Model: Decodable {
        var name: String?
        var model: String?
        var size: Int64?
        var size_vram: Int64?
        var expires_at: String?

        var matches: Bool {
            [name, model].contains {
                $0 == OllamaProbe.model || $0?.hasPrefix(OllamaProbe.model + ":") == true
            }
        }
    }

    private let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 1.5
        config.timeoutIntervalForResource = 1.5
        config.connectionProxyDictionary = [:]
        config.urlCache = nil
        config.httpCookieStorage = nil
        return URLSession(configuration: config, delegate: LocalHTTPDelegate(), delegateQueue: nil)
    }()

    func state() async -> OllamaState {
        async let tags = models(endpoint: "tags")
        async let processes = models(endpoint: "ps")
        let (installed, active) = await (tags, processes)
        guard let installed else { return .offline }
        if let running = active?.first(where: \.matches) {
            let formatter = ISO8601DateFormatter()
            let expires = running.expires_at.flatMap { value in
                formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
                if let date = formatter.date(from: value) { return date }
                formatter.formatOptions = [.withInternetDateTime]
                return formatter.date(from: value)
            }
            // Ollama's total size already includes the portion on the GPU.
            return .loaded(bytes: max(0, running.size ?? 0, running.size_vram ?? 0), expires: expires)
        }
        guard installed.contains(where: \.matches) else { return .missing }
        return active == nil ? .residencyUnknown : .sleeping
    }

    private func models(endpoint: String) async -> [Model]? {
        guard let url = URL(string: "http://127.0.0.1:11434/api/\(endpoint)"),
              let (data, response) = try? await session.data(from: url),
              (response as? HTTPURLResponse)?.statusCode == 200 else { return nil }
        return (try? JSONDecoder().decode(ModelList.self, from: data))?.models
    }
}

@MainActor
final class AuditWatcher {
    private let root: URL
    private var sources: [DispatchSourceFileSystemObject] = []
    private var watchedPaths: [String] = []
    private let onChange: @MainActor () -> Void

    init(root: URL, onChange: @escaping @MainActor () -> Void) {
        self.root = root
        self.onChange = onChange
    }

    func start(rearm: Bool = false) {
        var directory = root
        while directory.path != "/", !FileManager.default.fileExists(atPath: directory.path) {
            directory.deleteLastPathComponent()
        }

        // The directory watch also catches first creation and atomic replacement.
        let audit = root.appendingPathComponent("audit.jsonl").path
        var paths = [directory.path]
        if directory == root, FileManager.default.fileExists(atPath: audit) { paths.append(audit) }
        guard paths != watchedPaths || rearm else { return }

        stop()
        watchedPaths = paths
        for path in paths {
            let fd = open(path, O_EVTONLY | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else { continue }
            let source = DispatchSource.makeFileSystemObjectSource(
                fileDescriptor: fd, eventMask: [.write, .extend, .rename, .delete, .revoke], queue: .main)
            source.setEventHandler { [weak self, weak source] in
                guard let self, let source else { return }
                let needsRearm = path != audit || !source.data.intersection([.rename, .delete, .revoke]).isEmpty
                self.start(rearm: needsRearm)
                self.onChange()
            }
            source.setCancelHandler { close(fd) }
            sources.append(source)
            source.resume()
        }
    }

    func stop() {
        for source in sources { source.cancel() }
        sources.removeAll()
        watchedPaths.removeAll()
    }
}

@MainActor
final class DashboardModel: ObservableObject {
    @Published private(set) var snapshot = VaultSnapshot()
    @Published private(set) var ollama = OllamaState.checking
    @Published private(set) var refreshing = false

    var onOllamaChange: ((OllamaState) -> Void)?
    var onBadgeChange: ((BadgeSnapshot?) -> Void)?

    private let root = VaultReader.configuredRoot
    private lazy var vault = VaultReader(root: root)
    private lazy var tailer = AuditTailer(root: root)
    private let probe = OllamaProbe()
    private lazy var watcher = AuditWatcher(root: root) { [weak self] in self?.handleAuditFileChange() }
    private var badge = BadgeAccumulator()
    private var timer: Timer?
    private var badgeTickTimer: Timer?
    private var badgeHideTimer: Timer?
    private var networkTask: Task<Void, Never>?
    private var auditTask: Task<Void, Never>?
    private var tailTask: Task<Void, Never>?
    private var auditPending = false
    private var tailPending = false
    private var visible = false

    func startMonitoring() {
        watcher.start()
        pollLiveBadge()
    }

    func stopMonitoring() {
        watcher.stop()
        timer?.invalidate()
        timer = nil
        cancelBadgeTimers()
    }

    func setVisible(_ shown: Bool) {
        visible = shown
        timer?.invalidate()
        watcher.start()
        if shown {
            refreshAudit()
        } else {
            auditPending = false
        }
        refreshOllama()
        let interval: TimeInterval = shown ? 3 : 15
        let timer = Timer(timeInterval: interval, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
        timer.tolerance = shown ? 0.2 : 2
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    func refresh() {
        watcher.start()
        refreshOllama()
        pollLiveBadge()
        refreshAudit()
    }

    private func handleAuditFileChange() {
        pollLiveBadge()
        if visible { refreshAudit() }
    }

    private func refreshOllama() {
        guard networkTask == nil else { return }
        refreshing = true
        networkTask = Task {
            let state = await probe.state()
            if state != ollama {
                ollama = state
                onOllamaChange?(state)
            }
            refreshing = false
            networkTask = nil
        }
    }

    private func refreshAudit() {
        guard visible else { return }
        guard auditTask == nil else {
            auditPending = true
            return
        }
        auditTask = Task {
            repeat {
                auditPending = false
                let current = await vault.snapshot()
                if visible { snapshot = current }
            } while visible && auditPending
            auditTask = nil
        }
    }

    private func pollLiveBadge() {
        guard tailTask == nil else {
            tailPending = true
            return
        }
        tailTask = Task {
            repeat {
                tailPending = false
                let events = await tailer.poll()
                if !events.isEmpty {
                    ingestBadgeEvents(events)
                }
            } while tailPending
            tailTask = nil
        }
    }

    private func ingestBadgeEvents(_ events: [AuditEvent]) {
        let now = Date()
        let expired = badge.expireIfNeeded(at: now)
        let changed = badge.record(events, at: now)
        if changed {
            onBadgeChange?(badge.current)
            scheduleBadgeTimers()
        } else if expired {
            onBadgeChange?(nil)
            cancelBadgeTimers()
        }
    }

    private func scheduleBadgeTimers() {
        badgeHideTimer?.invalidate()
        badgeHideTimer = nil

        if badge.isAnimating {
            if badgeTickTimer == nil {
                let tick = Timer(timeInterval: 0.042, repeats: true) { [weak self] _ in
                    Task { @MainActor in self?.stepBadge() }
                }
                RunLoop.main.add(tick, forMode: .common)
                badgeTickTimer = tick
            }
        } else {
            badgeTickTimer?.invalidate()
            badgeTickTimer = nil
            scheduleBadgeHide()
        }
    }

    private func stepBadge() {
        if badge.stepDisplay() {
            onBadgeChange?(badge.current)
        }
        if !badge.isAnimating {
            badgeTickTimer?.invalidate()
            badgeTickTimer = nil
            scheduleBadgeHide()
        }
    }

    private func scheduleBadgeHide() {
        badgeHideTimer?.invalidate()
        guard let last = badge.lastEventAt else {
            badgeHideTimer = nil
            return
        }
        let remaining = max(0.1, badge.comboWindow - Date().timeIntervalSince(last))
        let hide = Timer(timeInterval: remaining, repeats: false) { [weak self] _ in
            Task { @MainActor in self?.expireBadge() }
        }
        RunLoop.main.add(hide, forMode: .common)
        badgeHideTimer = hide
    }

    private func expireBadge() {
        badgeHideTimer = nil
        if badge.expireIfNeeded() {
            cancelBadgeTimers()
            onBadgeChange?(nil)
        } else {
            scheduleBadgeHide()
        }
    }

    private func cancelBadgeTimers() {
        badgeTickTimer?.invalidate()
        badgeTickTimer = nil
        badgeHideTimer?.invalidate()
        badgeHideTimer = nil
    }
}
