import Darwin
import Foundation

enum Entity: String, CaseIterable, Sendable {
    case name = "NAME", identity = "ID", phone = "PHONE", address = "ADDR", identifier = "IDENT"
}

struct EntityCounts: Sendable {
    private var values: [Entity: Int] = [:]

    subscript(_ entity: Entity) -> Int { values[entity, default: 0] }
    var total: Int { Entity.allCases.reduce(0) { Self.sum($0, self[$1]) } }

    func share(of entity: Entity) -> Double {
        let denominator = Entity.allCases.reduce(0.0) { $0 + Double(self[$1]) }
        return denominator > 0 ? Double(self[entity]) / denominator : 0
    }

    mutating func add(_ entity: Entity, _ count: Int) {
        values[entity] = Self.sum(self[entity], max(0, count))
    }

    mutating func add(_ other: Self) {
        for entity in Entity.allCases { add(entity, other[entity]) }
    }

    private static func sum(_ lhs: Int, _ rhs: Int) -> Int {
        let (value, overflow) = lhs.addingReportingOverflow(rhs)
        return overflow ? Int.max : value
    }
}

enum AuditRange: String, CaseIterable, Sendable {
    case today = "今日"
    case last7Days = "近 7 天"
    case all = "全部"
}

enum Channel: String, CaseIterable, Sendable {
    case mcp, cli, quick
    var label: String {
        switch self {
        case .mcp: "MCP 自动"
        case .cli: "CLI 命令"
        case .quick: "快捷脱敏"
        }
    }
}

enum AuditResult: Sendable {
    case success, offline, writeProtected, unmatched, blocked, error

    var wasBlocked: Bool {
        switch self {
        case .offline, .writeProtected, .unmatched, .blocked: true
        case .success, .error: false
        }
    }

    var label: String {
        switch self {
        case .success: "成功"
        case .offline: "离线拦截"
        case .writeProtected: "写保护拦截"
        case .unmatched: "残留拦截"
        case .blocked: "安全拦截"
        case .error: "异常"
        }
    }
}

enum AuditActionKind: Equatable, Sendable {
    case redact
    case restore
    case other
}

struct AuditEvent: Identifiable, Sendable {
    let id: Int
    let date: Date
    let action: String
    let kind: AuditActionKind
    let channel: Channel?
    let format: String
    let counts: EntityCounts
    let duration: Double?
    let result: AuditResult
}

enum AuditParser {
    private struct Line: Decodable {
        let ts: String
        let channel: String?
        let action: String
        let format: String?
        let counts: [String: Int]?
        let duration: Double?
        let status: String
        let errorCode: String?

        enum CodingKeys: String, CodingKey {
            case ts, channel, action, format, counts, status
            case duration = "duration_ms", errorCode = "error_code"
        }
    }

    static func parse(_ data: Data) -> [AuditEvent] {
        parseInOrder(data).sorted { $0.date == $1.date ? $0.id > $1.id : $0.date > $1.date }
    }

    static func parseInOrder(_ data: Data) -> [AuditEvent] {
        let decoder = JSONDecoder()
        let dates = ISO8601DateFormatter()
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions.insert(.withFractionalSeconds)
        let formats: Set = [".md", ".txt", ".docx", ".xlsx", ".csv", ".ofd"]
        return data.split(separator: 0x0A).enumerated().compactMap { index, bytes in
            guard let line = try? decoder.decode(Line.self, from: Data(bytes)),
                  !line.action.isEmpty, !line.status.isEmpty,
                  let date = dates.date(from: line.ts) ?? fractional.date(from: line.ts) else { return nil }
            var counts = EntityCounts()
            for entity in Entity.allCases { counts.add(entity, line.counts?[entity.rawValue] ?? 0) }
            let format = line.format?.lowercased() ?? ""
            let (label, kind) = actionInfo(line.action)
            return AuditEvent(id: index, date: date,
                              action: label,
                              kind: kind,
                              channel: line.channel.flatMap(Channel.init(rawValue:)),
                              format: formats.contains(format) ? format : "",
                              counts: counts,
                              duration: line.duration.flatMap { $0 >= 0 ? $0 : nil },
                              result: result(line.status, code: line.errorCode ?? ""))
        }
    }

    private static func actionInfo(_ action: String) -> (String, AuditActionKind) {
        switch action {
        case "read_redacted", "redact", "cli_redact": ("文档脱敏", .redact)
        case "write_restored", "restore", "cli_restore": ("本地还原", .restore)
        case "inspect_table_redacted", "sample_table", "cli_sample", "cli_sample_table", "table": ("表格采样", .redact)
        case "clip_redact", "quick_redact": ("快捷脱敏", .redact)
        case "clip_restore", "quick_restore": ("快捷还原", .restore)
        default: ("其他操作", .other)
        }
    }

    private static func result(_ status: String, code: String) -> AuditResult {
        switch status {
        case "ok": return .success
        case "offline": return .offline
        case "blocked":
            if code.contains("OFFLINE") { return .offline }
            if code.contains("UNMATCHED") { return .unmatched }
            if code.hasPrefix("OUTPUT_") || code == "INPUT_VAULT" { return .writeProtected }
            return .blocked
        default: return .error
        }
    }
}

struct Activity: Sendable {
    private var counts = EntityCounts()
    private(set) var calls = 0
    var entities: Int { counts.total }

    mutating func add(_ event: AuditEvent) {
        counts.add(event.counts)
        if event.result == .success { calls += 1 }
    }
}

struct FormatActivity: Identifiable, Sendable {
    let id: String
    let activity: Activity
}

struct DailyActivity: Identifiable, Sendable {
    let id: Date
    let weekday: String
    let isToday: Bool
    let activity: Activity
}

struct AuditSummary: Sendable {
    private(set) var counts = EntityCounts()
    private(set) var successful = 0
    private(set) var blocked = 0
    private(set) var averageDuration: Double?
    private(set) var recent: [AuditEvent] = []
    private(set) var channels: [Channel: Activity] = [:]
    private(set) var formats: [FormatActivity] = []

    init(_ events: [AuditEvent] = []) {
        var durations = 0
        var formats: [String: Activity] = [:]
        for event in events {
            counts.add(event.counts)
            if event.result == .success { successful += 1 }
            if event.result.wasBlocked { blocked += 1 }
            if let duration = event.duration {
                durations += 1
                let mean = averageDuration ?? 0
                averageDuration = mean + (duration - mean) / Double(durations)
            }
            if recent.count < 30 { recent.append(event) }
            if let channel = event.channel { channels[channel, default: Activity()].add(event) }
            if !event.format.isEmpty { formats[event.format, default: Activity()].add(event) }
        }
        self.formats = formats.map { FormatActivity(id: $0.key, activity: $0.value) }.sorted {
            $0.activity.calls == $1.activity.calls ? $0.id < $1.id : $0.activity.calls > $1.activity.calls
        }
    }
}

struct VaultSnapshot: Sendable {
    var today = AuditSummary()
    var last7Days = AuditSummary()
    var all = AuditSummary()
    var dailySeries: [DailyActivity] = []
    var dictionaries = 0
    var tempDictionaries = 0

    subscript(_ range: AuditRange) -> AuditSummary {
        switch range {
        case .today: today
        case .last7Days: last7Days
        case .all: all
        }
    }
}

actor VaultReader {
    private let root: URL
    private var previousFile: FileVersion?
    private var events: [AuditEvent] = []

    private struct FileVersion: Equatable {
        let device: dev_t
        let inode: ino_t
        let modifiedSeconds: Int
        let modifiedNanoseconds: Int
        let size: off_t
    }

    init(root: URL) { self.root = root }

    static var configuredRoot: URL {
        if let path = ProcessInfo.processInfo.environment["VEIL_HOME"], !path.isEmpty {
            return URL(fileURLWithPath: NSString(string: path).expandingTildeInPath, isDirectory: true)
        }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".local/state/veil", isDirectory: true)
    }

    func snapshot(now: Date = .now, calendar: Calendar = .current) -> VaultSnapshot {
        readAuditIfChanged()
        let caseDirs = children(of: root.appendingPathComponent("cases")).filter {
            isDirectory($0) && isRegularFile($0.appendingPathComponent("map.json"))
        }
        let cases = caseDirs.count
        let tempCases = caseDirs.filter { $0.lastPathComponent.hasPrefix("clip-") }.count
        let sessions = children(of: root.appendingPathComponent("sessions")).filter {
            $0.pathExtension == "json" && isRegularFile($0)
        }.count
        let today = calendar.startOfDay(for: now)
        let days = (-6...0).compactMap { offset in
            calendar.date(byAdding: .day, value: offset, to: today).map { calendar.startOfDay(for: $0) }
        }
        let tomorrow = calendar.dateInterval(of: .day, for: now)?.end ?? now
        let week = events.filter { $0.date >= (days.first ?? today) && $0.date < tomorrow }
        var activity: [Date: Activity] = [:]
        for event in week {
            activity[calendar.startOfDay(for: event.date), default: Activity()].add(event)
        }
        let weekdays = ["日", "一", "二", "三", "四", "五", "六"]
        let dailySeries = days.map { day in
            DailyActivity(id: day, weekday: weekdays[calendar.component(.weekday, from: day) - 1],
                          isToday: day == today, activity: activity[day, default: Activity()])
        }
        return VaultSnapshot(today: AuditSummary(week.filter { $0.date >= today }),
                             last7Days: AuditSummary(week), all: AuditSummary(events),
                             dailySeries: dailySeries, dictionaries: cases + sessions,
                             tempDictionaries: tempCases)
    }

    private func readAuditIfChanged() {
        let path = root.appendingPathComponent("audit.jsonl").path
        let descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else {
            previousFile = nil
            events = []
            return
        }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_nlink == 1 else {
            previousFile = nil
            events = []
            return
        }
        let version = FileVersion(device: info.st_dev, inode: info.st_ino,
                                  modifiedSeconds: info.st_mtimespec.tv_sec,
                                  modifiedNanoseconds: info.st_mtimespec.tv_nsec, size: info.st_size)
        guard version != previousFile else { return }
        do {
            events = AuditParser.parse(try handle.readToEnd() ?? Data())
            previousFile = version
        } catch {
            // A transient read failure can be retried by the next refresh.
            previousFile = nil
            events = []
        }
    }

    private func children(of directory: URL) -> [URL] {
        guard isDirectory(directory) else { return [] }
        return (try? FileManager.default.contentsOfDirectory(at: directory,
                    includingPropertiesForKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey])) ?? []
    }

    private func isDirectory(_ url: URL) -> Bool {
        guard let values = try? url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]) else { return false }
        return values.isDirectory == true && values.isSymbolicLink == false
    }

    private func isRegularFile(_ url: URL) -> Bool {
        guard let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]) else { return false }
        return values.isRegularFile == true && values.isSymbolicLink == false
    }
}

enum BadgeKind: Equatable, Sendable {
    case redact
    case restore

    var verb: String {
        switch self {
        case .redact: "脱敏"
        case .restore: "还原"
        }
    }
}

struct BadgeSnapshot: Equatable, Sendable {
    let kind: BadgeKind
    let displayedCount: Int
    let targetCount: Int

    var text: String {
        displayedCount > 99 ? "99+" : "\(displayedCount)"
    }
}

struct BadgeAccumulator: Sendable {
    static let defaultComboWindow: TimeInterval = 6.0

    let comboWindow: TimeInterval
    private(set) var kind: BadgeKind?
    private(set) var targetCount = 0
    private(set) var displayedCount = 0
    private(set) var lastEventAt: Date?

    init(comboWindow: TimeInterval = Self.defaultComboWindow) {
        self.comboWindow = comboWindow
    }

    var current: BadgeSnapshot? {
        guard let kind, targetCount > 0, displayedCount > 0 else { return nil }
        return BadgeSnapshot(kind: kind, displayedCount: displayedCount, targetCount: targetCount)
    }

    var isAnimating: Bool {
        kind != nil && displayedCount < targetCount
    }

    @discardableResult
    mutating func record(_ events: [AuditEvent], at now: Date = .now) -> Bool {
        var changed = false
        for event in events {
            guard event.result == .success else { continue }
            let delta = event.counts.total
            guard delta > 0 else { continue }
            let eventKind: BadgeKind
            switch event.kind {
            case .redact: eventKind = .redact
            case .restore: eventKind = .restore
            case .other: continue
            }
            if record(kind: eventKind, delta: delta, at: now, preserveStartOnBatch: changed) {
                changed = true
            }
        }
        return changed
    }

    @discardableResult
    mutating func record(kind newKind: BadgeKind, delta: Int, at now: Date = .now) -> Bool {
        record(kind: newKind, delta: delta, at: now, preserveStartOnBatch: false)
    }

    private mutating func record(kind newKind: BadgeKind, delta: Int, at now: Date, preserveStartOnBatch: Bool) -> Bool {
        guard delta > 0 else { return false }
        let withinWindow: Bool
        if let last = lastEventAt, now.timeIntervalSince(last) <= comboWindow {
            withinWindow = true
        } else {
            withinWindow = false
        }

        if withinWindow, self.kind == newKind, targetCount > 0 {
            let (sum, overflow) = targetCount.addingReportingOverflow(delta)
            targetCount = overflow ? Int.max : sum
            if !preserveStartOnBatch, displayedCount < targetCount {
                displayedCount = nextStep(from: displayedCount, to: targetCount)
            }
        } else {
            self.kind = newKind
            targetCount = delta
            displayedCount = 1
        }
        lastEventAt = now
        return true
    }

    @discardableResult
    mutating func stepDisplay() -> Bool {
        guard kind != nil, displayedCount < targetCount else { return false }
        let next = nextStep(from: displayedCount, to: targetCount)
        guard next != displayedCount else { return false }
        displayedCount = next
        return true
    }

    @discardableResult
    mutating func expireIfNeeded(at now: Date = .now) -> Bool {
        guard let last = lastEventAt, kind != nil else { return false }
        guard now.timeIntervalSince(last) >= comboWindow else { return false }
        reset()
        return true
    }

    mutating func reset() {
        kind = nil
        targetCount = 0
        displayedCount = 0
        lastEventAt = nil
    }

    private func nextStep(from current: Int, to target: Int) -> Int {
        if current >= 100 { return target }
        let cappedTarget = min(target, 100)
        let remaining = cappedTarget - current
        if remaining <= 0 { return target }
        let step = max(1, (remaining + 11) / 12)
        let next = current + step
        return next >= 100 ? target : min(next, target)
    }
}

actor AuditTailer {
    private static let baselineWindowBytes: off_t = 16_384
    private static let tailMemoryLines = 8
    private static let fallbackRecentWindow: TimeInterval = 10

    private let path: String
    private var initialized = false
    private var identity: FileIdentity?
    private var offset: off_t = 0
    private var tailLines: [Data] = []

    private struct FileIdentity: Equatable {
        let device: dev_t
        let inode: ino_t
    }

    init(root: URL) {
        self.path = root.appendingPathComponent("audit.jsonl").path
    }

    func poll(now: Date = .now) -> [AuditEvent] {
        let descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else {
            initialized = true
            identity = nil
            offset = 0
            tailLines = []
            return []
        }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1 else {
            initialized = true
            identity = nil
            offset = 0
            tailLines = []
            return []
        }

        let currentID = FileIdentity(device: info.st_dev, inode: info.st_ino)
        let size = info.st_size

        if !initialized {
            primeBaseline(handle: handle, identity: currentID, size: size)
            return []
        }

        if identity == currentID {
            if size == offset { return [] }
            if size > offset {
                return readIncremental(handle: handle, size: size)
            }
        }

        return readReplacedOrCreated(handle: handle, identity: currentID, size: size, now: now)
    }

    private func primeBaseline(handle: FileHandle, identity currentID: FileIdentity, size: off_t) {
        initialized = true
        identity = currentID
        guard size > 0 else {
            offset = 0
            tailLines = []
            return
        }
        let start = max(0, size - Self.baselineWindowBytes)
        do {
            try handle.seek(toOffset: UInt64(start))
            let data = try handle.readToEnd() ?? Data()
            if let lastNewline = data.lastIndex(of: 0x0A) {
                offset = start + off_t(lastNewline + 1)
                let slice = data[..<data.index(after: lastNewline)]
                var lines = splitNonEmptyLines(Data(slice))
                if start > 0, !lines.isEmpty { lines.removeFirst() }
                tailLines = Array(lines.suffix(Self.tailMemoryLines))
            } else {
                offset = start > 0 ? size : 0
                tailLines = []
            }
        } catch {
            offset = size
            tailLines = []
        }
    }

    private func readIncremental(handle: FileHandle, size: off_t) -> [AuditEvent] {
        do {
            try handle.seek(toOffset: UInt64(offset))
            let data = try handle.readToEnd() ?? Data()
            guard let lastNewline = data.lastIndex(of: 0x0A) else { return [] }
            let consumed = lastNewline + 1
            let complete = Data(data.prefix(consumed))
            offset += off_t(consumed)
            let newLines = splitNonEmptyLines(complete)
            if !newLines.isEmpty {
                tailLines = Array((tailLines + newLines).suffix(Self.tailMemoryLines))
            }
            return AuditParser.parseInOrder(complete)
        } catch {
            return []
        }
    }

    private func readReplacedOrCreated(handle: FileHandle, identity currentID: FileIdentity,
                                       size: off_t, now: Date) -> [AuditEvent] {
        let wasMissing = identity == nil
        let previousTail = tailLines
        do {
            try handle.seek(toOffset: 0)
            let data = try handle.readToEnd() ?? Data()
            identity = currentID
            guard let lastNewline = data.lastIndex(of: 0x0A) else {
                offset = 0
                tailLines = []
                return []
            }
            let consumed = lastNewline + 1
            let complete = Data(data.prefix(consumed))
            offset = off_t(consumed)
            let allLines = splitNonEmptyLines(complete)
            tailLines = Array(allLines.suffix(Self.tailMemoryLines))

            if wasMissing {
                return AuditParser.parseInOrder(complete)
            }
            if let trailing = linesAfterPreviousTail(allLines, previousTail: previousTail) {
                guard !trailing.isEmpty else { return [] }
                return AuditParser.parseInOrder(joinLines(trailing))
            }
            // Replaced with unrelated content: only emit entries timestamped near now.
            return AuditParser.parseInOrder(complete).filter {
                abs(now.timeIntervalSince($0.date)) <= Self.fallbackRecentWindow
            }
        } catch {
            return []
        }
    }

    private func splitNonEmptyLines(_ data: Data) -> [Data] {
        data.split(separator: 0x0A).compactMap { slice in
            slice.isEmpty ? nil : Data(slice)
        }
    }

    private func joinLines(_ lines: [Data]) -> Data {
        var joined = Data()
        for line in lines {
            joined.append(line)
            joined.append(0x0A)
        }
        return joined
    }

    private func linesAfterPreviousTail(_ allLines: [Data], previousTail: [Data]) -> [Data]? {
        guard !previousTail.isEmpty, !allLines.isEmpty else { return nil }
        let maxMatch = min(previousTail.count, allLines.count)
        for length in stride(from: maxMatch, through: 1, by: -1) {
            let needle = Array(previousTail.suffix(length))
            let lastStart = allLines.count - length
            for start in stride(from: lastStart, through: 0, by: -1) {
                var matched = true
                for i in 0..<length where allLines[start + i] != needle[i] {
                    matched = false
                    break
                }
                if matched {
                    return Array(allLines[(start + length)...])
                }
            }
        }
        return nil
    }
}

enum PasteMode: String, CaseIterable, Sendable {
    case strict, analysis

    var label: String { self == .strict ? "严格模式" : "分析模式" }
    var arguments: [String] { ["--mode", rawValue] }
}

enum QuickActionSupport {
    static let supportedExtensions: Set<String> = ["md", "txt", "docx", "ofd", "xlsx", "csv"]
    static let restorableExtensions: Set<String> = ["md", "txt", "csv", "docx", "xlsx"]
    private static let tokenPattern = try! NSRegularExpression(pattern: #"<<(?:NAME|ID|PHONE|ADDR|IDENT)_[0-9]{2,}>>"#)

    static func containsVeilToken(_ text: String) -> Bool {
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        return tokenPattern.firstMatch(in: text, options: [], range: range) != nil
    }

    static func isSupportedFile(_ url: URL) -> Bool {
        url.isFileURL && supportedExtensions.contains(url.pathExtension.lowercased())
    }

    static func isRestorableFile(_ url: URL) -> Bool {
        url.isFileURL && restorableExtensions.contains(url.pathExtension.lowercased())
    }

    static func parseRedactURLs(from url: URL) -> [URL] {
        guard url.scheme?.lowercased() == "veil",
              url.host?.lowercased() == "redact",
              let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let items = components.queryItems else { return [] }
        return items.compactMap { item in
            guard item.name == "file", let path = item.value, path.hasPrefix("/"), !path.contains("\0") else {
                return nil
            }
            return URL(fileURLWithPath: path)
        }
    }
}
