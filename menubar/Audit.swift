import Darwin
import Foundation

enum Entity: String, CaseIterable, Sendable {
    case name = "NAME", identity = "ID", phone = "PHONE"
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
    case mcp, cli
    var label: String { self == .mcp ? "MCP 自动" : "CLI 命令" }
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

struct AuditEvent: Identifiable, Sendable {
    let id: Int
    let date: Date
    let action: String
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
        let decoder = JSONDecoder()
        let dates = ISO8601DateFormatter()
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions.insert(.withFractionalSeconds)
        let formats: Set = [".md", ".txt", ".docx", ".xlsx", ".csv"]
        let events: [AuditEvent] = data.split(separator: 0x0A).enumerated().compactMap { index, bytes in
            guard let line = try? decoder.decode(Line.self, from: Data(bytes)),
                  !line.action.isEmpty, !line.status.isEmpty,
                  let date = dates.date(from: line.ts) ?? fractional.date(from: line.ts) else { return nil }
            var counts = EntityCounts()
            for entity in Entity.allCases { counts.add(entity, line.counts?[entity.rawValue] ?? 0) }
            let format = line.format?.lowercased() ?? ""
            return AuditEvent(id: index, date: date,
                              action: actionLabel(line.action),
                              channel: line.channel.flatMap(Channel.init(rawValue:)),
                              format: formats.contains(format) ? format : "",
                              counts: counts,
                              duration: line.duration.flatMap { $0 >= 0 ? $0 : nil },
                              result: result(line.status, code: line.errorCode ?? ""))
        }
        return events.sorted { $0.date == $1.date ? $0.id > $1.id : $0.date > $1.date }
    }

    private static func actionLabel(_ action: String) -> String {
        switch action {
        case "read_redacted", "redact", "cli_redact": "文档脱敏"
        case "write_restored", "restore", "cli_restore": "本地还原"
        case "inspect_table_redacted", "sample_table", "cli_sample", "cli_sample_table", "table": "表格采样"
        default: "其他操作"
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
        let cases = children(of: root.appendingPathComponent("cases")).filter {
            isDirectory($0) && isRegularFile($0.appendingPathComponent("map.json"))
        }.count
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
                             dailySeries: dailySeries, dictionaries: cases + sessions)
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
