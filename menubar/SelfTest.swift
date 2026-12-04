import Foundation

@main
struct SelfTest {
    static func main() async throws {
        let fm = FileManager.default
        let root = VaultReader.configuredRoot
        let reader = VaultReader(root: root)
        let missing = await reader.snapshot()
        precondition(missing.all.recent.isEmpty && missing.dictionaries == 0)
        precondition(missing.all.averageDuration == nil && missing.dailySeries.count == 7)
        precondition(missing.all.counts.share(of: .name) == 0)
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        let audit = root.appendingPathComponent("audit.jsonl")
        try Data().write(to: audit)
        let empty = await reader.snapshot()
        precondition(empty.all.recent.isEmpty)
        print("PASS configured root, missing and empty audit")

        let lines = """
        {"ts":"2026-12-04T15:00:00+08:00","channel":"mcp","action":"read_redacted","format":".docx","counts":{"NAME":3,"ID":1,"PHONE":1},"duration_ms":180,"status":"ok"}
        {damaged
        {"ts":"yesterday","action":"read_redacted","status":"ok"}
        {"ts":"2026-12-04T17:00:00.123+08:00","channel":"cli","action":"table","format":".csv","counts":{"NAME":1},"status":"ok"}
        {"ts":"2026-12-03T23:59:59+08:00","channel":"cli","action":"redact","format":".docx","counts":{"PHONE":2},"duration_ms":-1,"status":"ok"}
        {"ts":"2026-12-03T16:00:00Z","channel":"mcp","action":"write_restored","format":".md","duration_ms":30,"status":"blocked","error_code":"OUTPUT_PROTECTED"}
        {"ts":"2026-12-04T15:10:00+08:00","channel":"mcp","action":"read_redacted","duration_ms":0,"status":"offline"}
        {"ts":"2026-12-05T00:00:00+08:00","action":"restore","format":".exe","status":"error"}
        {"ts":"2026-11-28T00:00:00+08:00","channel":"cli","action":"redact","format":".txt","counts":{"NAME":4},"duration_ms":70,"status":"ok"}
        {"ts":"2026-11-27T23:59:59+08:00","channel":"mcp","action":"inspect_table_redacted","format":".xlsx","counts":{"ID":2},"duration_ms":120,"status":"ok"}
        {"ts":"2026-12-01T00:00:00+08:00","channel":"cli","action":"restore","status":"blocked","error_code":"UNMATCHED"}
        """
        var data = Data([0xFF, 0x0A])
        data.append(contentsOf: lines.utf8)
        try data.write(to: audit, options: .atomic)
        let map = root.appendingPathComponent("cases/example/map.json")
        let session = root.appendingPathComponent("sessions/example.json")
        for file in [map, session] {
            try fm.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data("not JSON".utf8).write(to: file)
        }
        try fm.createDirectory(at: root.appendingPathComponent("sessions/folder.json"), withIntermediateDirectories: true)
        try fm.createSymbolicLink(at: root.appendingPathComponent("sessions/link.json"), withDestinationURL: session)

        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 8 * 3600)!
        let day = ISO8601DateFormatter().date(from: "2026-12-04T12:00:00+08:00")!
        let result = await reader.snapshot(now: day, calendar: calendar)
        let today = result[.today], week = result[.last7Days], all = result[.all]
        precondition(today.successful == 2 && today.blocked == 2 && today.counts.total == 6)
        precondition(week.successful == 4 && week.blocked == 3 && week.counts.total == 12)
        precondition(all.successful == 5 && all.blocked == 3 && all.counts.total == 14)
        precondition(today.averageDuration == 70 && week.averageDuration == 70 && all.averageDuration == 80)
        precondition(today.counts.share(of: .name) == 4.0 / 6 && today.counts.share(of: .phone) == 1.0 / 6)
        precondition(result.dailySeries.map(\.weekday) == ["六", "日", "一", "二", "三", "四", "五"])
        precondition(result.dailySeries.map(\.isToday) == [false, false, false, false, false, false, true])
        precondition(result.dailySeries.map(\.activity.entities) == [4, 0, 0, 0, 0, 2, 6])
        precondition(result.dailySeries.map(\.activity.calls) == [1, 0, 0, 0, 0, 1, 2])
        print("PASS three ranges, four KPIs, entity shares, local midnight and seven daily buckets")

        precondition(week.channels[.cli]?.calls == 3 && week.channels[.cli]?.entities == 7)
        precondition(week.channels[.mcp]?.calls == 1 && week.channels[.mcp]?.entities == 5)
        precondition(all.formats.map(\.id) == [".docx", ".csv", ".txt", ".xlsx", ".md"])
        precondition(all.formats.map(\.activity.calls) == [2, 1, 1, 1, 0])
        precondition(all.formats.map(\.activity.entities) == [7, 1, 4, 2, 0])
        precondition(all.recent.count == 9 && today.recent.first?.action == "表格采样")
        precondition(today.recent.map(\.result) == [.success, .offline, .success, .writeProtected])
        precondition(all.recent.first?.action == "本地还原" && week.recent.contains { $0.result == .unmatched })
        precondition(result.dictionaries == 2)
        print("PASS channel and format distributions, event labels, malformed rows and metadata counts")

        let many = Array(repeating: lines, count: 10).joined(separator: "\n")
        try Data(many.utf8).write(to: audit, options: .atomic)
        let rotated = await reader.snapshot(now: day, calendar: calendar)
        precondition(rotated.all.recent.count == 30 && rotated.all.successful == 50)
        precondition(rotated.all.recent[0].id > rotated.all.recent[1].id)
        let unchanged = await reader.snapshot(now: day, calendar: calendar)
        precondition(unchanged.all.recent.map(\.id) == rotated.all.recent.map(\.id))

        // Both links point at valid synthetic audit data.
        let fixture = root.appendingPathComponent("audit-fixture.jsonl")
        try data.write(to: fixture)
        try fm.removeItem(at: audit)
        try fm.createSymbolicLink(at: audit, withDestinationURL: fixture)
        let symlink = await reader.snapshot()
        precondition(symlink.all.recent.isEmpty)
        try fm.removeItem(at: audit)
        try fm.linkItem(at: fixture, to: audit)
        let hardlink = await reader.snapshot()
        precondition(hardlink.all.recent.isEmpty)
        print("PASS audit rotation, cached refresh, 30-row limit and symbolic/hard link rejection")
    }
}
