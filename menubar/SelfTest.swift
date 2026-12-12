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

        // BadgeAccumulator tests: fresh burst starts at 1, short-interval stacks, long-interval resets, redact vs restore switch, 99+ cap.
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        var acc = BadgeAccumulator(comboWindow: 6.0)
        precondition(acc.current == nil && !acc.isAnimating)

        // Ignored: blocked / zero-count / other actions
        let ignored = AuditParser.parseInOrder(Data("""
        {"ts":"2026-12-04T15:00:00+08:00","channel":"mcp","action":"read_redacted","counts":{"NAME":0},"status":"ok"}
        {"ts":"2026-12-04T15:00:01+08:00","channel":"mcp","action":"read_redacted","counts":{"NAME":4},"status":"blocked","error_code":"OUTPUT_PROTECTED"}
        {"ts":"2026-12-04T15:00:02+08:00","channel":"mcp","action":"custom_op","counts":{"NAME":2},"status":"ok"}
        """.utf8))
        precondition(!acc.record(ignored, at: t0) && acc.current == nil)

        // Single redact burst of 4: starts displayed at 1, rolls up to 4
        let burst1 = AuditParser.parseInOrder(Data("""
        {"ts":"2026-12-04T15:00:03+08:00","channel":"mcp","action":"read_redacted","counts":{"NAME":3,"PHONE":1},"status":"ok"}
        """.utf8))
        precondition(acc.record(burst1, at: t0))
        precondition(acc.current == BadgeSnapshot(kind: .redact, displayedCount: 1, targetCount: 4))
        precondition(acc.isAnimating)
        while acc.stepDisplay() {}
        precondition(acc.current == BadgeSnapshot(kind: .redact, displayedCount: 4, targetCount: 4))
        precondition(!acc.isAnimating)

        // Short interval (3s later): table inspect (also .redact) stacks onto 4 -> 7
        let burst2 = AuditParser.parseInOrder(Data("""
        {"ts":"2026-12-04T15:00:06+08:00","channel":"mcp","action":"inspect_table_redacted","counts":{"NAME":2,"ID":1},"status":"ok"}
        """.utf8))
        precondition(acc.record(burst2, at: t0.addingTimeInterval(3.0)))
        precondition(acc.current?.kind == .redact && acc.current?.targetCount == 7 && acc.current?.displayedCount == 5)
        while acc.stepDisplay() {}
        precondition(acc.current == BadgeSnapshot(kind: .redact, displayedCount: 7, targetCount: 7))

        // Short interval (2s later): restore switches kind to .restore (green) and starts fresh from 1 -> 2
        let burstRestore = AuditParser.parseInOrder(Data("""
        {"ts":"2026-12-04T15:00:08+08:00","channel":"mcp","action":"write_restored","counts":{"NAME":2},"status":"ok"}
        """.utf8))
        precondition(acc.record(burstRestore, at: t0.addingTimeInterval(5.0)))
        precondition(acc.current == BadgeSnapshot(kind: .restore, displayedCount: 1, targetCount: 2))
        while acc.stepDisplay() {}
        precondition(acc.current == BadgeSnapshot(kind: .restore, displayedCount: 2, targetCount: 2))

        // Long interval (7s after last event): expires and next event restarts from 1
        precondition(!acc.expireIfNeeded(at: t0.addingTimeInterval(10.5)))
        precondition(acc.expireIfNeeded(at: t0.addingTimeInterval(11.1)))
        precondition(acc.current == nil)
        precondition(acc.record(burst1, at: t0.addingTimeInterval(12.0)))
        precondition(acc.current == BadgeSnapshot(kind: .redact, displayedCount: 1, targetCount: 4))

        // Large count caps display text at "99+" while keeping exact targetCount
        precondition(acc.record(kind: .redact, delta: 150, at: t0.addingTimeInterval(13.0)))
        while acc.stepDisplay() {}
        precondition(acc.current?.targetCount == 154 && acc.current?.text == "99+")
        print("PASS BadgeAccumulator short-interval stacking, long-interval reset, redact/restore switch and 99+ cap")

        // AuditTailer tests: baseline ignores history, incremental append, partial line buffering, rotation, creation from missing.
        let tailRoot = root.appendingPathComponent("tail-test", isDirectory: true)
        try fm.createDirectory(at: tailRoot, withIntermediateDirectories: true)
        let tailAudit = tailRoot.appendingPathComponent("audit.jsonl")
        let line1 = #"{"ts":"2026-12-04T15:00:00+08:00","channel":"mcp","action":"read_redacted","counts":{"NAME":2},"status":"ok"}"# + "\n"
        let line2 = #"{"ts":"2026-12-04T15:00:01+08:00","channel":"cli","action":"redact","counts":{"PHONE":1},"status":"ok"}"# + "\n"
        let line3 = #"{"ts":"2026-12-04T15:00:02+08:00","channel":"mcp","action":"write_restored","counts":{"NAME":3},"status":"ok"}"# + "\n"
        let line4 = #"{"ts":"2026-12-04T15:00:03+08:00","channel":"mcp","action":"inspect_table_redacted","counts":{"ID":2},"status":"ok"}"# + "\n"

        try Data((line1 + line2).utf8).write(to: tailAudit)
        let tailer = AuditTailer(root: tailRoot)
        // Baseline read returns nothing for historical lines
        let baseline = await tailer.poll()
        precondition(baseline.isEmpty)
        let idle = await tailer.poll()
        precondition(idle.isEmpty)

        // Append partial line without newline -> should wait
        let partial = String(line3.prefix(20))
        let rest = String(line3.dropFirst(20))
        let fh = try FileHandle(forWritingTo: tailAudit)
        try fh.seekToEnd()
        try fh.write(contentsOf: Data(partial.utf8))
        try fh.synchronize()
        let partialPoll = await tailer.poll()
        precondition(partialPoll.isEmpty)

        // Finish line3 -> emits exactly line3
        try fh.write(contentsOf: Data(rest.utf8))
        try fh.close()
        let appended = await tailer.poll()
        precondition(appended.count == 1 && appended[0].kind == .restore && appended[0].counts.total == 3)
        let afterAppendIdle = await tailer.poll()
        precondition(afterAppendIdle.isEmpty)

        // Atomic rotation keeping tail + adding line4 -> emits only line4
        try Data((line2 + line3 + line4).utf8).write(to: tailAudit, options: .atomic)
        let afterRotate = await tailer.poll()
        precondition(afterRotate.count == 1 && afterRotate[0].kind == .redact && afterRotate[0].counts.total == 2)
        let afterRotateIdle = await tailer.poll()
        precondition(afterRotateIdle.isEmpty)

        // Starting from missing file, then creating audit.jsonl -> emits the newly created line
        let freshRoot = root.appendingPathComponent("tail-fresh", isDirectory: true)
        try fm.createDirectory(at: freshRoot, withIntermediateDirectories: true)
        let freshTailer = AuditTailer(root: freshRoot)
        let freshMissing = await freshTailer.poll()
        precondition(freshMissing.isEmpty)
        try Data(line1.utf8).write(to: freshRoot.appendingPathComponent("audit.jsonl"))
        let created = await freshTailer.poll()
        precondition(created.count == 1 && created[0].kind == .redact && created[0].counts.total == 2)
        print("PASS AuditTailer baseline, partial lines, incremental append, atomic rotation and fresh creation")

        // Quick action channel, temp dictionary count, token detection and veil:// URL validation.
        let quickRoot = root.appendingPathComponent("quick-test", isDirectory: true)
        try fm.createDirectory(at: quickRoot.appendingPathComponent("cases/clip-20261206-aaaa"), withIntermediateDirectories: true)
        try fm.createDirectory(at: quickRoot.appendingPathComponent("cases/formal-case"), withIntermediateDirectories: true)
        try Data("{}".utf8).write(to: quickRoot.appendingPathComponent("cases/clip-20261206-aaaa/map.json"))
        try Data("{}".utf8).write(to: quickRoot.appendingPathComponent("cases/formal-case/map.json"))
        let quickAudit = """
        {"ts":"2026-12-06T12:00:00+08:00","channel":"quick","action":"clip_redact","format":".docx","counts":{"NAME":2,"PHONE":1},"duration_ms":95,"status":"ok"}
        {"ts":"2026-12-06T12:01:00+08:00","channel":"quick","action":"clip_restore","counts":{"NAME":2,"PHONE":1},"duration_ms":12,"status":"ok"}
        """
        try Data((quickAudit + "\n").utf8).write(to: quickRoot.appendingPathComponent("audit.jsonl"))
        let quickReader = VaultReader(root: quickRoot)
        let quickSnap = await quickReader.snapshot(now: ISO8601DateFormatter().date(from: "2026-12-06T12:30:00+08:00")!, calendar: calendar)
        precondition(quickSnap.dictionaries == 2 && quickSnap.tempDictionaries == 1)
        precondition(quickSnap.all.channels[.quick]?.calls == 2 && quickSnap.all.channels[.quick]?.entities == 6)
        precondition(quickSnap.all.recent.first?.action == "快捷还原" && quickSnap.all.recent.first?.kind == .restore)
        precondition(quickSnap.all.recent.last?.action == "快捷脱敏" && quickSnap.all.recent.last?.kind == .redact)

        precondition(QuickActionSupport.containsVeilToken("<<ADDR_01>>"))
        precondition(QuickActionSupport.containsVeilToken("<<IDENT_02>>"))
        precondition(QuickActionSupport.containsVeilToken("联系 <<NAME_01>> 和 <<PHONE_02>>"))
        precondition(!QuickActionSupport.containsVeilToken("普通正文，没有占位符"))
        precondition(QuickActionSupport.isSupportedFile(URL(fileURLWithPath: "/tmp/a.docx")))
        precondition(QuickActionSupport.isSupportedFile(URL(fileURLWithPath: "/tmp/a.XLSX")))
        precondition(!QuickActionSupport.isSupportedFile(URL(fileURLWithPath: "/tmp/a.png")))
        precondition(QuickActionSupport.isRestorableFile(URL(fileURLWithPath: "/tmp/a.docx")))
        precondition(QuickActionSupport.isRestorableFile(URL(fileURLWithPath: "/tmp/a.xlsx")))
        precondition(!QuickActionSupport.isRestorableFile(URL(fileURLWithPath: "/tmp/a.ofd")))

        let validURL = URL(string: "veil://redact?file=%2Ftmp%2F%E6%B5%8B%E8%AF%95.docx&file=%2Ftmp%2Flist.csv&file=relative.txt")!
        let parsed = QuickActionSupport.parseRedactURLs(from: validURL)
        precondition(parsed.map(\.path) == ["/tmp/测试.docx", "/tmp/list.csv"])
        precondition(QuickActionSupport.parseRedactURLs(from: URL(string: "https://example.com/?file=/tmp/a.txt")!).isEmpty)
        precondition(QuickActionSupport.parseRedactURLs(from: URL(string: "veil://other?file=/tmp/a.txt")!).isEmpty)
        print("PASS quick channel audit, temp dictionary count, token detection and veil:// URL parsing")
    }
}
