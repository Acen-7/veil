import AppKit
import SwiftUI

enum DashboardTab: String, CaseIterable {
    case overview = "总览"
    case attach = "接入"
    case stats = "统计"
}

@MainActor
final class DashboardUIState: ObservableObject {
    enum Detail: String, CaseIterable {
        case events = "最近记录"
        case distribution = "分布统计"
    }

    @Published var tab = DashboardTab.overview
    @Published var range = AuditRange.today
    @Published var detail = Detail.events
}

@MainActor
final class PublicLookupModel: ObservableObject {
    @Published var input: [String: String] = [:]
    @Published var preview = ""
    @Published var notice = ""
    @Published var generating = false

    func reset() {
        input = [:]
        preview = ""
        notice = ""
        generating = false
    }
}

struct Dashboard: View {
    @ObservedObject var model: DashboardModel
    @ObservedObject var quick: QuickActionController
    @ObservedObject var v2: V2ControlModel
    @ObservedObject var ui: DashboardUIState
    @ObservedObject var lookup: PublicLookupModel

    init(model: DashboardModel, quick: QuickActionController,
         v2: V2ControlModel? = nil, ui: DashboardUIState? = nil, lookup: PublicLookupModel? = nil) {
        self.model = model
        self.quick = quick
        self.v2 = v2 ?? V2ControlModel()
        self.ui = ui ?? DashboardUIState()
        self.lookup = lookup ?? PublicLookupModel()
    }

    var body: some View {
        VStack(spacing: 10) {
            header
            if quick.showingQuery {
                PublicLookupForm(lookup: lookup) {
                    lookup.reset()
                    quick.showingQuery = false
                }
            } else {
                topNav
                switch ui.tab {
                case .overview:
                    overviewContent
                case .attach:
                    V2Panel(v2: v2)
                case .stats:
                    statsContent
                }
                footer
            }
        }
        .padding(14)
        .frame(width: 360)
    }

    // MARK: - Header & Navigation

    private var header: some View {
        let (label, color) = engine
        return HStack(spacing: 7) {
            Image(systemName: "shield.lefthalf.filled")
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(Color.accentColor)
                .accessibilityHidden(true)
            Text("Veil")
                .font(.system(size: 15, weight: .semibold))
            HStack(spacing: 4) {
                Circle().fill(color).frame(width: 5, height: 5)
                Text(label).font(.system(size: 10, weight: .medium)).monospacedDigit()
            }
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(color.opacity(0.12), in: Capsule())
            Spacer()
            Button {
                quick.showingQuery = true
            } label: {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 12.5, weight: .medium))
                    .frame(width: 24, height: 24)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(quick.isBusy)
            .accessibilityLabel("公开查询")
            .help("公开查询：仅在本机生成查询词，不联网")

            Button {
                model.refresh()
                v2.refresh()
            } label: {
                Image(systemName: "arrow.clockwise")
                    .font(.system(size: 12.5, weight: .medium))
                    .frame(width: 24, height: 24)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(model.refreshing || v2.busy)
            .accessibilityLabel("刷新")
            .help("立即刷新全部状态")
        }
    }

    private var topNav: some View {
        HStack(spacing: 3) {
            ForEach(DashboardTab.allCases, id: \.self) { tab in
                let selected = ui.tab == tab
                Button {
                    ui.tab = tab
                } label: {
                    Text(tab.rawValue)
                        .font(.system(size: 11.5, weight: selected ? .semibold : .regular))
                        .foregroundStyle(selected ? Color.primary : Color.secondary)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                        .background(
                            selected ? Color.primary.opacity(0.12) : Color.clear,
                            in: RoundedRectangle(cornerRadius: 6)
                        )
                        .contentShape(RoundedRectangle(cornerRadius: 6))
                }
                .buttonStyle(.plain)
            }
        }
        .padding(3)
        .background(.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))
    }

    // MARK: - Tab 1: Overview (Interactive Control Center)

    private var overviewContent: some View {
        let today = model.snapshot[.today]
        let snap = v2.snapshot
        let hooksOn = snap.codexHooksInstalled || snap.claudeHooksInstalled
        let hotkeyNeedsPerm = quick.hotkeysEnabled && !quick.accessibilityTrusted
        let hotkeyOn = quick.hotkeysEnabled && quick.accessibilityTrusted

        return VStack(spacing: 8) {
            card {
                HStack(spacing: 8) {
                    controlTile(
                        title: "AI 防护",
                        status: hookSummary(snap),
                        icon: "shield.checkerboard",
                        state: hooksOn ? .on : .off,
                        disabled: v2.busy || !snap.repoAvailable
                    ) {
                        v2.toggleAllHooks()
                    }
                    controlTile(
                        title: "⌥V 快捷键",
                        status: hotkeyNeedsPerm ? "点此授权" : (hotkeyOn ? "已开启" : "已关闭"),
                        icon: "doc.on.clipboard",
                        state: hotkeyNeedsPerm ? .warning : (hotkeyOn ? .on : .off),
                        disabled: quick.isBusy
                    ) {
                        if hotkeyNeedsPerm {
                            quick.requestAccessibilityPermission()
                        } else {
                            quick.hotkeysEnabled.toggle()
                        }
                    }
                }
                if let notice = v2.statusNotice, !notice.isEmpty {
                    Text(notice)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                } else if hotkeyNeedsPerm {
                    Text("⌥V 需要辅助功能权限，点击右侧卡片授权")
                        .font(.system(size: 10))
                        .foregroundStyle(.orange)
                        .lineLimit(1)
                }
            }

            card {
                Text("今日统计").font(.caption.weight(.semibold))
                HStack(spacing: 5) {
                    metric("替换实体", today.counts.total.formatted())
                    metric("处理次数", today.successful.formatted())
                    metric("安全拦截", today.blocked.formatted(),
                           tint: today.blocked > 0 ? .orange : .primary)
                    metric("本地词表", model.snapshot.dictionaries.formatted())
                }
                if snap.restoredFilesCount > 0 {
                    Divider()
                    Button {
                        v2.openRestoredDirectory()
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "doc.text")
                                .font(.system(size: 10.5))
                                .foregroundStyle(Color.accentColor)
                            Text("已还原 \(snap.restoredFilesCount) 份结果")
                                .font(.system(size: 11, weight: .medium))
                            Spacer()
                            Image(systemName: "chevron.right")
                                .font(.system(size: 9.5, weight: .semibold))
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 2)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    // MARK: - Tab 3: Stats (Zero-Plaintext Analytics)

    private var statsContent: some View {
        let summary = model.snapshot[ui.range]
        return VStack(spacing: 8) {
            HStack(spacing: 4) {
                Text("统计范围").font(.caption).foregroundStyle(.secondary)
                Spacer()
                ForEach(AuditRange.allCases, id: \.self) { range in
                    let active = ui.range == range
                    Button {
                        ui.range = range
                    } label: {
                        Text(range.rawValue)
                            .font(.system(size: 10.5, weight: active ? .semibold : .regular))
                            .foregroundStyle(active ? Color.accentColor : Color.secondary)
                            .padding(.horizontal, 9)
                            .padding(.vertical, 4)
                            .background(active ? Color.accentColor.opacity(0.14) : Color.clear, in: Capsule())
                            .contentShape(Capsule())
                    }
                    .buttonStyle(.plain)
                }
            }

            HStack(spacing: 5) {
                metric("已替换实体", summary.counts.total.formatted())
                metric("处理次数", summary.successful.formatted())
                metric("平均耗时", summary.averageDuration.map { "\($0.formatted(.number.precision(.fractionLength(0...1)))) ms" } ?? "—")
                metric("安全拦截", summary.blocked.formatted(), tint: summary.blocked > 0 ? .orange : .primary)
            }

            card {
                composition(summary.counts)
                Divider()
                trend(model.snapshot.dailySeries)
            }

            card {
                HStack(spacing: 4) {
                    ForEach(DashboardUIState.Detail.allCases, id: \.self) { item in
                        let active = ui.detail == item
                        Button {
                            ui.detail = item
                        } label: {
                            Text(item.rawValue)
                                .font(.caption.weight(active ? .semibold : .regular))
                                .foregroundStyle(active ? Color.primary : Color.secondary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 3)
                                .background(active ? Color.primary.opacity(0.08) : Color.clear, in: RoundedRectangle(cornerRadius: 5))
                                .contentShape(RoundedRectangle(cornerRadius: 5))
                        }
                        .buttonStyle(.plain)
                    }
                    Spacer()
                }
                Divider()
                details(summary)
                    .frame(height: summary.recent.isEmpty && ui.detail == .events ? 68 : 132)
            }
        }
    }

    // MARK: - Footer & Shared Components

    private var footer: some View {
        VStack(spacing: 6) {
            Divider()
            HStack {
                Text("零明文统计 · 过期映射自动清理")
                Spacer()
                Button {
                    NSApplication.shared.terminate(nil)
                } label: {
                    Text("退出")
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        }
    }

    private func card<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            content()
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 10))
    }

    private enum TileState {
        case on, warning, off
    }

    private func controlTile(title: String, status: String, icon: String, state: TileState, disabled: Bool, action: @escaping () -> Void) -> some View {
        let accent: Color = switch state {
        case .on: .accentColor
        case .warning: .orange
        case .off: .secondary
        }
        let dot: Color = switch state {
        case .on: .green
        case .warning: .orange
        case .off: .secondary.opacity(0.45)
        }
        let fill: Color = switch state {
        case .on: Color.accentColor.opacity(0.14)
        case .warning: Color.orange.opacity(0.14)
        case .off: Color.primary.opacity(0.045)
        }
        let stroke: Color = switch state {
        case .on: Color.accentColor.opacity(0.32)
        case .warning: Color.orange.opacity(0.35)
        case .off: Color.clear
        }

        return Button(action: action) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 4) {
                    Image(systemName: icon)
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(state == .off ? Color.secondary : accent)
                    Spacer(minLength: 2)
                    Circle().fill(dot).frame(width: 5.5, height: 5.5)
                }
                VStack(alignment: .leading, spacing: 1) {
                    Text(title)
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(status)
                        .font(.system(size: 10))
                        .foregroundStyle(state == .warning ? Color.orange : Color.secondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 9)
            .padding(.vertical, 8)
            .background(fill, in: RoundedRectangle(cornerRadius: 8))
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .strokeBorder(stroke, lineWidth: 0.75)
            )
            .contentShape(RoundedRectangle(cornerRadius: 8))
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .opacity(disabled ? 0.55 : 1.0)
    }

    private func hookSummary(_ snap: V2Snapshot) -> String {
        switch (snap.codexHooksInstalled, snap.claudeHooksInstalled) {
        case (true, true): return "已开启"
        case (true, false): return "仅 Codex"
        case (false, true): return "仅 Claude"
        case (false, false): return "已关闭"
        }
    }

    private var engine: (String, Color) {
        switch model.ollama {
        case .checking: ("检测中", .secondary)
        case .offline: ("引擎离线", .red)
        case .missing: ("模型未安装", .orange)
        case .sleeping: ("已休眠 · 0 MB", .orange)
        case .residencyUnknown: ("状态待确认", .orange)
        case let .loaded(bytes, _):
            ("\(OllamaProbe.model) · 约 \((Double(bytes) / 1_000_000).formatted(.number.precision(.fractionLength(0)))) MB", .green)
        }
    }

    private func metric(_ label: String, _ value: String, tint: Color = .primary) -> some View {
        VStack(spacing: 2) {
            Text(value)
                .font(.system(size: 17, weight: .semibold))
                .monospacedDigit()
                .foregroundStyle(tint)
                .lineLimit(1)
                .minimumScaleFactor(0.55)
            Text(label).font(.system(size: 9.5)).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 6)
        .background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 7))
        .accessibilityElement(children: .combine)
    }

    private func composition(_ counts: EntityCounts) -> some View {
        let keys: [(Entity, String, Color)] = [(.name, "姓名", .blue), (.identity, "身份证", .purple), (.phone, "手机", .teal), (.address, "地址", .orange), (.identifier, "标识", .pink)]
        return VStack(alignment: .leading, spacing: 6) {
            Text("敏感类型构成").font(.caption.weight(.semibold))
            stackedBar(keys.map { ($0.2, counts.share(of: $0.0)) })
            HStack(spacing: 4) {
                ForEach(keys, id: \.0) { entity, label, color in
                    HStack(spacing: 3) {
                        Circle().fill(color).frame(width: 5, height: 5)
                        Text("\(label) \(counts.share(of: entity).formatted(.percent.precision(.fractionLength(0)))) · \(counts[entity].formatted())")
                            .lineLimit(1).minimumScaleFactor(0.65)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .font(.system(size: 10))
            .foregroundStyle(.secondary)
            .monospacedDigit()
        }
    }

    private func stackedBar(_ parts: [(Color, Double)]) -> some View {
        GeometryReader { geometry in
            ZStack(alignment: .leading) {
                Rectangle().fill(.primary.opacity(0.09))
                HStack(spacing: 0) {
                    ForEach(parts.indices, id: \.self) { index in
                        Rectangle().fill(parts[index].0)
                            .frame(width: geometry.size.width * parts[index].1)
                    }
                }
            }
        }
        .frame(height: 6)
        .clipShape(Capsule())
        .accessibilityHidden(true)
    }

    private func trend(_ days: [DailyActivity]) -> some View {
        let peak = max(1, days.map(\.activity.entities).max() ?? 0)
        return VStack(alignment: .leading, spacing: 4) {
            Text("近 7 天活跃趋势").font(.caption.weight(.semibold))
            HStack(spacing: 4) {
                ForEach(days) { day in
                    let count = day.activity.entities
                    let height = max(3, 34 * Double(count) / Double(peak))
                    let color = day.isToday ? Color.accentColor : (count > 0 ? .accentColor : .primary)
                    let opacity = count > 0 ? (day.isToday ? 1.0 : 0.44) : (day.isToday ? 0.24 : 0.08)
                    VStack(spacing: 3) {
                        RoundedRectangle(cornerRadius: 3)
                            .fill(color.opacity(opacity))
                            .frame(width: 11, height: height)
                            .frame(height: 34, alignment: .bottom)
                        Text(day.weekday)
                            .font(.system(size: 10, weight: day.isToday ? .semibold : .regular))
                            .foregroundStyle(day.isToday ? Color.accentColor : .secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .help("\(day.id.formatted(date: .abbreviated, time: .omitted)) · \(count) 个实体 · \(day.activity.calls) 次处理")
                    .accessibilityLabel("星期\(day.weekday)\(day.isToday ? "，今天" : "")，\(count) 个实体，\(day.activity.calls) 次处理")
                }
            }
            .frame(height: 50)
        }
    }

    @ViewBuilder
    private func details(_ summary: AuditSummary) -> some View {
        if ui.detail == .events && summary.recent.isEmpty {
            HStack(spacing: 6) {
                Image(systemName: "tray").font(.callout).accessibilityHidden(true)
                Text("暂无脱敏记录").font(.caption)
            }
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ScrollView {
                if ui.detail == .events {
                    LazyVStack(spacing: 0) {
                        ForEach(summary.recent) { event in
                            eventRow(event)
                            Divider()
                        }
                    }
                } else {
                    distribution(summary)
                }
            }
            .padding(.trailing, 3)
        }
    }

    private func eventRow(_ event: AuditEvent) -> some View {
        let tint: Color = switch event.result {
        case .success: .secondary
        case .offline, .error: .red
        default: .orange
        }
        return VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 7) {
                Text(event.action).fontWeight(.medium)
                if let channel = event.channel { Text(channel.rawValue.uppercased()).foregroundStyle(.secondary) }
                if !event.format.isEmpty { Text(event.format).foregroundStyle(.secondary) }
                Spacer()
                Text(event.result.label).foregroundStyle(tint)
            }
            HStack(spacing: 7) {
                Text(event.date, format: .dateTime.month(.twoDigits).day(.twoDigits).hour().minute().second())
                Text("\(event.counts.total.formatted()) 个实体")
                Spacer()
                if let duration = event.duration {
                    Text("\(duration.formatted(.number.precision(.fractionLength(0...1)))) ms")
                }
            }
            .foregroundStyle(.secondary)
        }
        .font(.caption)
        .monospacedDigit()
        .padding(.vertical, 5)
        .accessibilityElement(children: .combine)
    }

    private func distribution(_ summary: AuditSummary) -> some View {
        let mcp = summary.channels[.mcp, default: Activity()]
        let cli = summary.channels[.cli, default: Activity()]
        let quickChannel = summary.channels[.quick, default: Activity()]
        let total = Double(mcp.calls + cli.calls + quickChannel.calls)
        return VStack(alignment: .leading, spacing: 6) {
            Text("调用通道").fontWeight(.semibold)
            stackedBar([(.blue, total > 0 ? Double(mcp.calls) / total : 0),
                        (.teal, total > 0 ? Double(cli.calls) / total : 0),
                        (.purple, total > 0 ? Double(quickChannel.calls) / total : 0)])
            activityRow(Channel.mcp.label, activity: mcp, color: .blue)
            activityRow(Channel.cli.label, activity: cli, color: .teal)
            activityRow(Channel.quick.label, activity: quickChannel, color: .purple)
            Divider()
            Text("文件格式").fontWeight(.semibold)
            if summary.formats.isEmpty {
                Text("暂无格式记录").foregroundStyle(.secondary)
            }
            ForEach(summary.formats) { format in
                activityRow(format.id, activity: format.activity)
            }
        }
        .font(.caption)
        .padding(.vertical, 4)
    }

    private func activityRow(_ label: String, activity: Activity, color: Color? = nil) -> some View {
        HStack(spacing: 5) {
            if let color { Circle().fill(color).frame(width: 5, height: 5) }
            Text(label)
            Spacer()
            Text("\(activity.calls.formatted()) 次 · \(activity.entities.formatted()) 个实体")
                .foregroundStyle(.secondary)
        }
        .monospacedDigit()
        .accessibilityElement(children: .combine)
    }
}

private struct PublicLookupForm: View {
    @ObservedObject var lookup: PublicLookupModel
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Button(action: close) { Label("返回", systemImage: "chevron.left") }
                    .buttonStyle(.borderless)
                Spacer()
                Text("公开查询").font(.headline)
            }
            Text("仅填写已确认公开的信息。查询词在本机生成，不联网。")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            ForEach(PublicLookup.fields, id: \.self) { field in
                VStack(alignment: .leading, spacing: 3) {
                    Text(field).font(.caption)
                    TextField("选填", text: Binding(
                        get: { lookup.input[field, default: ""] },
                        set: { lookup.input[field] = $0; lookup.preview = ""; lookup.notice = "" }
                    ))
                    .accessibilityLabel(field)
                    .textFieldStyle(.roundedBorder)
                    .disabled(lookup.generating)
                }
            }
            Button(lookup.generating ? "正在生成…" : "生成查询词") {
                lookup.generating = true
                lookup.notice = ""
                lookup.preview = ""
                let fields = lookup.input
                Task {
                    defer { lookup.generating = false }
                    do {
                        lookup.preview = try await PublicLookup.generate(fields)
                    } catch {
                        lookup.notice = "未生成查询词，请检查字段格式及公开范围。"
                    }
                }
            }
            .buttonStyle(.borderedProminent)
            .disabled(lookup.generating || lookup.input.values.allSatisfy { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty })
            Divider()
            Text(lookup.preview.isEmpty ? "预览确认后可复制查询词" : lookup.preview)
                .font(.callout)
                .foregroundStyle(lookup.preview.isEmpty ? Color.secondary : Color.primary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("复制查询词") {
                    let board = NSPasteboard.general
                    board.clearContents()
                    lookup.notice = board.setString(lookup.preview, forType: .string) ? "已复制" : "复制失败"
                }
                .disabled(lookup.preview.isEmpty)
                Text(lookup.notice).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
