import AppKit
import SwiftUI

struct Dashboard: View {
    private enum Detail: String, CaseIterable {
        case events = "最近记录"
        case distribution = "分布统计"
    }

    @ObservedObject var model: DashboardModel
    @ObservedObject var quick: QuickActionController
    @State private var range = AuditRange.today
    @State private var detail = Detail.events

    var body: some View {
        let summary = model.snapshot[range]
        VStack(spacing: 9) {
            header
            if quick.showingQuery {
                PublicLookupForm { quick.showingQuery = false }
            } else {
                modeStrip
                quickStrip
                statistics(summary)
            }
        }
        .padding(14)
        .frame(width: 360)
    }

    private var modeStrip: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 8) {
                Picker("脱敏模式", selection: Binding(get: { quick.pasteMode }, set: quick.selectMode)) {
                    ForEach(PasteMode.allCases, id: \.self) { mode in
                        Text(mode.label).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                Button { quick.showingQuery = true } label: {
                    Label("公开查询", systemImage: "magnifyingglass")
                }
                .help("仅生成查询词，不联网，不改变脱敏模式")
            }
            .disabled(quick.isBusy)
            Text(quick.pasteMode == .strict
                 ? "隐藏姓名，私人地址最多保留至区县"
                 : "隐藏姓名，保留街道和小区，遮盖门牌房号")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private func statistics(_ summary: AuditSummary) -> some View {
        Picker("统计范围", selection: $range) {
            ForEach(AuditRange.allCases, id: \.self) { Text($0.rawValue).tag($0) }
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        HStack(spacing: 5) {
            metric("已替换实体", summary.counts.total.formatted())
            metric("处理次数", summary.successful.formatted())
            metric("平均耗时", summary.averageDuration.map { "\($0.formatted(.number.precision(.fractionLength(0...1)))) ms" } ?? "—")
            metric("安全拦截", summary.blocked.formatted(), tint: summary.blocked > 0 ? .orange : .primary)
        }
        VStack(alignment: .leading, spacing: 8) {
            composition(summary.counts)
            Divider()
            trend(model.snapshot.dailySeries)
        }
        .padding(10)
        .background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 10))

        Picker("详情", selection: $detail) {
            ForEach(Detail.allCases, id: \.self) { Text($0.rawValue).tag($0) }
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        details(summary)
            .frame(height: 175)
        Divider()
        HStack {
            Text("零明文统计 · 已存 \(model.snapshot.dictionaries) 组本地词表")
                .monospacedDigit()
            Spacer()
            Button("退出") { NSApplication.shared.terminate(nil) }
                .buttonStyle(.plain)
        }
        .font(.caption)
        .foregroundStyle(.secondary)
    }

    private var header: some View {
        let (label, color) = engine
        return HStack(spacing: 7) {
            Image(systemName: "shield.lefthalf.filled")
                .font(.system(size: 17, weight: .medium))
                .foregroundStyle(Color.accentColor)
                .accessibilityHidden(true)
            Text("Veil").font(.system(size: 15, weight: .semibold))
            HStack(spacing: 5) {
                Circle().fill(color).frame(width: 5, height: 5)
                Text(label).font(.system(size: 10, weight: .medium)).monospacedDigit()
            }
            .padding(.horizontal, 7)
            .padding(.vertical, 4)
            .background(color.opacity(0.12), in: Capsule())
            Spacer()
            Button(action: model.refresh) { Image(systemName: "arrow.clockwise") }
                .buttonStyle(.borderless)
                .disabled(model.refreshing)
                .accessibilityLabel("刷新")
                .help("立即刷新")
        }
    }

    private var quickStrip: some View {
        HStack(spacing: 5) {
            Button {
                quick.hotkeysEnabled.toggle()
            } label: {
                HStack(spacing: 4) {
                    Circle()
                        .fill(quick.hotkeysEnabled ? (quick.accessibilityTrusted ? Color.green : Color.orange) : Color.secondary.opacity(0.4))
                        .frame(width: 5, height: 5)
                    Text("⌥V 智能脱敏/还原")
                        .font(.system(size: 10.5, weight: .medium))
                        .lineLimit(1)
                }
                .padding(.horizontal, 7)
                .padding(.vertical, 4)
                .background(.primary.opacity(0.055), in: Capsule())
            }
            .buttonStyle(.plain)
            .fixedSize(horizontal: true, vertical: false)
            .help(quick.hotkeysEnabled ? "点击暂停全局快捷键（⌘C 照常复制，⌥V 自动识别脱敏或还原粘贴）" : "点击开启全局快捷键")

            if quick.hotkeysEnabled && !quick.accessibilityTrusted {
                Button("授权权限") {
                    quick.requestAccessibilityPermission()
                }
                .font(.system(size: 10, weight: .medium))
                .foregroundStyle(.orange)
                .lineLimit(1)
                .buttonStyle(.plain)
                .fixedSize(horizontal: true, vertical: false)
                .help("⌥V 自动粘贴需要系统辅助功能权限")
            }

            Spacer(minLength: 4)

            Button {
                quick.restoreClipboardOnly()
            } label: {
                Text("还原剪贴板")
                    .font(.system(size: 10.5, weight: .medium))
                    .lineLimit(1)
            }
            .buttonStyle(.borderless)
            .fixedSize(horizontal: true, vertical: false)
            .disabled(quick.isBusy)
            .help("将剪贴板中的占位符或脱敏文档还原为明文")

            if model.snapshot.tempDictionaries > 0 {
                Button {
                    quick.purgeAllTempMappings()
                } label: {
                    Text("清临时(\(model.snapshot.tempDictionaries))")
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                        .lineLimit(1)
                }
                .buttonStyle(.borderless)
                .fixedSize(horizontal: true, vertical: false)
                .disabled(quick.isBusy)
                .help("立即清空所有 24 小时临时脱敏映射")
            }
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
        VStack(spacing: 3) {
            Text(value)
                .font(.system(size: 19, weight: .semibold))
                .monospacedDigit()
                .foregroundStyle(tint)
                .lineLimit(1)
                .minimumScaleFactor(0.55)
            Text(label).font(.system(size: 10)).foregroundStyle(.secondary)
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
        .frame(height: 7)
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
                    let height = max(3, 44 * Double(count) / Double(peak))
                    let color = day.isToday ? Color.accentColor : (count > 0 ? .accentColor : .primary)
                    let opacity = count > 0 ? (day.isToday ? 1.0 : 0.44) : (day.isToday ? 0.24 : 0.08)
                    VStack(spacing: 3) {
                        RoundedRectangle(cornerRadius: 3)
                            .fill(color.opacity(opacity))
                            .frame(width: 11, height: height)
                            .frame(height: 44, alignment: .bottom)
                        Text(day.weekday)
                            .font(.system(size: 10, weight: day.isToday ? .semibold : .regular))
                            .foregroundStyle(day.isToday ? Color.accentColor : .secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .help("\(day.id.formatted(date: .abbreviated, time: .omitted)) · \(count) 个实体 · \(day.activity.calls) 次处理")
                    .accessibilityLabel("星期\(day.weekday)\(day.isToday ? "，今天" : "")，\(count) 个实体，\(day.activity.calls) 次处理")
                }
            }
            .frame(height: 60)
        }
    }

    @ViewBuilder
    private func details(_ summary: AuditSummary) -> some View {
        if detail == .events && summary.recent.isEmpty {
            VStack(spacing: 6) {
                Image(systemName: "tray").font(.title3).accessibilityHidden(true)
                Text("暂无脱敏记录").font(.caption)
            }
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ScrollView {
                if detail == .events {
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
    let close: () -> Void
    @State private var input: [String: String] = [:]
    @State private var preview = ""
    @State private var notice = ""
    @State private var generating = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Button(action: close) { Label("返回", systemImage: "chevron.left") }
                    .buttonStyle(.borderless)
                Spacer()
                Text("公开查询").font(.headline)
            }
            Text("仅填写已确认公开的信息。查询词在本机生成，不联网，也不会改变 ⌥V 的脱敏模式。")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            ForEach(PublicLookup.fields, id: \.self) { field in
                VStack(alignment: .leading, spacing: 4) {
                    Text(field).font(.caption)
                    TextField("选填", text: Binding(
                        get: { input[field, default: ""] },
                        set: { input[field] = $0; preview = ""; notice = "" }
                    ))
                    .accessibilityLabel(field)
                    .textFieldStyle(.roundedBorder)
                    .disabled(generating)
                }
            }
            Button(generating ? "正在生成…" : "生成查询词") {
                generating = true
                notice = ""
                preview = ""
                Task {
                    defer { generating = false }
                    do {
                        preview = try await PublicLookup.generate(input)
                    } catch {
                        notice = "未生成查询词，请检查字段格式及公开范围。"
                    }
                }
            }
            .buttonStyle(.borderedProminent)
            .disabled(generating || input.values.allSatisfy { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty })
            Divider()
            Text(preview.isEmpty ? "预览确认后可复制查询词" : preview)
                .foregroundStyle(preview.isEmpty ? Color.secondary : Color.primary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("复制查询词") {
                    let board = NSPasteboard.general
                    board.clearContents()
                    notice = board.setString(preview, forType: .string) ? "已复制" : "复制失败"
                }
                .disabled(preview.isEmpty)
                Text(notice).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
