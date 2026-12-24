import AppKit
import SwiftUI

@main
struct ModeTest {
    @MainActor
    static func main() async throws {
        _ = NSApplication.shared
        let controller = QuickActionController()
        precondition(controller.pasteMode == .strict)
        var changes = 0
        controller.onModeChange = { changes += 1 }
        let model = DashboardModel()
        for mode in PasteMode.allCases {
            controller.selectMode(mode)
            let host = NSHostingView(rootView: Dashboard(model: model, quick: controller))
            precondition(host.fittingSize.width == 360 && host.fittingSize.height > 200)
            let result = try await VeilCLIRunner.runJSON(
                arguments: ["clip-redact", "--json", "--regex-only"] + controller.pasteMode.arguments,
                stdinText: "示例市示例区星河街道晨光小区3栋101室",
                vaultRoot: VaultReader.configuredRoot
            )
            precondition(result.text.contains("晨光小区") == (mode == .analysis))
            precondition(!result.text.contains("101室"))
        }
        controller.showingQuery = true
        let host = NSHostingView(rootView: Dashboard(model: model, quick: controller))
        precondition(host.fittingSize.width == 360 && host.fittingSize.height > 300)
        let terms = try await PublicLookup.generate(["企业名称": "星河示例有限公司", "公开姓名": " "])
        precondition(terms == "星河示例有限公司")
        for bad in [["备注": "测试"], ["公开地址": "示例路19900000000"], [:]] {
            do {
                _ = try await PublicLookup.generate(bad)
                preconditionFailure("unexpected query acceptance")
            } catch VeilCLIError.failed { }
        }
        controller.showingQuery = false
        precondition(controller.pasteMode == .analysis && changes == 1)
        let fresh = QuickActionController()
        precondition(fresh.pasteMode == .strict)
        controller.selectMode(.strict)
        precondition(changes == 2)

        // Verify all 3 tabs layout, status parsers, and live script integration.
        let v2 = V2ControlModel()
        let ui = DashboardUIState()
        for tab in DashboardTab.allCases {
            ui.tab = tab
            let tabHost = NSHostingView(rootView: Dashboard(model: model, quick: controller, v2: v2, ui: ui))
            precondition(tabHost.fittingSize.width == 360 && tabHost.fittingSize.height > 200)
        }
        precondition(V2Runner.parseHookStatus("codex: installed events=UserPromptSubmit,PreToolUse\nclaude: absent\n", target: "codex"))
        precondition(!V2Runner.parseHookStatus("codex: installed events=UserPromptSubmit\nclaude: absent\n", target: "claude"))
        precondition(V2Runner.parseSidecarStatus("SidecarProfile: installed (/tmp/veil.config.toml)\nGateway: unavailable\n"))
        precondition(!V2Runner.parseSidecarStatus("SidecarProfile: absent\n"))
        let (scanCode, scanOut, _) = await V2Runner.runScript(relativePath: "scripts/veil-v2", arguments: ["adapters", "scan"])
        precondition(scanCode == 0)
        let report = try JSONDecoder().decode(V2AdapterReport.self, from: Data(scanOut.utf8))
        precondition(report.adapters.count >= 4)
        print("PASS dashboard layout (V1+V2), mode changes, CLI masking, local query validation, strict restart, and V2 bridge")
    }
}
