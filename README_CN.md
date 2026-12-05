# Veil

[English](README.md)

Veil 在本机将文档或表格预览中的个人信息替换为可还原的占位符，并将映射保存在本地映射库中。Python 命令行和 stdio MCP 服务只使用标准库。可选的 macOS 状态栏应用使用 AppKit 和 SwiftUI。

- 支持 Markdown、纯文本、Word（.docx）和 OFD（.ofd，只读正文提取）的脱敏；并支持 Markdown、纯文本、CSV、Word（.docx）与 Excel（.xlsx）的占位符明文还原。Word 段落锚点可将编辑后的 Markdown 填回原版式，XLSX 还原保留原样式、公式与工作表结构，并另存为新文件。
- 识别半角和全角的中国大陆手机号、身份证号，结合本地规则与 Ollama 中的 HaS 识别人名。
- 全量扫描 CSV、XLSX 中识别到的姓名列，返回脱敏表头和指定数量的样例，默认五行。
- 同一任务使用一致的占位符。审计日志记录操作结果和计数。

```mermaid
flowchart LR
    A[本地文档或表格] --> B[规则与本机 Ollama]
    B --> C[脱敏文本或样例]
    B --> D[私有映射库]
    C --> E[编辑脱敏文档]
    E --> F[本机还原与校验]
    D --> F
    F --> G[另存还原文件]
```

## 安装

命令行和 MCP 支持 macOS 或 Linux，需要 Python 3.8 或更高版本。模型辅助姓名识别需要安装并启动 [Ollama](https://ollama.com/download)。状态栏应用需要 Apple 芯片、macOS 13 或更高版本，以及带 Swift 6 编译器的 Apple 开发工具。

一键安装（默认克隆到 `~/.local/share/veil`，可用 `VEIL_SRC_DIR` 自定义目录）：

```sh
# 仅安装命令行与 MCP 服务
curl -fsSL https://raw.githubusercontent.com/Acen-7/veil/main/scripts/install.sh | bash

# 同时安装 macOS 状态栏应用（Apple 芯片）
curl -fsSL https://raw.githubusercontent.com/Acen-7/veil/main/scripts/install.sh | bash -s -- --with-menubar
```

接着从 [HaS 模型仓库](https://huggingface.co/xuanwulab/HaS_4.0_0.6B_GGUF/blob/main/has_4.0_0.6B_q4.gguf) 下载 397 MB 的 Q4 GGUF，放在 [Modelfile.has-4.0-0.6b](Modelfile.has-4.0-0.6b) 同目录（`~/.local/share/veil` 或本地仓库目录）并创建模型。模板将上下文设为 4,096 token。Apple 芯片参考配置的峰值内存约为 915 MB，实际占用随硬件和运行环境变化。

```sh
ollama create has-4.0-0.6b -f ~/.local/share/veil/Modelfile.has-4.0-0.6b
export PATH="$HOME/.local/bin:$PATH"
veil-redact status
```

如果已手动克隆仓库，也可以在仓库目录直接运行 `bash scripts/install.sh`（或加 `--with-menubar`）。安装脚本会在 `~/.local/bin` 下创建 `veil-redact` 和 `veil-mcp` 软链接。请保留安装时的仓库位置，也可以直接运行 `python3 local_redact.py` 或 `python3 safe_redact_mcp.py`。

## 命令行

```sh
veil-redact redact notes.md --case demo -o notes.safe.md
veil-redact table contacts.xlsx --case demo --sample-rows 5
veil-redact restore notes.safe.md --case demo -o notes.restored.md
veil-redact restore report.safe.xlsx --case demo -o report.restored.xlsx
```

Word 文件可用 `veil-redact redact draft.docx --case demo -o draft.safe.md` 导出带锚点的脱敏 Markdown。编辑时保留锚点，再用 `veil-redact restore draft.safe.md --case demo --template draft.docx -o draft.restored.docx` 还原为新文档。会话、查看映射和清理命令见 `veil-redact --help`。本地 `inspect` 会显示明文映射，请在私有终端中使用。

## MCP

在客户端添加本地 stdio 服务，并将示例路径替换为实际路径。

```json
{
  "mcpServers": {
    "veil": {
      "command": "/absolute/path/to/.local/bin/veil-mcp",
      "env": {
        "VEIL_HOME": "/absolute/path/to/private-vault",
        "VEIL_PROTECTED_DIRS": "/absolute/path/to/references:/absolute/path/to/archive"
      }
    }
  }
}
```

- `read_redacted(path, case)` 返回脱敏文本，DOCX 返回带锚点的 Markdown。
- `inspect_table_redacted(path, case, sample_rows=5)` 在本机登记全量姓名列并返回脱敏预览。
- `write_restored(output_path, case, content=…, template_path=…)` 将还原内容写入新 `.md` / `.txt` / `.csv` 文件；传入 `.docx` 模板可将带锚点的 Markdown 还原为新 DOCX；传入带占位符的 `.xlsx` 作为 `template_path`（无需 `content`）可在保留样式和公式的前提下直接还原为新 XLSX。

相关操作使用同一任务代号，代号请勿包含个人信息。用 `VEIL_HOME` 更改默认映射库 `~/.local/state/veil`，用 `VEIL_PROTECTED_DIRS` 配置 MCP 禁止写入的目录，多个目录以冒号分隔，路径支持波浪号展开。默认和自定义映射库始终禁止 MCP 读取和写入。用 `OLLAMA_HOST` 可将默认检测地址 `http://127.0.0.1:11434` 改为另一个回环地址。

## macOS 状态栏

```sh
bash scripts/install.sh --with-menubar
open "$HOME/Applications/Veil.app"
```

盾牌图标显示本机 Ollama 和模型状态、操作计数与近期审计活动。后台触发脱敏或还原时，盾牌会短暂切换为白底实时实体计数（脱敏蓝色、还原绿色），6 秒内连续操作自动叠加，空闲后淡出归零。点击面板外或按 Esc 可收起面板。单独编译可运行 `bash menubar/build.sh`，用 `INSTALL_DIR` 更改安装位置。传入 `--install-launchagent` 时，构建脚本生成 `~/Library/LaunchAgents/dev.veil.app.plist`，并写入当前已设置的 `VEIL_HOME`。一键安装的状态栏模式也会生成该文件，登录项于下次登录时生效。

## 安全边界

- Ollama 请求限于回环地址，禁用代理和重定向。Veil 使用映射库锁串行化访问。所需模型识别失败时停止操作。显式选择 `--regex-only` 或 MCP 的 `regex_only=true` 会跳过模型识别，可能漏掉无标签人名。
- 映射库目录权限为 `0700`，映射和审计日志为 `0600`。映射含可还原的明文。审计日志记录计数、结果、任务代号和文件格式，省略映射明文值和源文件路径。
- MCP 核验已打开的目录句柄，拦截受保护目录、原始模板和已有目标文件。默认有未知占位符即停止还原。显式使用 `allow_unmatched` 时返回残留数。
- 分享前检查脱敏结果。姓名识别存在漏识别，Word 文档处理覆盖受支持的正文结构。元数据、图片和嵌入文件应另行核查。

## 开发核验

```sh
python3 -B -W error -m unittest discover -s tests -v
bash menubar/self-test.sh
```

[MIT 许可证](LICENSE)
