# Veil

[English](README.md)

Veil 在本机将文档或表格预览中的个人信息替换为可还原的占位符，并将映射保存在本地映射库中。Python 命令行和 stdio MCP 服务只使用标准库。可选的 macOS 状态栏应用使用 AppKit 和 SwiftUI。

- 支持 Markdown、纯文本、Word（.docx）和 OFD（.ofd，只读正文提取）的脱敏；并支持 Markdown、纯文本、CSV、Word（.docx）与 Excel（.xlsx）的占位符明文还原。Word 段落锚点可将编辑后的 Markdown 填回原版式，XLSX 还原保留原样式、公式与工作表结构，并另存为新文件。
- 识别半角和全角的中国大陆手机号、身份证号，结合本地规则与 Ollama 中的 HaS 识别人名。
- 全量扫描 CSV、XLSX 中识别到的姓名列，返回脱敏表头和指定数量的样例，默认五行。
- 同一任务使用一致的占位符。审计日志记录操作结果和计数。

## 独立使用场景

- **日常分享**。文档、表格预览、MCP、快捷粘贴默认使用 `strict`。识别到私人地址时最多保留至区县，无法划分时可能整段遮盖。
- **本地分析**。显式选择 `analysis`，保留街道、小区等区域线索，遮盖识别到的门牌、楼栋和房号。姓名仍默认遮盖。仅对已核准姓名使用本地 `--allow` 词表，每行一项。保留的地域和姓名组合可能定位到个人。
- **公开查询**。`query` 只从标准输入读取自行选定的 JSON 字段，打印一行可复制的查询词，不联网、不读案件映射。仅接受企业名称、公司名称、统一社会信用代码、公开姓名和公开地址。额外字段会使整次查询失败。格式检查不能证明信息确已公开，复制前请核实来源。

```sh
veil-redact redact notes.txt --case demo
veil-redact table sample.csv --case demo --mode analysis
printf '%s' '{"企业名称":"星河示例有限公司"}' | veil-redact query
```

MCP 的两个读取工具可传 `mode`。Python 调用 `chosen_spans(text, names, allow, mode="analysis")` 获取替换区间，`names` 由调用方提供。公开查询使用独立函数 `public_query(fields)`，不能对任意原文启动透传模式。

除原有类型外，`<<IDENT_01>>` 用于邮箱、车牌、疑似银行卡及带标签的个人账户、微信、QQ、运单、订单和流水号等。金额和日期不作为单独脱敏类别。未标注的短号、非标准地址、异形编号和复杂表格可能漏识别，长数字也可能被误判。对外分享前务必核对。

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

# 同时安装可选 V2 本地网关命令行（`veil-v2`）
curl -fsSL https://raw.githubusercontent.com/Acen-7/veil/main/scripts/install.sh | bash -s -- --with-v2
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
printf '联系人：张三 13800138000' | veil-redact clip-redact | veil-redact clip-restore
veil-redact purge --all-clip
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

盾牌图标显示本机 Ollama 和模型状态、操作计数与近期审计活动。后台触发脱敏或还原时，盾牌会展示实时律动动画，空闲后淡出恢复。点击面板外或按 Esc 可收起面板。

- **模式切换**。点开状态栏图标，在顶部选择「严格模式」（盾牌）或「分析模式」（放大镜）。选择立即用于下一次 `⌥V` 和 Finder 快速脱敏。切换后请重新复制原文，不要沿用上一模式生成的剪贴板结果。Veil 重启后恢复严格模式，MCP 和单独运行的 CLI 不受影响。
- **公开查询**。点击「公开查询」，填写已核实的企业名称、统一社会信用代码、公开姓名或公开地址，点击「生成查询词」，核对预览后再点「复制查询词」。不自动读取剪贴板、不联网。返回或关闭面板会清空表单，不改变脱敏模式。
- **单键智能快捷键（`⌘C` 照常复制，`⌥V` 复制什么类型就粘贴什么类型）**：日常 `⌘C`/`⌘V` 完全不受影响。按 **`⌥V`** 时 Veil 自动识别剪贴板内容：
  - **复制文字**：未脱敏自动脱敏粘贴，含占位符自动还原粘贴（贴完即清剪贴板明文；在 Finder 中则自动存为 `.md` 或 Word `.docx` 文档）。
  - **复制文件（`.docx`/`.xlsx`/`.csv`/`.md`/`.txt`/`.ofd`）**：无论贴进网页 AI、微信/邮件还是 Finder，一律输出并粘贴**完整原格式文档**（`.docx`/`.xlsx`/`.csv` 全量整表脱敏与还原，保留样式、公式与编码，文件名自动去敏）。
  - **防误操作**：脱敏内容在剪贴板标记 `TransientType` 并保留 60 秒（60 秒内连按 `⌥V` 仅重复贴脱敏版，绝不误还原）；临时映射过期或存在损坏占位符时严格拦截不粘贴。自动粘贴需在「系统设置 → 隐私与安全性 → 辅助功能」中勾选 `Veil`。
- **Finder 右键快速操作**：构建脚本会自动安装 `~/Library/Services/Veil 脱敏并复制.workflow`，在 Finder 中右键 `.md`/`.txt`/`.docx`/`.ofd`/`.xlsx`/`.csv` 文件 → **快速操作 → Veil 脱敏并复制** 即可零权限生成完整脱敏文档并复制到剪贴板。
- **临时映射自动清理**：快捷键与右键操作共用 `clip-*` 临时映射，默认保留 24 小时后自动销毁，也可在面板或右键菜单一键清空，或使用面板中的「还原剪贴板」免权限还原。

单独编译可运行 `bash menubar/build.sh`，用 `INSTALL_DIR` 更改安装位置。传入 `--install-launchagent` 时，构建脚本生成 `~/Library/LaunchAgents/dev.veil.app.plist`，并写入当前已设置的 `VEIL_HOME`。一键安装的状态栏模式也会生成该文件，登录项于下次登录时生效。

## 可选 V2 网关（L2 通信海关）

可选的 `veil-v2` 本地回环网关支持标准 **Anthropic Messages**（`/v1/messages`）与 **OpenAI Responses**（`/v1/responses`）请求。V2 需要 **Python 3.12 或更高版本**。V1 需要 **Python 3.8 或更高版本**。

默认启动 `veil-v2 serve` 需要 **AstrLink Guard INT8 权重**和 `onnxruntime`、`tokenizers<1`、`numpy`。任一缺失都会拒绝启动。显式使用 `--no-ner` 会跳过 INT8 实体识别，仅运行规则和本机 Ollama `has-4.0-0.6b` 复姓靶向识别。此模式对无标签的非复姓姓名召回率较低。

- **传输**支持协议控制字段的类型校验、允许的自由文本字段脱敏、按客户端隔离的双视图前缀，以及 Thinking 签名和 `previous_response_id` 的来源校验。SSE 展示还原与可执行工具参数隔离。未知路径返回 `403`，零字节外发。
- **客户端会话**需要通过 `x-api-key`、`Authorization: Bearer …` 或 `X-Veil-Client-Token` 提交网关授权令牌，可用 `X-Veil-Case` 命名会话。
  `serve` 默认在映射库目录生成权限为 `0600` 的 `client.token`，正常退出时删除。多个客户端可用逗号分隔的 `VEIL_V2_CLIENT_TOKENS` 或 JSON `client_tokens` 数组配置独立令牌。
  网关使用自身配置的 API 密钥访问上游。
- **Authority**：标准库加密持久化 SQLite WAL 映射库（`0700`/`0600`、HKDF-SHA256 + Encrypt-then-MAC HMAC-SHA256、TTL 过期清理）、属性精度格 + 加权最小击中集最小披露（MND）、能力与去向注册表 Sink Gate（禁止向 `bash`/`curl`/远程/未知工具注入真值）、SQLite WAL 发送前原子风险预留与零明文自动轮转 JSONL 审计日志。
- **隔离 Worker**：通过非嵌套 macOS Seatbelt 隔离调用 V1 文档/表格处理（`.md`/`.txt`/`.csv`/`.xlsx`/`.docx`/`.ofd`），核验原件 SHA-256 零改动并在发布前执行独立直接标识复验门控。

```sh
# 使用 Python 3.12 或更高版本为 veil-v2 创建虚拟环境
python3 -m venv .venv && .venv/bin/pip install onnxruntime 'tokenizers<1' numpy
bash scripts/install.sh --with-v2

# 将 AstrLink Guard INT8 权重放在 ~/.local/share/veil/models/astrlink-guard/int8
# 或用 VEIL_V2_MODEL_DIR 指定权重目录。

# 启动本地网关、查看零明文状态、紧急吊销、清理过期映射或汇总审计
veil-v2 serve --listen 127.0.0.1:8787 --upstream https://api.anthropic.com --vault-dir ~/.local/state/veil-v2
veil-v2 status --url http://127.0.0.1:8787
veil-v2 revoke --url http://127.0.0.1:8787 --vault-dir ~/.local/state/veil-v2
veil-v2 purge --vault-dir ~/.local/state/veil-v2
veil-v2 audit --vault-dir ~/.local/state/veil-v2
```

### V2 受保护工作区与首个适配器 POC

受保护工作区是 V2 的本机安全边界。每个任务有独立映射和 `PROTECTED`
状态，工作区只保存已经通过 Worker 核验的脱敏镜像。原件不会复制进工作区，
还原必须写入一个不存在的新文件。未注册目录、未知格式、原件变化和还原失败都会阻断。

```sh
# 注册默认需要保护的本地目录并创建 Codex 任务
veil-v2 workspace register-root "$HOME/Documents/private" --state-dir ~/.local/state/veil/v2
veil-v2 workspace create --recipient codex-cli --state-dir ~/.local/state/veil/v2

# 浏览器上传适配器只监听 loopback，token 必须由本机显式提供
VEIL_ADAPTER_TOKEN=change-me veil-v2 adapters serve \
  --listen 127.0.0.1:8788 --state-dir ~/.local/state/veil/v2
```

`adapters/chrome/` 是 Veil 的 Chrome MV3 扩展（`v0.2.0`），已适配
ChatGPT、Claude、Gemini、AI Studio、DeepSeek、Kimi、豆包、元宝与通义千问。
运行 `scripts/veil-chrome-adapter start`（或在 `Veil.app` 菜单栏「接入」中一键开启
**网页 AI（Chrome）**），在 Chrome 加载 `adapters/chrome/` 未打包扩展，再粘贴
`scripts/veil-chrome-adapter config` 输出的 JSON 即可完成连接并测试。选文件、
粘贴截图/文档、拖拽上传以及富文本发送（ProseMirror / Quill / `contenteditable` /
`textarea`）都会先经 Veil 脱敏（支持基于 macOS 零网络 Seatbelt 的 PDFKit + Vision
OCR 隔离脱敏 `.pdf`/`.png`/`.jpg`/`.webp`/`.tiff`/`.heic`），服务不可用则安全阻断。

命令行独立调用 PDF/图片隔离 OCR 脱敏：

```sh
veil-v2 media redact scan.pdf --output scan.safe.md --state-dir ~/.local/state/veil/v2
````scripts/veil-codex-v2` 只为标准 OpenAI API 配置本地网关，
发现 Codex 私有订阅协议时会明确阻断，绝不把“工作区存在”误报成订阅流量已经受保护。

对于可由命令行或 app-server 启动的 T3 兼容进程，可以使用显式启动器。它会自动创建
任务、导出受保护任务环境，并把子进程网络限制在 loopback 网关。它不会接管已经运行的
T3 图形界面，也不会拦截 T3 的私有订阅套接字。

```sh
VEIL_V2_WORKSPACE_DIR=~/.local/state/veil/v2 \
VEIL_T3_GATEWAY_URL=http://127.0.0.1:8787 \
VEIL_T3_CLIENT_TOKEN="$(cat ~/.local/state/veil-v2/client.token)" \
scripts/veil-t3-v2 exec t3-compatible-command
```

标准 API 适配器示例。先用 `serve --workspace-dir` 启动网关，再运行启动器。
启动器默认使用 `~/.local/state/veil/v2`、`http://127.0.0.1:8787`，自动创建任务，
并尝试读取网关的 `client.token`。需要审计时再显式传任务 ID。这个入口不会修改
`~/.codex/config.toml`。

```sh
VEIL_V2_WORKSPACE_DIR=~/.local/state/veil/v2 \
VEIL_CODEX_GATEWAY_URL=http://127.0.0.1:8787 \
VEIL_CODEX_CLIENT_TOKEN="$(cat ~/.local/state/veil-v2/client.token)" \
scripts/veil-codex-v2 exec "读取受保护工作区中的脱敏文件"
```

Codex 的实验性 app-server 还提供一条兼容订阅账号的协议探针。
`scripts/veil-codex-app-server-v2` 代理本地 WebSocket 和 JSON-RPC 协议，在 `turn/start` 和
`turn/steer` 进入 app-server 前保护文本，阻断本地路径输入，子进程继续使用自己的
OAuth 连接。它不做厂商 TLS 中间人，也没有把 app-server 的所有工具、附件和不透明
sink 都纳入保护承诺。它是研究适配器，不是 Veil 用户界面，也不是日常启动入口。

```sh
scripts/veil-codex-app-server-v2 exec codex app-server --listen stdio://
```

隔离做协议实验时，可以暴露受保护的 Unix endpoint，再使用 remote 选项启动 Codex 客户端。

```sh
scripts/veil-codex-app-server-v2 serve --socket "$HOME/.local/state/veil/v2/codex.sock"
codex --remote "unix://$HOME/.local/state/veil/v2/codex.sock"
```

订阅启动器也只是显式实验辅助工具。它会自动拉起并清理受保护 endpoint，但不代表
普通原生 Codex 启动已经实现透明覆盖。

```sh
scripts/veil-codex-subscription-v2 exec --json "只回复 READY，不要添加其他内容"
```

### 零侵入原生客户端 Hooks 与 Codex 旁路 Profile

日常使用 Claude Code 与 Codex CLI 时，可在不代理个人 OAuth 通道、不修改
`~/.codex/config.toml` 的前提下启用官方生命周期 Hooks：

```sh
scripts/veil-hooks-install install --target all
scripts/veil-hooks-install status --target all
```

- `UserPromptSubmit`：优先调用常驻网关 `POST /v2/detect` 热态 INT8 NER（未启动时自动回退本机 INT8 与规则），发现敏感信息即在云端外发前阻断，并将脱敏稿复制到剪贴板。
- `PreToolUse`：对已注册敏感目录及全局常见文档（`.md`/`.txt`/`.csv`/`.docx`/`.xlsx`/`.ofd`）自动预扫，将 `Read` 与简单只读命令（`cat`/`head`/`tail`/`nl`/`less`/`more`）无感重定向到核验后的脱敏镜像，并拦截 `grep`/`rg`/管道/内联脚本直读含敏文档及私有映射库访问。
- `PostToolUse` 与 `Stop`：对第三方 MCP 工具输出原地脱敏，为 Agent 写入的含占位符文本生成本机 `.veil-restored` 还原副本，并在回答结束时于 `~/.local/state/veil/v2/hook-restored` 本机还原占位符。

如需显式让标准 API Key 的 Codex Responses 请求经由本地网关出境，可安装零侵入旁路
Profile（仅写入 `~/.codex/veil.config.toml`，绝不改动 `~/.codex/config.toml`）：

```sh
scripts/veil-codex-native-attach-v2 install
scripts/veil-codex-native-attach-v2 status
```

网关可以绑定任务头 `X-Veil-Task-Id` 与 `X-Veil-Adapter`，启动时增加
`--workspace-dir ~/.local/state/veil/v2`。绑定失败会在访问上游前拒绝请求。

**能力与信任边界**：
- **L1 数据气闸**（`veil-redact`、`veil-mcp`、`Veil.app`、`veil-v2 hook`）：覆盖显式经 Veil 处理的文件、表格、剪贴板，以及已挂载 Hooks 的 Claude Code / Codex CLI 提示词与工具边界。
- **L2 通信海关**（`veil-v2 serve`）：覆盖经本地网关路由的受支持标准 API Key 请求（`/v1/messages`、`/v1/responses`）与纯本机热态检测 `POST /v2/detect`，严禁代理/MITM 个人 OAuth 订阅通道。
- **可选 L2+ 直连套接字围栏**使用 macOS Seatbelt 启动调用端，仅允许访问本地回环网关端口，适用于无嵌套 Seatbelt 的环境。剪贴板 IPC 和本地或同步目录的写入仍然可用。

```sh
veil-v2 fence --port 8787 -- <harness-command>
```

## 安全边界

- Ollama 请求限于回环地址，禁用代理和重定向。Veil 使用映射库锁串行化访问。所需模型识别失败时停止操作。显式选择 `--regex-only` 或 MCP 的 `regex_only=true` 会跳过模型识别，可能漏掉无标签人名。
- 映射库目录权限为 `0700`，映射和审计日志为 `0600`。映射含可还原的明文。审计日志记录计数、结果、任务代号和文件格式，省略映射明文值和源文件路径。
- MCP 核验已打开的目录句柄，拦截受保护目录、原始模板和已有目标文件。默认有未知占位符即停止还原。显式使用 `allow_unmatched` 时返回残留数。
- 分享前检查脱敏结果。姓名识别存在漏识别，Word 文档处理覆盖受支持的正文结构。元数据、图片和嵌入文件应另行核查。

## 开发核验

```sh
python3 -B -W error -m unittest discover -s tests -v
python3 -B -m unittest discover -s tests_v2 -v
bash menubar/self-test.sh
```

[MIT 许可证](LICENSE)
