# Veil

[简体中文](README_CN.md)

Veil replaces supported personal information with reversible placeholders before you share a document or table preview. A local vault keeps the placeholder map. The Python CLI and stdio MCP server use the standard library. The optional menu bar app uses AppKit and SwiftUI.

- Redact Markdown, plain text, Word (.docx), and OFD (.ofd, read-only text extraction), and restore placeholders into new Markdown, plain text, CSV, Word (.docx), or Excel (.xlsx) files. Word paragraph anchors apply edited Markdown to the original layout, and XLSX restoration preserves styles, formulas, and workbook structure.
- Match full-width and half-width Chinese mobile and ID numbers. Detect names using local rules and Ollama with HaS.
- Scan recognized name columns across CSV and XLSX files. Return redacted headers and a configurable sample, defaulting to five rows.
- Reuse placeholders within a case and monitor operations through a local audit log of counts and outcomes.

## Standalone workflows

- **Share a document** with the default `strict` policy. Detected private addresses retain at most the district or county. The CLI, MCP reads and quick paste default to this policy.
- **Analyze local data** with `veil-redact table sample.csv --case demo --mode analysis`. This keeps neighborhood context and masks detected door or unit details. Names stay masked unless explicitly approved locally. Review combinations of fields before disclosure.
- **Prepare a public lookup** with `printf '%s' '{"企业名称":"星河示例有限公司"}' | veil-redact query`. This offline command accepts only selected company names, business codes, explicitly public names or public addresses. Verify the source before copying the result.

MCP reads accept an optional `mode`. Python callers can use `chosen_spans(text, names, allow, mode="analysis")` with supplied name candidates and the separate `public_query(fields)` function. The reversible `IDENT` category covers email, license plates, likely payment cards and labeled account, order, parcel and transaction identifiers. Unlabeled values, unusual formats and ambiguous addresses require manual review.

```mermaid
flowchart LR
    A[Local document or table] --> B[Rules and local Ollama]
    B --> C[Redacted text or preview]
    B --> D[Private placeholder map]
    C --> E[Edited redacted document]
    E --> F[Local restore and verification]
    D --> F
    F --> G[New restored file]
```

## Install

Use Python 3.8 or newer on macOS or Linux. For model-assisted name detection, install and start [Ollama](https://ollama.com/download). The menu bar app requires Apple silicon, macOS 13 or newer, and Apple tools with a Swift 6 compiler.

One-line install (clones to `~/.local/share/veil` by default, override with `VEIL_SRC_DIR`):

```sh
# CLI + MCP server
curl -fsSL https://raw.githubusercontent.com/Acen-7/veil/main/scripts/install.sh | bash

# CLI + MCP server + macOS menu bar app (Apple silicon)
curl -fsSL https://raw.githubusercontent.com/Acen-7/veil/main/scripts/install.sh | bash -s -- --with-menubar

# Include optional V2 loopback gateway CLI (`veil-v2`)
curl -fsSL https://raw.githubusercontent.com/Acen-7/veil/main/scripts/install.sh | bash -s -- --with-v2
```

Then download the 397 MB Q4 GGUF from the [HaS model repository](https://huggingface.co/xuanwulab/HaS_4.0_0.6B_GGUF/blob/main/has_4.0_0.6B_q4.gguf), place it beside [Modelfile.has-4.0-0.6b](Modelfile.has-4.0-0.6b) (inside `~/.local/share/veil` or your local checkout), and register the model. The template sets a 4,096-token context. Peak memory was approximately 915 MB on an Apple silicon reference configuration and varies by runtime and hardware.

```sh
ollama create has-4.0-0.6b -f ~/.local/share/veil/Modelfile.has-4.0-0.6b
export PATH="$HOME/.local/bin:$PATH"
veil-redact status
```

From a local checkout, you can also run `bash scripts/install.sh` (or `--with-menubar`). The installer creates `veil-redact` and `veil-mcp` symlinks in `~/.local/bin` pointing to the checkout. Keep the checkout at its installed location, or run `python3 local_redact.py` and `python3 safe_redact_mcp.py` directly.

## CLI

```sh
veil-redact redact notes.md --case demo -o notes.safe.md
veil-redact table contacts.xlsx --case demo --sample-rows 5
veil-redact restore notes.safe.md --case demo -o notes.restored.md
veil-redact restore report.safe.xlsx --case demo -o report.restored.xlsx
printf 'Name: Alice 13800138000' | veil-redact clip-redact | veil-redact clip-restore
veil-redact purge --all-clip
```

For Word, run `veil-redact redact draft.docx --case demo -o draft.safe.md`, keep the paragraph anchors while editing, and run `veil-redact restore draft.safe.md --case demo --template draft.docx -o draft.restored.docx`. Use `veil-redact --help` for session, inspection, and purge commands. The local `inspect` command displays plaintext mappings. Use it in a private terminal.

## MCP

Add a local stdio server in your MCP client. Replace the example paths with your own.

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

- `read_redacted(path, case)` returns redacted text. A DOCX returns anchored Markdown.
- `inspect_table_redacted(path, case, sample_rows=5)` registers the name columns locally and returns a redacted preview.
- `write_restored(output_path, case, content=…, template_path=…)` publishes a new `.md`, `.txt`, or `.csv` file from `content`, restores anchored Markdown into a new `.docx` with a Word template, or restores placeholders in an `.xlsx` `template_path` directly into a new `.xlsx` while preserving formatting and formulas.

Use the same non-identifying case ID across related calls. Set `VEIL_HOME` to change the default vault at `~/.local/state/veil`. Set `VEIL_PROTECTED_DIRS` to a colon-separated list of directories whose contents the MCP server must protect from writes. These paths support tilde expansion. The default and configured vaults are always protected from MCP reads and writes. `OLLAMA_HOST` can override the default detection endpoint at `http://127.0.0.1:11434` with another loopback URL.

## macOS menu bar

```sh
bash scripts/install.sh --with-menubar
open "$HOME/Applications/Veil.app"
```

The shield shows local Ollama and model status, operation counts, and recent audit activity, with a live shield animation during background operations. Click outside the panel or press Esc to dismiss it.

- **Paste policy**. Open Veil in the menu bar and choose Strict (shield) or Analysis (magnifier). The choice applies to the next `⌥V` or Finder redaction. Copy the original again after switching. Restarting Veil resets it to Strict. MCP and standalone CLI defaults are unchanged.
- **Public lookup**. Enter verified public fields, generate terms locally, then review and explicitly copy them. This action does not read the clipboard, search online, or change the paste policy. Going back or closing the popover clears the form.
- **Single smart shortcut (`⌥V` same-type auto redact / restore paste)**: Regular `⌘C` / `⌘V` stays untouched. Pressing **`⌥V`** inspects the clipboard automatically:
  - **Copied text**: Auto-redacts or auto-restores as text (wiping restored plaintext immediately after paste; packaging as `.md` or `.docx` when pasting into Finder).
  - **Copied files (`.docx`/`.xlsx`/`.csv`/`.md`/`.txt`/`.ofd`)**: Always pastes complete files in their original format across web chats, Mail/WeChat, and Finder (full in-place `.docx`/`.xlsx`/`.csv` redaction and restoration preserving styles, formulas, and encodings, with anonymized filenames).
  - **Safety guards**: Redacted output stays in a transient clipboard for 60 seconds; pressing `⌥V` again within 60 seconds re-pastes the redacted copy without ever restoring. Missing maps or corrupted placeholders fail closed. Automatic paste simulation requires granting macOS Accessibility permission to `Veil.app`.
- **Finder Quick Action**: `menubar/build.sh` installs `~/Library/Services/Veil 脱敏并复制.workflow` for right-clicking supported files in Finder without Accessibility permissions to copy a complete redacted document to the clipboard.
- **Temporary maps**: Quick redactions share a `clip-*` temporary case that expires automatically after 24 hours and can be cleared anytime from the popover or `veil-redact purge --all-clip`.

To build just the app, run `bash menubar/build.sh`. Set `INSTALL_DIR` to change the app destination. With `--install-launchagent`, the build also writes `~/Library/LaunchAgents/dev.veil.app.plist` with the current `VEIL_HOME` when set. The installer generates the same file in menu bar mode. The agent is available at the next login.

## Optional V2 Gateway (L2 Communication Customs)

The optional `veil-v2` loopback gateway supports standard **Anthropic Messages** (`/v1/messages`) and **OpenAI Responses** (`/v1/responses`) requests. V2 requires **Python 3.12 or later**. V1 requires **Python 3.8 or later**.

By default, `veil-v2 serve` requires **AstrLink Guard INT8 weights** and the `onnxruntime`, `tokenizers<1`, and `numpy` packages. Startup fails closed if any are missing. Use `--no-ner` to skip INT8 NER and run rules plus targeted compound-surname detection with local Ollama `has-4.0-0.6b`. This mode has lower recall for unlabeled names without compound surnames.

- **Transport**: Typed protocol controls, redaction of supported free-text fields, client-bound dual-view prefixes, origin-verified Thinking signatures and `previous_response_id`, and SSE display restoration isolated from executable tool arguments. Unknown endpoints return `403` with zero upstream bytes.
- **Client sessions** require a gateway-issued token in `x-api-key`, `Authorization: Bearer …`, or `X-Veil-Client-Token`. Set `X-Veil-Case` to name a session.
  By default, `serve` writes a `0600` `client.token` in the vault directory and removes it on clean shutdown. For multiple clients, set distinct tokens in the comma-separated `VEIL_V2_CLIENT_TOKENS` variable or the JSON `client_tokens` array.
  The gateway uses its configured upstream API key for upstream requests.
- **Authority**: Authenticated SQLite WAL vault (`0700`/`0600`, stdlib HKDF-SHA256 + Encrypt-then-MAC HMAC-SHA256, TTL purge), explainable Minimal Necessary Disclosure (MND) attribute lattice + weighted minimum hitting set, Capability & Destination Registry Sink Gate (blocking plaintext restoration into `bash`/`curl`/remote/unknown tools), SQLite WAL pre-send atomic risk reservation, and zero-plaintext rotating JSONL audit logs.
- **Isolated Workers**: Subprocess adapter running V1 `.md`/`.txt`/`.csv`/`.xlsx`/`.docx`/`.ofd` redaction inside non-nested macOS Seatbelt with source SHA-256 immutability checks and an independent post-worker direct-ID verification gate.

```sh
# Use a Python 3.12+ interpreter to create the environment used by veil-v2
python3 -m venv .venv && .venv/bin/pip install onnxruntime 'tokenizers<1' numpy
bash scripts/install.sh --with-v2

# Place AstrLink Guard INT8 weights in ~/.local/share/veil/models/astrlink-guard/int8
# or set VEIL_V2_MODEL_DIR to the weights directory.

# Run local gateway, inspect sanitized status, revoke sessions, purge expired vault entries, or inspect audit
veil-v2 serve --listen 127.0.0.1:8787 --upstream https://api.anthropic.com --vault-dir ~/.local/state/veil-v2
veil-v2 status --url http://127.0.0.1:8787
veil-v2 revoke --url http://127.0.0.1:8787 --vault-dir ~/.local/state/veil-v2
veil-v2 purge --vault-dir ~/.local/state/veil-v2
veil-v2 audit --vault-dir ~/.local/state/veil-v2
```

### Protected workspace and first adapter POC

The protected workspace is V2's local security boundary. Each task has an
isolated mapping and `PROTECTED` state. Only verified redacted mirrors are
stored there. Originals are never copied into the workspace, and restoration
always creates a new destination. Unregistered roots, unsupported formats,
source drift, and failed restoration block the operation.

```sh
veil-v2 workspace register-root "$HOME/Documents/private" --state-dir ~/.local/state/veil/v2
veil-v2 workspace create --recipient codex-cli --state-dir ~/.local/state/veil/v2

VEIL_ADAPTER_TOKEN=change-me veil-v2 adapters serve \
  --listen 127.0.0.1:8788 --state-dir ~/.local/state/veil/v2
```

`adapters/chrome/` is Veil's MV3 browser extension (`v0.2.0`) supporting
ChatGPT, Claude, Gemini, AI Studio, DeepSeek, Kimi, Doubao, Yuanbao, and Qwen.
Run `scripts/veil-chrome-adapter start` (or toggle **网页 AI（Chrome）** in
`Veil.app`), load `adapters/chrome/` as an unpacked extension, and paste the
JSON from `scripts/veil-chrome-adapter config` into its options page. File
selection, pasted screenshots/documents, drag-and-drop uploads, and rich-editor
sends (ProseMirror / Quill / `contenteditable` / `textarea`) are routed through
Veil first — including isolated macOS Seatbelt PDFKit + Vision OCR redaction
for `.pdf`, `.png`, `.jpg`, `.webp`, `.tiff`, and `.heic` — and fail closed if
Veil is unavailable.

For standalone isolated PDF/image OCR redaction from the CLI:

```sh
veil-v2 media redact scan.pdf --output scan.safe.md --state-dir ~/.local/state/veil/v2
``` `scripts/veil-codex-v2` configures a local
gateway only for standard OpenAI API sessions. It blocks a private Codex
subscription transport instead of claiming that a workspace alone protects it.

For a T3-compatible command or app-server host, use the explicit wrapper below.
It creates a task automatically, exports the protected task contract, and
restricts the child to the loopback gateway. It does not attach to an already
running T3 GUI process or intercept its private subscription sockets.

```sh
VEIL_V2_WORKSPACE_DIR=~/.local/state/veil/v2 \
VEIL_T3_GATEWAY_URL=http://127.0.0.1:8787 \
VEIL_T3_CLIENT_TOKEN="$(cat ~/.local/state/veil-v2/client.token)" \
scripts/veil-t3-v2 exec t3-compatible-command
```

For a standard API session, start `serve --workspace-dir`, then run the
launcher. It defaults to `~/.local/state/veil/v2` and
`http://127.0.0.1:8787`, creates a task automatically, and tries to read the
gateway's `client.token`. Pass a task ID explicitly when you need audit-level
binding. It does not edit `~/.codex/config.toml`.

```sh
VEIL_V2_WORKSPACE_DIR=~/.local/state/veil/v2 \
VEIL_CODEX_GATEWAY_URL=http://127.0.0.1:8787 \
VEIL_CODEX_CLIENT_TOKEN="$(cat ~/.local/state/veil-v2/client.token)" \
scripts/veil-codex-v2 exec "Read the redacted file in the protected workspace"
```

Codex's experimental app-server offers a separate subscription-compatible
protocol probe. `scripts/veil-codex-app-server-v2` proxies the local WebSocket
and JSON-RPC protocol, protects `turn/start` and `turn/steer` text, blocks local
path inputs, and lets the child app-server keep its own OAuth connection. It
does not MITM vendor TLS or claim full coverage for opaque app-server tool and
attachment sinks. This is a research adapter, not a Veil user interface or a
daily launcher.

```sh
scripts/veil-codex-app-server-v2 exec codex app-server --listen stdio://
```

For an isolated protocol experiment, expose a protected Unix endpoint and
connect a Codex client with its remote option.

```sh
scripts/veil-codex-app-server-v2 serve --socket "$HOME/.local/state/veil/v2/codex.sock"
codex --remote "unix://$HOME/.local/state/veil/v2/codex.sock"
```

The subscription launcher is also an explicit experiment helper. It starts and
cleans up the protected endpoint automatically, but it is not transparent
coverage for the normal native Codex startup.

```sh
scripts/veil-codex-subscription-v2 exec --json "Say exactly READY and nothing else"
```

### Zero-risk native client hooks & Codex sidecar profile

For daily Claude Code and Codex CLI use without proxying private OAuth channels
or editing `~/.codex/config.toml`, install Veil's official lifecycle hooks:

```sh
scripts/veil-hooks-install install --target all
scripts/veil-hooks-install status --target all
```

- `UserPromptSubmit`: blocks prompts containing sensitive identifiers (using the
  warm loopback gateway `/v2/detect` INT8 NER when running, with local INT8 and
  rule fallbacks) before cloud egress and copies a redacted draft to clipboard.
- `PreToolUse`: auto-scans documents (`.md`, `.txt`, `.csv`, `.docx`, `.xlsx`,
  `.ofd`) globally and under registered sensitive roots, seamlessly rewriting
  `Read` and safe shell reads (`cat`/`head`/`tail`/`nl`/`less`/`more`) to
  verified redacted mirrors, while denying unsafe shell reads (`grep`/`rg`/pipes/
  inline scripts) and private vault access.
- `PostToolUse` & `Stop`: redacts sensitive entities in third-party MCP tool
  outputs in place, saves local `.veil-restored` sibling copies for written
  files, and restores final replies locally into `~/.local/state/veil/v2/hook-restored`.

For explicit API-key Codex Responses runs through the loopback gateway without
modifying `~/.codex/config.toml`, install the opt-in sidecar profile
(`~/.codex/veil.config.toml`):

```sh
scripts/veil-codex-native-attach-v2 install
scripts/veil-codex-native-attach-v2 status
```

Start the gateway with `--workspace-dir ~/.local/state/veil/v2` to bind
`X-Veil-Task-Id` and `X-Veil-Adapter` headers. A failed binding is rejected
before any upstream connection.

**Capability boundaries**:
- **L1 Data Airlock** (`veil-redact`, `veil-mcp`, `Veil.app`, `veil-v2 hook`): covers explicitly processed files, tables, clipboard payloads, and hooked Claude Code / Codex CLI tool and prompt boundaries.
- **L2 Communication Customs** (`veil-v2 serve`): covers supported standard API-key requests routed through the loopback gateway (`/v1/messages`, `/v1/responses`), plus local-only warm detection on `POST /v2/detect`. Never proxies/MITMs personal OAuth subscription channels.
- **Optional L2+ Direct Socket Fence** runs a harness under macOS Seatbelt and restricts network egress to the loopback gateway port. Use it with a non-nested harness. Clipboard IPC and writes to local or synced folders remain available.

```sh
veil-v2 fence --port 8787 -- <harness-command>
```

## Security boundaries

- Local Ollama requests stay on loopback, bypass proxies, and reject redirects. Veil serializes access with a vault lock. If required model detection fails, the operation stops. Explicit `--regex-only` or MCP `regex_only=true` skips model detection and can miss unlabeled names.
- The vault uses mode `0700` for its directories and `0600` for maps and audit logs. Maps contain reversible plaintext values. The audit log records counts, outcomes, a case label, and a file format. It omits mapped values and source paths. Use case labels that contain no personal information.
- MCP writes check the opened directory handle and refuse protected paths, the original template, and existing destination files. Unknown placeholders block restoration by default. The explicit `allow_unmatched` override reports residual placeholders.
- Review redacted material before sharing. Name detection is imperfect, and the document pass covers supported text containers. For workflows involving Word metadata, images, or embedded files, review those separately.

## Development

```sh
python3 -B -W error -m unittest discover -s tests -v
python3 -B -m unittest discover -s tests_v2 -v
bash menubar/self-test.sh
```

[MIT License](LICENSE)
