"""Local adapter capability contracts and conservative discovery.

Discovery is informational. It never changes a provider's configuration and
never claims that a private subscription protocol is intercepted. An adapter
must explicitly provide a protected task id before it can launch a child.
"""

from dataclasses import dataclass
import os
from pathlib import Path
import shutil

from .workspace import RECIPIENT, TASK_ID, WorkspaceBlocked


@dataclass(frozen=True)
class AdapterSpec:
    adapter_id: str
    label: str
    surfaces: tuple[str, ...]
    protocols: tuple[str, ...]
    authentication: tuple[str, ...]
    available: bool
    enforcement: str
    native_attach: str
    install_hint: str

    def as_dict(self):
        return {
            "adapter_id": self.adapter_id, "label": self.label,
            "surfaces": list(self.surfaces), "protocols": list(self.protocols),
            "authentication": list(self.authentication), "available": self.available,
            "enforcement": self.enforcement, "native_attach": self.native_attach,
            "install_hint": self.install_hint,
        }


def _exists(command, paths=()):
    return bool(shutil.which(command)) or any(Path(path).exists() for path in paths)


def _codex_sidecar_attach_configured():
    home = Path(os.environ.get("CODEX_HOME", "~/.codex")).expanduser()
    profile_config = home / "veil.config.toml"
    try:
        text = profile_config.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return False
    return (
        "# veil-v2:sidecar-codex" in text
        and 'model_provider = "veil_customs"' in text
        and "[model_providers.veil_customs]" in text
    )


def _codex_hooks_configured():
    home = Path(os.environ.get("CODEX_HOME", "~/.codex")).expanduser()
    hooks_file = home / "hooks.json"
    try:
        text = hooks_file.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return False
    return "veil-v2 hook" in text


def _chrome_adapter_running():
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", 8788, timeout=0.4)
    try:
        conn.request("GET", "/healthz")
        resp = conn.getresponse()
        resp.read(1024)
        return resp.status == 200
    except OSError:
        return False
    finally:
        conn.close()


def scan_local():
    """Return stable, user-facing status for the first supported adapters."""
    codex = _exists("codex", ("/Applications/Codex.app",))
    codex_sidecar = codex and _codex_sidecar_attach_configured()
    codex_hooks = codex and _codex_hooks_configured()
    t3 = _exists("t3", ("/Applications/T3 Code.app", "/Applications/T3.app"))
    chrome = _exists("Google Chrome", ("/Applications/Google Chrome.app",))
    chrome_live = chrome and _chrome_adapter_running()
    codex_enforcement = (
        "sidecar_and_hooks" if (codex_sidecar and codex_hooks) else
        "sidecar_profile" if codex_sidecar else
        "native_hooks" if codex_hooks else
        ("workspace_only" if codex else "unavailable")
    )
    codex_attach = (
        "codex_sidecar_and_hooks" if (codex_sidecar and codex_hooks) else
        "codex_sidecar_profile" if codex_sidecar else
        "codex_native_hooks" if codex_hooks else
        "unsupported"
    )
    return (
        AdapterSpec("codex-cli", "Codex CLI", ("prompt", "file_read", "tool_output"),
                    ("openai-responses",), ("api", "subscription") if codex_hooks else ("api",), codex,
                    codex_enforcement,
                    codex_attach,
                    "Veil native hooks and/or sidecar profile configured." if (codex_sidecar or codex_hooks) else
                    "Run scripts/veil-hooks-install install --target codex for zero-risk native hooks."),
        AdapterSpec("codex-app-server", "Codex app-server WebSocket JSON-RPC", ("prompt", "file_read", "tool_output"),
                    ("codex-app-server-websocket", "json-rpc"), ("subscription", "api"), codex,
                    "sidecar_profile" if codex_sidecar else ("protocol_proxy" if codex else "unavailable"),
                    "codex_sidecar_profile" if codex_sidecar else "explicit_endpoint_only",
                    "Sidecar Codex profile is configured (opt in with: codex -p veil)." if codex_sidecar else
                    "Use scripts/veil-codex-app-server-v2 for an explicit protocol probe."),
        AdapterSpec("t3-codex", "T3 Codex orchestration", ("prompt", "file_read", "tool_output"),
                    ("codex-app-server",), ("subscription", "api"), t3,
                    "workspace_only" if t3 else "unavailable",
                    "unsupported",
                    "Use the Veil provider entry for a new protected session."),
        AdapterSpec("chrome-upload", "Chrome upload adapter", ("file_upload", "display"),
                    ("browser-dom",), ("subscription", "api"), chrome,
                    "loopback_adapter_active" if chrome_live else ("extension_pending" if chrome else "unavailable"),
                    "dom_hook",
                    "Local Chrome adapter is running on 127.0.0.1:8788." if chrome_live else
                    "Run scripts/veil-chrome-adapter start and load adapters/chrome in Chrome."),
    )


class AdapterSession:
    """Bind an adapter process to one protected task and fail closed."""

    def __init__(self, adapter_id, task_id, *, gateway_url=None, client_token=None):
        if type(adapter_id) is not str or not adapter_id:
            raise WorkspaceBlocked("adapter_required")
        if type(task_id) is not str or TASK_ID.fullmatch(task_id) is None:
            raise WorkspaceBlocked("protected_task_required")
        self.adapter_id = adapter_id
        self.task_id = task_id
        self.gateway_url = gateway_url
        self.client_token = client_token

    def environment(self):
        env = {
            "VEIL_PROTECTED_TASK_ID": self.task_id,
            "VEIL_ADAPTER_ID": self.adapter_id,
            "VEIL_FAILURE_POLICY": "block",
            "VEIL_PROTECTION_STATUS": "protected-workspace",
        }
        if self.gateway_url:
            env["VEIL_GATEWAY_URL"] = self.gateway_url
        if self.client_token:
            env["VEIL_CLIENT_TOKEN"] = self.client_token
        return env

    def merged_environment(self, base=None):
        merged = dict(os.environ if base is None else base)
        merged.update(self.environment())
        return merged


def adapter_status():
    return {
        "adapters": [item.as_dict() for item in scan_local()],
        "policy": "unsupported paths are unprotected and protected sessions fail closed",
    }
