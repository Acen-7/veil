"""Typed gateway settings with JSON, environment and explicit overrides."""

from dataclasses import dataclass, fields
import json
import os
from pathlib import Path
import sys
from urllib.parse import urlsplit

from .engine import MODEL_DIR

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def listen_address(value):
    host, separator, port = value.rpartition(":")
    if host == "[::1]":
        host = "::1"
    if not separator or host not in LOOPBACK or not port.isascii() or not port.isdecimal():
        raise ValueError("invalid loopback listener")
    return host, int(port)


@dataclass(frozen=True)
class GatewayConfig:
    upstream_url: str
    listen_host: str = "127.0.0.1"
    listen_port: int = 0
    vault_dir: Path = Path(".veil-v2")
    vault_ttl_hours: float = 24
    policy_mode: str = "mnd"
    max_concurrency: int = 8
    fence_mode: str = "off"
    protocol: str = "auto"
    upstream_key_env: str | None = None
    model_dir: Path = MODEL_DIR
    ledger: Path | None = None
    no_ner: bool = False
    no_has: bool = False

    def __post_init__(self):
        if type(self.listen_host) is not str or self.listen_host not in LOOPBACK:
            raise ValueError("loopback listener required")
        if type(self.listen_port) is not int or not 0 <= self.listen_port <= 65535:
            raise ValueError("invalid listen port")
        if self.policy_mode not in ("strict", "analysis", "mnd"):
            raise ValueError("invalid policy mode")
        if (type(self.vault_ttl_hours) not in (int, float)
                or not 0 < self.vault_ttl_hours <= sys.float_info.max / 3600):
            raise ValueError("invalid vault TTL")
        if type(self.max_concurrency) is not int or not 1 <= self.max_concurrency <= 16:
            raise ValueError("invalid concurrency limit")
        if self.fence_mode not in ("off", "seatbelt_opt_in"):
            raise ValueError("invalid fence mode")
        if self.protocol not in ("auto", "openai", "anthropic"):
            raise ValueError("invalid protocol")
        if self.upstream_key_env not in (None, "OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
            raise ValueError("invalid key environment name")
        if type(self.no_ner) is not bool or type(self.no_has) is not bool:
            raise ValueError("invalid detector flags")
        for name in ("vault_dir", "model_dir", "ledger"):
            value = getattr(self, name)
            if value is not None or name != "ledger":
                if not isinstance(value, (str, Path)) or not str(value):
                    raise ValueError("invalid configuration path")
                object.__setattr__(self, name, Path(value))
        from .gateway import Upstream
        Upstream.validate_url(self.upstream_url)

    @classmethod
    def load(cls, path=None, *, environ=None, **overrides):
        env = os.environ if environ is None else environ
        settings = json.loads(Path(path).read_text(encoding="utf-8")) if path is not None else {}
        names = {field.name for field in fields(cls)}
        if not isinstance(settings, dict) or set(settings) - names or set(overrides) - names - {"listen"}:
            raise ValueError("unknown configuration field")
        if "VEIL_LISTEN" in env:
            settings["listen_host"], settings["listen_port"] = listen_address(env["VEIL_LISTEN"])
        for name in names:
            variable = "VEIL_" + name.upper()
            if variable in env:
                value = env[variable]
                if name in {"listen_port", "max_concurrency"}:
                    value = int(value)
                elif name == "vault_ttl_hours":
                    value = float(value)
                elif name in {"no_ner", "no_has"}:
                    if value not in {"0", "1"}:
                        raise ValueError("invalid detector flag")
                    value = value == "1"
                settings[name] = value
        listen = overrides.pop("listen", None)
        if listen is not None:
            settings["listen_host"], settings["listen_port"] = listen_address(listen)
        settings.update({key: value for key, value in overrides.items() if value is not None})
        if "upstream_url" not in settings:
            raise ValueError("upstream required")
        return cls(**settings)

    def upstream_key(self, environ=None):
        env = os.environ if environ is None else environ
        name = self.upstream_key_env or {
            "api.openai.com": "OPENAI_API_KEY",
            "api.anthropic.com": "ANTHROPIC_API_KEY",
        }.get(urlsplit(self.upstream_url).hostname)
        return env.get(name) if name else None
