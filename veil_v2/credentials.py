"""Fail-closed local credential readers used by provider adapters."""

import json
from pathlib import Path
import stat

from .authority import require, Rejected


def read_oauth_token(path):
    """Read a Codex OAuth access token without exposing it in diagnostics."""
    path = Path(path).expanduser().absolute()
    require(path.is_absolute(), "oauth_token_file_required")
    try:
        file_stat = path.lstat()
        require(not stat.S_ISLNK(file_stat.st_mode) and (file_stat.st_mode & 0o077) == 0,
                "oauth_token_file_permissions")
        with path.open("rb") as handle:
            raw = handle.read(128 * 1024 + 1)
    except OSError:
        raise Rejected("oauth_token_unavailable")
    require(len(raw) <= 128 * 1024, "oauth_token_file_too_large")
    try:
        data = json.loads(raw)
        token = data["tokens"]["access_token"]
    except (TypeError, KeyError, IndexError, UnicodeDecodeError, json.JSONDecodeError):
        raise Rejected("oauth_token_unavailable")
    require(type(token) is str and 20 <= len(token) <= 16384 and token.isascii()
            and all(0x21 <= ord(char) <= 0x7e for char in token),
            "oauth_token_unavailable")
    return token
