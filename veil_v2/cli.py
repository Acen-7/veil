"""Command-line entry points for serving and managing the local kernel."""

import argparse
from contextlib import contextmanager, ExitStack
import fcntl
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import sqlite3
import sys
from urllib.parse import urlsplit

from .audit import AUDIT_FILE, AuditLog
from .authority import DisclosurePolicy, Ledger
from .config import GatewayConfig, LOOPBACK
from .engine import DetectionError, Engine
from .fence import FenceError, execute as execute_fence
from .gateway import CLIENT_FILE, CONTROL_FILE, Gateway, Upstream
from .private_files import PrivateDir, atomic_replace_at, open_at, private_directory, stat_at
from .vault import EncryptedVault
from .workers import WorkerAdapter, WorkerSecurityError

DEFAULT_DIR = Path(".veil-v2")


@contextmanager
def temporary_token(directory, name):
    directory.verify()
    fd = directory.dir_fd
    stat_at(fd, name, missing_ok=True)
    token = secrets.token_hex(24)
    atomic_replace_at(fd, name, token.encode("ascii") + b"\n")
    original = stat_at(fd, name)
    try:
        yield token
    finally:
        directory.verify()
        current = stat_at(fd, name, missing_ok=True)
        if current is not None:
            if (current.st_dev, current.st_ino) != (original.st_dev, original.st_ino):
                raise PermissionError("token file identity changed")
            os.unlink(name, dir_fd=fd)
            os.fsync(fd)


def serve(args):
    config = GatewayConfig.load(args.config, **{
        name: value for name, value in vars(args).items() if name not in {"cmd", "config"}
    })
    upstream = Upstream(config.upstream_url, api_key=config.upstream_key())
    engine = Engine(use_ner=not config.no_ner, model_dir=config.model_dir,
                    enable_has_fallback=not config.no_has, workers=config.max_concurrency)
    with ExitStack() as stack:
        directory = stack.enter_context(PrivateDir(config.vault_dir))
        owner = stack.enter_context(os.fdopen(open_at(directory.dir_fd, ".control.lock", os.O_CREAT | os.O_RDWR), "rb+"))
        fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
        audit = AuditLog(directory.path / AUDIT_FILE)
        stack.callback(audit.close)
        token = stack.enter_context(temporary_token(directory, CONTROL_FILE))
        clients = config.client_tokens
        if clients is None:
            clients = (stack.enter_context(temporary_token(directory, CLIENT_FILE)),)
        vault = stack.enter_context(EncryptedVault(directory, ttl_seconds=config.vault_ttl_hours * 3600))
        policy = DisclosurePolicy(mask_org=config.policy_mode != "analysis",
                                  mask_attributes=config.policy_mode == "strict")
        ledger_path = config.ledger.absolute() if config.ledger is not None else directory.path / "ledger.sqlite3"
        ledger_dir = directory if ledger_path.parent == directory.path else None
        ledger = stack.enter_context(Ledger(ledger_path, policy, private_dir=ledger_dir))
        server = stack.enter_context(Gateway(
            (config.listen_host, config.listen_port), upstream, engine, ledger, protocol=config.protocol,
            workers=config.max_concurrency, vault=vault, audit=audit, control_token=token, config=config,
            client_tokens=clients,
        ))

        def on_hangup(*_):
            server.pending_signal = True

        def on_terminate(*_):
            raise KeyboardInterrupt

        for sig, handler in ((signal.SIGHUP, on_hangup), (signal.SIGTERM, on_terminate)):
            original = signal.signal(sig, handler)
            stack.callback(signal.signal, sig, original)
        audit.log("GATEWAY_START", policy_epoch=ledger.epoch())
        try:
            host = "[::1]" if server.server_address[0] == "::1" else "127.0.0.1"
            print(f"Listening on http://{host}:{server.server_port}", flush=True)
            server.serve_forever(poll_interval=.1)
        finally:
            server.server_close()
            audit.log("GATEWAY_STOP", policy_epoch=ledger.epoch())


def request_local(url, method, path, *, token=None):
    if type(url) is not str or not url.isascii() or any(ord(c) <= 32 for c in url) or "?" in url or "#" in url:
        raise ValueError("invalid local control URL")
    parts = urlsplit(url)
    if (parts.scheme != "http" or parts.hostname not in LOOPBACK or not parts.port
            or parts.path not in ("", "/") or parts.username is not None or parts.password is not None):
        raise ValueError("invalid local control URL")
    host = "127.0.0.1" if parts.hostname == "localhost" else parts.hostname
    connection = http.client.HTTPConnection(host, parts.port, timeout=5)
    try:
        headers = {"X-Veil-Control-Token": token} if token else {}
        connection.request(method, path, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("local control request rejected")
        data = response.read(2 * 1024 * 1024 + 1)
        if len(data) > 2 * 1024 * 1024:
            raise ValueError("local control response exceeds limit")
        return json.loads(data)
    finally:
        connection.close()


def parser():
    root = argparse.ArgumentParser(description=__doc__)
    commands = root.add_subparsers(dest="cmd", required=True)
    gateway = commands.add_parser("serve")
    gateway.add_argument("--config", type=Path)
    gateway.add_argument("--listen")
    gateway.add_argument("--upstream", dest="upstream_url")
    gateway.add_argument("--vault-dir", type=Path)
    gateway.add_argument("--vault-ttl-hours", type=float)
    gateway.add_argument("--policy-mode", choices=("strict", "analysis", "mnd"))
    gateway.add_argument("--max-concurrency", type=int)
    gateway.add_argument("--protocol", choices=("auto", "anthropic", "openai"))
    gateway.add_argument("--upstream-key-env", choices=("OPENAI_API_KEY", "ANTHROPIC_API_KEY"))
    gateway.add_argument("--ledger", type=Path)
    gateway.add_argument("--model-dir", type=Path)
    gateway.add_argument("--no-ner", action="store_true", default=None)
    gateway.add_argument("--no-has", action="store_true", default=None)
    fence = commands.add_parser("fence")
    fence.add_argument("--port", required=True, type=int)
    fence.add_argument("command", nargs=argparse.REMAINDER)
    commands.add_parser("status").add_argument("--url", required=True)
    revoke = commands.add_parser("revoke")
    revoke.add_argument("--url", required=True)
    for operation in (revoke, commands.add_parser("purge"), commands.add_parser("audit")):
        operation.add_argument("--vault-dir", type=Path, default=DEFAULT_DIR)
    worker = commands.add_parser("worker").add_subparsers(dest="operation", required=True)
    for operation in ("redact", "table", "restore"):
        sub = worker.add_parser(operation)
        sub.add_argument("source", type=Path)
        sub.add_argument("--output-dir", "--to-dir", type=Path, required=True)
        sub.add_argument("--case", required=True)
        sub.add_argument("--vault-dir", type=Path, default=DEFAULT_DIR)
        if operation != "restore":
            sub.add_argument("--regex-only", action="store_true", default=True)
            sub.add_argument("--local-model", action="store_false", dest="regex_only")
        if operation == "table":
            sub.add_argument("--sample-rows", type=int, default=5)
    return root


def run(args):
    if args.cmd == "status":
        return request_local(args.url, "GET", "/v2/status")
    if args.cmd == "revoke":
        with PrivateDir(args.vault_dir, create=False) as directory, os.fdopen(
            open_at(directory.dir_fd, CONTROL_FILE, os.O_RDONLY), "rb",
        ) as handle:
            token = handle.read(50).decode("ascii")
        if re.fullmatch(r"[0-9a-f]{48}\n", token) is None:
            raise ValueError("invalid control token file")
        return request_local(args.url, "POST", "/v2/revoke", token=token[:-1])
    directory = private_directory(args.vault_dir)
    with ExitStack() as stack:
        audit = AuditLog(directory / AUDIT_FILE)
        stack.callback(audit.close)
        if args.cmd == "audit":
            return audit.summarize()
        if args.cmd == "purge":
            vault = EncryptedVault(directory)
            stack.callback(vault.close)
            deleted = vault.purge_expired()
            audit.log("VAULT_PURGE", reason_code="expired")
            return {"deleted": deleted, "vault": vault.stats()}
        worker = WorkerAdapter(directory, audit=audit)
        options = {name: getattr(args, name) for name in ("case", "regex_only", "sample_rows") if hasattr(args, name)}
        output = getattr(worker, args.operation)(args.source, args.output_dir, **options)
        return {"output": str(output)}


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.cmd == "serve":
            serve(args)
        elif args.cmd == "fence":
            command = args.command[1:] if args.command[:1] == ["--"] else args.command
            execute_fence(args.port, command)
        else:
            print(json.dumps(run(args), ensure_ascii=True, allow_nan=False))
    except KeyboardInterrupt:
        return 0
    except FenceError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (OSError, ValueError, DetectionError, WorkerSecurityError, sqlite3.Error, http.client.HTTPException):
        print("Veil operation failed.", file=sys.stderr)
        return 1
    return 0
