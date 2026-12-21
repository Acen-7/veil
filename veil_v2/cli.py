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
from .config import GatewayConfig, LOOPBACK, listen_address
from .credentials import read_oauth_token
from .engine import DetectionError, Engine
from .fence import FenceError, execute as execute_fence
from .gateway import CLIENT_FILE, CONTROL_FILE, Gateway, Upstream
from .private_files import PrivateDir, atomic_replace_at, open_at, private_directory, stat_at
from .vault import EncryptedVault
from .workers import WorkerAdapter, WorkerSecurityError
from .adapters import adapter_status
from .adapter_server import AdapterServer
from .hooks import run_hook_stdin
from .workspace import ProtectedWorkspace, WorkspaceError
from .app_server_proxy import proxy_stdio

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
    upstream = Upstream(config.upstream_url, api_key=config.upstream_key(),
                        auth_mode=config.upstream_auth_mode,
                        token_file=config.oauth_token_file() if config.upstream_auth_mode == "oauth_bearer" else None,
                        proxy=config.upstream_proxy)
    engine = Engine(use_ner=not config.no_ner, model_dir=config.model_dir,
                    enable_has_fallback=not config.no_has, workers=config.max_concurrency)
    with ExitStack() as stack:
        directory = stack.enter_context(PrivateDir(config.vault_dir))
        owner = stack.enter_context(os.fdopen(open_at(directory.dir_fd, ".control.lock", os.O_CREAT | os.O_RDWR), "rb+"))
        fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
        audit = AuditLog(directory.path / AUDIT_FILE)
        stack.callback(audit.close)
        workspace = None
        if config.workspace_dir is not None:
            if config.workspace_dir.absolute() == directory.path.absolute():
                raise ValueError("workspace directory must differ from gateway vault")
            workspace = ProtectedWorkspace(config.workspace_dir, audit=audit, engine=engine)
            stack.callback(workspace.close)
        token = stack.enter_context(temporary_token(directory, CONTROL_FILE))
        clients = config.client_tokens
        if clients is None:
            if config.upstream_auth_mode == "oauth_bearer":
                # OAuth bearer authentication is bound dynamically to the
                # current Codex access token. Keep an internal placeholder so
                # Gateway's static-token invariant remains satisfied without
                # writing an unused client credential to disk.
                clients = (secrets.token_hex(24),)
            else:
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
            client_tokens=clients, workspace=workspace,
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


def serve_adapter(args):
    token = args.token or os.environ.get("VEIL_ADAPTER_TOKEN")
    if not token:
        raise ValueError("adapter token required")
    address = listen_address(args.listen)
    engine = None
    if not getattr(args, "no_ner", False):
        try:
            engine = Engine(use_ner=True, enable_has_fallback=not getattr(args, "no_has", False))
        except DetectionError:
            engine = None
    workspace = ProtectedWorkspace(args.state_dir, engine=engine)
    server = AdapterServer(address, workspace, token=token)
    try:
        host = "[::1]" if server.server_address[0] == "::1" else "127.0.0.1"
        print(f"Listening on http://{host}:{server.server_port}", flush=True)
        server.serve_forever(poll_interval=.1)
    finally:
        server.server_close()
        workspace.close()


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
    gateway.add_argument("--upstream-auth-mode", choices=("api_key", "oauth_bearer"))
    gateway.add_argument("--upstream-token-file", type=Path)
    gateway.add_argument("--upstream-proxy")
    gateway.add_argument("--ledger", type=Path)
    gateway.add_argument("--workspace-dir", type=Path)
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
    workspace = commands.add_parser("workspace")
    workspace_commands = workspace.add_subparsers(dest="workspace_operation", required=True)
    create = workspace_commands.add_parser("create")
    create.add_argument("--recipient", required=True)
    create.add_argument("--state-dir", type=Path)
    task_status = workspace_commands.add_parser("status")
    task_status.add_argument("task_id")
    task_status.add_argument("--state-dir", type=Path)
    materialize = workspace_commands.add_parser("materialize")
    materialize.add_argument("task_id")
    materialize.add_argument("source", type=Path)
    materialize.add_argument("--state-dir", type=Path)
    export = workspace_commands.add_parser("export")
    export.add_argument("task_id")
    export.add_argument("mirror")
    export.add_argument("--output", type=Path, required=True)
    export.add_argument("--state-dir", type=Path)
    protect_text = workspace_commands.add_parser("protect-text")
    protect_text.add_argument("task_id")
    protect_text.add_argument("--text")
    protect_text.add_argument("--state-dir", type=Path)
    register_root = workspace_commands.add_parser("register-root")
    register_root.add_argument("root", type=Path)
    register_root.add_argument("--state-dir", type=Path)
    profile = workspace_commands.add_parser("profile")
    profile.add_argument("task_id")
    profile.add_argument("--gateway-port", required=True, type=int)
    profile.add_argument("--state-dir", type=Path)
    app_server_profile = workspace_commands.add_parser("app-server-profile")
    app_server_profile.add_argument("task_id")
    app_server_profile.add_argument("--state-dir", type=Path)
    adapters = commands.add_parser("adapters")
    adapters.add_argument("operation", choices=("scan", "serve"), nargs="?", default="scan")
    adapters.add_argument("--listen", default="127.0.0.1:0")
    adapters.add_argument("--state-dir", type=Path)
    adapters.add_argument("--token")
    adapters.add_argument("--no-ner", action="store_true", default=False)
    adapters.add_argument("--no-has", action="store_true", default=False)
    app_proxy = commands.add_parser("app-server-proxy")
    app_proxy.add_argument("--task-id", required=True)
    app_proxy.add_argument("--state-dir", type=Path)
    app_proxy.add_argument("--child-profile")
    app_proxy.add_argument("--listen")
    app_proxy.add_argument("command", nargs=argparse.REMAINDER)
    codex_token = commands.add_parser("codex-token")
    codex_token.add_argument("--token-file", type=Path,
                             default=Path.home() / ".codex" / "auth.json")
    client_token = commands.add_parser("client-token")
    client_token.add_argument("--vault-dir", type=Path, default=DEFAULT_DIR)
    hook = commands.add_parser("hook")
    hook.add_argument("--state-dir", type=Path)
    media = commands.add_parser("media")
    media_sub = media.add_subparsers(dest="media_operation", required=True)
    media_redact = media_sub.add_parser("redact")
    media_redact.add_argument("source", type=Path)
    media_redact.add_argument("--output", type=Path, required=True)
    media_redact.add_argument("--state-dir", type=Path)
    media_redact.add_argument("--recipient", default="local-media")
    media_redact.add_argument("--no-ner", action="store_true", default=False)
    return root


def run(args):
    if args.cmd == "app-server-proxy":
        command = args.command[1:] if args.command[:1] == ["--"] else args.command
        workspace = ProtectedWorkspace(args.state_dir)
        try:
            if args.listen:
                from .app_server_proxy import proxy_unix
                return proxy_unix(workspace, args.task_id, args.listen.removeprefix("unix://"),
                                  command, child_profile=args.child_profile)
            return proxy_stdio(workspace, args.task_id, command, child_profile=args.child_profile)
        finally:
            workspace.close()
    if args.cmd == "codex-token":
        return read_oauth_token(args.token_file)
    if args.cmd == "client-token":
        with PrivateDir(args.vault_dir, create=False) as directory, os.fdopen(
            open_at(directory.dir_fd, CLIENT_FILE, os.O_RDONLY), "rb",
        ) as handle:
            token = handle.read(50).decode("ascii")
        if re.fullmatch(r"[0-9a-f]{48}\n", token) is None:
            raise ValueError("invalid client token file")
        return token[:-1]
    if args.cmd == "hook":
        return run_hook_stdin(args.state_dir)
    if args.cmd == "media":
        engine = None
        if not args.no_ner:
            try:
                engine = Engine(use_ner=True, enable_has_fallback=False)
            except DetectionError:
                engine = None
        manager = ProtectedWorkspace(args.state_dir, engine=engine)
        try:
            task = manager.create(args.recipient)
            mirror = manager.materialize(task.task_id, args.source, require_registered=False)
            target = args.output.expanduser().absolute()
            if target.exists() or target.is_symlink():
                raise ValueError("media output already exists")
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            data = manager.read_mirror(task.task_id, mirror.relative_path)
            target.write_bytes(data)
            target.chmod(0o600)
            return {
                "task_id": task.task_id,
                "mirror": mirror.relative_path,
                "output": str(target),
                "source_sha256": mirror.source_sha256,
                "status": "PROTECTED",
            }
        finally:
            manager.close()
    if args.cmd == "adapters":
        if args.operation == "serve":
            serve_adapter(args)
            return None
        return adapter_status()
    if args.cmd == "workspace":
        manager = ProtectedWorkspace(getattr(args, "state_dir", None))
        try:
            operation = args.workspace_operation
            if operation == "create":
                task = manager.create(args.recipient)
                return manager.status(task.task_id)
            if operation == "status":
                return manager.status(args.task_id)
            if operation == "materialize":
                mirror = manager.materialize(args.task_id, args.source)
                return {"task_id": mirror.task_id, "mirror": mirror.relative_path,
                        "source_sha256": mirror.source_sha256, "status": "PROTECTED"}
            if operation == "export":
                output = manager.export(args.task_id, args.mirror, args.output)
                return {"output": str(output), "status": "RESTORED_LOCAL_ONLY"}
            if operation == "protect-text":
                text = args.text if args.text is not None else sys.stdin.read()
                return {"text": manager.protect_text(args.task_id, text), "status": "PROTECTED"}
            if operation == "register-root":
                return {"root": manager.register_root(args.root), "status": "REGISTERED"}
            if operation == "profile":
                return {"profile": manager.sandbox_profile(args.task_id, args.gateway_port)}
            if operation == "app-server-profile":
                return {"profile": manager.app_server_profile(args.task_id)}
            raise ValueError("unknown workspace operation")
        finally:
            manager.close()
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
        elif args.cmd == "app-server-proxy":
            raise SystemExit(run(args))
        elif args.cmd in {"codex-token", "client-token"}:
            print(run(args), flush=True)
        elif args.cmd == "hook":
            try:
                print(json.dumps(run(args), ensure_ascii=True, allow_nan=False), flush=True)
            except Exception:
                # Fail closed on any unexpected hook error so Codex/Claude never
                # silently bypass privacy screening.
                print(json.dumps({
                    "decision": "block",
                    "reason": "Veil hook encountered an internal error and blocked execution (fail-closed).",
                }, ensure_ascii=True), flush=True)
                return 2
        else:
            print(json.dumps(run(args), ensure_ascii=True, allow_nan=False))
    except KeyboardInterrupt:
        return 0
    except FenceError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (OSError, ValueError, DetectionError, WorkerSecurityError, WorkspaceError,
            sqlite3.Error, http.client.HTTPException):
        print("Veil operation failed.", file=sys.stderr)
        return 1
    return 0
