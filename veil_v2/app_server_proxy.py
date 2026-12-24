"""Fail-closed JSON-RPC input probe for a Codex app-server session.

The proxy protects known client input before a local Codex app-server sees it.
It is a V1-compatible input surface and a protocol research adapter. It is not
the V2 agent-to-cloud customs gate because later model requests assembled
inside the app-server remain outside this protocol boundary. Codex keeps its
own OAuth or subscription connection to the vendor. Veil never sees that
credential and never terminates vendor TLS.
"""

from copy import deepcopy
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from threading import Thread

from .workspace import ProtectedWorkspace, WorkspaceBlocked, WorkspaceError


TEXT_METHODS = frozenset({"turn/start", "turn/steer"})
PATH_TYPES = frozenset({"localImage", "localAudio", "skill", "mention"})
TEXT_KEYS = frozenset({"text", "output", "content", "message", "description", "arguments", "value"})


def _restore_safe(workspace, task_id, value):
    if not isinstance(value, str):
        return value
    result = value
    for token in set(__import__("re").findall(r"\[\[[A-Z][A-Z_]*_[0-9]{3,}\]\]", value)):
        try:
            result = result.replace(token, workspace.restore_display_text(task_id, token))
        except WorkspaceError:
            continue
    return result


def _restore_message(workspace, task_id, value):
    if isinstance(value, dict):
        return {key: _restore_message(workspace, task_id, item) for key, item in value.items()}
    if isinstance(value, list):
        return [_restore_message(workspace, task_id, item) for item in value]
    return _restore_safe(workspace, task_id, value)


def _protect_input(workspace, task_id, item):
    if not isinstance(item, dict):
        raise WorkspaceBlocked("invalid_app_server_input")
    result = deepcopy(item)
    kind = result.get("type")
    if kind in PATH_TYPES:
        # A path is an opaque local read request. The app-server must never see
        # a registered raw path until a media/skill adapter has materialized it.
        raise WorkspaceBlocked("app_server_local_path_blocked")
    if kind == "text":
        text = result.get("text")
        if not isinstance(text, str):
            raise WorkspaceBlocked("invalid_app_server_text")
        result["text"] = workspace.protect_text(task_id, text)
        return result
    if kind in {"image", "audio"}:
        raise WorkspaceBlocked("app_server_media_input_blocked")
    return result


def _protect_known_strings(workspace, task_id, value, key=None):
    if isinstance(value, dict):
        return {name: _protect_known_strings(workspace, task_id, item, name)
                for name, item in value.items()}
    if isinstance(value, list):
        return [_protect_known_strings(workspace, task_id, item, key) for item in value]
    if key in TEXT_KEYS and isinstance(value, str):
        return workspace.protect_text(task_id, value)
    return value


def protect_request(workspace, task_id, message):
    """Protect known user-controlled app-server request fields."""
    if not isinstance(message, dict):
        raise WorkspaceBlocked("invalid_app_server_message")
    method = message.get("method")
    if method not in TEXT_METHODS and method != "thread/inject_items":
        return message
    result = deepcopy(message)
    params = result.get("params")
    if not isinstance(params, dict):
        raise WorkspaceBlocked("invalid_app_server_params")
    if method in TEXT_METHODS:
        inputs = params.get("input")
        if not isinstance(inputs, list):
            raise WorkspaceBlocked("invalid_app_server_input")
        params["input"] = [_protect_input(workspace, task_id, item) for item in inputs]
        if params.get("additionalContext") is not None:
            params["additionalContext"] = _protect_known_strings(
                workspace, task_id, params["additionalContext"])
        if params.get("toolOutput") is not None:
            params["toolOutput"] = _protect_known_strings(workspace, task_id, params["toolOutput"])
    else:
        # Raw Responses items are deliberately handled only through known text
        # fields. Unknown binary/path-bearing item shapes fail closed upstream.
        params["items"] = _protect_known_strings(workspace, task_id, params.get("items"))
    return result


def proxy_stdio(workspace, task_id, command, *, input_stream=None, output_stream=None, child_profile=None):
    """Run a child app-server while proxying JSONL stdin/stdout."""
    workspace.authorize(task_id, "codex-app-server")
    if not command:
        raise WorkspaceBlocked("app_server_command_required")
    input_stream = input_stream or sys.stdin.buffer
    output_stream = output_stream or sys.stdout.buffer
    if child_profile is not None:
        if sys.platform != "darwin" or not __import__("os").access("/usr/bin/sandbox-exec", __import__("os").X_OK):
            raise WorkspaceBlocked("app_server_seatbelt_unavailable")
        command = ["/usr/bin/sandbox-exec", "-p", child_profile, *command]
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=sys.stderr)
    blocked = False

    def forward_child():
        try:
            for raw in child.stdout:
                try:
                    message = json.loads(raw.decode("utf-8"))
                    message = _restore_message(workspace, task_id, message)
                    encoded = json.dumps(message, ensure_ascii=False, separators=(",", ":"))
                except (UnicodeError, json.JSONDecodeError, TypeError, ValueError):
                    child.kill()
                    return
                output_stream.write(encoded.encode("utf-8") + b"\n")
                output_stream.flush()
        finally:
            try:
                output_stream.flush()
            except OSError:
                pass
            try:
                child.stdout.close()
            except OSError:
                pass

    thread = Thread(target=forward_child, daemon=True)
    thread.start()
    try:
        for raw in input_stream:
            try:
                message = json.loads(raw.decode("utf-8"))
                message = protect_request(workspace, task_id, message)
                encoded = json.dumps(message, ensure_ascii=False, separators=(",", ":"))
            except (UnicodeError, json.JSONDecodeError, TypeError, ValueError, WorkspaceError) as exc:
                blocked = True
                request_id = None
                try:
                    request_id = message.get("id")
                except (UnboundLocalError, AttributeError):
                    pass
                error = {"jsonrpc": "2.0", "id": request_id,
                         "error": {"code": -32001, "message": "Veil blocked app-server input"}}
                output_stream.write(json.dumps(error, separators=(",", ":")).encode() + b"\n")
                output_stream.flush()
                child.kill()
                break
            child.stdin.write(encoded.encode("utf-8") + b"\n")
            child.stdin.flush()
    finally:
        try:
            child.stdin.close()
        except OSError:
            pass
    status = child.wait()
    return 0 if blocked else status


def proxy_unix(workspace, task_id, socket_path, command, *, child_profile=None):
    """Expose the proxy as a WebSocket over one local Unix socket."""
    if not isinstance(socket_path, (str, Path)) or not str(socket_path).startswith("/"):
        raise WorkspaceBlocked("invalid_app_server_socket")
    path = Path(socket_path)
    if path.exists() or path.is_symlink():
        raise WorkspaceBlocked("app_server_socket_exists")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        listener.bind(str(path))
        os.chmod(path, 0o600)
        listener.listen(1)
        connection, _ = listener.accept()
        try:
            _websocket_handshake(connection)
            input_stream = _WebSocketInput(connection)
            output_stream = _WebSocketOutput(connection)
            return proxy_stdio(workspace, task_id, command, input_stream=input_stream,
                               output_stream=output_stream, child_profile=child_profile)
        finally:
            try:
                input_stream.close()
                output_stream.close()
            except UnboundLocalError:
                pass
            connection.close()
    finally:
        listener.close()
        try:
            path.unlink()
        except FileNotFoundError:
            pass


def _websocket_handshake(connection):
    request = bytearray()
    while b"\r\n\r\n" not in request and len(request) <= 16 * 1024:
        chunk = connection.recv(4096)
        if not chunk:
            raise WorkspaceBlocked("app_server_websocket_closed")
        request.extend(chunk)
    if b"\r\n\r\n" not in request:
        raise WorkspaceBlocked("app_server_websocket_headers_too_large")
    lines = bytes(request).split(b"\r\n")
    headers = {}
    for line in lines[1:]:
        if not line:
            break
        if b":" not in line:
            continue
        name, value = line.split(b":", 1)
        headers[name.decode("ascii", "ignore").strip().lower()] = value.decode("ascii", "ignore").strip()
    if (headers.get("upgrade", "").lower() != "websocket"
            or "upgrade" not in headers.get("connection", "").lower()
            or headers.get("sec-websocket-version") != "13"
            or not headers.get("sec-websocket-key")):
        raise WorkspaceBlocked("app_server_websocket_required")
    accept = base64.b64encode(hashlib.sha1(
        (headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")
    ).digest()).decode("ascii")
    connection.sendall(("HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode("ascii"))


def _recv_websocket_frame(connection):
    header = _read_exact(connection, 2)
    if header is None:
        return None
    first, second = header
    if not first & 0x80:
        raise WorkspaceBlocked("app_server_websocket_fragmented_frame")
    opcode = first & 0x0F
    masked = bool(second & 0x80)
    if not masked:
        raise WorkspaceBlocked("app_server_websocket_unmasked_client")
    length = second & 0x7F
    if length == 126:
        data = _read_exact(connection, 2)
        if data is None:
            return None
        length = int.from_bytes(data, "big")
    elif length == 127:
        data = _read_exact(connection, 8)
        if data is None:
            return None
        length = int.from_bytes(data, "big")
    if length > 16 * 1024 * 1024:
        raise WorkspaceBlocked("app_server_websocket_frame_too_large")
    mask = _read_exact(connection, 4)
    if mask is None:
        return None
    payload = bytearray()
    while len(payload) < length:
        chunk = _read_exact(connection, min(1024 * 1024, length - len(payload)))
        if chunk is None:
            return None
        payload.extend(chunk)
    payload = bytearray(value ^ mask[index % 4] for index, value in enumerate(payload))
    return opcode, bytes(payload)


def _read_exact(connection, size):
    data = bytearray()
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            return None
        data.extend(chunk)
    return bytes(data)


def _send_websocket_frame(connection, opcode, payload):
    length = len(payload)
    if length < 126:
        header = bytes((0x80 | opcode, length))
    elif length <= 0xFFFF:
        header = bytes((0x80 | opcode, 126)) + length.to_bytes(2, "big")
    else:
        header = bytes((0x80 | opcode, 127)) + length.to_bytes(8, "big")
    connection.sendall(header + payload)


class _WebSocketInput:
    def __init__(self, connection):
        self.connection = connection

    def __iter__(self):
        return self

    def __next__(self):
        while True:
            frame = _recv_websocket_frame(self.connection)
            if frame is None:
                raise StopIteration
            opcode, payload = frame
            if opcode == 0x8:
                try:
                    _send_websocket_frame(self.connection, 0x8, payload[:125])
                except OSError:
                    pass
                raise StopIteration
            if opcode == 0x9:
                _send_websocket_frame(self.connection, 0xA, payload)
                continue
            if opcode != 0x1:
                raise WorkspaceBlocked("app_server_websocket_text_only")
            try:
                return payload.decode("utf-8").encode("utf-8")
            except UnicodeDecodeError:
                raise WorkspaceBlocked("app_server_websocket_invalid_text") from None

    def close(self):
        return None


class _WebSocketOutput:
    def __init__(self, connection):
        self.connection = connection
        self.buffer = bytearray()

    def write(self, data):
        self.buffer.extend(data)
        return len(data)

    def flush(self):
        while b"\n" in self.buffer:
            line, _, rest = self.buffer.partition(b"\n")
            self.buffer = bytearray(rest)
            _send_websocket_frame(self.connection, 0x1, bytes(line))

    def close(self):
        try:
            self.flush()
        except OSError:
            pass


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir")
    parser.add_argument("--task-id", required=True)
    parser.add_argument("--child-profile")
    parser.add_argument("--listen")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    workspace = ProtectedWorkspace(args.state_dir)
    try:
        if args.listen:
            listen = args.listen.removeprefix("unix://")
            return proxy_unix(workspace, args.task_id, listen, command, child_profile=args.child_profile)
        return proxy_stdio(workspace, args.task_id, command, child_profile=args.child_profile)
    finally:
        workspace.close()


if __name__ == "__main__":
    raise SystemExit(main())
