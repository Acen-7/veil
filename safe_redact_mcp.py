#!/usr/bin/env python3
"""Local reversible redaction over newline-delimited MCP stdio."""

from contextlib import contextmanager
import errno
import fcntl
import json
import os
from pathlib import Path
import sys
from time import monotonic_ns
from types import SimpleNamespace
import unicodedata
from uuid import uuid4

# Keep the entry point usable in a read-only checkout without creating cache files.
sys.dont_write_bytecode = True

import local_redact as redact


PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
TOOL_SPECS = {
    "read_redacted": (
        "Read a local Markdown, text, Word or OFD file as redacted text. Word includes paragraph anchors.",
        {"path": "string", "case": "string"}, {"regex_only": "boolean", "mode": "string"},
    ),
    "inspect_table_redacted": (
        "Register name columns from a local XLSX or CSV and redact the sample with local NER.",
        {"path": "string", "case": "string"}, {"sample_rows": "integer", "regex_only": "boolean", "mode": "string"},
    ),
    "write_restored": (
        "Restore placeholders into a new local file (.md/.txt/.csv from content; .docx from anchored content + template_path; .xlsx from template_path).",
        {"output_path": "string", "case": "string"},
        {"content": "string", "template_path": "string", "allow_unmatched": "boolean"},
    ),
}
ARG_TYPES = {"string": str, "boolean": bool, "integer": int}


def tool_list():
    tools = []
    for name, (description, required, optional) in TOOL_SPECS.items():
        properties = {key: {"type": value} for key, value in {**required, **optional}.items()}
        if "mode" in properties:
            properties["mode"].update(enum=list(redact.MODES), default="strict")
        if "sample_rows" in properties:
            properties["sample_rows"].update(minimum=0, default=5)
        tools.append({"name": name, "description": description,
                      "inputSchema": {"type": "object", "properties": properties,
                                      "required": list(required), "additionalProperties": False}})
    return {"tools": tools}


def path_key(path):
    return tuple(unicodedata.normalize("NFC", part).casefold() for part in path.parts)


def beneath(path, root):
    root_key = path_key(root)
    return path_key(path)[:len(root_key)] == root_key


def check_protected(path, *, output):
    roots = [Path(redact.DEFAULT_VAULT).expanduser(), redact.vault_root()]
    if output:
        roots.extend(Path(os.path.abspath(Path(directory).expanduser()))
                     for directory in os.environ.get("VEIL_PROTECTED_DIRS", "").split(os.pathsep)
                     if directory)
    message = "OUTPUT_PROTECTED 输出路径位于保护目录。" if output else "INPUT_VAULT 输入文件位于映射库。"
    if any(beneath(path, root) for root in roots):
        raise redact.RedactError(message)
    resolved = path.resolve()
    if any(beneath(resolved, root.resolve()) for root in roots):
        raise redact.RedactError(message)


def checked_path(value, *, output=False):
    if not value.strip() or "\0" in value or not Path(value).name:
        raise redact.RedactError("PATH_INVALID 文件路径无效。")
    path = Path(os.path.abspath(Path(value).expanduser()))
    check_protected(path, output=output)
    # Retain the input extension when opening a symbolic link. For writes, resolve
    # the parent and retain the last component so publication never follows a link.
    return path.parent.resolve() / path.name


def read_redacted(path, case, regex_only=False):
    source = checked_path(path)
    args = SimpleNamespace(input=source, case=case, regex_only=regex_only, allow=None, deny=None,
                           model=redact.DEFAULT_MODEL, ollama_url=os.environ.get("OLLAMA_HOST") or redact.DEFAULT_HOST)
    with redact.redact_document(args, redact.Vault(), use_known_names=True) as document:
        return {"content": document.word.markdown() if document.word else document.value,
                "counts": redact.usage_counts(document.usage)}


def inspect_table_redacted(path, case, sample_rows=5, regex_only=False):
    return redact.inspect_table(checked_path(path), case, sample_rows, regex_only=regex_only)


def verify_output_directory(dir_fd, expected_parent):
    if sys.platform == "darwin":
        # Older Python builds may omit the Darwin constant. MAXPATHLEN is 1024.
        buffer = fcntl.fcntl(dir_fd, getattr(fcntl, "F_GETPATH", 50), bytes(1024))
        parent = Path(os.fsdecode(buffer.split(b"\0", 1)[0]))
    elif sys.platform.startswith("linux"):
        parent = Path(os.readlink(f"/proc/self/fd/{dir_fd}"))
    else:
        raise redact.RedactError("OUTPUT_DIRECTORY 无法核验打开的输出目录。")
    if not parent.is_absolute():
        raise redact.RedactError("OUTPUT_DIRECTORY 无法核验打开的输出目录。")
    check_protected(parent, output=True)
    if path_key(parent) != path_key(expected_parent):
        raise redact.RedactError("OUTPUT_DIRECTORY 输出目录在操作期间发生变化。")


@contextmanager
def open_output_directory(parent):
    try:
        dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.ENOENT):
            raise redact.RedactError("OUTPUT_DIRECTORY 无法安全打开输出目录。") from None
        raise
    try:
        verify_output_directory(dir_fd, parent)
        yield dir_fd
    finally:
        os.close(dir_fd)


def check_output_target(dir_fd, target, template_stat):
    try:
        existing = os.stat(target, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if template_stat is not None:
        try:
            existing = os.stat(target, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        if os.path.samestat(existing, template_stat):
            raise redact.RedactError("OUTPUT_SOURCE 输出路径与模板文件相同。")
    raise redact.RedactError("OUTPUT_EXISTS 指定输出已存在。")


def publish_restored(dir_fd, output, value, package, template_stat):
    verify_output_directory(dir_fd, output.parent)
    temporary = ".local-redact-" + uuid4().hex
    # WordDocument.write and XlsxDocument.write reopen the ZIP on the same stream for verification.
    access = os.O_WRONLY if package is None else os.O_RDWR
    fd = os.open(temporary, os.O_CREAT | os.O_EXCL | access | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "wb" if package is None else "w+b") as stream:
            if package is None:
                stream.write(value.encode("utf-8"))
            else:
                package.write(stream)
            stream.flush()
            os.fsync(stream.fileno())
        verify_output_directory(dir_fd, output.parent)
        try:
            os.link(temporary, output.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except FileExistsError:
            check_output_target(dir_fd, output.name, template_stat)
            raise redact.RedactError("OUTPUT_EXISTS 指定输出已存在。") from None
    finally:
        os.unlink(temporary, dir_fd=dir_fd)


def write_restored(output_path, case, content=None, template_path=None, allow_unmatched=False):
    output = checked_path(output_path, output=True)
    template = checked_path(template_path) if template_path is not None else None
    suffix = output.suffix.lower()
    if template is not None:
        template_suffix = template.suffix.lower()
        if suffix == ".docx" and template_suffix == ".docx":
            if content is None:
                raise redact.RedactError("ARGUMENT Word 模板还原需要提供 content。")
        elif suffix == ".xlsx" and template_suffix == ".xlsx":
            if content:
                raise redact.RedactError("TEMPLATE_FORMAT XLSX 还原直接替换模板内占位符，请勿传入非空 content。")
        else:
            raise redact.RedactError("TEMPLATE_FORMAT 模板与输出文件均须同为 .docx 或同为 .xlsx。")
    elif suffix not in redact.RESTORE_TEXT_TYPES:
        raise redact.RedactError("OUTPUT_FORMAT 文本输出须为 .md、.txt 或 .csv；.docx 和 .xlsx 输出需要模板。")
    elif content is None:
        raise redact.RedactError("ARGUMENT 文本输出需要提供 content。")
    vault = redact.Vault()
    _, _, map_file = vault.config(SimpleNamespace(case=case))
    usage = redact.new_usage()
    with open_output_directory(output.parent) as dir_fd, vault.lock():
        template_stat = template.stat() if template is not None else None
        check_output_target(dir_fd, output.name, template_stat)
        mapping = vault.load(map_file)
        package = None
        value = None
        if suffix == ".xlsx":
            package = redact.XlsxDocument(template)
            unmatched = package.restore(mapping, usage)
            redact.check_unmatched(unmatched, allow_unmatched)
        else:
            value = redact.restore_text(content, mapping, usage, encode=template is not None)
            unmatched = redact.remaining_tokens(value)
            redact.check_unmatched(unmatched, allow_unmatched)
            if template is not None:
                package = redact.WordDocument(template)
                package.fill(value.replace("\r\n", "\n"))
                unmatched = sum(redact.remaining_tokens(paragraph.text()) for paragraph in package.paragraphs)
                redact.check_unmatched(unmatched, allow_unmatched)
        publish_restored(dir_fd, output, value, package, template_stat)
    return {"output_path": redact.safe_label(output, mapping.entries.values()),
            "format": suffix[1:], "counts": redact.usage_counts(usage),
            "verified": unmatched == 0, "unmatched": unmatched}


def tool_result(value, is_error=False):
    text = value if is_error else json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def call_tool(params):
    started = monotonic_ns()
    name = params.get("name")
    if not isinstance(name, str) or name not in TOOL_SPECS:
        return tool_result("TOOL_UNKNOWN 工具名称无效。", True)
    _, required, optional = TOOL_SPECS[name]
    arguments = params.get("arguments", {})
    fields = {**required, **optional}
    case = arguments.get("case") if isinstance(arguments, dict) else None
    path = arguments.get("output_path" if name == "write_restored" else "path") if isinstance(arguments, dict) else None
    result = error = None
    try:
        if (not isinstance(arguments, dict) or required.keys() - arguments.keys()
                or any(key not in fields or type(value) is not ARG_TYPES[fields[key]]
                       for key, value in arguments.items())):
            raise redact.RedactError("ARGUMENT 工具参数无效。")
        if not case.strip():
            raise redact.RedactError("CASE_ID 案件代号不能为空。")
        kwargs = dict(arguments)
        with redact.privacy_mode(kwargs.pop("mode", "strict")):
            result = HANDLERS[name](**kwargs)
        return tool_result(result)
    except redact.RedactError as exc:
        error = exc
    except redact.TemplateMismatch:
        error = redact.RedactError("ANCHOR_LAYOUT 内容与 Word 模板锚点结构不匹配。")
    except Exception:
        # External errors can include paths, ZIP members or raw cell/paragraph contents.
        error = redact.RedactError("FAILED 操作失败，请核对文件格式、路径与访问权限。")
    finally:
        redact.audit_log("mcp", name, case, path, started, result, error)
    return tool_result(str(error), True)


HANDLERS = {"read_redacted": read_redacted, "inspect_table_redacted": inspect_table_redacted,
            "write_restored": write_restored}


def rpc_error(identifier, code, message):
    return {"jsonrpc": "2.0", "id": identifier, "error": {"code": code, "message": message}}


def dispatch(frame):
    if not isinstance(frame, dict) or frame.get("jsonrpc") != "2.0":
        return rpc_error(None, -32600, "Invalid Request")
    method = frame.get("method")
    identifier = frame.get("id")
    if not isinstance(method, str) or type(identifier) not in (str, int, type(None)):
        return rpc_error(None, -32600, "Invalid Request")
    if "id" not in frame:
        return None  # Notifications have no response and never invoke a tool.
    params = frame.get("params", {})
    if not isinstance(params, dict):
        return rpc_error(identifier, -32602, "Invalid params")
    if method == "initialize":
        version = params.get("protocolVersion")
        result = {"protocolVersion": version if version in PROTOCOLS else PROTOCOLS[0],
                  "capabilities": {"tools": {}}, "serverInfo": {"name": "safe-redact-mcp", "version": "1.0.0"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = tool_list()
    elif method == "tools/call":
        result = call_tool(params)
    else:
        return rpc_error(identifier, -32601, "Method not found")
    return {"jsonrpc": "2.0", "id": identifier, "result": result}


def main():
    for line in sys.stdin.buffer:
        try:
            frame = json.loads(line.decode("utf-8"))
        except (UnicodeError, ValueError, RecursionError):
            response = rpc_error(None, -32700, "Parse error")
        else:
            response = dispatch(frame)
        if response is not None:
            wire = json.dumps(response, separators=(",", ":")).encode("ascii")
            try:
                sys.stdout.buffer.write(wire + b"\n")
                sys.stdout.buffer.flush()
            except BrokenPipeError:
                return


if __name__ == "__main__":
    main()
