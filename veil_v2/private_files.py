"""Private local storage primitives for the kernel."""

import fcntl
import os
from pathlib import Path
import secrets
import stat
import sys

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _open_chain(path, *, create=False):
    if not path.is_absolute() or ".." in path.parts:
        raise PermissionError("canonical private directory required")
    fd = os.open(path.anchor, DIR_FLAGS)
    try:
        for part in path.parts[1:]:
            info = os.fstat(fd)
            if info.st_uid not in (0, os.getuid()) or (
                info.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and not info.st_mode & stat.S_ISVTX
            ):
                raise PermissionError("untrusted private directory ancestor")
            try:
                child = os.open(part, DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _identity(info):
    return info.st_dev, info.st_ino


def _kernel_path(dir_fd):
    if sys.platform == "darwin":
        raw = fcntl.fcntl(dir_fd, fcntl.F_GETPATH, bytes(1024))
        return Path(os.fsdecode(raw.split(b"\0", 1)[0]))
    return Path(os.readlink(f"/proc/self/fd/{dir_fd}"))


def verify_dir_fd(dir_fd, path, identity):
    info = os.fstat(dir_fd)
    if (not stat.S_ISDIR(info.st_mode) or _identity(info) != identity or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise PermissionError("private directory required")
    if _kernel_path(dir_fd) != path:
        raise PermissionError("private directory path changed")
    current = _open_chain(path)
    try:
        if _identity(os.fstat(current)) != identity:
            raise PermissionError("private directory identity changed")
    finally:
        os.close(current)


def pin_directory(path):
    path = Path(path).absolute()
    fd = _open_chain(path, create=True)
    try:
        identity = _identity(os.fstat(fd))
        verify_dir_fd(fd, path, identity)
        return path, fd, identity
    except BaseException:
        os.close(fd)
        raise


def private_directory(path):
    path, fd, _ = pin_directory(path)
    os.close(fd)
    return path


def _check_file(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise PermissionError("private file required")


def _leaf(name):
    if not name or name in (".", "..") or "/" in name:
        raise ValueError("private filename required")
    return name


def open_at(dir_fd, name, flags):
    if flags & os.O_TRUNC:
        raise ValueError("use atomic replacement for private files")
    fd = os.open(_leaf(name), flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=dir_fd)
    try:
        _check_file(os.fstat(fd))
        return fd
    except BaseException:
        os.close(fd)
        raise


def stat_at(dir_fd, name, *, missing_ok=False):
    try:
        info = os.stat(_leaf(name), dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        if not missing_ok:
            raise
        return None
    _check_file(info)
    return info


def atomic_replace_at(dir_fd, name, content):
    temporary = ".veil-write-" + secrets.token_hex(16)
    fd = open_at(dir_fd, temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, _leaf(name), src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
    except BaseException:
        try:
            os.unlink(temporary, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        raise


def private_fd(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
            raise PermissionError("private file required")
        if stat.S_IMODE(info.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
        return fd
    except BaseException:
        os.close(fd)
        raise


def check_private_file(path, *, create=False):
    try:
        fd = private_fd(path, os.O_RDONLY | (os.O_CREAT if create else 0))
    except FileNotFoundError:
        if create:
            raise
    else:
        os.close(fd)


def sync_directory(path):
    fd = os.open(path, DIR_FLAGS)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
