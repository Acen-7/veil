"""Private local storage primitives for the kernel."""

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import sys
from threading import RLock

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


def _canonical_directory(path):
    path = Path(path).absolute()
    if sys.platform == "darwin" and len(path.parts) > 1 and path.parts[1] in {"tmp", "var"}:
        # macOS exposes these two system directories through root-owned aliases.
        alias = Path("/") / path.parts[1]
        target = Path("/private") / alias.name
        info = alias.lstat()
        if stat.S_ISLNK(info.st_mode) and info.st_uid == 0 and alias.readlink() in (
            target, target.relative_to("/"),
        ):
            return target.joinpath(*path.parts[2:])
    return path


def pin_directory(path, *, create=True):
    path = _canonical_directory(path)
    fd = _open_chain(path, create=create)
    try:
        identity = _identity(os.fstat(fd))
        verify_dir_fd(fd, path, identity)
        return path, fd, identity
    except BaseException:
        os.close(fd)
        raise


class PrivateDir:
    def __init__(self, path, *, create=True):
        self.path, self.dir_fd, self.identity = pin_directory(path, create=create)

    def verify(self):
        if self.dir_fd is None:
            raise ValueError("private directory is closed")
        verify_dir_fd(self.dir_fd, self.path, self.identity)

    def close(self):
        if self.dir_fd is not None:
            os.close(self.dir_fd)
            self.dir_fd = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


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


class PrivateSQLite:
    """Own one connection and verify its storage under the private file lock."""

    def __init__(self, path, lock_name=None, *, private_dir=None, exclusive=False, before_connect=None):
        self.lock = RLock()
        self.db = self.owner_fd = None
        self.private_dir = private_dir
        self.owns_dir = path is not None and private_dir is None
        self.exclusive = exclusive
        self.sidecars = {}
        if path is not None:
            path = Path(path)
            path = _canonical_directory(path.parent) / _leaf(path.name)
        self.path = path
        try:
            if self.path is None:
                self.db = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
                self.db.execute("PRAGMA synchronous=FULL")
                return
            if self.owns_dir:
                self.private_dir = PrivateDir(self.path.parent)
            if self.private_dir.path != self.path.parent:
                raise ValueError("database must be inside its private directory")
            self.private_dir.verify()
            self.lock_name = lock_name
            fd = self.private_dir.dir_fd
            self.owner_fd = open_at(fd, lock_name, os.O_RDWR | os.O_CREAT)
            self.lock_identity = _identity(os.fstat(self.owner_fd))
            with self._file_lock(acquire_owner=True):
                self._verify_lock()
                self._verify_sidecars()
                info = stat_at(fd, self.path.name, missing_ok=True)
                if info is None:
                    os.close(open_at(fd, self.path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL))
                    info = stat_at(fd, self.path.name)
                self.db_identity = _identity(info)
                if before_connect is not None:
                    before_connect(fd, info)
                self.verify()
                if not hasattr(sqlite3.Connection, "setconfig"):
                    raise RuntimeError("Veil V2 persistent SQLite storage requires Python 3.12 or later")
                self.db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=10,
                                          isolation_level=None, check_same_thread=False)
                self.verify()
                if self.db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                    raise OSError("database WAL unavailable")
                self.db.execute("PRAGMA synchronous=FULL")
                self.verify()
        except BaseException:
            self.close()
            raise

    @contextmanager
    def _file_lock(self, *, acquire_owner=False):
        if self.owner_fd is not None and (acquire_owner or not self.exclusive):
            flags = fcntl.LOCK_EX | fcntl.LOCK_NB if self.exclusive else fcntl.LOCK_EX
            fcntl.flock(self.owner_fd, flags)
        try:
            yield
        finally:
            if self.owner_fd is not None and not self.exclusive:
                fcntl.flock(self.owner_fd, fcntl.LOCK_UN)

    def _verify_lock(self):
        self.private_dir.verify()
        info = stat_at(self.private_dir.dir_fd, self.lock_name)
        if _identity(info) != self.lock_identity:
            raise PermissionError("database lock identity changed")

    def _verify_sidecars(self):
        for suffix in ("-wal", "-shm", "-journal"):
            info = stat_at(self.private_dir.dir_fd, self.path.name + suffix, missing_ok=True)
            if suffix == "-journal":
                continue
            identity = _identity(info) if info is not None else None
            if suffix in self.sidecars and self.sidecars[suffix] != identity:
                raise PermissionError("database sidecar identity changed")
            if identity is not None:
                self.sidecars[suffix] = identity

    def verify(self):
        if self.private_dir is not None:
            self._verify_lock()
            info = stat_at(self.private_dir.dir_fd, self.path.name)
            if _identity(info) != self.db_identity:
                raise PermissionError("database identity changed")
            self._verify_sidecars()

    @contextmanager
    def transaction(self, *, write=False):
        with self.lock:
            if self.db is None:
                raise ValueError("database is closed")
            with self._file_lock():
                self.verify()
                if write:
                    self.db.execute("BEGIN IMMEDIATE")
                try:
                    if write:
                        self.verify()
                    yield self.db
                    self.verify()
                    if write:
                        self.db.commit()
                except BaseException:
                    if write:
                        self.db.rollback()
                    raise

    def close(self):
        with self.lock:
            try:
                with self._file_lock():
                    if self.db is not None:
                        if self.private_dir is not None:
                            try:
                                self.verify()
                            except (OSError, ValueError):
                                # Closing a WAL connection can unlink files by name.
                                self.db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
                        self.db.close()
                        self.db = None
            finally:
                if self.owner_fd is not None:
                    os.close(self.owner_fd)
                    self.owner_fd = None
                if self.owns_dir and self.private_dir is not None:
                    self.private_dir.close()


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


def sync_directory(path):
    fd = os.open(path, DIR_FLAGS)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
