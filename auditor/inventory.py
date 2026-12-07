"""Read-only filesystem traversal anchored to directory descriptors."""

from __future__ import annotations

import errno
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from .config import BASE, approved_root

FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


def open_readonly(name: str | Path, flags: int, parent: int | None = None) -> int:
    try:
        return os.open(name, flags | os.O_NOATIME, dir_fd=parent)
    except OSError as error:
        if error.errno not in (errno.EPERM, errno.EINVAL, errno.EOPNOTSUPP):
            raise
    return os.open(name, flags, dir_fd=parent)


def open_relative(root: int, name: str, flags: int = FLAGS) -> int:
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("Invalid relative path")
    parent = os.dup(root)
    try:
        for part in parts[:-1]:
            child = open_readonly(part, FLAGS | os.O_DIRECTORY, parent)
            os.close(parent)
            parent = child
        return open_readonly(parts[-1], flags, parent)
    finally:
        os.close(parent)


def open_root(path: Path) -> int:
    path = approved_root(path)
    parent = open_readonly(BASE, FLAGS | os.O_DIRECTORY)
    try:
        return open_relative(parent, str(path.relative_to(BASE)), FLAGS | os.O_DIRECTORY)
    finally:
        os.close(parent)


@dataclass(frozen=True)
class Entry:
    name: str
    size: int
    mtime: int
    mode: int
    inode: int
    device: int

    @classmethod
    def from_stat(cls, name: str, result: os.stat_result) -> Entry:
        return cls(name, result.st_size, result.st_mtime_ns, result.st_mode, result.st_ino, result.st_dev)


def inventory(root: int, limit: int) -> tuple[dict[str, Entry], dict[str, str]]:
    entries: dict[str, Entry] = {}
    gaps: dict[str, str] = {}
    pending = [""]
    while pending:
        directory = pending.pop()
        try:
            descriptor = open_relative(root, directory, FLAGS | os.O_DIRECTORY) if directory else os.dup(root)
            try:
                if directory and Entry.from_stat(directory, os.fstat(descriptor)) != entries[directory]:
                    gaps[directory] = "Directory changed during inventory"
                    continue
                with os.scandir(descriptor) as children:
                    for child in children:
                        if len(entries) + len(gaps) >= limit:
                            gaps[""] = "Inventory entry limit reached"
                            return entries, gaps
                        name = f"{directory}/{child.name}" if directory else child.name
                        try:
                            entry = Entry.from_stat(name, child.stat(follow_symlinks=False))
                        except OSError:
                            gaps[name] = "Entry disappeared or metadata is unreadable"
                            continue
                        entries[name] = entry
                        if stat.S_ISDIR(entry.mode):
                            pending.append(name)
            finally:
                os.close(descriptor)
        except OSError:
            gaps[directory] = "Directory unreadable or changed"
    return entries, gaps


def inventory_totals(entries: dict[str, Entry]) -> tuple[int, int, int]:
    files = folders = size = 0
    for entry in entries.values():
        if stat.S_ISREG(entry.mode):
            files += 1
            size += entry.size
        elif stat.S_ISDIR(entry.mode):
            folders += 1
    return files, folders, size


def read_entry(root: int, entry: Entry, limit: int) -> tuple[bytes, bool]:
    descriptor = open_relative(root, entry.name)
    with os.fdopen(descriptor, "rb") as stream:
        if Entry.from_stat(entry.name, os.fstat(descriptor)) != entry or not stat.S_ISREG(entry.mode):
            raise OSError("Entry changed before reading")
        data = stream.read(limit + 1)
        if Entry.from_stat(entry.name, os.fstat(descriptor)) != entry:
            raise OSError("Entry changed during reading")
    return data[:limit], len(data) > limit
