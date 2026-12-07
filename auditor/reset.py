"""Delete requested audit artifacts and clear an explicitly confirmed input root offline."""

import argparse
import os
import re
import socket
import stat
from pathlib import Path

from .config import BASE, JOB_ID, approved_root
from .inventory import FLAGS, open_root

REPORT = re.compile(r"Auditor-\d{4}-\d{2}-\d{2}_\d{6}-[0-9a-f]{24}\.docx\Z")


def clear_history(paths):
    """Remove every audit record, Word report, cancel marker and scratch folder. Caller holds the audit lock.

    Settings, model settings, false-positive rules, custom patterns, qualification results and local reference data
    live in separate files and are kept.
    """
    for entry in paths.jobs.iterdir():
        if (entry.suffix == ".json" and JOB_ID.fullmatch(entry.stem)) or entry.name.startswith(".write-"):
            entry.unlink(missing_ok=True)
    for entry in paths.output.iterdir():
        if REPORT.fullmatch(entry.name) or (entry.name.startswith(".report-") and entry.suffix == ".docx"):
            entry.unlink(missing_ok=True)
    for entry in paths.state.glob("cancel-*"):
        if JOB_ID.fullmatch(entry.name.removeprefix("cancel-")):
            entry.unlink(missing_ok=True)
    scratch = paths.state / "scratch"
    if scratch.is_dir() and not scratch.is_symlink():
        import shutil

        for entry in scratch.iterdir():
            if entry.is_dir() and not entry.is_symlink() and re.fullmatch(r"[0-9a-f]{16}", entry.name):
                shutil.rmtree(entry, ignore_errors=True)
    for entry in paths.state.iterdir():
        if entry.name.startswith(".write-"):
            entry.unlink(missing_ok=True)


def mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        for row in info:
            if row.startswith("mnt_id:"):
                return row.split()[1]
    raise OSError("Mount could not be identified")


def mount_info():
    def decode(value):
        return re.sub(r"\\([0-7]{3})", lambda item: chr(int(item[1], 8)), value)
    return {fields[0]: (fields[2], Path(decode(fields[3])), Path(decode(fields[4])))
            for row in Path("/proc/self/mountinfo").read_text().splitlines()
            if (fields := row.split())}


def empty_tree(fd, expected_mount, *, remove):
    with os.scandir(fd) as entries:
        names = [entry.name for entry in entries]
    for name in names:
        before = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISLNK(before.st_mode):
            child = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            try:
                if mount_id(child) != expected_mount:
                    raise OSError("Mounted input cannot be removed")
                if stat.S_ISDIR(before.st_mode):
                    directory = os.open(".", FLAGS | os.O_DIRECTORY, dir_fd=child)
                    try:
                        empty_tree(directory, expected_mount, remove=remove)
                    finally:
                        os.close(directory)
            finally:
                os.close(child)
        if remove:
            after = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (before.st_dev, before.st_ino, before.st_mode) != (after.st_dev, after.st_ino, after.st_mode):
                raise OSError("Input changed during cleanup")
            if stat.S_ISDIR(before.st_mode):
                os.rmdir(name, dir_fd=fd)
            else:
                os.unlink(name, dir_fd=fd)


def clear_root(root: Path):
    root = approved_root(root)
    try:
        fd = open_root(root)
    except FileNotFoundError:
        return
    try:
        base_fd = os.open(BASE, FLAGS | os.O_DIRECTORY)
        try:
            mounts = mount_info()
            root_mount = mount_id(fd)
            base_device, base_path, base_mount = mounts[mount_id(base_fd)]
            device, underlying, mounted_at = mounts[root_mount]
            if device != base_device or underlying / root.relative_to(mounted_at) != base_path / root.relative_to(base_mount):
                raise OSError("The input root is mounted from another location")
        finally:
            os.close(base_fd)
        empty_tree(fd, root_mount, remove=False)
        empty_tree(fd, root_mount, remove=True)
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    try:
        with socket.socket(socket.AF_INET):
            return 77
    except OSError:
        pass
    try:
        clear_root(args.root)
    except (OSError, ValueError, KeyError, RecursionError):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
