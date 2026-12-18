#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve the exact child source while enforcing its two output files' quota."""
from __future__ import annotations
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import resource
import runpy
import signal
import stat
import sys

MAX_FILE = 64 * 1024 * 1024
METADATA_CAP = 1024 * 1024
CHILD = {"bytes": 73723,
         "sha256": "a07467b06b5fe0360d950bc4b77696e3aa45120259fe54e76af70f4da682e7d7",
         "git_blob": "a156c07fe865fea96803ff46f4df52911153115d"}


def need(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


class TwoFileQuota:
    """The kernel caps each exclusive writer at the remaining shared allowance."""
    def __init__(self, directory, allowance, metadata_path):
        self.directory = Path(directory)
        self.metadata = Path(metadata_path)
        need(self.directory.is_absolute() and self.directory.parent.resolve(strict=True) == self.directory.parent,
             "canonical original child output parent")
        need(type(allowance) is int and 0 < allowance <= 128 * 1024 * 1024,
             "positive fixed shared output allowance")
        self.allowance = allowance
        self.targets = {self.directory / "decoded-instructions.jsonl", self.directory / "report.json"}
        self.events = []
        self.phase = "child"
        self.setting_limit = False

    def writer_open(self):
        for name in os.listdir("/proc/self/fd"):
            try:
                descriptor = int(name)
                link = os.readlink("/proc/self/fd/" + name)
                flags = fcntl.fcntl(descriptor, fcntl.F_GETFL)
            except (FileNotFoundError, OSError):
                continue
            if flags & os.O_ACCMODE and any(
                    link in (str(path), str(path) + " (deleted)") for path in self.targets | {self.metadata}):
                return True
        return False

    def sizes(self):
        rows = {}
        for path in self.targets:
            if path.exists():
                st = path.lstat()
                need(stat.S_ISREG(st.st_mode) and not path.is_symlink()
                     and 0 <= st.st_size <= MAX_FILE, "ordinary bounded original output")
                rows[str(path)] = st.st_size
        need(sum(rows.values()) <= self.allowance, "shared output allocation remains bounded")
        return rows

    def set_limit(self, limit):
        need(0 < limit <= MAX_FILE, "remaining per-file kernel limit")
        self.setting_limit = True
        try:
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, MAX_FILE))
        finally:
            self.setting_limit = False

    def audit(self, event, args):
        if event == "resource.setrlimit":
            need(self.setting_limit and args[0] == resource.RLIMIT_FSIZE,
                 "only the quota owner may change file-size limits")
        elif event == "open":
            path, mode, flags = args
            if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
                need(isinstance(path, (str, bytes, os.PathLike)), "named output writer only")
                target = Path(os.fsdecode(path))
                allowed = self.targets if self.phase == "child" else {self.metadata}
                need(target in allowed and target.parent.resolve(strict=True) == target.parent,
                     "only the original two output files or final quota receipt")
                need(not self.writer_open(), "one exclusive output writer at a time")
                need(not target.exists() and not target.is_symlink()
                     and flags & os.O_CREAT and not flags & os.O_APPEND,
                     "fresh original output only")
                prior = self.sizes()
                limit = min(MAX_FILE, self.allowance - sum(prior.values())) if self.phase == "child" else METADATA_CAP
                self.set_limit(limit)
                need(len(self.events) < 16, "bounded original output open sequence")
                self.events.append({"path": str(target), "existing_output_bytes": prior,
                                    "kernel_RLIMIT_FSIZE": limit, "shared_allowance": self.allowance,
                                    "phase": self.phase})
        elif event == "os.mkdir":
            path, mode, dir_fd = args
            need(self.phase == "child" and Path(os.fsdecode(path)) == self.directory
                 and dir_fd in (None, -1), "only original analysis directory creation")
        elif event == "os.remove":
            path, dir_fd = args
            need(self.phase == "child" and Path(os.fsdecode(path)) == self.directory / "report.json"
                 and dir_fd in (None, -1) and not self.writer_open(),
                 "only closed unverified original report cleanup")
        elif event == "os.chmod":
            path, mode, dir_fd = args
            target = Path(os.readlink("/proc/self/fd/" + str(path))) if type(path) is int else Path(os.fsdecode(path))
            allowed = self.targets if self.phase == "child" else {self.metadata}
            need(target in allowed and mode == 0o600 and dir_fd in (None, -1),
                 "private original output or terminal quota receipt chmod only")
        elif (event.startswith(("subprocess.", "socket.", "os.exec", "os.spawn", "mmap."))
              or event in {"os.system", "os.fork", "os.forkpty", "os.posix_spawn", "os.symlink",
                           "os.link", "os.rename", "os.rmdir", "os.truncate", "pty.spawn", "ctypes.dlopen"}):
            raise ValueError("original saved-data child cannot perform: " + event)

    def install(self):
        hard = resource.getrlimit(resource.RLIMIT_FSIZE)[1]
        need(hard == MAX_FILE, "original64MiB hard file cap installed by supervisor")
        os.umask(0o077)
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        sys.addaudithook(self.audit)

    def finish(self, child_exit, child_error):
        need(not self.writer_open(), "all original output writers closed")
        rows = self.sizes()
        self.phase = "metadata"
        result = {"schema": "heptakernel.vm-stat-account-thirteen-kernel-output-quota.v1",
                  "child_exit_code": child_exit, "child_error": child_error,
                  "shared_allowance_bytes": self.allowance, "final_output_bytes": rows,
                  "original_output_open_events": list(self.events), "hard_file_limit": MAX_FILE,
                  "one_writer_at_each_admission": True,
                  "original_source_bytes_modified": False}
        raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
        need(len(raw) <= METADATA_CAP, "reserved metadata cap")
        with self.metadata.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            need(stream.write(raw) == len(raw), "full quota receipt")
            stream.flush()
            os.fsync(stream.fileno())
        return result


def main():
    need(sys.flags.isolated and sys.flags.no_site and not sys.flags.optimize and __debug__,
         "same isolated assertion-enabled Python flags")
    parser = argparse.ArgumentParser()
    parser.add_argument("--allowance", type=int, required=True)
    parser.add_argument("--child", required=True)
    parser.add_argument("child_args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    child = Path(args.child)
    need(child.is_absolute() and child.resolve(strict=True) == child and
         identity(child.read_bytes()) == CHILD, "entire exact a156 original child")
    child_args = args.child_args
    if child_args and child_args[0] == "--":
        child_args = child_args[1:]
    need(child_args.count("--output") == 1 and child_args[child_args.index("--output") + 1]
         == "/stage/output/analysis", "original fixed output argument")
    quota = TwoFileQuota("/stage/output/analysis", args.allowance, "/stage/output/quota.json")
    quota.install()
    sys.argv = [str(child), *child_args]
    code, error = 1, None
    try:
        runpy.run_path(str(child), run_name="__main__")
        code = 0
    except SystemExit as exited:
        code = exited.code if type(exited.code) is int else (0 if exited.code is None else 1)
    except BaseException as caught:
        error = {"type": type(caught).__name__, "message": str(caught)}
    finally:
        quota.finish(code, error)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
