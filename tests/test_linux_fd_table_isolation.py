#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded Linux reference for same-number descriptors in forked FD tables."""

import errno
import json
import os
from pathlib import Path
import signal
import socket
import struct
import sys
import tempfile
import time
import traceback


REPEATS = 32
TIMEOUT = 2.0
READY = struct.Struct("!QQ")


def expect(actual, expected, description):
    if actual != expected:
        raise RuntimeError(f"{description}: {actual!r} != {expected!r}")


def receive(sock, size):
    got = bytearray()
    while len(got) < size:
        chunk = sock.recv(size - len(got))
        if not chunk:
            raise RuntimeError("peer exited before completing its response")
        got.extend(chunk)
    return bytes(got)


def cursor(fd):
    return os.lseek(fd, 0, os.SEEK_CUR)


def close_and_check(fd):
    os.close(fd)
    try:
        os.read(fd, 1)
    except OSError as exc:
        expect(exc.errno, errno.EBADF, "closed descriptor lookup")
    else:
        raise RuntimeError("closed descriptor accepted by read")


def child_server(sock, fd, path, separate):
    original = os.fstat(fd)
    if separate:
        os.close(fd)
        reopened = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        if reopened != fd:
            expect(os.dup2(reopened, fd, inheritable=False), fd, "same numeric slot")
            os.close(reopened)
    stat = os.fstat(fd)
    expect((stat.st_dev, stat.st_ino), (original.st_dev, original.st_ino), "same inode")
    initial = os.lseek(fd, 4, os.SEEK_SET)
    sock.sendall(READY.pack(fd, initial))
    while True:
        command = receive(sock, 1)
        if command == b"r":
            sock.sendall(os.read(fd, 1))
        elif command == b"s":
            sock.sendall(struct.pack("!Q", cursor(fd)))
        elif command == b"c":
            close_and_check(fd)
            sock.sendall(b"x")
            return
        else:
            raise RuntimeError(f"invalid test command {command!r}")


def wait_child(pid):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        found, status = os.waitpid(pid, os.WNOHANG)
        if found:
            expect(os.waitstatus_to_exitcode(status), 0, "child conformance check")
            return
        time.sleep(0.001)
    # This PID is the fixture's unreaped private child and cannot be reused.
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    raise RuntimeError("child fixture timed out")


def run_one(path, separate, parent_first):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    active = True
    try:
        expect(os.lseek(fd, 1, os.SEEK_SET), 1, "initial parent cursor")
        controller, worker = socket.socketpair()
        with controller, worker:
            for sock in (controller, worker):
                sock.settimeout(TIMEOUT)
            pid = os.fork()
            if pid == 0:
                controller.close()
                try:
                    child_server(worker, fd, path, separate)
                except BaseException:
                    traceback.print_exc()
                    os._exit(1)
                os._exit(0)

            worker.close()

            def ask(command, size=1):
                controller.sendall(command)
                return receive(controller, size)

            def observe_child_offset():
                return struct.unpack("!Q", ask(b"s", 8))[0]

            try:
                expect(READY.unpack(receive(controller, READY.size)), (fd, 4),
                       "child numeric descriptor and initial cursor")
                expect(cursor(fd), 1 if separate else 4, "parent after child seek")
                expect(ask(b"r"), b"e", "child read")
                expect(os.read(fd, 1), b"b" if separate else b"f", "parent read")
                expect(cursor(fd), 2 if separate else 6, "parent final sample cursor")
                expect(observe_child_offset(), 5 if separate else 6,
                       "child final sample cursor")

                if parent_first:
                    try:
                        close_and_check(fd)
                    finally:
                        active = False
                    expect(ask(b"r"), b"f" if separate else b"g",
                           "child read after parent close")
                    expect(ask(b"c"), b"x", "child close acknowledgement")
                else:
                    expect(ask(b"c"), b"x", "child close acknowledgement")
                    expect(os.read(fd, 1), b"c" if separate else b"g",
                           "parent read after child close")
                    try:
                        close_and_check(fd)
                    finally:
                        active = False
            finally:
                controller.close()
                wait_child(pid)
    finally:
        if active:
            os.close(fd)


def main():
    if sys.platform != "linux":
        raise SystemExit("requires a Linux host with fork and a private temporary directory")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "data"
        path.write_bytes(b"abcdefgh")
        for separate in (True, False):
            for parent_first in (True, False):
                for _ in range(REPEATS):
                    run_one(path, separate, parent_first)
    print(json.dumps({
        "same_inode_same_number_independent_open_descriptions": {
            "parent_closes_first": REPEATS,
            "child_closes_first": REPEATS,
            "observed_offsets_after_two_reads": {"parent": 2, "child": 5},
        },
        "same_inode_same_number_shared_inherited_description": {
            "parent_closes_first": REPEATS,
            "child_closes_first": REPEATS,
            "observed_offsets_after_two_reads": {"parent": 6, "child": 6},
        },
        "each_close_verified_with_ebadf": 8 * REPEATS,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
