#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Linux x86-64 oracle for an actual blocked read across close and FD reuse."""

import errno
import json
import os
from pathlib import Path
import platform
import sys
import threading
import time


ATTEMPTS = 64
WAIT_SECONDS = 2.0
SYS_READ_X86_64 = 0
PIPE_READ_WAIT_CHANNELS = {"anon_pipe_read", "pipe_read"}


def wait_for_blocked_read(thread, fd):
    # Being in SYS_read alone is not enough: fd lookup could be pending.
    # Requiring the pipe read wait channel ensures the old file is resolved.
    task = Path(f"/proc/self/task/{thread.native_id}")
    deadline = time.monotonic() + WAIT_SECONDS
    last_syscall = last_wait_channel = ""
    while time.monotonic() < deadline:
        last_wait_channel = (task / "wchan").read_text().strip()
        last_syscall = (task / "syscall").read_text().split()
        if last_wait_channel in PIPE_READ_WAIT_CHANNELS and len(last_syscall) >= 4:
            number, arg0, _, arg2 = (int(word, 0) for word in last_syscall[:4])
            if (number, arg0, arg2) == (SYS_READ_X86_64, fd, 1):
                return
        time.sleep(0.001)
    raise RuntimeError(
        f"did not observe blocked one-byte pipe read: syscall={last_syscall[:1]}, "
        f"wait channel={last_wait_channel!r}"
    )


def require_errno(expected, call, *args):
    try:
        call(*args)
    except OSError as exc:
        if exc.errno == expected:
            return
        raise
    raise RuntimeError(f"{call.__name__} succeeded; expected {errno.errorcode[expected]}")


def observe_inflight_close(old_byte, new_byte):
    alive = set()

    def pipe(flags):
        pair = os.pipe2(flags)
        alive.update(pair)
        return pair

    def close(fd):
        os.close(fd)
        alive.remove(fd)

    result = []
    reader = None
    try:
        original, original_writer = pipe(os.O_CLOEXEC)
        replacement, replacement_writer = pipe(os.O_CLOEXEC | os.O_NONBLOCK)
        if os.write(replacement_writer, new_byte) != 1:
            raise RuntimeError("could not seed the separate replacement pipe")

        def read_one():
            try:
                result.append(os.read(original, 1))
            except OSError as exc:
                result.append(exc)

        reader = threading.Thread(target=read_one, daemon=True)
        reader.start()
        wait_for_blocked_read(reader, original)

        # No duplicate of the old read end exists. A fresh lookup fails now.
        close(original)
        require_errno(errno.EBADF, os.read, original, 1)
        if os.dup2(replacement, original, inheritable=False) != original:
            raise RuntimeError("replacement did not reuse the exact descriptor")
        alive.add(original)
        close(replacement)
        if os.write(original_writer, old_byte) != 1:
            raise RuntimeError("could not wake the old in-flight read")
        reader.join(WAIT_SECONDS)
        if reader.is_alive() or result != [old_byte]:
            raise RuntimeError(f"old read did not complete from old pipe: {result!r}")
        if os.read(original, 1) != new_byte:
            raise RuntimeError("new read through reused descriptor did not use the new pipe")
        require_errno(errno.EAGAIN, os.read, original, 1)
        # The read held the old pipe reader after close, but no reader is
        # left after completion. This checks lifetime, not allocator reuse.
        require_errno(errno.EPIPE, os.write, original_writer, old_byte)
    finally:
        # Closing the original writer wakes a blocked reader even if an
        # assertion failed before the release byte was sent.
        for fd in sorted(alive, reverse=True):
            os.close(fd)
        if reader is not None and reader.ident is not None:
            reader.join(WAIT_SECONDS)


def main():
    if sys.platform != "linux" or platform.machine() != "x86_64":
        raise SystemExit("requires Linux x86-64 and readable self-thread procfs")
    for i in range(ATTEMPTS):
        observe_inflight_close(bytes((i,)), bytes((i ^ 128,)))
    print(json.dumps({
        "attempts": ATTEMPTS,
        "blocked_read_completed_from_old_pipe": ATTEMPTS,
        "closed_descriptor_ebadf_before_reuse": ATTEMPTS,
        "exact_descriptor_reuse_read_from_new_pipe": ATTEMPTS,
        "no_old_pipe_reader_after_completion": ATTEMPTS,
        "no_private_duplicate_of_old_read_end": True,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
