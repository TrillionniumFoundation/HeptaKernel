#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded Linux build-stage cleanup while retaining the leader PID.

Callers create the child with start_new_session=True and keep exclusive wait
ownership. These functions do not chase descendants into other sessions.
"""
from __future__ import annotations

import os
import signal
import subprocess
import time


def wait_without_reaping(process: subprocess.Popen, timeout: float) -> None:
    """Observe completion while retaining the stage leader's process identity.

    WNOWAIT keeps an exited leader waitable until its process group has been
    cleaned up. In particular, a cancelled stage cannot signal a recycled
    process-group number after reaping its original leader.
    """
    deadline = time.monotonic() + timeout
    while True:
        result = os.waitid(os.P_PID, process.pid,
                           os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if result is not None:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(process.args, timeout)
        time.sleep(min(remaining, 0.05))


def stop_process_group(process: subprocess.Popen | None) -> bool:
    """Stop this stage's new session, then reap its original leader.

    An already reaped leader is no longer safe authority for killpg. Children
    that deliberately create another session are outside this group; this is
    build-process cleanup, not an operating-system containment boundary.
    """
    if process is None or process.returncode is not None:
        return False
    try:
        # Confirm that this exact child is still ours and has not been reaped.
        # Whether running or an exited zombie, it still reserves its PID.
        os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return False
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        wait_without_reaping(process, 5)
    except subprocess.TimeoutExpired:
        pass
    # An exited leader remains unreaped here. Its PID cannot have become an
    # unrelated process group, and descendants may still ignore SIGTERM.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=30)
    return True
