#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Best-effort phase observations; never a build or qualification receipt.

The ensure wrapper owns a new log outside build/. A builder may use only its
explicitly inherited descriptor. Missing, invalid or failed logging is inert.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import fcntl
import itertools
import json
import os
from pathlib import Path
import stat
import sys
import time

SCHEMA = "heptakernel.fionbio-build-progress.v1"
CHANNEL_ENV = "HEPTA_FIONBIO_PROGRESS"
_CURRENT = ContextVar("fionbio_progress", default=None)
_PARENT = ContextVar("fionbio_progress_parent", default=None)
_SEQUENCE = itertools.count()
_AUTO = object()


def _quiet(function, *args, unwinding=False):
    """Ignore logging faults; preserve an exception already being unwound."""
    try:
        return function(*args)
    except BaseException as error:
        if not unwinding and not isinstance(error, Exception):
            raise
        return None


class _Sink:
    def __init__(self, fd, path):
        self.fd, self.path = fd, path

    def close(self):
        fd, self.fd = self.fd, None
        if fd is not None:
            _quiet(os.close, fd, unwinding=sys.exc_info()[0] is not None)

    def emit(self, record):
        if self.fd is None:
            return False
        try:
            size = os.fstat(self.fd).st_size
            if size and os.pread(self.fd, 1, size - 1) != b"\n":
                # Keep another process's short append visibly incomplete.
                self.close()
                return False
            raw = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
            # One append per event. Do not append further events after a short
            # write: the final partial line must remain recognizably incomplete.
            if os.write(self.fd, raw) != len(raw):
                self.close()
                return False
        except Exception:
            self.close()
            return False
        return True


def _new_sink(path):
    path = path.absolute()
    parent = path.parent.resolve(strict=True)
    path = parent / path.name
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_APPEND |
                 os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    if fd < 3:
        os.close(fd)
        return None
    return _Sink(fd, path)


def _inherited_sink(output):
    token = os.environ.get(CHANNEL_ENV)
    if not token or len(token) > 4096:
        return None, None
    value = json.loads(token)
    if not isinstance(value, dict) or set(value) != {"fd", "path", "parent"}:
        return None, None
    fd, name, parent = value["fd"], value["path"], value["parent"]
    if type(fd) is not int or fd < 3 or not isinstance(name, str) or not isinstance(parent, str):
        return None, None
    path = Path(name)
    if not path.is_absolute() or not path.name.endswith(".progress.jsonl"):
        return None, None
    if path.resolve(strict=True) != path or path.is_relative_to(Path(output).resolve()):
        return None, None
    opened, named = os.fstat(fd), path.lstat()
    if not stat.S_ISREG(opened.st_mode) or not stat.S_ISREG(named.st_mode):
        return None, None
    if opened.st_nlink != 1 or (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino):
        return None, None
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    if not (flags & os.O_APPEND) or (flags & os.O_ACCMODE) == os.O_RDONLY:
        return None, None
    for stream in (0, 1, 2):
        other = _quiet(os.fstat, stream)
        if other is not None and (other.st_dev, other.st_ino) == (opened.st_dev, opened.st_ino):
            return None, None
    # A caller may have closed a standard stream. Never occupy that slot.
    duplicate = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3)
    try:
        os.set_inheritable(duplicate, False)
        os.set_inheritable(fd, False)
        return _Sink(duplicate, path), parent
    except BaseException:
        _quiet(os.close, duplicate, unwinding=True)
        raise


class _Phase:
    def __init__(self, name, sink=_AUTO, parent=_AUTO):
        self.name = name
        self.sink = _CURRENT.get() if sink is _AUTO else sink
        self.parent = _PARENT.get() if parent is _AUTO else parent
        self.identifier = self.started = self.parent_token = None
        self.exit_code = None

    def _start(self):
        if self.sink is None or self.sink.fd is None:
            return
        started = time.monotonic_ns()
        identifier = f"{os.getpid()}:{started}:{next(_SEQUENCE)}"
        row = dict(schema=SCHEMA, event="start", state="incomplete", phase=self.name,
                   id=identifier, parent=self.parent, pid=os.getpid(),
                   monotonic_ns=started, time_ns=time.time_ns())
        if self.sink.emit(row):
            self.identifier, self.started = identifier, started
            self.parent_token = _PARENT.set(identifier)

    def __enter__(self):
        previous = _PARENT.get()
        try:
            _quiet(self._start)
        except BaseException:
            # __exit__ is not invoked when entry itself is interrupted.
            _quiet(_PARENT.set, previous, unwinding=True)
            self.parent_token = None
            raise
        return self

    def _restore_parent(self):
        token, self.parent_token = self.parent_token, None
        if token is not None:
            _PARENT.reset(token)

    def _finish(self, exception_type):
        if self.identifier is None:
            return
        now = time.monotonic_ns()
        failed = exception_type is not None or self.exit_code not in (None, 0)
        row = dict(schema=SCHEMA, event="end", state="failed" if failed else "returned",
                   phase=self.name, id=self.identifier, parent=self.parent,
                   pid=os.getpid(), monotonic_ns=now, time_ns=time.time_ns(),
                   duration_seconds=(now - self.started) / 1_000_000_000)
        if exception_type is not None:
            row["exception_type"] = exception_type.__name__
        if self.exit_code is not None:
            row["exit_code"] = self.exit_code
        self.sink.emit(row)

    def __exit__(self, exception_type, exception, traceback):
        try:
            _quiet(self._finish, exception_type, unwinding=exception_type is not None)
        finally:
            _quiet(self._restore_parent, unwinding=exception_type is not None)
        return False


def phase(name):
    return _Phase(name)


def call(name, function, *args, **kwargs):
    with phase(name):
        return function(*args, **kwargs)


@contextmanager
def observe(output):
    """Enable a builder's explicit channel, excluding its immutable output."""
    inherited = _quiet(_inherited_sink, output)
    sink, parent = inherited if inherited is not None else (None, None)
    current_token = _CURRENT.set(sink)
    parent_token = _PARENT.set(parent)
    try:
        yield
    finally:
        unwinding = sys.exc_info()[0] is not None
        _quiet(_PARENT.reset, parent_token, unwinding=unwinding)
        _quiet(_CURRENT.reset, current_token, unwinding=unwinding)
        if sink is not None:
            _quiet(sink.close, unwinding=unwinding)


class command:
    """Observe an existing run_logged call without changing its protocol."""
    def __init__(self, directory, stem):
        self.sink = _quiet(_new_sink, Path(directory) / (stem + ".progress.jsonl"))
        self.stage = _Phase("ensure." + stem, self.sink)

    def __enter__(self):
        try:
            self.stage.__enter__()
            return self
        except BaseException:
            _quiet(self.stage._restore_parent, unwinding=True)
            if self.sink is not None:
                _quiet(self.sink.close, unwinding=True)
            raise

    @property
    def exit_code(self):
        return self.stage.exit_code

    @exit_code.setter
    def exit_code(self, value):
        self.stage.exit_code = value

    def _subprocess_options(self):
        environment = dict(os.environ)
        environment.pop(CHANNEL_ENV, None)
        descriptors = ()
        if self.sink is not None and self.sink.fd is not None and self.stage.identifier is not None:
            value = dict(fd=self.sink.fd, path=str(self.sink.path), parent=self.stage.identifier)
            encoded = _quiet(json.dumps, value)
            if encoded is not None:
                environment[CHANNEL_ENV] = encoded
                descriptors = (self.sink.fd,)
        return dict(env=environment, pass_fds=descriptors)

    def subprocess_options(self):
        # If even construction of the optional environment fails, the original
        # subprocess call still runs with its original default environment.
        return _quiet(self._subprocess_options) or {}

    def __exit__(self, exception_type, exception, traceback):
        try:
            self.stage.__exit__(exception_type, exception, traceback)
        finally:
            if self.sink is not None:
                _quiet(self.sink.close, unwinding=exception_type is not None)
        return False
