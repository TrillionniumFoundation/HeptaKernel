#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Scoped execution audit for saved UCS-2 replay and static stack decoding.

The original decoder remains unchanged. Only its exact subprocess invocation
over the complete text of a bound ELF is allowed. This guards the reviewed
qualification path; it is not a sandbox for arbitrary Python code.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

if not __debug__:
    raise SystemExit("Replay execution audit requires assertions")

_ACTIVE = None


class ReplayExecutionDenied(RuntimeError):
    pass


def _require(value, message):
    if not value:
        raise ValueError(message)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=_sha(raw))


def _elf_text(path):
    raw = Path(path).read_bytes()
    _require(len(raw) >= 64 and raw[:7] == b"\x7fELF\x02\x01\x01", "ELF64 little-endian input required")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    _require(header[1:4] == (3, 62, 1), "An x86-64 shared object is required")
    offset, width, count, names_index = header[6], header[11], header[12], header[13]
    _require(width == 64 and 0 < names_index < count and offset + count * width <= len(raw),
             "Invalid ELF section table")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, offset + index * width) for index in range(count)]
    names = sections[names_index]
    _require(names[1] == 3 and names[4] + names[5] <= len(raw), "Invalid ELF section names")
    table = raw[names[4]:names[4] + names[5]]
    matches = []
    for section in sections:
        _require(section[0] < len(table), "ELF section name escapes table")
        end = table.find(b"\0", section[0])
        _require(end >= section[0], "Unterminated ELF section name")
        if table[section[0]:end] == b".text":
            _require(section[1] == 1 and section[2] == 6 and section[5] > 0 and
                     section[4] + section[5] <= len(raw), "Invalid complete ELF text")
            matches.append((section[3], raw[section[4]:section[4] + section[5]]))
    _require(len(matches) == 1, "Exactly one complete text section is required")
    return matches[0]


def deny_subject_execution(operation):
    """Call before the harness's library-load and FFI-entry boundaries."""
    if _ACTIVE is not None:
        _ACTIVE.reject("subject-execution-boundary", str(operation))


class ReplayAudit:
    def __init__(self, libraries, decoder, decoder_function, *, event_path=None):
        _require(type(libraries) is dict and libraries, "Bound static-decoder inputs are required")
        _require(type(decoder) is dict and _identity(decoder["path"]) == decoder,
                 "Pinned static decoder identity differs")
        self.decoder = dict(decoder)
        self.decoder_function = decoder_function
        self.decoder_code = decoder_function.__code__
        _require(self.decoder_code.co_name == "decode", "Original decoder function required")
        self.decoder_source = _identity(self.decoder_code.co_filename)
        self.subjects, self.allowed = {}, {}
        for name, path in sorted(libraries.items()):
            _require(type(name) is str and name, "Named ELF inputs required")
            base, text = _elf_text(path)
            row = dict(file=_identity(path), text_base=base, text_bytes=len(text), text_sha256=_sha(text))
            self.subjects[name] = row
            self.allowed.setdefault((base, len(text), _sha(text)), []).append(name)
        self.events, self.rejections = [], []
        self.active = False
        self.scope_completed = False
        self.stream = None
        self.event_path = None if event_path is None else Path(event_path).resolve()

    def __enter__(self):
        global _ACTIVE
        _require(_ACTIVE is None and not self.active, "Nested replay audits are not supported")
        if self.event_path is not None:
            self.stream = self.event_path.open("x")
        self.previous_spawn = subprocess._USE_POSIX_SPAWN
        subprocess._USE_POSIX_SPAWN = False
        self.active = True
        _ACTIVE = self
        try:
            sys.addaudithook(self.audit)
        except BaseException:
            self.active = False
            _ACTIVE = None
            subprocess._USE_POSIX_SPAWN = self.previous_spawn
            if self.stream is not None:
                self.stream.close()
            raise
        return self

    def __exit__(self, kind, value, traceback):
        global _ACTIVE
        self.scope_completed = kind is None
        self.active = False
        _ACTIVE = None
        subprocess._USE_POSIX_SPAWN = self.previous_spawn
        if self.stream is not None:
            self.stream.close()
        return False

    def _save_event(self, row):
        if self.stream is not None:
            self.stream.write(json.dumps(row, sort_keys=True) + "\n")
            self.stream.flush()

    def reject(self, event, reason):
        row = dict(event=event, reason=reason, allowed=False)
        self.rejections.append(row)
        self._save_event(row)
        raise ReplayExecutionDenied(reason)

    def _inside_original_decoder(self):
        frame = sys._getframe(1)
        try:
            while frame is not None:
                if frame.f_code is self.decoder_code:
                    return True
                frame = frame.f_back
            return False
        finally:
            del frame

    def audit(self, event, arguments):
        if not self.active:
            return
        if event == "subprocess.Popen":
            try:
                row = self._admit_decoder(arguments)
            except (ValueError, OSError, KeyError, TypeError, IndexError) as error:
                self.reject(event, str(error))
            self.events.append(row)
            self._save_event(row)
            return
        if event.startswith("ctypes."):
            self.reject(event, "ctypes loading, symbol lookup and native entry operations are forbidden during replay")
        if event in ("os.system", "os.exec", "os.posix_spawn", "os.posix_spawnp", "os.fork",
                     "os.forkpty", "pty.spawn", "mmap.__new__"):
            self.reject(event, "Only the original static decoder subprocess is allowed during replay")

    def _admit_decoder(self, arguments):
        _require(self._inside_original_decoder(), "Subprocess caller is not the original static decoder")
        _require(self.decoder_function.__code__ is self.decoder_code and
                 _identity(self.decoder_source["path"]) == self.decoder_source,
                 "Original static decoder source or function changed")
        _require(len(arguments) == 4, "Unexpected subprocess audit arguments")
        executable, argv, cwd, environment = arguments
        _require(type(argv) in (list, tuple) and len(argv) == 13 and
                 all(type(value) in (str, bytes) for value in argv), "Unexpected decoder command shape")
        argv = list(map(os.fsdecode, argv))
        _require(_identity(os.fsdecode(executable)) == self.decoder and _identity(argv[0]) == self.decoder,
                 "Subprocess executable is not the pinned static decoder")
        _require(cwd is None and environment is None, "Original decoder environment/cwd contract changed")
        options = ["-D", "-z", "-w", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", "--insn-width=16"]
        _require(argv[1:11] == options, "Unexpected static decoder options")
        raw_base = argv[11].removeprefix("--adjust-vma=")
        _require(argv[11].startswith("--adjust-vma=") and raw_base.isdecimal() and
                 str(int(raw_base)) == raw_base, "Static decoder base is not canonical")
        base = int(raw_base)
        path = Path(argv[12])
        _require(path.is_absolute() and path.name == "text.bin" and
                 path.parent.name.startswith("hepta-boot-stack-") and not path.is_symlink(),
                 "Static decoder input is not its original temporary snapshot")
        raw = path.read_bytes()
        key = (base, len(raw), _sha(raw))
        _require(key in self.allowed, "Static decoder input is not complete bound ELF text")
        return dict(event="subprocess.Popen", allowed=True, executable=dict(self.decoder),
                    argv=argv, cwd=cwd, environment=environment,
                    text_base=base, text_bytes=len(raw), text_sha256=key[2],
                    matching_subjects=list(self.allowed[key]))

    def receipt(self):
        _require(_identity(self.decoder["path"]) == self.decoder, "Static decoder changed during replay")
        _require(_identity(self.decoder_source["path"]) == self.decoder_source,
                 "Static decoder source changed during replay")
        for row in self.subjects.values():
            _require(_identity(row["file"]["path"]) == row["file"], "Bound ELF changed during replay")
        return dict(schema="heptakernel.ucs2-saved-replay-execution-audit.v1",
                    scope_completed=self.scope_completed, active=self.active,
                    decoder=dict(self.decoder), decoder_source=dict(self.decoder_source),
                    subjects=self.subjects, subprocess_backend="fork_exec",
                    static_decoder_subprocess_attempts=len(self.events),
                    static_decoder_events=list(self.events), rejected_attempts=len(self.rejections),
                    rejected_events=list(self.rejections), new_subject_compiler_processes=0,
                    new_ctypes_library_loads=0, new_subject_entry_calls=0,
                    event_log=None if self.event_path is None else _identity(self.event_path))
