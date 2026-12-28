#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent retained native typed-FD contracts across flags and close_range.

This runner loads one already-qualified graph. It does not compile HIA or call
the authors' operation oracles. Expected payloads come from logical fixture
bytes; expected ownership changes use descriptor sets and aggregate OFD counts.
"""
from __future__ import annotations
import argparse
import collections
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import traceback

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Assertions are required")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
CONTEXT, OUTPUT = 1336192, 4096
ROWS, STATE, STATE_BYTES, MIRROR, REPLY = 192, 704, 8992, 9696, 18688
INIT = "native_ext2_dir_fd_init"
OPEN = "native_ext2_regular_fd_open_v1"
DISPATCH = "native_ext2_dir_fd_dispatch"
SCHEMA = "heptakernel.ext2-typed-fd-lifecycle-contracts.v1"

def word(raw, at):
    return struct.unpack_from("<Q", raw, at)[0]

def put(raw, at, *values):
    struct.pack_into("<" + "Q" * len(values), raw, at, *(v & MASK for v in values))

def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")

def decode(context):
    raw = context[STATE:STATE + STATE_BYTES]
    return {
        "fd": [list(struct.unpack_from("<4Q", raw, 32 * i)) for i in range(8)],
        "flags": [list(struct.unpack_from("<2Q", raw, 256 + 16 * i)) for i in range(8)],
        "ofd": [list(struct.unpack_from("<6Q", raw, 384 + 48 * i)) for i in range(8)],
        "payload": raw[768:],
    }

def materialize(before, state, *, reply=None):
    """Serialize the ownership result and its documented typed/cache mirrors."""
    after = bytearray(before)
    for i in range(8):
        put(after, STATE + 32 * i, *state["fd"][i])
        put(after, STATE + 256 + 16 * i, *state["flags"][i])
        put(after, STATE + 384 + 48 * i, *state["ofd"][i])
        ofd = state["ofd"][i]
        at = ROWS + 64 * i
        if ofd[1] == 0:
            after[at:at + 64] = bytes(64)
        else:
            put(after, at + 8, ofd[0], ofd[1])
    assert after[STATE + 768:STATE + STATE_BYTES] == state["payload"]
    after[MIRROR:MIRROR + STATE_BYTES] = after[STATE:STATE + STATE_BYTES]
    if reply is not None:
        after[REPLY:REPLY + 96] = bytes(96)
        put(after, REPLY, reply)
    return bytes(after)

def range_result(before, first, last, flags):
    first, last, flags = first & U32, last & U32, flags & U32
    state = decode(before)
    if first > last or flags & ~6:
        return -22, materialize(before, state, reply=-22)
    if flags & 2:
        return -95, materialize(before, state, reply=-95)
    selected = [i for i, fd in enumerate(state["fd"]) if first <= i <= last and fd[1]]
    if flags == 4:
        for i in selected:
            state["flags"][i][1] = 1
    else:
        removed = collections.Counter(state["fd"][i][1] - 1 for i in selected)
        exhausted = any(state["fd"][i][0] == MASK for i in selected)
        exhausted |= any(count > MASK - state["ofd"][index][0]
                         for index, count in removed.items())
        if exhausted:
            return -75, materialize(before, state, reply=-75)
        for i in selected:
            generation = state["fd"][i][0] + 1
            state["fd"][i] = [generation, 0, 0, 0]
            state["flags"][i] = [generation, 0]
        for index, count in removed.items():
            row = state["ofd"][index]
            row[0] += count
            row[5] -= count
            assert row[5] >= 0
            if row[5] == 0:
                row[1:] = [0] * 5
    return 0, materialize(before, state, reply=0)

def flags_result(before, fd, command, argument):
    fd, command = fd & U32, command & U32
    state = decode(before)
    if fd >= 8 or not state["fd"][fd][1]:
        return -9, before
    if command not in (1, 2):
        return -95, before
    if command == 1:
        result = state["flags"][fd][1]
    else:
        result = 0
        state["flags"][fd][1] = argument & 1
    return result, materialize(before, state, reply=result)

class Guarded:
    def __init__(self, raw, alignment):
        self.prefix = bytes((i * 67 + 29) & 255 for i in range(64 + alignment))
        self.suffix = bytes((i * 41 + 173) & 255 for i in range(64))
        self.length = len(raw)
        self.storage = ctypes.create_string_buffer(self.prefix + raw + self.suffix)
        self.address = ctypes.addressof(self.storage) + len(self.prefix)
    def read(self):
        return ctypes.string_at(self.address, self.length)
    def write(self, raw, offset=0):
        assert 0 <= offset <= self.length and len(raw) <= self.length - offset
        ctypes.memmove(self.address + offset, bytes(raw), len(raw))
    def guards(self):
        raw = bytes(self.storage)
        assert raw[:len(self.prefix)] == self.prefix
        assert raw[-len(self.suffix)-1:-1] == self.suffix and raw[-1:] == b"\0"

class Campaign:
    def __init__(self, functions, fix, data, initial_context, report, stream):
        self.functions, self.fix, self.data = functions, fix, data
        self.initial_context = initial_context
        self.report, self.stream = report, stream
        self.evidence = Path(stream.name).resolve().parent
        self.digest = hashlib.sha256()
        self.serial = 0
        self.image = self.context = self.output = None
        self.alignment = None
    def prepare(self, alignment):
        self.alignment = alignment
        self.image = Guarded(self.fix["image"], alignment)
        self.context = Guarded(self.initial_context(), alignment)
        self.output = Guarded(bytes((i * 73 + 211) & 255 for i in range(OUTPUT)), alignment)
    def request(self, nr, fd=0, argument=0, count=0, offset=0):
        raw = bytearray(128)
        put(raw, 0, nr)
        put(raw, 24, fd, argument, count, offset)
        self.context.write(raw)
    def invariants(self):
        raw = self.context.read()
        assert word(raw, 128) == int.from_bytes(b"DIROFD01", "little")
        assert word(raw, 136) == 1 and raw[144:192] == bytes(48)
        assert raw[STATE:STATE + STATE_BYTES] == raw[MIRROR:MIRROR + STATE_BYTES]
        state = decode(raw)
        counts = collections.Counter(fd[1] - 1 for fd in state["fd"] if fd[1])
        for i, (fd, flags) in enumerate(zip(state["fd"], state["flags"])):
            generation, obj, mode, reserved = fd
            assert 0 <= obj <= 8 and reserved == 0
            assert flags[0] == generation and flags[1] in (0, 1)
            if obj:
                assert mode == state["ofd"][obj - 1][3] == 1
            else:
                assert mode == 0 and flags[1] == 0
        for i, ofd in enumerate(state["ofd"]):
            assert ofd[5] == counts[i]
            typed = tuple(struct.unpack_from("<8Q", raw, ROWS + 64 * i))
            if not ofd[1]:
                assert ofd[1:] == [0] * 5 and typed == (0,) * 8
            else:
                assert ofd[0] > 0 and ofd[1] == 1 and ofd[3] == 1 and ofd[4] == 0
                assert typed == (3, ofd[0], 1, self.fix["inode"],
                                 self.fix["logical_size"], 0, 0, 0)
        return state
    def invoke(self, entry, expected, label, *, after, output=None, valid=True):
        before_image = self.image.read()
        before_output = self.output.read()
        wanted_output = before_output if output is None else output
        self.report["calls"]["attempted"] += 1
        self.report["native_call_attempts"] = self.report["calls"]["attempted"]
        pending = dict(ordinal=self.serial, label=label, entry=entry,
                       expected=expected & MASK, native_call_attempt=self.report["native_call_attempts"],
                       context_sha256=hashlib.sha256(self.context.read()).hexdigest())
        (self.evidence / "pending-call.json").write_text(json.dumps(pending, sort_keys=True) + "\n")
        (self.evidence / "report.json").write_text(json.dumps(self.report, sort_keys=True) + "\n")
        result = int(self.functions[entry](
            self.image.address, self.image.length,
            self.context.address, self.context.length,
            self.output.address, self.output.length))
        self.report["calls"]["returned"] += 1
        self.report["native_call_returns"] = self.report["calls"]["returned"]
        pending["result"] = result
        (self.evidence / "pending-call.json").write_text(json.dumps(pending, sort_keys=True) + "\n")
        (self.evidence / "report.json").write_text(json.dumps(self.report, sort_keys=True) + "\n")
        assert result == expected & MASK, (label, "return", result, expected & MASK)
        for allocation in (self.image, self.context, self.output):
            allocation.guards()
        assert self.image.read() == before_image == self.fix["image"], (label, "image")
        assert self.output.read() == wanted_output, (label, "output")
        actual = self.context.read()
        assert actual == after, (label, "whole-context", next(
            ((i, x, y) for i, (x, y) in enumerate(zip(actual, after)) if x != y), None))
        if valid:
            self.invariants()
        self.report["calls"]["passed"] += 1
        self.report["entries"][entry] = self.report["entries"].get(entry, 0) + 1
        family = label.split("/", 1)[0]
        self.report["families"][family] = self.report["families"].get(family, 0) + 1
        row = {"ordinal": self.serial, "label": label, "entry": entry,
               "alignment": self.alignment, "result": result,
               "context_sha256": hashlib.sha256(actual).hexdigest(),
               "output_sha256": hashlib.sha256(wanted_output).hexdigest()}
        line = json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"
        self.stream.write(line)
        self.digest.update(line.encode())
        self.serial += 1
        return result

    def initialize(self, alignment):
        self.prepare(alignment)
        before = self.context.read()
        after = bytearray(materialize(before, decode(before)))
        put(after, 128, int.from_bytes(b"DIROFD01", "little"), 1)
        return self.invoke(INIT, 0, "initialize/real-native-init", after=bytes(after))

    def open(self, flags=0):
        self.request(MASK, self.fix["inode"], flags)
        before = self.context.read()
        state = decode(before)
        fd = next(i for i, row in enumerate(state["fd"]) if not row[1])
        index = next(i for i, row in enumerate(state["ofd"]) if not row[1])
        generation = state["fd"][fd][0] + 1
        state["fd"][fd] = [generation, index + 1, 1, 0]
        state["flags"][fd] = [generation, int(bool(flags & 524288))]
        state["ofd"][index] = [state["ofd"][index][0] + 1, 1, 0, 1, 0, 1]
        typed = bytearray(before)
        put(typed, ROWS + index * 64, 3, state["ofd"][index][0], 1,
            self.fix["inode"], self.fix["logical_size"], 0, 0, 0)
        after = materialize(bytes(typed), state)
        return self.invoke(OPEN, fd, "open/real-native-regular-open", after=after)

    def duplicate(self, fd, destination=None, *, dup3=False, cloexec=False):
        nr = 32 if destination is None else (292 if dup3 else 33)
        flags = 524288 if cloexec else 0
        self.request(nr, fd, destination or 0, flags)
        before = self.context.read()
        state = decode(before)
        source = state["fd"][fd]
        assert source[1] and not (dup3 and destination == fd)
        target = (next(i for i, row in enumerate(state["fd"]) if not row[1])
                  if destination is None else destination)
        if target == fd:
            after = materialize(before, state, reply=target)
        else:
            old_object = state["fd"][target][1]
            source_object = source[1]
            generation = state["fd"][target][0] + 1
            state["fd"][target] = [generation, source_object, source[2], 0]
            state["flags"][target] = [generation, int(dup3 and cloexec)]
            if old_object != source_object:
                new = state["ofd"][source_object - 1]
                new[0] += 1
                new[5] += 1
                if old_object:
                    old = state["ofd"][old_object - 1]
                    old[0] += 1
                    old[5] -= 1
                    if not old[5]:
                        old[1:] = [0] * 5
            after = materialize(before, state, reply=target)
        return self.invoke(DISPATCH, target, "duplicate/syscall-" + str(nr), after=after)

    def close(self, fd):
        self.request(3, fd)
        before = self.context.read()
        state = decode(before)
        assert state["fd"][fd][1]
        expected, after = range_result(before, fd, fd, 0)
        return self.invoke(DISPATCH, expected, "close/single-descriptor", after=after)

    def flags(self, fd, command=1, argument=0, label="flags/get-or-set"):
        self.request(72, fd, command, argument)
        before = self.context.read()
        expected, after = flags_result(before, fd, command, argument)
        return self.invoke(DISPATCH, expected, label, after=after)

    def range(self, first, last, flags=0, label="range/retained-owner"):
        self.request(436, first, last, flags)
        before = self.context.read()
        expected, after = range_result(before, first, last, flags)
        return self.invoke(DISPATCH, expected, label, after=after)

    def seek(self, fd, offset, whence=0, label="seek/shared-position"):
        self.request(8, fd, offset, whence)
        before = self.context.read()
        state = decode(before)
        index = state["fd"][fd][1] - 1
        assert index >= 0 and whence in (0, 1)
        target = offset if whence == 0 else state["ofd"][index][2] + offset
        assert 0 <= target < self.fix["logical_size"]
        after = before
        expected = target
        if target != state["ofd"][index][2]:
            if state["ofd"][index][0] == MASK:
                expected = -75
            else:
                state["ofd"][index][0] += 1
                state["ofd"][index][2] = target
                after = materialize(before, state)
        return self.invoke(DISPATCH, expected, label, after=after)

    def read(self, fd, count, *, pread=None, label="read/retained-position"):
        self.request(0 if pread is None else 17, fd, MASK, count,
                     0 if pread is None else pread)
        before, old_output = self.context.read(), self.output.read()
        state = decode(before)
        after, out = before, old_output
        if pread is not None and pread > (1 << 63) - 1:
            expected = -22
        elif fd >= 8 or not state["fd"][fd][1]:
            expected = -9
        else:
            index = state["fd"][fd][1] - 1
            position = state["ofd"][index][2] if pread is None else pread
            prefix = self.data(self.fix, position, count)
            expected = len(prefix)
            if prefix and pread is None and state["ofd"][index][0] == MASK:
                expected = -75
            else:
                out = prefix + old_output[len(prefix):]
                if prefix and pread is None:
                    state["ofd"][index][0] += 1
                    state["ofd"][index][2] += len(prefix)
                    after = materialize(before, state)
        return self.invoke(DISPATCH, expected, label, after=after, output=out)

    def unchanged(self, nr, first, last, flags, code, label, *, valid=True):
        self.request(nr, first, last, flags)
        before = self.context.read()
        return self.invoke(DISPATCH, code, label, after=before, valid=valid)

    def patch_generations(self, *, fd=None, fd_generation=None,
                          object_index=None, ofd_generation=None):
        before = self.context.read()
        state = decode(before)
        if fd is not None:
            state["fd"][fd][0] = fd_generation
            state["flags"][fd][0] = fd_generation
        if object_index is not None:
            state["ofd"][object_index][0] = ofd_generation
        self.context.write(materialize(before, state))
        self.invariants()

    def retained_flow(self, alignment):
        self.initialize(alignment)
        assert self.open() == 0
        assert self.duplicate(0) == 1
        assert self.duplicate(0) == 2
        assert self.open() == 3
        self.flags(0, 2, MASK)
        assert self.flags(1) == 0
        self.flags(0, 2, 2)
        assert self.flags(0) == 0
        self.flags(0, 2, MASK)
        self.seek(0, 1017)
        self.read(1, 31, label="read/shared-across-block-boundary")
        self.read(2, 19, pread=7, label="pread/no-shared-position-change")
        assert self.seek(2, 0, 1) == 1048
        self.duplicate(0, 1, dup3=True, cloexec=True)
        self.range(1, 2, 4, "range/cloexec-preserves-shared-object")
        self.duplicate(3, 2)
        self.range(1, 1, 0, "range/partial-shared-close")
        self.read(0, 11, label="read/survivor-after-partial-close")
        self.range(2, 3, 0, "range/final-two-references-clear-typed-row")
        self.flags(2)
        self.read(3, 4, label="read/closed-descriptor-after-range")
        assert self.open() == 1
        self.read(1, 7, label="read/reused-slot-starts-at-zero")
        self.duplicate(0, 7, dup3=True, cloexec=True)
        self.range(0, U32, 4, "range/cloexec-all-live-with-holes")
        self.range(0, 6, 0, "range/retain-descriptor-seven")
        self.read(7, 23, label="read/high-slot-survives-range")
        assert self.seek(7, 0, 1) == 1082
        self.close(7)
        self.range(0, U32, 0, "range/empty-table")
        assert self.open() == 0
        self.read(0, 17, label="read/final-reference-reuse")
        self.range(0, U32)

    def boundary_flow(self):
        assert self.open() == 0
        assert self.duplicate(0) == 1
        self.flags((1 << 60) | 1, (1 << 48) | 2, MASK,
                   "flags/low32-fd-and-command")
        assert self.flags(0) == 0
        assert self.flags(1) == 1
        self.flags(1, 2, 2, "flags/unknown-argument-bits-ignored")
        self.flags(0, 3, 1, "flags/unsupported-command")
        self.flags(U32, 3, 1, "flags/bad-fd-precedes-command")
        self.range((1 << 61) | 1, (1 << 59) | 1, (1 << 57) | 4,
                   "range/three-low32-arguments")
        assert self.flags(0) == 0
        assert self.flags(1) == 1
        for first, last, flags in ((8, U32, 0), (U32, U32, 0),
                                   (8, U32, 4), (4, 3, 0),
                                   (0, U32, 8), (1, 0, 2),
                                   (0, U32, 2), (0, U32, 6)):
            self.range(first, last, flags, "boundary/range-arguments")
        self.unchanged((1 << 32) | 436, 0, U32, 0, -38,
                       "boundary/full-width-syscall-selector")
        self.read(0, 4, label="read/after-range-refusals")
        retained = self.context.read()
        bad = bytearray(retained)
        bad[MIRROR + 200] ^= 1
        self.context.write(bad)
        self.unchanged(436, 1, 0, 8, -5,
                       "boundary/owner-mirror-before-range-arguments", valid=False)
        self.context.write(retained)
        self.read(1, 2, label="read/after-restored-mirror-fixture")
        retained = self.context.read()
        bad = bytearray(retained)
        object_index = decode(retained)["fd"][0][1] - 1
        put(bad, ROWS + object_index * 64 + 24, 0)
        self.context.write(bad)
        self.unchanged(436, 0, U32, 4, -5,
                       "boundary/typed-binding-before-cloexec", valid=False)
        self.context.write(retained)
        self.range(0, U32)

    def terminal_flow(self):
        assert self.open() == 0
        assert self.duplicate(0) == 1
        state = decode(self.context.read())
        index = state["fd"][0][1] - 1
        old_fd_generation = state["fd"][0][0]
        self.patch_generations(fd=0, fd_generation=MASK)
        assert self.range(0, 1, 0, "terminal/fd-preflight-is-atomic") == (-75 & MASK)
        self.range(0, 1, 4, "terminal/cloexec-does-not-increment-fd-generation")
        assert self.flags(1) == 1
        self.read(1, 1, label="read/unselected-fd-generation-does-not-block-data")
        self.patch_generations(fd=0, fd_generation=old_fd_generation)
        self.patch_generations(object_index=index, ofd_generation=MASK - 1)
        assert self.range(0, 1, 0, "terminal/aggregate-ofd-headroom") == (-75 & MASK)
        self.read(1, 7, pread=13, label="pread/before-final-generation")
        self.range(0, 0, 0, "terminal/single-reference-fits-final-generation")
        self.flags(1, 2, 2)
        assert self.seek(1, 0, 1, "terminal/cursor-query-at-max-generation") == 1
        assert self.seek(1, 10, 0, "terminal/seek-mutation-refused") == (-75 & MASK)
        assert self.read(1, 4, label="terminal/read-mutation-refused") == (-75 & MASK)
        self.read(1, 5, pread=17, label="pread/final-generation-still-readable")
        self.range(1, 1, 4, "terminal/cloexec-at-max-ofd-generation")
        assert self.close(1) == (-75 & MASK)
        self.range(8, U32, 0, "terminal/empty-selection-needs-no-headroom")

    def reuse_flow(self, alignment):
        self.initialize(alignment)
        for cycle in range(12):
            assert self.open(524288 if cycle & 1 else 0) == 0
            assert self.duplicate(0) == 1
            self.flags(0, 2, cycle)
            self.range(0, 0, 4, "reuse/cloexec-single-descriptor")
            assert self.flags(1) == 0
            self.range(0, 0, 0, "reuse/close-original-keep-duplicate")
            self.read(1, cycle % 5 + 1, label="reuse/read-duplicate-after-close-range")
            self.close(1)
            state = self.invariants()
            assert not any(fd[1] for fd in state["fd"])
            assert not any(ofd[1] for ofd in state["ofd"])

    def execute(self):
        for alignment in (0, 1, 7):
            self.retained_flow(alignment)
            self.boundary_flow()
            self.terminal_flow()
            self.reuse_flow(alignment)
        return {"alignments": [0, 1, 7], "reuse_cycles": 36,
                "event_sha256": self.digest.hexdigest(), "observations": self.serial,
                "whole_context_comparisons": self.serial,
                "guarded_allocations_per_active_owner": 3}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--graph-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        raise SystemExit("Output must be a fresh directory")
    if output.is_relative_to(ROOT):
        raise SystemExit("Evidence output must be outside the source checkout")
    output.mkdir(parents=True, mode=0o700)
    report = {
        "schema": SCHEMA, "status": "RUNNING", "output": str(output),
        "calls": {"attempted": 0, "returned": 0, "passed": 0},
        "native_call_attempts": 0, "native_call_returns": 0,
        "entries": {}, "families": {}, "calls_finalized": False,
        "library_load_attempts": 0, "new_library_loads": 0,
        "admitted_library_loads": 0, "new_compiler_processes": 0,
        "new_guests": 0, "ordinary_user_allocations_only": True,
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
    }
    report_path = output / "report.json"
    save(report_path, report)
    loader = None
    try:
        import ext2_regular_read_owner_v1_cases as fixtures
        import ext2_dir_fd_owner_reference as bytes_fixture
        # Preserve the original process audit gate on Python versions whose
        # subprocess default otherwise emits a forbidden os.posix_spawn event.
        subprocess._USE_POSIX_SPAWN = False
        report["audited_subprocess_backend"] = "fork_exec"
        import test_ext2_regular_fd_read_dispatch_v1_enumeration as loader
        loader.AUDIT_PHASE = "graph-verification"
        import ext2_typed_fd_lifecycle_v1_build_support as build
        graph_path = args.graph_report.resolve()
        graph_raw = graph_path.read_bytes()
        graph = json.loads(graph_raw)
        assert graph["status"] == "COMPILED"
        build.verify(graph)
        exports = graph["binding"]["composition"]["exports"]
        assert {INIT, OPEN, DISPATCH} <= set(exports)
        fix = fixtures.fixture(1024)
        assert fix["block_size"] == 1024 and fix["fd"] == 0
        source_paths = {
            (ROOT / name).resolve() for name in loader.PROJECT_READS
            if not (ROOT / name).resolve().is_relative_to(output)
        }
        source_paths.update(Path(module.__file__).resolve()
                            for module in (fixtures, bytes_fixture, loader, build))
        source_paths.add(Path(__file__).resolve())
        source_paths |= build.local_imports({
            Path(module.__file__).resolve() for module in (fixtures, bytes_fixture, loader, build)
        } | {Path(__file__).resolve()})
        source_inputs = {str(path.relative_to(ROOT)): identity(path)
                         for path in sorted(source_paths)}
        snapshot = output / "source"
        snapshot.mkdir(mode=0o700)
        frozen_inputs = {}
        for path in sorted(source_paths):
            relative = path.relative_to(ROOT)
            captured = snapshot / relative
            captured.parent.mkdir(parents=True, exist_ok=True)
            captured.write_bytes(path.read_bytes())
            frozen_inputs[str(relative)] = identity(captured)
            assert captured.read_bytes() == path.read_bytes()
        report.update(
            graph_report=identity(graph_path), source_inputs=source_inputs,
            frozen_runner=identity(snapshot / Path(__file__).resolve().relative_to(ROOT)),
            frozen_source_inputs=frozen_inputs,
            expectations={
                "logical_payload": "fixtures.data over separately authored logical blocks",
                "native_seed": "actual init and actual regular-open calls",
                "ownership": "independent selected descriptor sets and aggregate OFD reference decrements",
                "retained_followups": ["read", "pread64", "seek", "dup", "dup2", "dup3", "close", "reopen"],
                "operation_oracle_calls": 0,
                "range_errors": "whole canonical, typed, mirror and unrelated context byte comparison",
            },
        )
        save(report_path, report)
        loader.AUDIT_PHASE = "native"
        with (output / "events.jsonl").open("w") as stream:
            with loader.frozen_library(Path(graph["graph"]["linked"]["path"]), output, report,
                                       export_names=exports) as (functions, receipt):
                campaign = Campaign(functions, fix, fixtures.data, bytes_fixture.context,
                                    report, stream)
                report["campaign"] = campaign.execute()
        report["calls_finalized"] = True
        counts = report["calls"]
        assert counts["attempted"] == counts["returned"] == counts["passed"]
        assert report["native_call_attempts"] == report["native_call_returns"] == counts["passed"]
        assert counts["passed"] == report["campaign"]["observations"]
        assert counts["passed"] == sum(report["entries"].values()) == sum(report["families"].values())
        assert report["library_load_attempts"] == report["new_library_loads"] == report["admitted_library_loads"] == 1
        loader.AUDIT_PHASE = "graph-verification"
        build.verify(graph)
        assert graph_path.read_bytes() == graph_raw
        for name, recorded in source_inputs.items():
            assert identity(ROOT / name) == recorded, name
            assert identity(snapshot / name) == frozen_inputs[name], name
            assert (snapshot / name).read_bytes() == (ROOT / name).read_bytes(), name
        missing = {
            name for name in loader.PROJECT_READS
            if not (ROOT / name).resolve().is_relative_to(output)
        } - set(source_inputs)
        assert not missing, sorted(missing)
        assert len(loader.NATIVE_EVENTS) == 1
        report["new_decoder_processes"] = len(loader.PROCESS_EVENTS)
        report["processes"] = loader.PROCESS_EVENTS
        report["native_library_events"] = loader.NATIVE_EVENTS
        report["artifacts"] = {
            str(path.relative_to(output)): identity(path)
            for path in sorted(output.rglob("*"))
            if path.is_file() and path != report_path
        }
        report["status"] = "PASS"
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        if loader is not None:
            report["processes"] = loader.PROCESS_EVENTS
            report["native_library_events"] = loader.NATIVE_EVENTS
    finally:
        save(report_path, report)
    print(json.dumps({"status": report["status"], "calls": report["calls"],
                      "report": str(report_path)}, sort_keys=True))
    if report["status"] != "PASS":
        raise SystemExit(1)

if __name__ == "__main__":
    main()
