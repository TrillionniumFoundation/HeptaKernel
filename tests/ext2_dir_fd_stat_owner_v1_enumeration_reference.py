#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Four-buffer reference for the ordinary directory fstat/enumeration graph.

The existing metadata and DIRENUM1 models remain independent of HIA.  This
adapter only composes them over one retained image/owner/system/stat allocation
set.  Copy-completion reports are explicit scripted transport inputs; no user
pointer access, copyout, native execution or guest is modeled here.
"""
from __future__ import annotations
import struct
import sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit("directory stat/enumeration reference requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_dir_fd_stat_owner_v1_reference as stat_model
import ext2_dir_owned_enumeration_reference as enum_model

fd = stat_model.owner
MASK = fd.MASK
CONTEXT, SYSTEM, STAT_OUTPUT = fd.CONTEXT, enum_model.SYSTEM, fd.OUTPUT
INIT, OPEN, DISPATCH = fd.EXPORTS
PROBE, REPLAY = enum_model.PROBE, enum_model.REPLAY
EXPORTS = (*fd.EXPORTS, PROBE, REPLAY)
BUFFER_NAMES = ("image", "owner", "system", "stat_output")

class ProtocolPrecondition(ValueError):
    """The new composition never calls an owner observer while READY."""

def buffers(image, owner, system, stat_output):
    return tuple(bytes(value) for value in (image, owner, system, stat_output))

def owner_phase_allowed(owner):
    if len(owner) == CONTEXT and enum_model.protocol(owner) not in ("FRESH", enum_model.DONE):
        raise ProtocolPrecondition("owner calls require FRESH or DONE, never READY/FATAL")

def expected(exported, image, owner, system, stat_output, *, linear_return, linear_payload):
    """Return (u64 result, complete four-buffer tuple); call no native function."""
    before = buffers(image, owner, system, stat_output)
    if exported in fd.EXPORTS:
        owner_phase_allowed(owner)
        result, next_owner, next_stat = stat_model.oracle(exported, image, owner, stat_output,
            linear_return=linear_return, linear_payload=linear_payload)
        after = buffers(image, next_owner, system, next_stat)
        assert after[2] == before[2]
        if exported == DISPATCH and len(owner) == CONTEXT and fd.get(owner) == 5:
            assert next_owner == owner
            if result == 0:
                assert next_stat[144:] == stat_output[144:]
            else:
                assert next_stat == stat_output
    elif exported in (PROBE, REPLAY):
        result, next_owner, next_system = enum_model.expected(exported, image, owner, system,
            linear_return=linear_return, linear_payload=linear_payload)
        after = buffers(image, next_owner, next_system, stat_output)
        assert after[3] == before[3]
    else:
        raise ValueError("unknown graph entry: " + str(exported))
    assert after[0] == before[0]
    assert 0 <= result <= MASK
    return result, after

def request_input(before, *, nr, descriptor=0, argument=0, count=0):
    """Explicit caller writes: only request word 0 and words 3..5."""
    owner_phase_allowed(before[1])
    changed = fd.request(before[1], nr, descriptor, argument, count)
    patches = ((1, 0, changed[:8]), (1, 24, changed[24:48]))
    return apply_patches(before, patches), patches

def completed_input(before, payload, *, records=None, zero=False):
    """Script an exact whole-record completion; never perform any copy."""
    assert enum_model.protocol(before[1]) == enum_model.READY
    rows = enum_model.candidate_records(before[0], before[1], payload)
    assert rows
    candidate = enum_model.pget(before[1], "candidate_result")
    if zero:
        assert records is None
        completed, fault = 0, 1
    elif records is None:
        completed, fault = candidate, 0
    else:
        assert 0 < records < len(rows)
        completed = sum(row["reclen"] for row in rows[:records])
        assert 0 < completed < candidate
        fault = 1
    changed = enum_model.copy_result(before[1], completed, fault)
    at = enum_model.PROTOCOL + enum_model.FIELDS["completed_bytes"]
    patches = ((1, at, changed[at:at + 16]),)
    return apply_patches(before, patches), patches

def apply_patches(before, patches):
    """Only declared small transport writes; no whole-owner fixture reset."""
    assert len(before) == 4
    after = list(before)
    for index, offset, data in patches:
        assert index == 1
        assert (offset, len(data)) in ((0, 8), (24, 24),
            (enum_model.PROTOCOL + enum_model.FIELDS["completed_bytes"], 16))
        raw = bytearray(after[index])
        assert 0 <= offset <= len(raw) - len(data)
        raw[offset:offset + len(data)] = data
        after[index] = bytes(raw)
    return tuple(after)

def descriptor(owner, number):
    """Read the unchanged tuple model's FD/OFD identity and reference count."""
    state = fd.decode(owner[fd.STATE:fd.STATE + fd.STATE_BYTES])
    assert 0 <= number < 8
    entry = state["fd"][number]
    if entry[1] == 0:
        return None
    index = entry[1] - 1
    generation, inode, cursor, mode, append, refs = state["ofd"][index]
    return dict(index=index, generation=generation, carrier_inode=inode,
                cursor=cursor, mode=mode, append=append, references=refs,
                fd_generation=entry[0])

def directory_records(image, payload):
    """All live filesystem rows, including non-UTF8 names and opaque cookies."""
    block, inodes, feature = fd.coordinator.metadata(image)
    rows = [r for r in fd.coordinator.model.parse_directory(payload, block, inodes) if r["inode"]]
    return tuple((row["inode"],
                  rows[index + 1]["offset"] if index + 1 < len(rows) else len(payload),
                  row["name"], fd.coordinator.model.dtype(row["raw_type"], feature))
                 for index, row in enumerate(rows))

def emitted_records(system, byte_count):
    """Independent linux_dirent64 reader; padding is not part of the name."""
    assert 0 <= byte_count <= 4096
    raw = system[enum_model.TRANSFER:enum_model.TRANSFER + byte_count]
    rows, offset = [], 0
    while offset < len(raw):
        assert len(raw) - offset >= 24
        inode, cookie, reclen, dtype = struct.unpack_from("<QQHB", raw, offset)
        assert reclen >= 24 and reclen % 8 == 0 and reclen <= len(raw) - offset
        end = raw.find(b"\0", offset + 19, offset + reclen)
        assert end >= offset + 19
        rows.append((inode, cookie, raw[offset + 19:end], dtype))
        offset += reclen
    assert offset == byte_count
    return tuple(rows)

def expected_row(row):
    return expected(row["exported"], *row["input"],
                    linear_return=row["linear_return"], linear_payload=row["linear_payload"])
