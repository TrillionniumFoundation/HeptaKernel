#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite wait4 expected data for a future actual ordinary32 provider image.

This module never loads or calls native code, runs a compiler/reference, or
imports an old fixture. Its six-field cases fit the frozen compare_one_case
adapter. The owner must separately establish image/policy/pointer/transport
custody and invoke that adapter once per case without retry.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import struct

SOURCE_PINS = {
    "source": {
        "path": "src/x86_vfs_frame_bridge_wait4_nochild.hepta.in",
        "mode": 420,
        "bytes": 208671,
        "sha256": "0c2b6459d0f6ccb4cdc0d95ff0d04b8f5579cc9ceca19ee0fbdca856054e45c0",
        "git_blob": "70007fdab798d2822579e9cf9b496fd9869577bd"
    },
    "fixture": {
        "path": "tests/linux_wait4_nochild_frame_native.c",
        "mode": 420,
        "bytes": 16324,
        "sha256": "38f9bdf40d1849dfac93ec739ec8ac4f3cbc2c25c3bfda930f26783407eeeb9b",
        "git_blob": "7b79b154b8764ffdaad1bf0e29162d14ad3ff31c"
    },
    "reference": {
        "path": "tests/linux_wait4_nochild_reference.h",
        "mode": 420,
        "bytes": 3804,
        "sha256": "3d031fdc1b987f8b2416f50a744745e64cb52ce0a12d91afd7496e82c1f212cb",
        "git_blob": "68e00cfc84c188aee16325e9b513afddb4ce7929"
    },
    "candidate_abi": {
        "path": "compatibility/x86-vfs-frame-bridge-wait4-nochild-candidate.json",
        "mode": 420,
        "bytes": 10740,
        "sha256": "a037980f6f4fee504241f49be386d4725084690eef10f042ef36531f686a7e44",
        "git_blob": "19718e8d4fc6aef2f3cf78ba2cd403f33f6ff832"
    },
    "staging": {
        "path": "src/x86_vfs_user_staging.hepta",
        "mode": 420,
        "bytes": 2047,
        "sha256": "1eb74b0d89fcbd405f5e2d6351a4c06f2e361f90c90d9b2f424632e7e0a2d994",
        "git_blob": "47e8ca45a5213c624361cd0c14de2f013d3af499"
    },
    "policy": {
        "path": "validation/native-wait4-nochild-candidate-8180/default-policy-source-binding.json",
        "mode": 420,
        "bytes": 19767,
        "sha256": "bfa455e14c7c896d04bb08b71ab0a6e56a5831da95f26b0123e4d67f913bcc81",
        "git_blob": "e254ea46cdc6018f4fa9f836f31e332c5aad32a6"
    },
    "comparator": {
        "path": "tools/ordinary32_preserved_cases.py",
        "mode": 420,
        "bytes": 13233,
        "sha256": "18ac007f256e8253004ae1f3859637eef29cc109f6d16bb31890ecdd54d97258",
        "git_blob": "584cacc73d402eac27b28ea53a2f88b74acad48a"
    }
}
REQUIRED_ASSUMPTIONS = {
    "single_bsp": True,
    "pid": 1,
    "tid": 1,
    "parent_pid": 0,
    "incarnation": 1,
    "epoch": 1,
    "no_children": True,
    "no_adoption": True,
    "no_ptrace_children": True,
    "no_task_switching": True,
    "no_process_creation": True,
    "no_threads": True,
    "exclusive_roots": True,
    "no_nested_entry": True,
    "no_concurrent_owner": True
}
MASK = (1 << 64) - 1
LOW32 = (1 << 32) - 1
ROOT_BYTES = (160, 4096, 13712)
WORK_AT, WORK_BYTES = 320, 544
SAVED_AT, ADAPTER_AT, PROCESS_AT = 13536, 13664, 13680
CAPTURE_OFFSETS = (112, 104, 64, 72, 80, 88, 56, 48, 40, 24, 16, 8, 0, 96, 32, 144)
ALLOWED_OPTIONS = 0xe000000b
FLAGS_ALLOWED, FLAGS_REQUIRED = 2428887, 0x202
CARRIERS = (0, 0x0000000100000000, 0x89abcdef00000000, 0xffffffff00000000)
PIDS = (0, 1, 2, 17, 1024, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffe, 0xffffffff)
LEGAL_BITS = (1, 2, 8, 0x20000000, 0x40000000, 0x80000000)
REUSE_PIDS = (0xffffffff, 1, 0x80000000, 0, 2, 0xfffffffe, 0x7fffffff, 0xffffffff)
REUSE_OPTIONS = (0, 1, 0, 1, 4, 2, 0xe000000b, 0)
IDENTITIES = (39, 186, 110, 102, 104, 107, 108)
ORDINARY_NUMBERS = (0, 2, 3, 8, 17, 32, 9999)
BASE_CASES, PRECEDENCE_CASES, MAX_ANCHORS = 6056, 8, 64
MAX_CASES = BASE_CASES + PRECEDENCE_CASES + 3 * MAX_ANCHORS
MAX_EXPECTED_ROOT_BYTES = MAX_CASES * 2 * sum(ROOT_BYTES)


def need(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def verify_sources(repo):
    """Read fixed source files only; this does not generate or execute cases."""
    repo = Path(repo).absolute()
    need(repo.resolve(strict=True) == repo and repo.is_dir(), "canonical repository root")
    rows = {}
    for role, expected in SOURCE_PINS.items():
        path = repo / expected["path"]
        need(path.resolve(strict=True) == path and not path.is_symlink(), "canonical fixed source")
        before = path.lstat()
        fields = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
             stat.S_IMODE(before.st_mode) == 0o644 and before.st_size == expected["bytes"] <= 512 << 10,
             "bounded regular fixed source mode/size")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            need(fields(os.fstat(fd)) == fields(before), "stable opened source")
            pieces, remaining = [], before.st_size
            while remaining:
                piece = os.read(fd, min(65536, remaining))
                need(piece, "whole source read")
                pieces.append(piece)
                remaining -= len(piece)
            need(os.read(fd, 1) == b"" and fields(os.fstat(fd)) == fields(before) == fields(path.lstat()),
                 "complete source EOF and custody")
            raw = b"".join(pieces)
        finally:
            os.close(fd)
        actual = identity(raw)
        need(all(actual[key] == expected[key] for key in ("bytes", "sha256", "git_blob")),
             "complete source identity: " + role)
        rows[role] = {"path": str(path), "mode": 0o644, "stat": list(fields(before)), **actual}
    return {"schema": "heptakernel.ordinary32-wait4-case-source-readback.v1",
            "status": "SOURCE_IDENTITIES_VERIFIED_DATA_ONLY", "sources": rows,
            "native_image_qualified": False, "runtime_policy_qualified": False,
            "C_reference_executed": False, "full_linux_acceptance": "HOLD"}


def assumptions_checked(assumptions):
    need(type(assumptions) is dict and set(assumptions) == set(REQUIRED_ASSUMPTIONS) and
         all(type(assumptions[key]) is type(value) and assumptions[key] == value
             for key, value in REQUIRED_ASSUMPTIONS.items()),
         "explicit single-BSP PID1 empty-child model assumptions")
    # This checks a model declaration, not proof of an executing kernel policy.
    return assumptions


def user_address_checked(address):
    need(type(address) is int and 4096 <= address < (1 << 47) - ROOT_BYTES[1] and
         address % 16 == 0, "explicit aligned user-root address carrier")
    # Actual allocation ownership/address equality is the external owner's duty.
    return address


def physical_roots(roots):
    need(type(roots) is tuple and len(roots) == 3 and
         all(type(value) is bytes and len(value) == ROOT_BYTES[index] for index, value in enumerate(roots)),
         "complete immutable raw160/user4096/context13712 roots")
    return roots


def logical_lengths(lengths):
    need(type(lengths) is tuple and len(lengths) == 3 and
         all(type(value) is int and 0 <= value <= ROOT_BYTES[index] + 1
             for index, value in enumerate(lengths)), "bounded logical lengths")
    return lengths


def word(raw, at):
    return struct.unpack_from("<Q", raw, at)[0]


def put_word(raw, at, value):
    struct.pack_into("<Q", raw, at, value & MASK)


def signed_low32(value):
    low = value & LOW32
    return low if low < 1 << 31 else low - (1 << 32)


def reference_errno(pid, options):
    """Independent integer contract of pinned C front end + empty do_wait.

    No C function or real Linux task/scheduler is invoked by this calculation.
    """
    need(type(pid) is int and type(options) is int and 0 <= pid <= MASK and 0 <= options <= MASK,
         "whole unsigned64 argument carriers")
    option32 = options & LOW32
    if option32 & (LOW32 ^ ALLOWED_OPTIONS):
        return -22
    if signed_low32(pid) == -(1 << 31):
        return -3
    return -10


def subset_errno(pid, options):
    result = reference_errno(pid, options)
    if result != -10:
        return result
    pid32 = signed_low32(pid)
    return -10 if (options & LOW32) in (0, 1) and (pid32 == -1 or pid32 > 0) else -38


def capture_status(raw):
    if word(raw, 128) != 0x43 or word(raw, 152) != 0x3b:
        return 3
    if not (4096 <= word(raw, 120) < 1 << 47 and 4096 <= word(raw, 144) < 1 << 47):
        return 4
    flags = word(raw, 136)
    if flags & FLAGS_REQUIRED != FLAGS_REQUIRED or flags & FLAGS_ALLOWED != flags:
        return 5
    if word(raw, 96) != word(raw, 120) or word(raw, 32) != flags:
        return 6
    return 0


def wait_scratch(pid, options, result):
    """Byte-for-byte declared scratch formula from C wait_work_expected."""
    work = bytearray(WORK_BYTES)
    struct.pack_into("<4Q", work, 0, 1, 1, 1, 1)
    put_word(work, 32, pid)
    put_word(work, 40, options)
    struct.pack_into("<6Q", work, 64, 3544386011129792840, 1, 1, 1, 1, 1)
    if result == -10:
        pid32 = pid & LOW32
        struct.pack_into("<8Q", work, 192, 1, 1, 1, 1,
                         0 if pid32 == LOW32 else 1, 0 if pid32 == LOW32 else pid32,
                         options & LOW32, 0)
        struct.pack_into("<8Q", work, 256, 3544421242746521928, 1, 64, 128, 288, 2, (-10) & MASK, 0)
        work[320:384] = work[192:256]
        work[384:512] = work[64:192]
        put_word(work, 520, 1)
    return bytes(work)


def expected_entry(before, lengths, assumptions):
    """Expected complete roots for wait4/identity/refusal data, not native output."""
    assumptions_checked(assumptions)
    raw, user, context = physical_roots(before)
    logical_lengths(lengths)
    if lengths != ROOT_BYTES:
        return 1, before
    if any(word(context, PROCESS_AT + offset) for offset in (0, 8, 16, 24)):
        return 17, before
    next_context = bytearray(context)
    next_context[ADAPTER_AT:PROCESS_AT] = bytes(16)
    status = capture_status(raw)
    if status:
        return status, (raw, user, bytes(next_context))
    for index, source in enumerate(CAPTURE_OFFSETS):
        next_context[SAVED_AT + index * 8:SAVED_AT + (index + 1) * 8] = raw[source:source + 8]
    number = word(raw, 112) & LOW32
    if number == 61:
        pid, options = word(raw, 72), word(raw, 88)
        result = subset_errno(pid, options)
        next_context[WORK_AT:WORK_AT + WORK_BYTES] = wait_scratch(pid, options, result)
    else:
        need(number in IDENTITIES, "oracle scope is wait4, retained identities and outer refusals")
        result = 1 if number in (39, 186) else 0
    struct.pack_into("<2Q", next_context, ADAPTER_AT, 1, result & MASK)
    next_raw = bytearray(raw)
    put_word(next_raw, 112, result)
    expected = (bytes(next_raw), user, bytes(next_context))
    need(expected[0][:112] == raw[:112] and expected[0][120:] == raw[120:] and expected[1] == user,
         "only raw RAX is published; no status/rusage copyout")
    if number == 61:
        need(expected[2][:WORK_AT] == context[:WORK_AT] and
             expected[2][WORK_AT + WORK_BYTES:SAVED_AT] == context[WORK_AT + WORK_BYTES:SAVED_AT] and
             expected[2][PROCESS_AT:] == context[PROCESS_AT:],
             "whole namespace/packet, remaining arena, VFS state and process record preserved")
    else:
        need(expected[2][:SAVED_AT] == context[:SAVED_AT] and expected[2][PROCESS_AT:] == context[PROCESS_AT:],
             "original identity path leaves all work and VFS bytes unchanged")
    return 0, expected


def make_case(index, label, before, lengths, assumptions):
    need(type(index) is int and 0 <= index < MAX_CASES and type(label) is str and
         0 < len(label.encode("utf-8")) <= 256 and "\0" not in label, "finite adapter index/label")
    status, expected = expected_entry(before, lengths, assumptions)
    return {"index": index, "label": label, "lengths": lengths, "before": before,
            "expected_status": status, "expected": expected}


def pattern_payload(size, seed):
    # C fills the whole box starting at its16-byte prefix. Its payload has this
    # 256-byte period; this exact arithmetic avoids a per-byte large allocation.
    period = bytes(((index + 16) * 37 + seed * 19 + 0x5d) & 255 for index in range(256))
    return (period * ((size + 255) // 256))[:size]


def fresh_data(seed):
    user = pattern_payload(ROOT_BYTES[1], seed + 1)
    context = bytearray(pattern_payload(ROOT_BYTES[2], seed + 2))
    context[PROCESS_AT:] = bytes(32)
    return user, bytes(context)


def make_frame(number, pid, options, seed, user_address):
    user_address_checked(user_address)
    need(all(type(value) is int and 0 <= value <= MASK for value in (number, pid, options)) and
         type(seed) is int and 0 <= seed < 1 << 32, "bounded original frame arguments")
    raw = bytearray(struct.pack("<20Q", *(0xd6e8feb86659fd93 ^ ((0x0102040810204080 * index) & MASK)
                                          for index in range(20))))
    status = user_address + (4092 if seed & 2 else 32) if seed & 1 else 0
    usage = user_address + (3952 if seed & 1 else 256) if seed & 2 else 0
    for at, value in ((112, number), (72, pid), (88, options), (80, status), (40, usage),
                      (120, 0x40000180), (96, 0x40000180), (128, 0x43), (136, 0x202),
                      (32, 0x202), (144, 0x40002f80), (152, 0x3b)):
        put_word(raw, at, value)
    return bytes(raw)


def option_corpus():
    values = []
    for bits in range(64):
        value = 0
        for index, bit in enumerate(LEGAL_BITS):
            if (bits >> index) & 1:
                value |= bit
        values.append(value)
    for bit in range(32):
        mask = 1 << bit
        if mask & ALLOWED_OPTIONS:
            continue
        for base in (0, 1, ALLOWED_OPTIONS):
            values.append(mask | base)
    need(len(values) == 142 and len(set(values)) == 142, "original complete142-option corpus")
    return tuple(values)


def wait_descriptors():
    """Original6000 wait argument/seed/reset descriptors, in original C order."""
    seed = 1
    options = option_corpus()
    for p, pid in enumerate(PIDS):
        for o, option in enumerate(options):
            for h in range(4):
                yield (f"wait4-ordinary/pid-option/{p:02d}/{o:03d}/{h}",
                       CARRIERS[h] | 61, CARRIERS[h] | pid,
                       CARRIERS[(h + 1) & 3] | option, seed, seed)
                seed += 1
    state = 0xa0761d6478bd642f
    for index in range(256):
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK
        pid = state
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK
        option = state
        if index & 3 == 0:
            option = (option & 0xffffffff00000000) | (option & 1)
        if index & 3 == 1:
            option = (option & 0xffffffff00000000) | (option & ALLOWED_OPTIONS)
        if index & 3 == 3:
            option |= 4
        yield (f"wait4-ordinary/rng/{index:03d}", CARRIERS[index & 3] | 61,
               pid, option, seed, seed)
        seed += 1
    need(state == 0xf30e6e4d07fa262f, "original descriptor RNG terminal state")
    for index in range(64):
        yield (f"wait4-ordinary/reuse/{index:02d}", CARRIERS[index & 3] | 61,
               CARRIERS[(index + 2) & 3] | REUSE_PIDS[index & 7],
               CARRIERS[(index + 3) & 3] | REUSE_OPTIONS[index & 7],
               seed, 9000 if index == 0 else None)
        seed += 1
    need(seed == 6001, "original6000 wait descriptors")


def fingerprint_word(value, fingerprint):
    for shift in range(0, 64, 8):
        fingerprint ^= (value >> shift) & 255
        fingerprint = (fingerprint * 1099511628211) & MASK
    return fingerprint


def iter_fixture_projection(*, assumptions, user_address):
    """Project original6056 descriptor cases into complete logical-root data.

    This is not the original C executable, a reference call, a proof of live
    pointers, or evidence of the original whole-allocation/canary comparisons.
    """
    assumptions_checked(assumptions)
    user_address_checked(user_address)
    index, fingerprint = 0, 14695981039346656037
    partition = {-10: 0, -22: 0, -3: 0, -38: 0}
    user = context = None
    for label, number, pid, option, seed, reset_seed in wait_descriptors():
        if reset_seed is not None:
            user, context = fresh_data(reset_seed)
        need(user is not None and context is not None, "reuse starts from a complete data reset")
        raw = make_frame(number, pid, option, seed, user_address)
        case = make_case(index, label, (raw, user, context), ROOT_BYTES, assumptions)
        need(case["expected_status"] == 0, "original admitted wait control")
        after = case["expected"]
        result = subset_errno(pid, option)
        need(word(after[0], 112) == result & MASK, "full64 expected syscall result")
        partition[result] += 1
        for value in (number, pid, option, result & MASK):
            fingerprint = fingerprint_word(value, fingerprint)
        index += 1
        yield case
        # Hold our immutable expected tuple, not caller-mutated case fields.
        user, context = after[1], after[2]
    need(index == 6000 and partition == {-10: 107, -22: 3256, -3: 264, -38: 2373} and
         fingerprint == 0x2765538c4cecdad3, "original wait descriptor/result partition and fingerprint")
    for n, number in enumerate(IDENTITIES):
        for h, high in enumerate(CARRIERS):
            user, context = fresh_data(10000 + n * 4 + h)
            raw = make_frame(high | number, MASK, MASK, h, user_address)
            case = make_case(index, f"wait4-ordinary/identity/{n}/{h}", (raw, user, context), ROOT_BYTES, assumptions)
            need(case["expected_status"] == 0, "original identity control")
            index += 1
            yield case
    for root in range(3):
        for direction in range(2):
            user, context = fresh_data(11000 + root * 2 + direction)
            raw = make_frame(61, 1, 0, direction, user_address)
            lengths = list(ROOT_BYTES)
            lengths[root] += 1 if direction else -1
            case = make_case(index, f"wait4-ordinary/shape/{root}/{direction}",
                             (raw, user, context), tuple(lengths), assumptions)
            need(case["expected_status"] == 1 and case["expected"] == case["before"], "original whole shape refusal")
            index += 1
            yield case
    for offset in range(4):
        for b, bad in enumerate((1, 2, MASK)):
            user, context = fresh_data(12000 + offset * 3 + b)
            raw = make_frame(61, 1, 0, b, user_address)
            context = bytearray(context)
            put_word(context, PROCESS_AT + offset * 8, bad)
            case = make_case(index, f"wait4-ordinary/stopped/{offset}/{b}",
                             (raw, user, bytes(context)), ROOT_BYTES, assumptions)
            need(case["expected_status"] == 17 and case["expected"] == case["before"], "original whole stopped refusal")
            index += 1
            yield case
    defects = (
        ((128, 0),), ((152, 0),), ((120, 0), (96, 0)),
        ((120, 1 << 47), (96, 1 << 47)), ((144, 0),), ((144, 1 << 47),),
        ((136, 2), (32, 2)), ((136, (1 << 63) | 0x202), (32, (1 << 63) | 0x202)),
        ((96, 0x40000181),), ((32, 0x203),),
    )
    codes = (3, 3, 4, 4, 4, 4, 5, 5, 6, 6)
    for offset, writes in enumerate(defects):
        user, context = fresh_data(13000 + offset)
        raw = bytearray(make_frame(61, 1, 0, offset, user_address))
        for at, value in writes:
            put_word(raw, at, value)
        case = make_case(index, f"wait4-ordinary/capture/{offset}",
                         (bytes(raw), user, context), ROOT_BYTES, assumptions)
        need(case["expected_status"] == codes[offset] and case["expected"][:2] == case["before"][:2] and
             case["expected"][2] == context[:ADAPTER_AT] + bytes(16) + context[PROCESS_AT:],
             "original capture priority and complete-root refusal")
        index += 1
        yield case
    need(index == BASE_CASES, "complete original descriptor projection count")


def iter_outer_precedence(*, assumptions, user_address):
    """Eight new combinations: outer admission must precede wait option/PID errors."""
    assumptions_checked(assumptions)
    user_address_checked(user_address)
    wanted = (1, 1, 1, 17, 3, 4, 5, 6)
    for offset in range(PRECEDENCE_CASES):
        user, context = fresh_data(14000 + offset)
        context = bytearray(context)
        raw = bytearray(make_frame(CARRIERS[offset & 3] | 61,
                                  CARRIERS[(offset + 1) & 3] | 0x80000000,
                                  CARRIERS[(offset + 2) & 3] | 4, offset, user_address))
        lengths = list(ROOT_BYTES)
        if offset < 3:
            lengths[offset] -= 1
        if offset < 4:
            put_word(context, PROCESS_AT, 1)
        if offset <= 4:
            put_word(raw, 128, 0)
        if offset <= 5:
            put_word(raw, 120, 0)
            put_word(raw, 96, 0)
            put_word(raw, 144, 0)
        if offset <= 6:
            put_word(raw, 136, 2)
            put_word(raw, 32, 0)
        else:
            put_word(raw, 96, 0x40000181)
        case = make_case(BASE_CASES + offset, f"wait4-ordinary/outer-precedence/{offset}",
                         (bytes(raw), user, bytes(context)), tuple(lengths), assumptions)
        need(case["expected_status"] == wanted[offset], "outer guard wins before illegal options and INT_MIN")
        yield case


def checked_anchor(case):
    need(type(case) is dict and set(case) == {"index", "label", "lengths", "before", "expected_status", "expected"},
         "exact frozen ordinary case fields")
    need(type(case["index"]) is int and 0 <= case["index"] < 8192 and
         type(case["label"]) is str and 0 < len(case["label"].encode("utf-8")) <= 256 and
         "\0" not in case["label"], "bounded original anchor identity")
    physical_roots(case["before"])
    physical_roots(case["expected"])
    need(type(case["expected_status"]) is int and case["expected_status"] == 0 and
         type(case["lengths"]) is tuple and case["lengths"] == ROOT_BYTES,
         "only complete admitted ordinary VFS anchors")
    before, expected = case["before"], case["expected"]
    need(word(before[0], 112) & LOW32 in ORDINARY_NUMBERS and capture_status(before[0]) == 0,
         "only the original stage-in ordinary sequence routes")
    need(before[2][PROCESS_AT:] == expected[2][PROCESS_AT:] == bytes(32) and
         before[2][:96] == expected[2][:96], "retained active process and namespace")
    need(expected[0][:112] == before[0][:112] and expected[0][120:] == before[0][120:],
         "original ordinary anchor only publishes raw RAX")
    saved = b"".join(before[0][at:at + 8] for at in CAPTURE_OFFSETS)
    need(expected[2][SAVED_AT:ADAPTER_AT] == saved and
         expected[2][ADAPTER_AT:PROCESS_AT] == struct.pack("<2Q", 1, word(expected[0], 112)),
         "original anchor full saved capture and adapter publication")
    # These shape/transition checks do not prove the anchor's oracle provenance.
    return dict(case)


def checked_anchors(anchors):
    need(type(anchors) is tuple and len(anchors) <= MAX_ANCHORS, "finite explicit ordinary-anchor tuple")
    result = tuple(checked_anchor(case) for case in anchors)
    need(len({case["label"] for case in result}) == len(result), "unique original anchor labels")
    return result


def ordinary_anchor_manifest(anchors):
    anchors = checked_anchors(anchors)
    return {"schema": "heptakernel.ordinary32-wait4-ordinary-anchors.v1",
            "status": "ANCHOR_DATA_IDENTIFIED_PROVENANCE_NOT_ADMITTED",
            "anchors": [{"index": case["index"], "label": case["label"],
                         "number_low32": word(case["before"][0], 112) & LOW32,
                         "before": [identity(raw) for raw in case["before"]],
                         "expected": [identity(raw) for raw in case["expected"]]}
                        for case in anchors],
            "frozen_emitter_required": dict(SOURCE_PINS["comparator"]),
            "original_model_binding_and_stream_receipts_required": True,
            "actual_VFS_provider_calls_observed_here": False,
            "full_linux_acceptance": "HOLD"}


def iter_ordinary_interleavings(anchors, *, assumptions, user_address):
    """wait4 -> original ordinary transition -> wait4, using complete anchor data.

    The middle expectation is preserved from its original verified model case.
    The fixed stage-in source copies user4096 over all wait scratch; capture and
    publication replace saved128/adapter16. No VFS model is called here.
    """
    assumptions_checked(assumptions)
    user_address_checked(user_address)
    anchors = checked_anchors(anchors)
    index = BASE_CASES + PRECEDENCE_CASES
    for offset, anchor in enumerate(anchors):
        h = offset & 3
        raw = make_frame(CARRIERS[h] | 61, CARRIERS[(h + 2) & 3] | REUSE_PIDS[offset & 7],
                         CARRIERS[(h + 3) & 3] | REUSE_OPTIONS[offset & 7], 20000 + offset * 2, user_address)
        pre = make_case(index, f"wait4-ordinary/interleave/{offset:02d}/before",
                        (raw, anchor["before"][1], anchor["before"][2]), ROOT_BYTES, assumptions)
        pre_expected = pre["expected"]
        index += 1
        yield pre
        middle_before = (anchor["before"][0], pre_expected[1], pre_expected[2])
        need(middle_before[1] == anchor["before"][1] and
             middle_before[2][:WORK_AT] == anchor["before"][2][:WORK_AT] and
             middle_before[2][WORK_AT + WORK_BYTES:SAVED_AT] == anchor["before"][2][WORK_AT + WORK_BYTES:SAVED_AT] and
             middle_before[2][PROCESS_AT:] == anchor["before"][2][PROCESS_AT:],
             "wait4 changed only scratch and capture/publication before ordinary transition")
        middle = {"index": index, "label": f"wait4-ordinary/interleave/{offset:02d}/ordinary",
                  "lengths": ROOT_BYTES, "before": middle_before,
                  "expected_status": 0, "expected": anchor["expected"]}
        index += 1
        yield middle
        h = (offset + 1) & 3
        raw = make_frame(CARRIERS[h] | 61, CARRIERS[(h + 2) & 3] | REUSE_PIDS[(offset + 1) & 7],
                         CARRIERS[(h + 3) & 3] | REUSE_OPTIONS[(offset + 1) & 7],
                         20001 + offset * 2, user_address)
        post = make_case(index, f"wait4-ordinary/interleave/{offset:02d}/after",
                         (raw, anchor["expected"][1], anchor["expected"][2]), ROOT_BYTES, assumptions)
        index += 1
        yield post
    need(index == BASE_CASES + PRECEDENCE_CASES + 3 * len(anchors) and index <= MAX_CASES,
         "complete finite three-case anchor transitions")


def iter_wait4_cases(*, assumptions, user_address, ordinary_anchors=()):
    """Yield complete bounded cases only; owner may pass each to compare_one_case."""
    assumptions_checked(assumptions)
    user_address_checked(user_address)
    anchors = checked_anchors(ordinary_anchors)
    count, root_bytes = 0, 0
    sources = (iter_fixture_projection(assumptions=assumptions, user_address=user_address),
               iter_outer_precedence(assumptions=assumptions, user_address=user_address),
               iter_ordinary_interleavings(anchors, assumptions=assumptions, user_address=user_address))
    for source in sources:
        for case in source:
            need(case["index"] == count and count < MAX_CASES, "one finite ordered case index")
            physical_roots(case["before"])
            physical_roots(case["expected"])
            root_bytes += sum(map(len, case["before"] + case["expected"]))
            need(root_bytes <= MAX_EXPECTED_ROOT_BYTES, "explicit complete before/expected byte budget")
            count += 1
            yield case
    need(count == BASE_CASES + PRECEDENCE_CASES + 3 * len(anchors), "complete planned case sequence")


def plan_metadata(*, ordinary_anchor_count=0):
    need(type(ordinary_anchor_count) is int and 0 <= ordinary_anchor_count <= MAX_ANCHORS,
         "bounded planned anchor count")
    total = BASE_CASES + PRECEDENCE_CASES + 3 * ordinary_anchor_count
    return {
        "schema": "heptakernel.ordinary32-wait4-case-plan.v1",
        "status": "CASE_SPECIFICATION_ONLY_RUNTIME_UNQUALIFIED",
        "planned_cases": total, "planned_before_expected_root_bytes": total * 2 * sum(ROOT_BYTES),
        "original_descriptor_projection": {"wait": 6000, "identity": 28, "shape": 6, "stopped": 12, "capture": 10},
        "original_wait_descriptor_partition": {"ECHILD": 107, "EINVAL": 3256, "ESRCH": 264, "subset_ENOSYS": 2373},
        "original_wait_rng_terminal": "f30e6e4d07fa262f",
        "original_wait_expected_fingerprint": "2765538c4cecdad3",
        "additional_outer_precedence": PRECEDENCE_CASES,
        "ordinary_anchors_supplied": ordinary_anchor_count,
        "ordinary_interleaving_cases": 3 * ordinary_anchor_count,
        "complete_frozen_emitter_ordinary_anchor_count": 50,
        "anchor_provenance_qualified_here": False,
        "maximum_cases": MAX_CASES, "maximum_before_expected_root_bytes": MAX_EXPECTED_ROOT_BYTES,
        "user_address_binding": "Caller must bind the actual live user payload address and preserve its full allocation.",
        "assumptions_required": dict(REQUIRED_ASSUMPTIONS),
        "runtime_policy_witness_verified_here": False,
        "source_inputs": {name: dict(row) for name, row in SOURCE_PINS.items()},
        "adapter": "Unchanged tools/ordinary32_preserved_cases.py compare_one_case",
        "differences_from_original_C_fixture": [
            "Data source projects logical roots only; physical canaries and live allocation ownership are external.",
            "Original C uses16-byte guards plus one spare byte; existing comparator requires at least32-byte guards.",
            "The caller-supplied user address is data until the native transport independently binds its real allocation.",
            "The independent integer oracle does not compile or call the pinned C kernel_wait4 front end.",
            "Original C external imports are fail-if-reached sentinels; future image must bind all31 real providers plus candidate.",
            "Expected reuse bytes do not independently prove reuse of the same physical allocation.",
        ],
        "remaining_before_qualification": [
            "New actual candidate provenance, exact32-object/68-record/42-call admission and whole loaded text.",
            "Independent single-BSP/PID1/no-child/no-adoption/no-ptrace/no-task-switch policy witness.",
            "Live disjoint root/address binding, one finite worker, complete RAX/allocations/canaries and terminal evidence.",
            "Verified ordinary model anchors, real provider transition comparisons and failure-retaining stream ownership.",
            "Default90 image, stack/return/transport and general process semantics remain separate.",
        ],
        "C_fixture_equivalence_claimed": False, "real_32_provider_calls_observed_here": False,
        "default_runtime_adopted": False, "runtime_qualified": False, "full_linux_acceptance": "HOLD",
    }
