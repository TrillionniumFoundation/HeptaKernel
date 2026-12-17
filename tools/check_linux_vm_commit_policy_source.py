#!/usr/bin/env python3
"""Finite ordinary-bytearray campaign for the frozen VM-commit HIA snapshots.

This source draft has no compiler, linker, library, guest, provider or native
execution path. A future authorized run uses only the exact existing17640
Python source model without changing its parser, operations or limits.
"""
from __future__ import annotations

import argparse
from collections import Counter
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import sys
import types

OWN_PATH = "tools/check_linux_vm_commit_policy_source.py"
CORE_PATH = "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py"
SUBJECT_PATH = "src/linux_vm_commit_policy.hepta"
ABI_PATH = "compatibility/linux-vm-commit-policy-abi.json"
RELATION_PATH = "compatibility/linux-vm-commit-policy-source-relation.json"
DOCUMENT_PATH = "docs/linux-vm-commit-policy.md"
LIMIT_EXPORT = "native_linux_vm_commit_limit_snapshot"
ADMISSION_EXPORT = "native_linux_vm_enough_memory_snapshot"
EXPORTS = (LIMIT_EXPORT, ADMISSION_EXPORT)
U64 = (1 << 64) - 1
SIGN64 = 1 << 63
GUARD = 32
MAX_CASES = 6000
MAX_RAW_TRACE_BYTES = 64 * 1024 * 1024
MAX_SAVED_LINE_BYTES = 65536

FROZEN = json.loads(r'''{
  "src/linux_vm_commit_policy.hepta": {
    "bytes": 17426,
    "sha256": "7a935c73839507bbf9aa323a592e610de8729858bfe82626eb4817464416fc0a",
    "git_blob": "11efcc3e6e56253c1996d1fbfa4c3f66c72429f5"
  },
  "compatibility/linux-vm-commit-policy-abi.json": {
    "bytes": 10173,
    "sha256": "086493dab9e85bd30d9cd7452f2b48fbe741dfa93d14fae576c810f0ec638e57",
    "git_blob": "8b524454b00fa4820efbb8c5566b87fa97aae8e3"
  },
  "compatibility/linux-vm-commit-policy-source-relation.json": {
    "bytes": 9832,
    "sha256": "0543a9b7159ef26d1f09690911b778d6bbe5fa539179dd67146e23036b70705c",
    "git_blob": "9f295ac53cc2f2a79a9b2c072b289fbb4b0caf2d"
  },
  "docs/linux-vm-commit-policy.md": {
    "bytes": 8872,
    "sha256": "b15823f132b2a35d50983f8e472c2279e837c2fea2d46cc3187363ba7d04bb35",
    "git_blob": "fd155ccfc783fffd726a95be71c486fe6ebeaa13"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/linux/mm/util.c": {
    "bytes": 43965,
    "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2",
    "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/linux/include/linux/mman.h": {
    "bytes": 4265,
    "sha256": "d7bf787c910d9a7cbabee3a50c512ce3aad78d63659b0c968adca16b5916b058",
    "git_blob": "389521594c69c2fafcd6975434b7b2f09db35db5"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/linux/include/linux/percpu_counter.h": {
    "bytes": 6977,
    "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896",
    "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/linux/include/uapi/linux/mman.h": {
    "bytes": 1871,
    "sha256": "52171ae3d85576f1f1bbc9cb1c7b77888fd8e4e44b71ab23a95e11bec4e460c8",
    "git_blob": "e89d00528f2fb4de695e7fc163b3f7aadc53f72f"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/linux/Makefile": {
    "bytes": 81061,
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77",
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/linux/include/vdso/page.h": {
    "bytes": 814,
    "sha256": "fa583d2a3e6097cc91c569552d971e5320f775feeeda99fb11bb9a664a014596",
    "git_blob": "bc47186c07fc9c97c6a8286256dd7e4b3b923c8f"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
    "bytes": 13305,
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"
  }
}''')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    require(type(raw) is bytes, "identity requires original bytes")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def line_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def exact_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("non-finite JSON")))


def read_regular(path, maximum):
    require(path.is_file() and not path.is_symlink(), "regular nonsymlink input: " + str(path))
    require(0 <= path.stat().st_size <= maximum, "bounded file: " + str(path))
    raw = path.read_bytes()
    require(len(raw) <= maximum, "file grew past bound")
    return raw


def read_source(root, relative, expected):
    path = root / relative
    require(not Path(relative).is_absolute() and ".." not in Path(relative).parts, "safe fixed source path")
    require(path.resolve().is_relative_to(root), "source remains within root")
    for parent in [path, *path.parents]:
        if parent == root:
            break
        require(not parent.is_symlink(), "source path has no symlink")
    raw = read_regular(path, expected["bytes"])
    require(identity(raw) == expected, "frozen source identity: " + relative)
    return raw


def write_checked(path, raw):
    require(type(raw) is bytes, "write original bytes")
    path.parent.mkdir(parents=True, exist_ok=True)
    created = False
    try:
        with path.open("xb") as stream:
            created = True
            stream.write(raw)
            stream.flush()
        path.chmod(0o600)
        require(path.read_bytes() == raw, "complete write readback")
    except BaseException as primary_error:
        if created:
            try:
                path.unlink(missing_ok=True)
            except BaseException as cleanup_error:
                try:
                    primary_error.add_note("partial-file cleanup failed: " + type(cleanup_error).__name__
                                           + ": " + str(cleanup_error))
                except BaseException:
                    pass
        raise


def inventory_tree(root, exclude=()):
    result = {}
    omitted = set(exclude)
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "artifact symlink refused")
        if path.is_dir():
            continue
        require(path.is_file(), "artifact must be regular")
        relative = path.relative_to(root).as_posix()
        if relative in omitted:
            continue
        raw = read_regular(path, MAX_RAW_TRACE_BYTES)
        result[relative] = {**identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result


def signed(value, width):
    require(type(value) is int and 0 <= value < (1 << width), "unsigned bit-pattern domain")
    return value - (1 << width) if value >= (1 << (width - 1)) else value


def pack_words(values):
    return b"".join(struct.pack("<Q", value & U64) for value in values)


def unpack_words(raw):
    require(len(raw) % 8 == 0, "whole observation words")
    return tuple(struct.unpack("<" + "Q" * (len(raw) // 8), raw))


def limit_integer_oracle(observed):
    """C usual arithmetic conversions, with Python // rather than HIA division."""
    kbytes, ram, huge, ratio_word, swap = observed
    if kbytes != 0:
        base = kbytes // 4
    else:
        signed_ratio = signed(ratio_word & 0xFFFFFFFF, 32)
        numerator = (((ram - huge) & U64) * signed_ratio) & U64
        base = numerator // 100
    return (base + swap) & U64


def snapshot_oracle(export, payload, output):
    """Independent numeric decision plus the documented snapshot read schedule."""
    required = {LIMIT_EXPORT: (40, 8), ADMISSION_EXPORT: (104, 24)}[export]
    if (len(payload), len(output)) != required:
        return {"status": 1, "output": output, "read_word_offsets": [],
                "decision": "shape-refusal", "division_used": False}
    values = unpack_words(payload)
    if export == LIMIT_EXPORT:
        result = limit_integer_oracle(values)
        return {"status": 0, "output": pack_words((result,)),
                "read_word_offsets": [0, 8, 16, 24, 32],
                "decision": "fixed-kbytes" if values[0] else "ratio",
                "division_used": values[0] == 0}
    policy, pages, cap, mm, kbytes, ram, huge, ratio, swap, admin, user, total, committed = values
    policy = signed(policy & 0xFFFFFFFF, 32)
    cap = signed(cap & 0xFFFFFFFF, 32)
    reads, division = [0], False
    if policy == 1:
        accepted, decision = True, "always"
    elif policy == 0:
        reads += [8, 40, 64]
        accepted, decision = pages <= ((ram + swap) & U64), "guess"
    else:
        reads += [32, 40, 48, 56, 64, 16]
        allowed = limit_integer_oracle((kbytes, ram, huge, ratio, swap))
        division = kbytes == 0
        if cap == 0:
            reads.append(72)
            allowed = (allowed - admin // 4) & U64
        reads.append(24)
        if mm != 0:
            reads += [80, 88]
            allowed = (allowed - min(total // 32, user // 4)) & U64
        reads.append(96)
        accepted, decision = signed(committed, 64) < signed(allowed, 64), "strict"
    if accepted:
        result = (0, 0, 0)
    else:
        reads.append(8)
        result = ((-12) & U64, 1, pages)
    return {"status": 0, "output": pack_words(result), "read_word_offsets": reads,
            "decision": decision + ("-accepted" if accepted else "-refused"),
            "division_used": division}


def pattern(size, salt):
    return bytes((salt + index * 29 + (index >> 2)) & 255 for index in range(size))


def guarded(payload, which):
    prefix = pattern(GUARD, 0x21 + which * 53)
    suffix = pattern(GUARD, 0xC7 - which * 31)
    return bytearray(prefix + payload + suffix)


def allocation_record(storage, extent, which):
    raw = bytes(storage)
    require(len(raw) == GUARD + extent + GUARD, "complete allocation shape")
    require(raw[:GUARD] == pattern(GUARD, 0x21 + which * 53)
            and raw[-GUARD:] == pattern(GUARD, 0xC7 - which * 31), "actual allocation guards")
    return {"allocation_bytes": len(raw), "allocation_hex": raw.hex(),
            "payload_span": [GUARD, GUARD + extent],
            "payload_hex": raw[GUARD:GUARD + extent].hex(),
            "prefix_hex": raw[:GUARD].hex(), "suffix_hex": raw[-GUARD:].hex(),
            "identity": identity(raw)}


def expected_access(payload, output, expected):
    digest = hashlib.sha256()
    read_bytes = 0
    for offset in expected["read_word_offsets"]:
        require(0 <= offset and offset + 8 <= len(payload), "expected read in allocated payload")
        for index in range(offset, offset + 8):
            digest.update(f"read:input:{GUARD + index}:{payload[index]}\n".encode("ascii"))
            read_bytes += 1
    write_bytes = 0
    if expected["status"] == 0:
        for index, value in enumerate(expected["output"]):
            digest.update(f"write:output:{GUARD + index}:{value}\n".encode("ascii"))
            write_bytes += 1
    return {"access_event_sha256": digest.hexdigest(),
            "buffer_byte_reads": {"input": read_bytes} if read_bytes else {},
            "buffer_byte_writes": {"output": write_bytes} if write_bytes else {},
            "written_positions": {"output": list(range(GUARD, GUARD + write_bytes))} if write_bytes else {}}


def receipt_checks(receipt, expected, payload, output, export):
    require(receipt["step_limit"] == 2000000 and receipt["call_depth_limit"] == 32,
            "unchanged original model limits")
    for name, value in expected_access(payload, output, expected).items():
        require(receipt[name] == value, "exact original access receipt field: " + name)
    require(receipt["function_entries"].get(export) == 1
            and receipt["loans_created"] == 0 and receipt["loans_ended"] == 0,
            "one public entry and no borrowed subview operations")
    require(set(receipt["function_entries"]) <= {
        LIMIT_EXPORT, ADMISSION_EXPORT, "commit_limit_calculate", "commit_divide_100",
        "commit_strict_admission", "commit_admission_success", "commit_admission_failure",
        "data_rlimit_read_word", "data_rlimit_write_word"}, "closed original source calls only")
    if expected["division_used"]:
        require(receipt["function_entries"].get("commit_divide_100") == 1
                and receipt["block_entries"].get("commit_divide_100.consume") == 64
                and receipt["block_entries"].get("commit_divide_100.loop") == 65,
                "actual bounded division recurrence receipt")
    else:
        require("commit_divide_100" not in receipt["function_entries"], "unused division remains unused")
    if expected["status"] == 1:
        require(receipt["function_entries"] == {export: 1}
                and receipt["buffer_byte_reads"] == {} and receipt["buffer_byte_writes"] == {},
                "shape refusal precedes byte access or private helper call")

def enumerate_cases():
    """Only deterministic mathematical inputs; this function never calls HIA."""
    result, used = [], set()
    base_limit = (0, 0x200000, 0x2000, 50, 0x10000)
    base_admission = (2, 1, 0, 1, 0, 0x200000, 0x2000, 50,
                      0x10000, 16384, 131072, 4096, 0)

    def add(phase, name, export, values=None, *, payload=None, output_bytes=None):
        key = phase + ":" + name
        require(key not in used and len(result) < MAX_CASES, "unique bounded finite input")
        used.add(key)
        require((values is None) != (payload is None), "one input representation")
        data = pack_words(values) if values is not None else payload
        out_len = (8 if export == LIMIT_EXPORT else 24) if output_bytes is None else output_bytes
        require(type(data) is bytes and 0 <= len(data) <= 256
                and type(out_len) is int and 0 <= out_len <= 64, "fully allocated small payloads")
        result.append({"name": key, "phase": phase, "export": export,
                       "payload": data, "output": pattern(out_len, 0xA9)})

    add("baseline", "limit-ratio", LIMIT_EXPORT, base_limit)
    add("baseline", "limit-fixed", LIMIT_EXPORT, (0x400000, *base_limit[1:]))
    add("baseline", "strict", ADMISSION_EXPORT, base_admission)

    for export, base in ((LIMIT_EXPORT, base_limit), (ADMISSION_EXPORT, base_admission)):
        tag = "limit" if export == LIMIT_EXPORT else "admission"
        for field in range(len(base)):
            for bit in range(64):
                values = list(base)
                values[field] ^= 1 << bit
                add("all-field-bits", f"{tag}-field-{field}-bit-{bit}", export, values)

    numerators = {0, 1, 2, 98, 99, 100, 101, 198, 199, 200, 201,
                  SIGN64 - 1, SIGN64, SIGN64 + 1, U64 - 1, U64}
    for bit in range(64):
        for delta in (-1, 0, 1):
            value = (1 << bit) + delta
            if 0 <= value <= U64:
                numerators.add(value)
    quotient_values = set(range(129)) | {1 << bit for bit in range(58)} | {U64 // 100 - 1, U64 // 100}
    for quotient in quotient_values:
        for delta in (-1, 0, 1):
            value = quotient * 100 + delta
            if 0 <= value <= U64:
                numerators.add(value)
    for value in sorted(numerators):
        add("division-boundaries", "numerator-" + str(value),
            LIMIT_EXPORT, (0, value, 0, 1, 0))
    for quotient in (0, 1, 2, 17, 1 << 32, 1 << 56, U64 // 100 - 1, U64 // 100):
        for remainder in range(100):
            value = quotient * 100 + remainder
            if value <= U64:
                add("division-remainders", f"q-{quotient}-r-{remainder}",
                    LIMIT_EXPORT, (0, value, 0, 1, 0))

    ratios = (0, 1, 2, 50, 99, 100, 101, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
    for ratio in ratios:
        for high in (0, 1 << 32, 0xFFFFFFFF00000000):
            add("ratio-int32", f"low-{ratio}-upper-{high}", LIMIT_EXPORT,
                (0, 0x100000001, 7, high | ratio, 11))
    geometry = ((0, 0), (0, 1), (1, 0), (1, U64), (U64, 0),
                (U64, U64), (SIGN64, 0), (SIGN64 - 1, SIGN64),
                (U64 // 100 + 1, 0))
    for index, (ram, huge) in enumerate(geometry):
        for ratio in ratios:
            add("limit-wrap", f"geometry-{index}-ratio-{ratio}", LIMIT_EXPORT,
                (0, ram, huge, ratio, U64))
    for kbytes in (1, 2, 3, 4, 5, 4095, 4096, 4097, SIGN64, U64):
        for swap in (0, 1, SIGN64, U64):
            add("fixed-limit", f"kbytes-{kbytes}-swap-{swap}",
                LIMIT_EXPORT, (kbytes, U64, U64 - 1, U64, swap))

    for policy in (0, 1, 2, 3, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
                   1 << 32, (1 << 32) | 1, SIGN64, U64):
        values = list(base_admission)
        values[0] = policy
        add("policy-width", str(policy), ADMISSION_EXPORT, values)
    for policy in (0, 1):
        indices = range(1, 13) if policy == 1 else (2, 3, 4, 6, 7, 9, 10, 11, 12)
        for field in indices:
            for replacement in (0, 1, 1 << 32, SIGN64, U64):
                values = list(base_admission)
                values[0], values[field] = policy, replacement
                add("ignored-fields", f"policy-{policy}-field-{field}-value-{replacement}",
                    ADMISSION_EXPORT, values)
    for cap in (0, 1, 2, 0xFFFFFFFF, 1 << 32, (1 << 32) | 1, SIGN64, U64):
        for mm in (0, 1):
            values = list(base_admission)
            values[2], values[3], values[9] = cap, mm, U64
            add("cap-int32", f"cap-{cap}-mm-{mm}", ADMISSION_EXPORT, values)
    for mm in (0, 1, 2, SIGN64, U64):
        values = list(base_admission)
        values[3], values[10], values[11] = mm, U64, U64
        add("mm-presence", str(mm), ADMISSION_EXPORT, values)

    for ram, swap in ((0, 0), (1, 0), (0, U64), (U64, 0),
                      (U64, 1), (SIGN64, SIGN64), (SIGN64 - 1, 1)):
        total = (ram + swap) & U64
        pages_values = {0, 1, SIGN64 - 1, SIGN64, U64,
                        (total - 1) & U64, total, (total + 1) & U64}
        for pages in sorted(pages_values):
            values = list(base_admission)
            values[0], values[1], values[5], values[8] = 0, pages, ram, swap
            add("guess-unsigned", f"ram-{ram}-swap-{swap}-pages-{pages}",
                ADMISSION_EXPORT, values)

    allowed_values = (0, 1, 2, SIGN64 - 1, SIGN64, SIGN64 + 1, U64 - 1, U64)
    for allowed in allowed_values:
        counters = {0, 1, SIGN64 - 1, SIGN64, U64,
                    (allowed - 1) & U64, allowed, (allowed + 1) & U64}
        for committed in sorted(counters):
            values = (2, U64, 1, 0, 0, 0, 0, 0, allowed, U64, U64, U64, committed)
            add("strict-signed", f"allowed-{allowed}-counter-{committed}", ADMISSION_EXPORT, values)
    # UP negative return is preserved; a corresponding SMP-clamped observation is0.
    add("helper-return", "UP-negative-preserved", ADMISSION_EXPORT,
        (2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, U64))
    add("helper-return", "SMP-supplied-zero-is-not-negative", ADMISSION_EXPORT,
        (2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))

    for total in (0, 1, 31, 32, 33, 511, 512, 1023, SIGN64, U64):
        for user in (0, 1, 3, 4, 5, 64, SIGN64, U64):
            values = list(base_admission)
            values[10], values[11] = user, total
            add("reserve-units", f"total-{total}-user-{user}", ADMISSION_EXPORT, values)
    for allowed in allowed_values:
        for admin in (0, 3, 4, 5, SIGN64, U64):
            for cap in (0, 1):
                values = (2, 1, cap, 0, 0, 0, 0, 0, allowed, admin, 0, 0, 0)
                add("admin-wrap", f"allowed-{allowed}-admin-{admin}-cap-{cap}",
                    ADMISSION_EXPORT, values)
    for requested in (0, 1, SIGN64 - 1, SIGN64, U64):
        add("rollback-argument", str(requested), ADMISSION_EXPORT,
            (2, requested, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))

    state = 0xD10BEEFC0FFEE123
    def random_word():
        nonlocal state
        state = (state * 6364136223846793005 + 1442695040888963407) & U64
        return state
    for index in range(192):
        values = [random_word() for _ in range(5)]
        values[0] = 0 if index % 2 else values[0]
        add("mixed-full-width", "limit-" + str(index), LIMIT_EXPORT, values)
        observed = [random_word() for _ in range(13)]
        observed[0] = (observed[0] & 0xFFFFFFFF00000000) | (index % 4)
        observed[2] = (observed[2] & 0xFFFFFFFF00000000) | (index % 3)
        observed[3] = 0 if index % 2 else observed[3]
        observed[4] = 0 if index % 3 else observed[4]
        add("mixed-full-width", "admission-" + str(index), ADMISSION_EXPORT, observed)

    for export, base in ((LIMIT_EXPORT, base_limit), (ADMISSION_EXPORT, base_admission)):
        tag = "limit" if export == LIMIT_EXPORT else "admission"
        required = 40 if export == LIMIT_EXPORT else 104
        expected_output = 8 if export == LIMIT_EXPORT else 24
        for size in range(required + 2):
            if size != required:
                add("shape-input", f"{tag}-{size}", export,
                    payload=pattern(size, 0x62), output_bytes=expected_output)
        for size in range(expected_output + 2):
            if size != expected_output:
                add("shape-output", f"{tag}-{size}", export, base, output_bytes=size)
        for in_size, out_size in ((0, 0), (required - 1, 0),
                                  (0, expected_output + 1), (required + 1, expected_output - 1)):
            add("shape-both", f"{tag}-{in_size}-{out_size}", export,
                payload=pattern(in_size, 0x71), output_bytes=out_size)
    return result


def case_public_plan(case):
    expected = snapshot_oracle(case["export"], case["payload"], case["output"])
    return {"name": case["name"], "phase": case["phase"], "export": case["export"],
            "input": identity(case["payload"]), "initial_output": identity(case["output"]),
            "expected_status": expected["status"], "expected_output": identity(expected["output"]),
            "expected_decision": expected["decision"],
            "expected_read_word_offsets": expected["read_word_offsets"],
            "division_used": expected["division_used"]}


def load_original_core(raw, filename):
    """Compile/exec only the whole already-hashed original Python module bytes."""
    require(identity(raw) == FROZEN[CORE_PATH], "fixed core immediately before loading")
    module = types.ModuleType("_heptakernel_commit_policy_original17640")
    module.__file__ = str(filename)
    sys.modules[module.__name__] = module
    exec(compile(raw, str(filename), "exec", dont_inherit=True, optimize=0), module.__dict__)
    require(module.MAX_STEPS == 2000000 and module.MAX_DEPTH == 32
            and module.MAX_SOURCE_BYTES == 1048576
            and module.MAX_FUNCTIONS == 128 and module.MAX_BLOCKS == 1536
            and module.MAX_STATEMENTS == 8192, "original core limits not changed")
    return module


def check_ordinary_case(core, program, case, index, ledger, actual):
    payload, initial_output = case["payload"], case["output"]
    expected = snapshot_oracle(case["export"], payload, initial_output)
    roots = (guarded(payload, 0), guarded(initial_output, 1))
    before = [allocation_record(roots[0], len(payload), 0),
              allocation_record(roots[1], len(initial_output), 1)]
    before_bytes = tuple(bytes(root) for root in roots)
    require(roots[0] is not roots[1], "distinct ordinary allocated roots")
    model = core.Machine(program)
    views = (core.View(roots[0], GUARD, len(payload), False, "input"),
             core.View(roots[1], GUARD, len(initial_output), True, "output"))
    start = {"event": "model_call_started", "index": index, "name": case["name"],
             "export": case["export"], "kind": "ordinary"}
    ledger.write(line_bytes(start))
    ledger.flush()
    actual["attempts"] += 1
    actual["inflight"] = {"kind": "ordinary", "index": index, "name": case["name"],
                          "export": case["export"], "before_allocation_hex": [value.hex() for value in before_bytes]}
    try:
        status = model.call_export(case["export"], views)
    except BaseException:
        actual["inflight"]["after_allocation_hex"] = [bytes(value).hex() for value in roots]
        actual["inflight"]["source_model_receipt"] = model.receipt()
        raise
    actual["returns"] += 1
    actual["inflight"]["returned_status"] = status
    receipt = model.receipt()
    actual["inflight"].update({"after_allocation_hex": [bytes(value).hex() for value in roots],
                               "source_model_receipt": receipt, "returned_status": status})
    actual["source_entries"] += receipt["function_entries"].get(case["export"], 0)
    ledger.write(line_bytes({"event": "model_call_returned", "index": index,
                             "name": case["name"], "status": status}))
    ledger.flush()
    after = [allocation_record(roots[0], len(payload), 0),
             allocation_record(roots[1], len(initial_output), 1)]
    expected_storage = (before_bytes[0],
                        before_bytes[1][:GUARD] + expected["output"] + before_bytes[1][-GUARD:])
    require(type(status) is int and status == expected["status"], "independent numeric status")
    require(tuple(bytes(root) for root in roots) == expected_storage,
            "complete actual readonly/output allocations and guards")
    receipt_checks(receipt, expected, payload, initial_output, case["export"])
    return {"kind": "ordinary", "index": index, "name": case["name"], "phase": case["phase"],
            "export": case["export"], "before": before, "after": after,
            "function_status": status, "oracle_decision": expected["decision"],
            "expected_output_hex": expected["output"].hex(),
            "expected_read_word_offsets": expected["read_word_offsets"],
            "division_used": expected["division_used"], "source_model_receipt": receipt,
            "complete_postcall_allocation_bytes_compared": sum(map(len, before_bytes)),
            "readonly_input_unchanged": True, "all_actual_guards_retained": True,
            "separate_python_allocations": True, "status": "PASS"}


def check_alias(core, program, export, variant, index, ledger, actual):
    in_len, out_len = (40, 8) if export == LIMIT_EXPORT else (104, 24)
    storage = bytearray(pattern(256, 0xB7))
    input_at = 64
    output_at = {"same-start": input_at, "one-byte-tail": input_at + in_len - 1,
                 "one-byte-head": input_at - out_len + 1}[variant]
    require(0 <= output_at and output_at + out_len <= len(storage)
            and input_at + in_len <= len(storage), "all alias views stay allocated")
    before = bytes(storage)
    name = ("limit" if export == LIMIT_EXPORT else "admission") + ":" + variant
    model = core.Machine(program)
    views = (core.View(storage, input_at, in_len, False, "input"),
             core.View(storage, output_at, out_len, True, "output"))
    ledger.write(line_bytes({"event": "model_call_started", "index": index,
                             "name": name, "export": export, "kind": "preentry-alias"}))
    ledger.flush()
    actual["attempts"] += 1
    actual["inflight"] = {"kind": "preentry-alias", "index": index, "name": name,
                          "export": export, "before_allocation_hex": [before.hex()]}
    try:
        model.call_export(export, views)
    except core.ContractRefusal:
        receipt = model.receipt()
        actual["inflight"].update({"after_allocation_hex": [bytes(storage).hex()],
                                   "source_model_receipt": receipt})
        require(receipt["steps"] == 0 and receipt["function_entries"] == {}
                and receipt["block_entries"] == {} and receipt["operation_counts"] == {}
                and receipt["branch_counts"] == {} and receipt["buffer_byte_reads"] == {}
                and receipt["buffer_byte_writes"] == {} and receipt["written_positions"] == {}
                and receipt["loans_created"] == 0 and receipt["loans_ended"] == 0
                and receipt["access_event_sha256"] == hashlib.sha256(b"").hexdigest(),
                "alias is refused by unchanged caller contract before HIA entry")
    except BaseException:
        actual["inflight"].update({"after_allocation_hex": [bytes(storage).hex()],
                                   "source_model_receipt": model.receipt()})
        raise
    else:
        actual["inflight"].update({"after_allocation_hex": [bytes(storage).hex()],
                                   "source_model_receipt": model.receipt()})
        raise ValueError("overlapping mutable view was not refused")
    actual["preentry_refusals"] += 1
    ledger.write(line_bytes({"event": "preentry_contract_refusal", "index": index, "name": name}))
    ledger.flush()
    require(bytes(storage) == before, "complete alias allocation unchanged")
    return {"kind": "preentry-alias", "index": index, "name": name, "export": export,
            "variant": variant, "allocation_bytes": len(before),
            "before_hex": before.hex(), "after_hex": bytes(storage).hex(),
            "views": [{"label": "input", "span": [input_at, input_at + in_len], "mutable": False},
                      {"label": "output", "span": [output_at, output_at + out_len], "mutable": True}],
            "source_model_receipt": receipt, "source_entries": 0,
            "source_returns": 0, "status": "PREENTRY_CONTRACT_REFUSAL"}


def verify_saved_trace(path, cases, record_identities, expected_raw_identity):
    """Pure saved-byte replay; this function does not import or call the model."""
    digest = hashlib.sha256()
    total = 0
    count = 0
    stats = Counter()
    phases, decisions, statuses = Counter(), Counter(), Counter()
    with gzip.open(path, "rb") as stream:
        while True:
            raw = stream.readline(MAX_SAVED_LINE_BYTES + 1)
            if not raw:
                break
            require(len(raw) <= MAX_SAVED_LINE_BYTES and raw.endswith(b"\n"), "bounded saved trace row")
            total += len(raw)
            require(total <= MAX_RAW_TRACE_BYTES and count < len(record_identities), "bounded trace count")
            digest.update(raw)
            require(identity(raw) == record_identities[count], "entire original row bytes reread")
            row = exact_json(raw)
            require(row["index"] == count, "saved row sequence")
            if count < len(cases):
                case = cases[count]
                require(row["kind"] == "ordinary" and row["name"] == case["name"]
                        and row["export"] == case["export"] and row["phase"] == case["phase"]
                        and row["status"] == "PASS", "saved ordinary case identity")
                payload, initial_output = case["payload"], case["output"]
                expected = snapshot_oracle(case["export"], payload, initial_output)
                before_roots = (guarded(payload, 0), guarded(initial_output, 1))
                expected_before = [allocation_record(before_roots[0], len(payload), 0),
                                   allocation_record(before_roots[1], len(initial_output), 1)]
                after_roots = (before_roots[0], guarded(expected["output"], 1))
                expected_after = [allocation_record(after_roots[0], len(payload), 0),
                                  allocation_record(after_roots[1], len(initial_output), 1)]
                require(row["before"] == expected_before and row["after"] == expected_after
                        and row["expected_output_hex"] == expected["output"].hex()
                        and row["function_status"] == expected["status"]
                        and row["expected_read_word_offsets"] == expected["read_word_offsets"]
                        and row["oracle_decision"] == expected["decision"]
                        and row["division_used"] == expected["division_used"],
                        "all saved original full bytes and independent expected output")
                receipt_checks(row["source_model_receipt"], expected, payload, initial_output, case["export"])
                require(row["readonly_input_unchanged"] is True
                        and row["all_actual_guards_retained"] is True
                        and row["separate_python_allocations"] is True,
                        "saved explicit ordinary scope")
                compared = sum(len(value) for value in before_roots)
                require(row["complete_postcall_allocation_bytes_compared"] == compared, "saved whole-byte counter")
                stats["ordinary_rows"] += 1
                stats["complete_postcall_allocation_bytes_compared"] += compared
                stats["steps"] += row["source_model_receipt"]["steps"]
                stats["division_calls"] += int(expected["division_used"])
                stats["maximum_steps"] = max(stats["maximum_steps"], row["source_model_receipt"]["steps"])
                stats["maximum_depth"] = max(stats["maximum_depth"],
                                             row["source_model_receipt"]["maximum_call_depth"])
                phases[row["phase"]] += 1
                decisions[row["oracle_decision"]] += 1
                statuses[str(row["function_status"])] += 1
            else:
                alias_index = count - len(cases)
                export = EXPORTS[alias_index // 3]
                variant = ("same-start", "one-byte-tail", "one-byte-head")[alias_index % 3]
                in_len, out_len = (40, 8) if export == LIMIT_EXPORT else (104, 24)
                output_at = {"same-start": 64, "one-byte-tail": 64 + in_len - 1,
                             "one-byte-head": 64 - out_len + 1}[variant]
                before = pattern(256, 0xB7)
                receipt = row["source_model_receipt"]
                require(row["kind"] == "preentry-alias" and row["export"] == export
                        and row["variant"] == variant and row["allocation_bytes"] == 256
                        and row["before_hex"] == before.hex() and row["after_hex"] == before.hex()
                        and row["source_entries"] == 0 and row["source_returns"] == 0
                        and row["status"] == "PREENTRY_CONTRACT_REFUSAL"
                        and row["views"] == [
                            {"label": "input", "span": [64, 64 + in_len], "mutable": False},
                            {"label": "output", "span": [output_at, output_at + out_len], "mutable": True}],
                        "complete saved alias byte/geometry/refusal record")
                require(receipt["steps"] == 0 and receipt["function_entries"] == {}
                        and receipt["block_entries"] == {} and receipt["operation_counts"] == {}
                        and receipt["branch_counts"] == {} and receipt["buffer_byte_reads"] == {}
                        and receipt["buffer_byte_writes"] == {} and receipt["written_positions"] == {}
                        and receipt["loans_created"] == 0 and receipt["loans_ended"] == 0
                        and receipt["access_event_sha256"] == hashlib.sha256(b"").hexdigest(),
                        "no saved HIA entry or access on alias")
                stats["alias_rows"] += 1
                stats["alias_allocation_bytes_compared"] += len(before)
            count += 1
    require(count == len(record_identities) == len(cases) + 6, "complete finite trace")
    require({"bytes": total, "sha256": digest.hexdigest()} == expected_raw_identity,
            "whole decompressed original trace bytes")
    return {"rows": count, "uncompressed_bytes": total, "sha256": digest.hexdigest(),
            "counters": dict(sorted(stats.items())), "phases": dict(sorted(phases.items())),
            "decisions": dict(sorted(decisions.items())), "statuses": dict(sorted(statuses.items())),
            "all_original_row_bytes_reread": True, "all_roots_oracle_and_receipts_rechecked": True,
            "HIA_calls_during_readback": 0}


def verify_ledger(raw, cases):
    expected = []
    for index, case in enumerate(cases):
        status = snapshot_oracle(case["export"], case["payload"], case["output"])["status"]
        expected.extend([
            {"event": "model_call_started", "index": index, "name": case["name"],
             "export": case["export"], "kind": "ordinary"},
            {"event": "model_call_returned", "index": index, "name": case["name"], "status": status}])
    for export_index, export in enumerate(EXPORTS):
        for variant_index, variant in enumerate(("same-start", "one-byte-tail", "one-byte-head")):
            index = len(cases) + export_index * 3 + variant_index
            name = ("limit" if export == LIMIT_EXPORT else "admission") + ":" + variant
            expected.extend([
                {"event": "model_call_started", "index": index, "name": name,
                 "export": export, "kind": "preentry-alias"},
                {"event": "preentry_contract_refusal", "index": index, "name": name}])
    expected_raw = b"".join(line_bytes(row) for row in expected)
    require(raw == expected_raw, "all attempted/returned/refused original ledger rows")
    return {"events": len(expected), "identity": identity(raw), "complete_raw_equality": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    output = args.output.absolute()
    require(root.is_dir() and not root.is_symlink(), "source root")
    require(not output.exists() and not output.is_symlink(), "fresh output directory")
    require(output != root and not root.is_relative_to(output), "output must not contain source root")
    output.mkdir(parents=True, mode=0o700)
    report_path = output / "report.json"
    original = {}
    actual = {"attempts": 0, "returns": 0, "source_entries": 0, "preentry_refusals": 0}
    records = []
    trace_digest = hashlib.sha256()
    trace_bytes = 0
    parser_calls = 0
    try:
        require((root / OWN_PATH).resolve(strict=True) == Path(__file__).resolve(strict=True),
                "executing source is the source-root driver")
        self_raw = read_regular(Path(__file__).resolve(strict=True), 131072)
        original[OWN_PATH] = self_raw
        for relative, wanted in sorted(FROZEN.items()):
            original[relative] = read_source(root, relative, wanted)
        source_ids = {name: identity(raw) for name, raw in sorted(original.items())}
        for relative, raw in original.items():
            write_checked(output / "inputs" / relative, raw)
        abi = exact_json(original[ABI_PATH])
        relation = exact_json(original[RELATION_PATH])
        subject_id = FROZEN[SUBJECT_PATH]
        require({key: abi["source"][key] for key in subject_id} == subject_id
                and relation["source"] == subject_id, "fixed source relation")
        require(abi["metadata_expectation"]["expected_bytes"] == 672
                and abi["metadata_expectation"]["records"] == 2, "authored metadata contract only")
        cases = enumerate_cases()
        require(0 < len(cases) <= MAX_CASES, "nonempty bounded independent inventory")
        public_plan = [case_public_plan(case) for case in cases]
        plan_raw = json_bytes({"schema": "heptakernel.linux-vm-commit-policy-source-inputs.v1",
                               "ordinary_case_count": len(cases), "preentry_alias_attempts": 6,
                               "cases": public_plan, "subject_execution_during_enumeration": 0})
        write_checked(output / "case-inventory.json", plan_raw)

        core = load_original_core(original[CORE_PATH], root / CORE_PATH)
        parser_calls += 1
        program = core.parse_program(original[SUBJECT_PATH])
        require(program.exports == EXPORTS and program.structure["functions"] == 9
                and program.structure["blocks"] == 37 and program.structure["statements"] == 208
                and program.structure["internal_call_sites"] == 36
                and program.structure["imports"] == 0, "original parser fixed source inventory")
        # Original class methods remain untouched: no subclass, monkeypatch or profiler.
        trace_path, ledger_path = output / "cases.jsonl.gz", output / "attempt-ledger.jsonl"
        with trace_path.open("xb") as compressed, ledger_path.open("xb") as ledger:
            trace_path.chmod(0o600)
            ledger_path.chmod(0o600)
            with gzip.GzipFile(filename="", mode="wb", fileobj=compressed, mtime=0) as trace:
                def save_row(row):
                    nonlocal trace_bytes
                    raw = line_bytes(row)
                    require(len(raw) <= MAX_SAVED_LINE_BYTES, "bounded original trace row")
                    trace_bytes += len(raw)
                    require(trace_bytes <= MAX_RAW_TRACE_BYTES, "bounded raw trace")
                    trace.write(raw)
                    trace.flush()
                    trace_digest.update(raw)
                    records.append(identity(raw))
                    actual.pop("inflight", None)

                for index, case in enumerate(cases):
                    row = check_ordinary_case(core, program, case, index, ledger, actual)
                    save_row(row)
                    if (index + 1) % 50 == 0:
                        print(json.dumps({"event": "commit-policy-source-progress",
                                          "completed_ordinary_returns": actual["returns"],
                                          "observed_source_entries": actual["source_entries"],
                                          "recorded_rows": len(records)},
                                         sort_keys=True, separators=(",", ":")), flush=True)
                for export in EXPORTS:
                    for variant in ("same-start", "one-byte-tail", "one-byte-head"):
                        row = check_alias(core, program, export, variant, len(records), ledger, actual)
                        save_row(row)
            compressed.flush()
            ledger.flush()
        require(actual == {"attempts": len(cases) + 6, "returns": len(cases),
                           "source_entries": len(cases), "preentry_refusals": 6},
                "actual completed original model invocation ledger")
        index_raw = json_bytes({"schema": "heptakernel.complete-trace-row-identities.v1",
                                "rows": records})
        write_checked(output / "trace-record-index.json", index_raw)
        raw_trace_identity = {"bytes": trace_bytes, "sha256": trace_digest.hexdigest()}
        saved_trace = verify_saved_trace(trace_path, cases, records, raw_trace_identity)
        ledger_raw = read_regular(ledger_path, MAX_RAW_TRACE_BYTES)
        saved_ledger = verify_ledger(ledger_raw, cases)

        for relative, raw in original.items():
            require(read_regular(root / relative, len(raw)) == raw
                    and read_regular(output / "inputs" / relative, len(raw)) == raw,
                    "whole original source and snapshot final reread: " + relative)
        require(read_regular(output / "case-inventory.json", len(plan_raw)) == plan_raw
                and read_regular(output / "trace-record-index.json", len(index_raw)) == index_raw,
                "whole independent inventory and complete row index reread")
        artifacts = inventory_tree(output, exclude=("report.json",))
        report = {
            "schema": "heptakernel.linux-vm-commit-policy-source-model.v1",
            "status": "SOURCE_MODEL_NUMERIC_PASS",
            "source": subject_id, "source_inputs": source_ids, "source_input_count": len(source_ids),
            "original_source_model": {"path": CORE_PATH, **FROZEN[CORE_PATH],
                                      "loaded_from_same_verified_raw_bytes": True,
                                      "cached_project_code_loaded": False, "modified": False,
                                      "step_limit": 2000000, "call_depth_limit": 32},
            "source_structure_from_original_parser": program.structure,
            "ordinary_case_count": len(cases), "actual_invocations": actual,
            "source_parser_calls": parser_calls, "private_export_calls": 0,
            "pure_integer_oracle": "Python integer conversion/modulo and //100; no HIA quotient recurrence",
            "expected_read_order": "ABI snapshot word schedule, independently hashed byte by byte",
            "source_model_access_event_replaced": False,
            "source_model_subclassed": False, "source_model_profile_hook_used": False,
            "saved_trace_readback": saved_trace, "attempt_ledger_readback": saved_ledger,
            "raw_trace_identity": raw_trace_identity,
            "complete_original_receipts_saved": len(records),
            "complete_input_and_output_byte_transcript": True,
            "preentry_alias_refusals_are_not_HIA_returns": True,
            "finite_expected_inventory": identity(plan_raw),
            "trace_row_index": identity(index_raw),
            "artifact_inventory": artifacts,
            "complete_input_readback": True, "complete_artifact_readback": True,
            "original_source_or_limits_changed": False,
            "compiler_invocations": 0, "linker_invocations": 0,
            "native_subject_entries": 0, "native_libraries_loaded": 0,
            "native_prelink_entries": 0, "provider_entries": 0, "guest_entries": 0,
            "runtime_activation": False, "genuine_accounting_observed": False,
            "full_linux_acceptance": "HOLD",
            "limitations": [
                "Finite ordinary source-model observations are separate from original compiler and native behavior.",
                "No live MM, capability, sysctl authority or correlated concurrent snapshot is authenticated.",
                "Counter words are synthetic numeric inputs representing documented helper-result bits; no actual per-CPU counter or vm_acct_memory/vm_unacct_memory is called.",
                "A rollback word records a numeric obligation; physical/accounting rollback is not performed.",
                "Guarded bytearray stores are not atomic live publication or real kernel memory ownership.",
                "No new interpreter/operation/gate/profile is introduced; the original model does not replace the original compiler effect checks."
            ]}
        require(inventory_tree(output, exclude=("report.json",)) == artifacts, "final full artifact set reread")
        for relative, raw in original.items():
            require(read_regular(root / relative, len(raw)) == raw
                    and read_regular(output / "inputs" / relative, len(raw)) == raw,
                    "last complete source bytes reread")
        report_raw = json_bytes(report)
        write_checked(report_path, report_raw)
        require(report_path.read_bytes() == report_raw, "final complete report bytes reread")
        print(json.dumps({"status": report["status"], "report": str(report_path),
                          "report_identity": identity(report_raw),
                          "actual_invocations": actual},
                         sort_keys=True, separators=(",", ":")), flush=True)
        return 0
    except BaseException as exc:
        # Remove an unverified PASS before every fallible secondary I/O operation.
        report_cleanup_error = None
        try:
            report_path.unlink(missing_ok=True)
        except BaseException as cleanup_error:
            report_cleanup_error = {"type": type(cleanup_error).__name__, "error": str(cleanup_error)}
        inflight = actual.pop("inflight", None)
        if inflight is not None:
            try:
                write_checked(output / "failed-case.json", json_bytes(inflight))
            except BaseException:
                pass
        failure = {"schema": "heptakernel.linux-vm-commit-policy-source-model-failure.v1",
                   "status": "FAILED", "error_type": type(exc).__name__, "error": str(exc),
                   "primary_exception_notes": list(getattr(exc, "__notes__", ())),
                   "report_cleanup_error": report_cleanup_error,
                   "actual_observed_invocations": actual, "completed_saved_rows": len(records),
                   "source_parser_calls": parser_calls,
                   "inflight_observation": inflight,
                   "inflight_unreturned_model_entries_not_inferred": True,
                   "compiler_invocations": 0, "native_subject_entries": 0,
                   "provider_entries": 0, "guest_entries": 0}
        try:
            failure["partial_artifact_inventory"] = inventory_tree(output, exclude=("report.json",))
        except BaseException as inventory_error:
            failure["partial_inventory_error"] = type(inventory_error).__name__ + ": " + str(inventory_error)
        try:
            write_checked(output / "failure.json", json_bytes(failure))
        except BaseException:
            pass
        try:
            print(json.dumps({"status": "FAILED", "error_type": type(exc).__name__,
                              "error": str(exc), "actual_observed_invocations": actual},
                             sort_keys=True, separators=(",", ":")), file=sys.stderr, flush=True)
        except BaseException:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
