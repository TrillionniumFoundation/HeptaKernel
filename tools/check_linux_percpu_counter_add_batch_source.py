#!/usr/bin/env python3
"""Finite ordinary-bytearray campaign for frozen add_batch plan/retry snapshots.

A future authorized run uses only the whole original17640 Python source model.
No compiler, linker, library, guest, provider or native path is introduced.
All records are synthetic numeric inputs. Initial signed32-shaped cursors and
retry observations do not authenticate a CPU-local read or an actual CAS event.
The declared wrapped threshold relation includes S64_MIN as a numeric extension;
equivalence to actual original-C target behavior remains explicitly unqualified.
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

OWN_PATH = "tools/check_linux_percpu_counter_add_batch_source.py"
CORE_PATH = "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py"
SUBJECT_PATH = "src/linux_percpu_counter_add_batch.hepta"
ABI_PATH = "compatibility/linux-percpu-counter-add-batch-abi.json"
RELATION_PATH = "compatibility/linux-percpu-counter-add-batch-source-relation.json"
DOCUMENT_PATH = "docs/linux-percpu-counter-add-batch.md"
REVIEW_PATH = "validation/linux-percpu-counter-add-batch-source-review-8180/independent-review.json"
PLAN_EXPORT = "native_linux_percpu_counter_add_batch_plan_snapshot"
RETRY_EXPORT = "native_linux_percpu_counter_add_batch_retry_snapshot"
EXPORTS = (PLAN_EXPORT, RETRY_EXPORT)
U64 = (1 << 64) - 1
SIGN64 = 1 << 63
GUARD = 32
MAX_CASES = 3000
MAX_RAW_TRACE_BYTES = 64 * 1024 * 1024
MAX_SAVED_LINE_BYTES = 65536

FROZEN = json.loads(r'''{
  "src/linux_percpu_counter_add_batch.hepta": {
    "bytes": 10249,
    "sha256": "5561a260183576ed5ab72ced61ea224bfff49b1b1aa03473a94d85c89cc48fa1",
    "git_blob": "eac465e7da9c0ec804cbb77770ebc1e69dabf91a"
  },
  "compatibility/linux-percpu-counter-add-batch-abi.json": {
    "bytes": 12768,
    "sha256": "e18fae61aa943cbdf8026ebcc0a11f7587cd7fa79429ce668e981a199d2107ca",
    "git_blob": "ab16fa0a3c08e52c821df4b54dadccc92eae6dd6"
  },
  "compatibility/linux-percpu-counter-add-batch-source-relation.json": {
    "bytes": 23056,
    "sha256": "89e34c84a85f5f7327b6fa4b67b47513a21ad6401e6f33f84fe530625d4075a3",
    "git_blob": "4f34030e52f0ef42b7eb89baed5c15d6452748ae"
  },
  "docs/linux-percpu-counter-add-batch.md": {
    "bytes": 11762,
    "sha256": "17e2b958af2d6352fac1c36721f6e93d0610e7d53326a4e208e06b59f9ecb373",
    "git_blob": "168baeaf77030f5ceded97c5093a81fa15631f96"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/lib/percpu_counter.c": {
    "bytes": 10932,
    "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d",
    "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/percpu_counter.h": {
    "bytes": 6977,
    "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896",
    "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/Makefile": {
    "bytes": 81061,
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77",
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/percpu-defs.h": {
    "bytes": 17604,
    "sha256": "1b96ffe3e7e278df731f9a8596ac7c85d0652b4cd3cbfb1cbd92f6351a4164a3",
    "git_blob": "dbe3267a0a1379ea5afe53ef4f2be0577bbd1684"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/arch/x86/include/asm/percpu.h": {
    "bytes": 23054,
    "sha256": "17a57f05a43017d4e54de47f30cc4a391a88aca4339739c92e33cfc72577aec4",
    "git_blob": "cef9a4ca984140b97e81bbb1a9b143d0bfa30a77"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/math.h": {
    "bytes": 6091,
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1",
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/compiler.h": {
    "bytes": 13352,
    "sha256": "7eeaa0a6fcc1839428b69ffb78b87d9580a5d2b2c81f0ee6b0797054b2ca72b7",
    "git_blob": "cb2f6050bdf7dcada93e394d3c5a06f3f666126c"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/src/linux_percpu_counter_fold.hepta": {
    "bytes": 5300,
    "sha256": "c2f1e7ad951fbdf696e96d6623b10eb7232451b9031a146976dda4a1f14c8efe",
    "git_blob": "33a2d22c66ee75466e992dd2f8aa278023b9ebe7"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/compatibility/linux-percpu-counter-fold-abi.json": {
    "bytes": 5882,
    "sha256": "6c8d3381f2a68d60f2ff34c3fb6eb2345e0d2ad6917832fa17666a6d74c90d61",
    "git_blob": "77bb4ddcdea54d521fa13224f9e5acdbae75ca29"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/src/linux_vm_committed_as_batch.hepta": {
    "bytes": 9090,
    "sha256": "ec45d4e46d6b513e7d397551a5e942a4fcf21dd3bc15a879546784fc153f1981",
    "git_blob": "ef5b80a8861c05dd3da110f24e3698f73291370f"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/compatibility/linux-vm-committed-as-batch-abi.json": {
    "bytes": 4933,
    "sha256": "8c5cdbdf973dca9b175e46baf24022aa0212da804e39e1783c9422bdd2f4c021",
    "git_blob": "fee55e93d13d4cc925b67927df5a7eb27d45e4b6"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
    "bytes": 13305,
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
  },
  "validation/linux-percpu-counter-add-batch-source-review-8180/independent-review.json": {
    "bytes": 7776,
    "sha256": "2fb67936e43388f5c8b079c9847f93ca6a7bc0e9bc120cfa3a648c69cd3395e6",
    "git_blob": "a268cd20b69fd3c01b6bbf797f585bef8790025f"
  },
  "tools/check_linux_percpu_counter_fold_source.py": {
    "bytes": 50948,
    "sha256": "cb6dc34b5ad795349db4eaa46344d1ebaaf068d1b82aeaa5e1112e60bcdd76f3",
    "git_blob": "ca17ac609dc193062e2bd3777a63704019a557fd"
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


def add_batch_integer_oracle(export, observed):
    """Unbounded signed arithmetic and width projections, never HIA dispatch."""
    require(export in EXPORTS and len(observed) == (3 if export == PLAN_EXPORT else 4),
            "one of the two fixed numeric input records")
    cursor_word, amount_word, batch_word = observed[:3]
    if export == RETRY_EXPORT:
        # A failed size4 x86 CAS stores only the low half of the s64 cursor.
        # Reconstruct the disjoint halves arithmetically, without a fresh
        # signed32-to-signed64 conversion of the observed low half.
        cursor_word = ((cursor_word // (1 << 32)) * (1 << 32)
                       + (observed[3] % (1 << 32)))
    cursor_signed = signed(cursor_word, 64)
    amount_signed = signed(amount_word, 64)
    batch_signed = signed(batch_word % (1 << 32), 32)
    sum_word = (cursor_signed + amount_signed) % (1 << 64)
    sum_signed = signed(sum_word, 64)
    magnitude_word = abs(sum_signed) % (1 << 64)
    magnitude_signed = signed(magnitude_word, 64)
    route = int(magnitude_signed >= batch_signed)
    return {"words": (route, cursor_word, sum_word,
                      cursor_word % (1 << 32), sum_word % (1 << 32)),
            "route": route, "batch_negative": batch_signed < 0,
            "sum_negative": sum_signed < 0}



def snapshot_oracle(export, payload, output):
    """Independent declared bit-vector result and public snapshot read order."""
    require(export in EXPORTS, "only the fixed public plan and retry snapshots")
    required_input = 24 if export == PLAN_EXPORT else 32
    if (len(payload), len(output)) != (required_input, 40):
        return {"status": 1, "output": output, "read_word_offsets": [],
                "decision": "shape-refusal", "planning_used": False}
    result = add_batch_integer_oracle(export, unpack_words(payload))
    return {"status": 0, "output": pack_words(result["words"]),
            "read_word_offsets": [0, 8, 16] if export == PLAN_EXPORT else [0, 8, 16, 24],
            "decision": "protected-slow-required" if result["route"] else "local-CAS-attempt",
            "planning_used": True, "batch_negative": result["batch_negative"],
            "sum_negative": result["sum_negative"], "route": result["route"]}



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
    require(export in EXPORTS and receipt["function_entries"].get(export) == 1
            and receipt["loans_created"] == 0 and receipt["loans_ended"] == 0,
            "one public entry and no borrowed subview operations")
    if expected["status"] == 1:
        require(expected["planning_used"] is False
                and receipt["function_entries"] == {export: 1}
                and receipt["block_entries"] == {export + ".shape": 1, export + ".refused": 1}
                and receipt["branch_counts"] == {export + ".shape:false": 1}
                and receipt["buffer_byte_reads"] == {} and receipt["buffer_byte_writes"] == {}
                and receipt["steps"] == 13 and receipt["maximum_call_depth"] == 1,
                "shape refusal precedes byte access and every private helper")
        return
    require(expected["status"] == 0 and expected["planning_used"] is True,
            "only success or shape refusal in the frozen plan and retry ABI")
    batch_negative, sum_negative = expected["batch_negative"], expected["sum_negative"]
    slow = bool(expected["route"])
    retry = export == RETRY_EXPORT
    reads = 4 if retry else 3
    private = "percpu_add_batch_publish_plan"
    blocks = {
        export + ".shape": 1, export + ".capture": 1,
        private + ".start": 1,
        private + (".negative_batch" if batch_negative else ".nonnegative_batch"): 1,
        private + ".absolute": 1,
        private + (".negative_sum" if sum_negative else ".nonnegative_sum"): 1,
        private + ".threshold": 1, private + (".slow" if slow else ".fast"): 1,
        private + ".publish": 1,
        "data_rlimit_read_word.start": reads, "data_rlimit_read_word.loop": 9 * reads,
        "data_rlimit_read_word.byte": 8 * reads, "data_rlimit_read_word.done": reads,
        "data_rlimit_write_word.start": 5, "data_rlimit_write_word.loop": 45,
        "data_rlimit_write_word.byte": 40, "data_rlimit_write_word.done": 5}
    branches = {
        export + ".shape:true": 1,
        private + (".start:true" if batch_negative else ".start:false"): 1,
        private + (".absolute:true" if sum_negative else ".absolute:false"): 1,
        private + (".threshold:true" if slow else ".threshold:false"): 1,
        "data_rlimit_read_word.loop:true": 8 * reads,
        "data_rlimit_read_word.loop:false": reads,
        "data_rlimit_write_word.loop:true": 40, "data_rlimit_write_word.loop:false": 5}
    require(receipt["function_entries"] == {
                export: 1, private: 1,
                "data_rlimit_read_word": reads, "data_rlimit_write_word": 5}
            and receipt["block_entries"] == blocks and receipt["branch_counts"] == branches,
            "all fixed source calls, bounded helper loops and three decision branches")
    signs = int(batch_negative) + int(sum_negative)
    expected_steps = (1279 if retry else 1133) + 2 * signs
    require(receipt["steps"] == expected_steps
            and receipt["steps"] == sum(receipt["function_entries"].values())
                + 2 * sum(receipt["block_entries"].values())
                + sum(receipt["operation_counts"].values())
            and receipt["maximum_call_depth"] == 3
            and receipt["operation_counts"].get("call", 0) == reads + 6
            and receipt["operation_counts"].get("buffer.load", 0) == 8 * reads
            and receipt["operation_counts"].get("buffer.store", 0) == 40
            and receipt["operation_counts"].get("bit.xor", 0) == 2
            and receipt["operation_counts"].get("bit.and", 0) == (2 if retry else 0)
            and receipt["operation_counts"].get("int.sub.wrap", 0) == signs + int(retry),
            "fixed original receipt algebra; all24/32 reads precede all40 writes")


def enumerate_cases():
    """A finite packed-number recipe; enumeration does not run HIA or CAS."""
    result, used = [], set()
    bases = {
        PLAN_EXPORT: (0x0123456789ABCDEF, 0xFEDCBA9876543210, 0xFFFFFFFF00000020),
        RETRY_EXPORT: (0xFEDCBA9876543210, 0x0123456789ABCDEF,
                       0x0000000100000020, 0xA5A5A5A580000001)}

    def add(export, phase, name, values=None, *, payload=None, output_bytes=40, output=None):
        require(export in EXPORTS, "one of two fixed public exports")
        phase = ("plan-" if export == PLAN_EXPORT else "retry-") + phase
        key = phase + ":" + name
        require(key not in used and len(result) < MAX_CASES, "unique bounded finite input")
        used.add(key)
        require((values is None) != (payload is None), "one input representation")
        data = pack_words(values) if values is not None else payload
        require(type(data) is bytes and 0 <= len(data) <= 256
                and type(output_bytes) is int and 0 <= output_bytes <= 64,
                "fully allocated small payloads")
        before = pattern(output_bytes, 0xA9) if output is None else output
        require(type(before) is bytes and len(before) == output_bytes, "exact initial output bytes")
        result.append({"name": key, "phase": phase, "export": export,
                       "payload": data, "output": before})

    plan_baselines = (
        (0, 0, 32), (31, 0, 32), (32, 0, 32),
        ((-31) & U64, 0, 32), ((-32) & U64, 0, 32),
        (0, 0, 0), (0, 0, 0xFFFFFFFF), (0, 0, 0x80000000),
        (0, SIGN64, 32), (SIGN64, 0, 32), (SIGN64 - 1, 1, 32),
        (SIGN64, U64, 32), (U64, 1, 32), (10, 1, 32),
        (0xFFFFFFFF00000001, 0, 32), (0x7FFFFFFF, 1, 0x7FFFFFFF))
    # Plan baseline13 (10,1,32) chooses route0. Retry baselines4 and5
    # reuse that cursor/amount/batch with fresh lows11 and31: the numeric
    # recheck selects route0 and route1 respectively, without executing CAS.
    retry_baselines = (
        (1, 0, 32, 0xFFFFFFFF),
        (1, 0xFFFFFFFF00000001, 32, 0xFFFFFFFF),
        (U64, 0, 32, 1), (U64, 0xFFFFFFFF, 32, 1),
        (10, 1, 32, 11), (10, 1, 32, 31),
        (0, SIGN64, 32, 0), (0, SIGN64 - 1, 32, 0),
        (U64, 1, 32, U64),
        (0x0123456789ABCDEF, 0, 32, 0xFEDCBA98FFFFFFFF),
        (0, 0, 0xFFFFFFFF, 0), (0, SIGN64, 0x80000000, 0))
    for index, values in enumerate(plan_baselines):
        add(PLAN_EXPORT, "baseline", str(index), values)
    for index, values in enumerate(retry_baselines):
        add(RETRY_EXPORT, "baseline", str(index), values)

    # These target sums exercise either side of >= for positive batch values.
    # A retry is conditional numeric data, never a claimed live CAS failure.
    for batch in (1, 2, 32, 1024, 0x7FFFFFFF):
        for negative in (False, True):
            for delta in (-1, 0, 1):
                target = (batch + delta) * (-1 if negative else 1)
                for placement in (0, 1):
                    label = f"b-{batch}-s-{int(negative)}-d-{delta}-p-{placement}"
                    values = ((target & U64, 0, batch) if placement == 0
                              else (0, target & U64, batch))
                    add(PLAN_EXPORT, "threshold-neighbors", label, values)
                    if placement == 0:
                        old, observed, next_cursor = 0xDEADBEEF, 0xFFFFFFFF, 0xFFFFFFFF
                    else:
                        old, observed, next_cursor = U64, 1, 0xFFFFFFFF00000001
                    add(RETRY_EXPORT, "threshold-neighbors", label,
                        (old, (target - next_cursor) & U64, batch, observed))

    for export in EXPORTS:
        for field in range(len(bases[export])):
            for bit in range(64):
                values = list(bases[export])
                values[field] ^= 1 << bit
                add(export, "all-field-bits", f"field-{field}-bit-{bit}", values)

    cursors64 = (0, 1, 0x7FFFFFFF, 0x80000000, SIGN64 - 1, SIGN64, U64 - 1, U64)
    amounts64 = (0, 1, 0xFFFFFFFF, SIGN64 - 1, SIGN64, SIGN64 + 1, U64 - 1, U64)
    batches32 = (0, 1, 32, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
    for cursor in cursors64:
        for amount in amounts64:
            for batch in batches32:
                add(PLAN_EXPORT, "synthetic-full64-boundaries",
                    f"c-{cursor}-a-{amount}-b-{batch}", (cursor, amount, batch))

    observed_lows = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF)
    retry_highs = (0, 0xFFFFFFFF00000000, 0x0123456700000000, 0x8000000000000000)
    retry_amounts = (0, 1, SIGN64 - 1, SIGN64, U64)
    for high in retry_highs:
        for observed in observed_lows:
            for amount in retry_amounts:
                for batch in (0, 32, 0x80000000, 0xFFFFFFFF):
                    add(RETRY_EXPORT, "synthetic-high-half-boundaries",
                        f"h-{high}-o-{observed}-a-{amount}-b-{batch}",
                        (high | 0xABCDEF01, amount, batch, observed))

    # A source-level initial-cursor relation, not an authentic CPU read.
    initial_lows = (0, 1, 0x7FFFFFFE, 0x7FFFFFFF,
                    0x80000000, 0x80000001, 0xFFFFFFFE, 0xFFFFFFFF)
    for low in initial_lows:
        cursor = signed(low, 32) & U64
        for amount in retry_amounts:
            for batch in (1, 32, 0x7FFFFFFF):
                add(PLAN_EXPORT, "initial-s32-conversion",
                    f"l-{low}-a-{amount}-b-{batch}", (cursor, amount, batch))

    upper32 = (0, 0xFFFFFFFF) + tuple(1 << bit for bit in range(32))
    for export in EXPORTS:
        for low in batches32:
            for high in upper32:
                values = list(bases[export])
                values[2] = (high << 32) | low
                add(export, "ignored-batch-upper32", f"l-{low}-h-{high}", values)
    for low in observed_lows:
        for high in upper32:
            values = list(bases[RETRY_EXPORT])
            values[3] = (high << 32) | low
            add(RETRY_EXPORT, "ignored-observed-upper32", f"l-{low}-h-{high}", values)
    for high in upper32:
        for observed in (0, 0x80000000, 0xFFFFFFFF):
            add(RETRY_EXPORT, "retained-cursor-upper32", f"h-{high}-o-{observed}",
                ((high << 32) | 0x5A5A5A5A, 0, 32, 0x1122334400000000 | observed))

    state = 0xADDBA7C8180F01D5
    def random_word():
        nonlocal state
        state = (state * 6364136223846793005 + 1442695040888963407) & U64
        return state
    for export in EXPORTS:
        for index in range(128):
            values = tuple(random_word() for _ in range(3 if export == PLAN_EXPORT else 4))
            add(export, "mixed-full-width", str(index), values)

    for export in EXPORTS:
        base = bases[export]
        required = 24 if export == PLAN_EXPORT else 32
        for octet in (0, 0xFF, 0x39):
            add(export, "complete-output", str(octet), base, output=bytes([octet]) * 40)
        for size in tuple(range(41)) + (64, 256):
            if size != required:
                add(export, "shape-input", str(size), payload=pattern(size, 0x62))
        for size in tuple(range(49)) + (64,):
            if size != 40:
                add(export, "shape-output", str(size), base, output_bytes=size)
        for in_size, out_size in ((0, 0), (required - 1, 40), (required, 0), (required + 1, 39)):
            add(export, "shape-both", f"{in_size}-{out_size}",
                payload=pattern(in_size, 0x71), output_bytes=out_size)
        for cursor in (0, SIGN64, U64):
            for out_size in (0, 39, 41):
                values = list(base)
                values[0] = cursor
                add(export, "shape-before-numeric-content",
                    f"c-{cursor}-out-{out_size}", values, output_bytes=out_size)
    return result



def case_public_plan(case):
    expected = snapshot_oracle(case["export"], case["payload"], case["output"])
    return {"name": case["name"], "phase": case["phase"], "export": case["export"],
            "input": identity(case["payload"]), "initial_output": identity(case["output"]),
            "expected_status": expected["status"], "expected_output": identity(expected["output"]),
            "expected_decision": expected["decision"],
            "expected_read_word_offsets": expected["read_word_offsets"],
            "planning_used": expected["planning_used"]}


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
            "planning_used": expected["planning_used"], "source_model_receipt": receipt,
            "complete_postcall_allocation_bytes_compared": sum(map(len, before_bytes)),
            "readonly_input_unchanged": True, "all_actual_guards_retained": True,
            "separate_python_allocations": True, "status": "PASS"}


def check_alias(core, program, export, variant, index, ledger, actual):
    require(export in EXPORTS, "fixed public plan or retry export")
    in_len, out_len = (24 if export == PLAN_EXPORT else 32), 40
    storage = bytearray(pattern(256, 0xB7))
    input_at = 64
    output_at = {"same-start": input_at, "one-byte-tail": input_at + in_len - 1,
                 "one-byte-head": input_at - out_len + 1}[variant]
    require(0 <= output_at and output_at + out_len <= len(storage)
            and input_at + in_len <= len(storage), "all alias views stay allocated")
    before = bytes(storage)
    name = ("plan:" if export == PLAN_EXPORT else "retry:") + variant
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
                        and row["planning_used"] == expected["planning_used"],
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
                stats["planning_calls"] += int(expected["planning_used"])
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
                in_len, out_len = (24 if export == PLAN_EXPORT else 32), 40
                output_at = {"same-start": 64, "one-byte-tail": 64 + in_len - 1,
                             "one-byte-head": 64 - out_len + 1}[variant]
                before = pattern(256, 0xB7)
                receipt = row["source_model_receipt"]
                require(row["kind"] == "preentry-alias" and row["export"] == export
                        and row["name"] == ("plan:" if export == PLAN_EXPORT else "retry:") + variant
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
            name = ("plan:" if export == PLAN_EXPORT else "retry:") + variant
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
                and {key: relation["source"][key] for key in subject_id} == subject_id
                and abi["source"]["path"] == relation["source"]["path"] == SUBJECT_PATH,
                "fixed source relation")
        metadata = abi["metadata_expectation"]
        record = {"kind": 2, "arity": 2, "parameter_type_codes": [6, 7],
                  "result_type_code": 3, "effects_mask": 14,
                  "contract": 1, "external_call_sites": 0}
        require(metadata["magic"] == "HIALVW01" and metadata["version"] == 1
                and metadata["header_bytes"] == 32 and metadata["record_stride"] == 320
                and metadata["section_bytes"] == 672 and metadata["record_count"] == 2
                and metadata["ordered_exports"] == list(EXPORTS)
                and metadata["records"] == [record, record] and metadata["imports"] == 0,
                "authored original views metadata expectation, not an observed object")
        require(abi["source_profile"] == "hepta.hia.program.link-views.v1"
                and len(abi["exports"]) == 2, "two fixed ordinary public exports")
        for index, export in enumerate(EXPORTS):
            public = abi["exports"][index]
            require(public["name"] == export
                    and public["parameters"] == ["readbuf", "mutbuf"]
                    and public["result"] == "u32"
                    and public["effects"] == ["read", "write", "trap"]
                    and public["machine_argument_words"] == 4
                    and public["input_bytes"] == (24 if index == 0 else 32)
                    and public["output_bytes"] == 40
                    and public["exact_read_word_order"] == ([0, 8, 16] if index == 0 else [0, 8, 16, 24]),
                    "frozen public shape, word capture order and effect contract")
        require(abi["access_contract"]["exact_write_word_order"] == [0, 8, 16, 24, 32]
                and abi["access_contract"]["all_input_words_captured_before_first_store"] is True,
                "complete ordinary output follows complete input capture")
        review = exact_json(original[REVIEW_PATH])
        require(review["schema"] == "heptakernel.linux-percpu-counter-add-batch-independent-static-review.v1"
                and review["status"] == "STATIC_SOURCE_REVIEW_PASS"
                and review["blocking_findings"] == []
                and {key: review["original_source"][key] for key in subject_id} == subject_id,
                "exact prior source review")
        require(relation["fixed_input_count"] == 15 and len(relation["fixed_inputs"]) == 15,
                "all original source derivation inputs retained")
        for row in relation["fixed_inputs"]:
            require(FROZEN[row["path"]] == {key: row[key] for key in ("bytes", "sha256", "git_blob")},
                    "original relation dependency remains fixed: " + row["path"])
        cases = enumerate_cases()
        require(0 < len(cases) <= MAX_CASES, "nonempty bounded independent inventory")
        public_plan = [case_public_plan(case) for case in cases]
        plan_raw = json_bytes({"schema": "heptakernel.linux-percpu-counter-add-batch-source-inputs.v1",
                               "ordinary_case_count": len(cases), "preentry_alias_attempts": 6,
                               "cases": public_plan, "subject_execution_during_enumeration": 0})
        write_checked(output / "case-inventory.json", plan_raw)

        core = load_original_core(original[CORE_PATH], root / CORE_PATH)
        parser_calls += 1
        program = core.parse_program(original[SUBJECT_PATH])
        require(program.exports == EXPORTS and program.structure["functions"] == 5
                and program.structure["blocks"] == 24 and program.structure["statements"] == 120
                and program.structure["internal_call_sites"] == 14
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
                        print(json.dumps({"event": "percpu-counter-add-batch-source-progress",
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
            "schema": "heptakernel.linux-percpu-counter-add-batch-source-model.v1",
            "status": "SOURCE_MODEL_NUMERIC_PASS",
            "source": subject_id, "source_inputs": source_ids, "source_input_count": len(source_ids),
            "original_source_model": {"path": CORE_PATH, **FROZEN[CORE_PATH],
                                      "loaded_from_same_verified_raw_bytes": True,
                                      "cached_project_code_loaded": False, "modified": False,
                                      "step_limit": 2000000, "call_depth_limit": 32},
            "source_structure_from_original_parser": program.structure,
            "ordinary_case_count": len(cases), "actual_invocations": actual,
            "source_parser_calls": parser_calls, "private_export_calls": 0,
            "pure_integer_oracle": "Python unbounded signed sum, modulo64 and wrapped absolute; signed low32 batch threshold; retry old-high plus fresh-low; no HIA dispatch",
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
            "live_CPU_or_lock_authority_authenticated": False,
            "live_SMP_or_atomicity_qualified": False,
            "live_CAS_or_atomicity_qualified": False,
            "live_lock_IRQ_migration_qualified": False,
            "actual_counter_update": False,
            "actual_C_abs_MIN_equivalence": False,
            "actual_C_signed_overflow_equivalence": False,
            "actual_percpu_or_vm_committed_as_publication": False,
            "full_linux_acceptance": "HOLD",
            "limitations": [
                "Finite ordinary source-model observations are separate from original compiler and native behavior.",
                "All fixtures are synthetic numeric observations, not authenticated live CPU or counter state.",
                "Initial signed32-shaped cursors are numeric fixtures, not authenticated live initial reads.",
                "Retry inputs conditionally describe a failed size4 CAS; neither the failure nor its observed low32 is authenticated.",
                "The retry keeps old high32, replaces low32 and compares the threshold again; both numeric routes remain possible.",
                "S64_MIN wrapped absolute and other signed overflow are declared bit-vector rules; actual original C target equivalence remains OPEN.",
                "A local-CAS route is an operand plan, not an attempted or successful live CAS; a slow route obtains no lock or IRQ protection.",
                "The expected and desired wire words are zero-extended32-bit operands, not authority for an eight-byte counter store.",
                "The slow route must separately obtain a fresh protected local observation; it does not call the existing fold component.",
                "No per-CPU allocation, hotplug, synchronization, charge/uncharge, read-positive observation or real counter publication occurs.",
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
        failure = {"schema": "heptakernel.linux-percpu-counter-add-batch-source-model-failure.v1",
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
