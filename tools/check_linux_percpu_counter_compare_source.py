#!/usr/bin/env python3
"""Finite ordinary-bytearray campaign for frozen per-CPU counter compare snapshots.

A future run loads only the whole original17640 Python source model. The plan
uses signed64 rough/rhs values, a wrapped signed64 difference/absolute result
and an unsigned-low32 product. Route1 requires an actual precise sum before
exact comparison; its zero placeholder is not equality. This campaign does
not perform that live capture or authenticate configuration, CPU count, batch,
locks or original C overflow/minimum-negation behavior. No compiler, linker,
library, guest or provider runs.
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

OWN_PATH = "tools/check_linux_percpu_counter_compare_source.py"
CORE_PATH = "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py"
SUBJECT_PATH = "src/linux_percpu_counter_compare.hepta"
ABI_PATH = "compatibility/linux-percpu-counter-compare-abi.json"
RELATION_PATH = "compatibility/linux-percpu-counter-compare-source-relation.json"
CONFIG_PATH = "compatibility/linux-percpu-counter-compare-config-map.json"
DOCUMENT_PATH = "docs/linux-percpu-counter-compare.md"
REVIEW_PATH = "validation/linux-percpu-counter-compare-source-review-8180/independent-review.json"
PLAN_EXPORT = "native_linux_percpu_counter_compare_plan_snapshot"
EXACT_EXPORT = "native_linux_percpu_counter_compare_exact_snapshot"
EXPORTS = (PLAN_EXPORT, EXACT_EXPORT)
U64 = (1 << 64) - 1
SIGN64 = 1 << 63
GUARD = 32
MAX_CASES = 3000
MAX_RAW_TRACE_BYTES = 64 * 1024 * 1024
MAX_SAVED_LINE_BYTES = 65536

FROZEN = json.loads(r'''{
  "src/linux_percpu_counter_compare.hepta": {
    "bytes": 9517,
    "sha256": "2ea59eeec2f2ab22a792083a33bfacd2321bcd59b9f120c103b84dc4674b81e5",
    "git_blob": "98ed4ffda574db32ef7db56fb673da158de340f7"
  },
  "compatibility/linux-percpu-counter-compare-abi.json": {
    "bytes": 9603,
    "sha256": "75940eacc8f20b7b4ebb27d1cac885e9776896f30c0e97e5e4404006a8373697",
    "git_blob": "b7ca0f5169ef55c31980195b1c1b729415f45bce"
  },
  "compatibility/linux-percpu-counter-compare-config-map.json": {
    "bytes": 4069,
    "sha256": "1f26e96c5398a53c27a85e2ca50c0e322dcb6ed14b56d63d60b7f7809653e103",
    "git_blob": "02be3657ee89c693091f4635bb062144b58913af"
  },
  "compatibility/linux-percpu-counter-compare-source-relation.json": {
    "bytes": 15789,
    "sha256": "207f0e4518d2b02ca81529d887170af00e629c3d3accacb3eccf8992ebe0a6c5",
    "git_blob": "0d5fc98515bafbdef6d73b84b42d5a62df5f870b"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/linux/include/linux/percpu_counter.h": {
    "bytes": 6977,
    "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896",
    "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/linux/lib/percpu_counter.c": {
    "bytes": 10932,
    "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d",
    "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/linux/include/linux/math.h": {
    "bytes": 6091,
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1",
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/linux/Makefile": {
    "bytes": 81061,
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77",
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/linux/include/linux/cpumask.h": {
    "bytes": 41066,
    "sha256": "8cd3a731ac294cc140f922420180cbd553b1f5a77b8cd0fba5004e6d2cbc19ce",
    "git_blob": "4c8bb6953107d195916eaaa9c6b975298ffb51f2"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/src/linux_percpu_counter_read.hepta": {
    "bytes": 5192,
    "sha256": "c9911c542dcaac1af41015eb19776cb5076763a7d671566c91b4a36aae8f6af7",
    "git_blob": "194197f3b1a5be924c018c2ea7ea2894670f3e2c"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/src/linux_percpu_counter_sum.hepta": {
    "bytes": 7509,
    "sha256": "ed8f4eba9de31bfd4fd4b3dbfb06385bb86e420c2faa5bc2d22ffef37e8403be",
    "git_blob": "e28872288d33fec8e39065e8949f563e14586c33"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/compatibility/linux-percpu-counter-sum-abi.json": {
    "bytes": 14206,
    "sha256": "0b1c70621f62512bf01b958bff152ce4466fa13ced4e3a1c5948ccbd392e6869",
    "git_blob": "0ebafe46f922d1d221ca336e6f37fda2d1f46903"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/src/linux_percpu_counter_add_batch.hepta": {
    "bytes": 10249,
    "sha256": "5561a260183576ed5ab72ced61ea224bfff49b1b1aa03473a94d85c89cc48fa1",
    "git_blob": "eac465e7da9c0ec804cbb77770ebc1e69dabf91a"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
    "bytes": 13305,
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/hepta/tools/generate_hia_selfhost.py": {
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
  },
  "validation/linux-percpu-counter-compare-source-8180/repository-source-inventory.json": {
    "bytes": 1286,
    "sha256": "2aaf5fad2a848533da4527e47d998225a570f39af6d635e62cb92f2d7c2abb56",
    "git_blob": "f46feb525204a124df507c5a6f1a7243faca5130"
  },
  "docs/linux-percpu-counter-compare.md": {
    "bytes": 8274,
    "sha256": "924a6507a09267ebb8f25d08f0f50962e8cb8bcdd60fe44898741920b718cb58",
    "git_blob": "e20f4b9ba83d9c23b42fa0584a999895ddb177eb"
  },
  "validation/linux-percpu-counter-compare-source-8180/delivery-manifest.json": {
    "bytes": 9288,
    "sha256": "a188f0058dd08476814dfcb9b43db1453abfe37f00b5d57e11b288fe0c1ce579",
    "git_blob": "504358f453c09d83cbb1abc7fa513b8080a54e6c"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
  },
  "validation/linux-percpu-counter-compare-source-review-8180/independent-review.json": {
    "bytes": 19883,
    "sha256": "1e7033d61a8d5d60688ad26e2f15a311a4fd227827b356c93af5a734c46be01f",
    "git_blob": "3ecb61eb29571effffc7573f657ab7feaa6f58ef"
  },
  "tools/check_linux_percpu_counter_read_source.py": {
    "bytes": 54095,
    "sha256": "03021b72050d691bd4f7da84844527a1aeb13d8b67754c3df35e296e54267afe",
    "git_blob": "07d3ba97b118ee5e5527a475d13b1b05acf84aaa"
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


def counter_compare_integer_oracle(export, observed):
    """Independent Python signed arithmetic, not HIA xor ordering or dispatch."""
    require(export in EXPORTS and len(observed) == (4 if export == PLAN_EXPORT else 2),
            "complete frozen plan or exact observation words")
    count, rhs = signed(observed[0], 64), signed(observed[1], 64)
    comparison = int(count > rhs) - int(count < rhs)
    if export == EXACT_EXPORT:
        return {"words": (comparison % (1 << 64),), "comparison": comparison,
                "decision": ("exact-greater" if comparison > 0 else
                             "exact-lesser" if comparison < 0 else "exact-equal")}
    mathematical_difference = count - rhs
    difference = signed(mathematical_difference % (1 << 64), 64)
    minimum = difference == -SIGN64
    # abs(S64_MIN) retains a negative signed result in the defined HIA extension.
    # This does not claim that the original C undefined arithmetic is qualified.
    magnitude = -SIGN64 if minimum else abs(difference)
    product = ((observed[2] % (1 << 32)) * (observed[3] % (1 << 32))) % (1 << 32)
    fast = magnitude > product
    require(not fast or comparison != 0, "strict rough guard cannot establish equality")
    return {"words": (0 if fast else 1, comparison % (1 << 64) if fast else 0),
            "difference_negative": difference < 0, "minimum_difference": minimum,
            "strict_fast": fast, "comparison": comparison,
            "unsigned32_product": product, "signed_wrapped_difference": difference,
            "signed_wrapped_magnitude": magnitude,
            "defined_C_arithmetic_domain": -SIGN64 < mathematical_difference < SIGN64,
            "decision": ("rough-greater" if comparison > 0 else "rough-lesser")
                        if fast else "precise-sum-required"}


def snapshot_oracle(export, payload, output):
    """Independent numeric output, private status and complete capture schedule."""
    require(export in EXPORTS, "only the fixed plan and exact public snapshots")
    wanted = (32, 16) if export == PLAN_EXPORT else (16, 8)
    if (len(payload), len(output)) != wanted:
        return {"status": 1, "output": output, "read_word_offsets": [],
                "decision": "shape-refusal", "projection_used": False}
    result = counter_compare_integer_oracle(export, unpack_words(payload))
    return {**result, "status": 0, "output": pack_words(result["words"]),
            "read_word_offsets": list(range(0, wanted[0], 8)),
            "projection_used": True}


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
        require(expected["projection_used"] is False
                and receipt["function_entries"] == {export: 1}
                and receipt["block_entries"] == {export + ".shape": 1, export + ".refused": 1}
                and receipt["branch_counts"] == {export + ".shape:false": 1}
                and receipt["operation_counts"] == {
                    "bool.and": 1, "buffer.len": 2, "compare.eq": 2, "const": 3}
                and receipt["buffer_byte_reads"] == {} and receipt["buffer_byte_writes"] == {}
                and receipt["steps"] == 13 and receipt["maximum_call_depth"] == 1,
                "shape refusal precedes every payload access and private helper")
        return
    require(expected["status"] == 0 and expected["projection_used"] is True,
            "only success or shape refusal in the frozen compare ABI")
    planner = export == PLAN_EXPORT
    reads, writes = (4, 2) if planner else (2, 1)
    blocks = {
        export + ".shape": 1, export + ".capture": 1, export + ".publish": 1,
        "data_rlimit_read_word.start": reads, "data_rlimit_read_word.loop": 9 * reads,
        "data_rlimit_read_word.byte": 8 * reads, "data_rlimit_read_word.done": reads,
        "data_rlimit_write_word.start": writes, "data_rlimit_write_word.loop": 9 * writes,
        "data_rlimit_write_word.byte": 8 * writes, "data_rlimit_write_word.done": writes}
    branches = {
        export + ".shape:true": 1,
        "data_rlimit_read_word.loop:true": 8 * reads,
        "data_rlimit_read_word.loop:false": reads,
        "data_rlimit_write_word.loop:true": 8 * writes,
        "data_rlimit_write_word.loop:false": writes}
    if planner:
        negative = expected["difference_negative"]
        fast = expected["strict_fast"]
        blocks[export + (".negative_difference" if negative else ".nonnegative_difference")] = 1
        blocks[export + ".threshold"] = 1
        branches[export + (".capture:true" if negative else ".capture:false")] = 1
        branches[export + (".threshold:true" if fast else ".threshold:false")] = 1
        if fast:
            greater = expected["comparison"] > 0
            blocks[export + ".rough_compare"] = 1
            blocks[export + (".greater" if greater else ".lesser")] = 1
            branches[export + (".rough_compare:true" if greater else ".rough_compare:false")] = 1
        else:
            blocks[export + ".exact_required"] = 1
        operations = {
            "bit.or": 32, "bit.xor": 2 + 2 * int(fast), "bool.and": 1,
            "buffer.len": 2, "buffer.load": 32, "buffer.store": 16, "call": 6,
            "compare.eq": 2, "compare.ge": 1, "compare.lt": 55 + int(fast),
            "const": 175 + int(negative) + int(fast),
            "int.add.wrap": 96, "int.cast": 99, "int.mul.wrap": 49,
            "int.shl.checked": 32, "int.shr.checked": 16,
            "int.sub.wrap": 1 + int(negative)}
        expected_steps = 864 + 2 * int(negative) + 6 * int(fast)
    else:
        greater, lesser = expected["comparison"] > 0, expected["comparison"] < 0
        branches[export + (".capture:true" if greater else ".capture:false")] = 1
        if greater:
            blocks[export + ".greater"] = 1
        else:
            blocks[export + ".not_greater"] = 1
            blocks[export + (".lesser" if lesser else ".equal")] = 1
            branches[export + (".not_greater:true" if lesser else ".not_greater:false")] = 1
        operations = {
            "bit.or": 16, "bit.xor": 2, "bool.and": 1,
            "buffer.len": 2, "buffer.load": 16, "buffer.store": 8, "call": 3,
            "compare.eq": 2, "compare.lt": 28 + int(not greater), "const": 89,
            "int.add.wrap": 48, "int.cast": 48, "int.mul.wrap": 24,
            "int.shl.checked": 16, "int.shr.checked": 8}
        expected_steps = 437 if greater else 440
    require(receipt["function_entries"] == {
                export: 1, "data_rlimit_read_word": reads, "data_rlimit_write_word": writes}
            and receipt["block_entries"] == blocks and receipt["branch_counts"] == branches
            and receipt["operation_counts"] == operations,
            "fixed numeric projection paths and every original byte-helper operation")
    require(receipt["steps"] == expected_steps
            and receipt["steps"] == sum(receipt["function_entries"].values())
                + 2 * sum(receipt["block_entries"].values())
                + sum(receipt["operation_counts"].values())
            and receipt["maximum_call_depth"] == 2,
            "fixed original tick algebra; all captured bytes precede all writes")


def enumerate_cases():
    """Finite packed-number recipes only; no HIA or live capture during enumeration."""
    result, used = [], set()

    def add(export, phase, name, words=None, *, payload=None, output_bytes=None, output=None):
        require(export in EXPORTS, "one of the two fixed public compare projections")
        phase = ("plan-" if export == PLAN_EXPORT else "exact-") + phase
        key = phase + ":" + name
        require(key not in used and len(result) < MAX_CASES, "unique bounded finite input")
        used.add(key)
        require((words is None) != (payload is None), "one input representation")
        data = pack_words(words) if words is not None else payload
        if output_bytes is None:
            output_bytes = 16 if export == PLAN_EXPORT else 8
        require(type(data) is bytes and 0 <= len(data) <= 256
                and type(output_bytes) is int and 0 <= output_bytes <= 64,
                "fully allocated small payloads")
        before = pattern(output_bytes, 0xA9) if output is None else output
        require(type(before) is bytes and len(before) == output_bytes, "exact initial output bytes")
        result.append({"name": key, "phase": phase, "export": export,
                       "payload": data, "output": before})

    edges = (0, 1, 2, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x100000000,
             SIGN64 - 2, SIGN64 - 1, SIGN64, SIGN64 + 1, U64 - 1, U64,
             0x0123456789ABCDEF, 0xFEDCBA9876543210)
    for export in EXPORTS:
        for count in edges:
            for rhs in edges:
                words = (count, rhs, 32, 4) if export == PLAN_EXPORT else (count, rhs)
                add(export, "signed-pairs", f"c-{count}-r-{rhs}", words)

    products = ((0, 0), (1, 1), (1, 2), (32, 1), (32, 4),
                (0xFFFF, 0xFFFF), (0x10000, 0x10000), (0x7FFFFFFF, 2),
                (0x80000000, 2), (0xFFFFFFFF, 1), (0xFFFFFFFF, 2),
                (0xFFFFFFFF, 0xFFFFFFFF))
    for pair_index, (batch, cpus) in enumerate(products):
        threshold = (batch * cpus) % (1 << 32)
        for delta in (-1, 0, 1):
            for direction in (-1, 1):
                for center in (0, 1 << 32, -(1 << 32)):
                    count = center + direction * (threshold + delta)
                    add(PLAN_EXPORT, "strict-threshold",
                        f"p-{pair_index}-d-{delta}-s-{direction}-c-{center}",
                        (count, center, batch, cpus))

    differences = ((SIGN64, 0), (0, SIGN64), (SIGN64 - 1, U64),
                   (U64, SIGN64 - 1), (SIGN64, U64), (SIGN64 - 1, SIGN64),
                   (SIGN64, 1), (SIGN64 + 1, SIGN64 - 1),
                   (U64, 1), (0, U64), (1, U64), (SIGN64 - 1, SIGN64 + 1))
    for index, (count, rhs) in enumerate(differences):
        for batch, cpus in ((0, 0), (32, 4), (0xFFFFFFFF, 0xFFFFFFFF)):
            add(PLAN_EXPORT, "wrapped-difference-minimum-and-C-open",
                f"i-{index}-b-{batch}-n-{cpus}", (count, rhs, batch, cpus))

    lows = (0, 1, 2, 31, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF)
    for batch in lows:
        for cpus in lows:
            add(PLAN_EXPORT, "unsigned32-product", f"b-{batch}-n-{cpus}",
                (127, U64, batch, cpus))
    highs = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF)
    for high_batch in highs:
        for high_cpus in highs:
            for low_batch, low_cpus in ((0, 0), (1, 0xFFFFFFFF),
                                       (0x80000000, 2), (0xFFFFFFFF, 0xFFFFFFFF)):
                add(PLAN_EXPORT, "ignored-upper32-batch-and-cpus",
                    f"hb-{high_batch}-hn-{high_cpus}-b-{low_batch}-n-{low_cpus}",
                    (9, (-9) & U64, (high_batch << 32) | low_batch,
                     (high_cpus << 32) | low_cpus))

    for export in EXPORTS:
        baseline = (0x0123456789ABCDEF, 0xFEDCBA9876543210, 32, 4) if export == PLAN_EXPORT else (
                    0x0123456789ABCDEF, 0xFEDCBA9876543210)
        for word_index in range(len(baseline)):
            for bit in range(64):
                for inverted in (False, True):
                    words = list(baseline)
                    words[word_index] = U64 ^ (1 << bit) if inverted else 1 << bit
                    add(export, "walking-input-bits", f"w-{word_index}-b-{bit}-i-{int(inverted)}",
                        tuple(words))

    for high_count in highs:
        for high_rhs in highs:
            for low in (0, 0xFFFFFFFF):
                add(EXACT_EXPORT, "same-low32-full-high32-significance",
                    f"hc-{high_count}-hr-{high_rhs}-l-{low}",
                    ((high_count << 32) | low, (high_rhs << 32) | low))
    for boundary in (0, 1 << 31, 1 << 32, SIGN64, U64):
        for delta in (-2, -1, 0, 1, 2):
            value = (boundary + delta) & U64
            for slot in (0, 1):
                words = (value, boundary) if slot == 0 else (boundary, value)
                add(EXACT_EXPORT, "signed-width-neighbors",
                    f"b-{boundary}-d-{delta}-s-{slot}", words)

    complete = {
        PLAN_EXPORT: ((0, 0, 32, 4), (129, 0, 32, 4), (U64, 0, 0, 0), (SIGN64, 0, 1, 1)),
        EXACT_EXPORT: ((0, 0), (SIGN64 - 1, SIGN64), (SIGN64, SIGN64 - 1))}
    for export in EXPORTS:
        size = 16 if export == PLAN_EXPORT else 8
        for index, words in enumerate(complete[export]):
            for octet in (0, 0xFF, 0x39, 0xA6):
                add(export, "complete-output", f"i-{index}-p-{octet}",
                    words, output=bytes([octet]) * size)

    state = 0xC0A17EAD8180F01D
    def random_word():
        nonlocal state
        state = (state * 6364136223846793005 + 1442695040888963407) & U64
        return state
    for export in EXPORTS:
        for index in range(128):
            width = 4 if export == PLAN_EXPORT else 2
            add(export, "mixed-full-width", str(index),
                tuple(random_word() for unused in range(width)))

    for export in EXPORTS:
        wanted_input, wanted_output = (32, 16) if export == PLAN_EXPORT else (16, 8)
        input_sizes = tuple(range(wanted_input + 2)) + (64, 128, 256) if export == PLAN_EXPORT else (
                      tuple(range(wanted_input + 2)) + (32, 64, 256))
        output_sizes = tuple(range(wanted_output + 2)) + (32, 64) if export == PLAN_EXPORT else (
                       tuple(range(wanted_output + 2)) + (16, 32, 64))
        for size in input_sizes:
            if size != wanted_input:
                add(export, "shape-input", str(size), payload=pattern(size, 0x62))
        initial_words = (SIGN64, 0, 0xFFFFFFFF, 0xFFFFFFFF) if export == PLAN_EXPORT else (SIGN64, 0)
        for size in output_sizes:
            if size != wanted_output:
                add(export, "shape-output", str(size), initial_words, output_bytes=size)
        paired = ((0, 0), (wanted_input - 1, wanted_output), (wanted_input, 0),
                  (wanted_input + 1, wanted_output - 1), (wanted_input, wanted_output + 1),
                  (wanted_input * 2, wanted_output * 2))
        for in_size, out_size in paired:
            add(export, "paired-shape-cases", f"{in_size}-{out_size}",
                payload=pattern(in_size, 0x71), output_bytes=out_size)
        for count in (0, SIGN64 - 1, SIGN64, U64):
            words = (count, U64, 0x10000, 0x10000) if export == PLAN_EXPORT else (count, U64)
            for out_size in (0, wanted_output - 1, wanted_output + 1):
                add(export, "shape-before-compare-arithmetic", f"v-{count}-out-{out_size}",
                    words, output_bytes=out_size)
    return result


def case_public_plan(case):
    expected = snapshot_oracle(case["export"], case["payload"], case["output"])
    return {"name": case["name"], "phase": case["phase"], "export": case["export"],
            "input": identity(case["payload"]), "initial_output": identity(case["output"]),
            "expected_status": expected["status"], "expected_output": identity(expected["output"]),
            "expected_decision": expected["decision"],
            "expected_read_word_offsets": expected["read_word_offsets"],
            "projection_used": expected["projection_used"]}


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
            "projection_used": expected["projection_used"], "source_model_receipt": receipt,
            "complete_postcall_allocation_bytes_compared": sum(map(len, before_bytes)),
            "readonly_input_unchanged": True, "all_actual_guards_retained": True,
            "separate_python_allocations": True, "status": "PASS"}


def check_alias(core, program, export, variant, index, ledger, actual):
    require(export in EXPORTS, "fixed public plan or exact export")
    in_len, out_len = (32, 16) if export == PLAN_EXPORT else (16, 8)
    storage = bytearray(pattern(256, 0xB7))
    input_at = 64
    output_at = {"same-start": input_at, "one-byte-tail": input_at + in_len - 1,
                 "one-byte-head": input_at - out_len + 1}[variant]
    require(0 <= output_at and output_at + out_len <= len(storage)
            and input_at + in_len <= len(storage), "all alias views stay allocated")
    before = bytes(storage)
    name = ("plan:" if export == PLAN_EXPORT else "exact:") + variant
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
                        and row["projection_used"] == expected["projection_used"],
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
                stats["projection_calls"] += int(expected["projection_used"])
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
                in_len, out_len = (32, 16) if export == PLAN_EXPORT else (16, 8)
                output_at = {"same-start": 64, "one-byte-tail": 64 + in_len - 1,
                             "one-byte-head": 64 - out_len + 1}[variant]
                before = pattern(256, 0xB7)
                receipt = row["source_model_receipt"]
                require(row["kind"] == "preentry-alias" and row["export"] == export
                        and row["name"] == ("plan:" if export == PLAN_EXPORT else "exact:") + variant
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
            name = ("plan:" if export == PLAN_EXPORT else "exact:") + variant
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
            wanted_input, wanted_output = (32, 16) if export == PLAN_EXPORT else (16, 8)
            require(public["name"] == export
                    and public["parameters"] == ["readbuf", "mutbuf"]
                    and public["result"] == "u32"
                    and public["effects"] == ["read", "write", "trap"]
                    and public["machine_argument_words"] == 4
                    and public["input_bytes"] == wanted_input
                    and public["output_bytes"] == wanted_output
                    and public["exact_read_word_order"] == list(range(0, wanted_input, 8))
                    and public["exact_write_word_order"] == list(range(0, wanted_output, 8)),
                    "frozen public shapes, full capture and output effect contract")
        access = abi["access_contract"]
        require(access["all_input_words_captured_before_first_output_store"] is True
                and access["wrong_shape_content_reads"] == access["wrong_shape_content_writes"] == 0
                and access["plan_success_content_read_bytes"] == 32
                and access["plan_success_content_write_bytes"] == 16
                and access["exact_success_content_read_bytes"] == 16
                and access["exact_success_content_write_bytes"] == 8
                and access["all_output_bytes_written_once"] is True
                and abi["shape_rule"]["views_must_be_disjoint"] is True
                and abi["no_other_value_refusal"] is True,
                "all input bytes captured before complete output; shape-only status1")
        config = exact_json(original[CONFIG_PATH])
        require(abi["configuration_map"] == CONFIG_PATH
                and relation["configuration_map"] == {"path": CONFIG_PATH, **FROZEN[CONFIG_PATH]}
                and config["schema"] == "heptakernel.linux-percpu-counter-compare-config-map.v1"
                and config["source"] == {"path": SUBJECT_PATH, **subject_id}
                and config["runtime_activation"] is False
                and config["full_linux_acceptance"] == "HOLD",
                "same frozen configuration relation, not configuration authority")
        require([row["CONFIG_SMP"] for row in config["rows"]] == ["y", "y", "n", "n"]
                and config["rows"][0]["first_projection"] == PLAN_EXPORT
                and config["rows"][0]["second_projection"] == EXACT_EXPORT
                and config["rows"][0]["sum_projection_reference"] == "native_linux_percpu_counter_sum_smp_snapshot"
                and config["rows"][0]["positive_sum_must_not_replace_raw_sum"] is True
                and all(config["rows"][index]["projection"] == EXACT_EXPORT
                        and config["rows"][index]["batch_used"] is False
                        and config["rows"][index]["online_cpu_count_used"] is False
                        for index in (2, 3)),
                "SMP route1 needs raw precise sum; UP directly compares captured count")
        require(abi["C_equivalence_domain"]["actual_C_signed_overflow_equivalence"] is False
                and abi["C_equivalence_domain"]["actual_C_abs_MIN_equivalence"] is False
                and abi["C_equivalence_domain"]["configuration_and_compiler_authentication"] is False,
                "defined wrapping projection does not qualify original target C overflow")
        review = exact_json(original[REVIEW_PATH])
        require(review["schema"] == "heptakernel.linux-percpu-counter-compare-independent-review.v1"
                and review["status"] == "STATIC_SOURCE_REVIEW_PASS"
                and review["blocking_findings"] == []
                and {key: review["candidate"][key] for key in subject_id} == subject_id,
                "exact prior independent source review")
        require(relation["fixed_input_count"] == 14 and len(relation["fixed_inputs"]) == 14
                and relation["fixed_input_bytes"] == 317834,
                "all fourteen original source derivation inputs retained")
        for row in relation["fixed_inputs"]:
            require(FROZEN[row["path"]] == {key: row[key] for key in ("bytes", "sha256", "git_blob")},
                    "original relation dependency remains fixed: " + row["path"])
        cases = enumerate_cases()
        require(0 < len(cases) <= MAX_CASES and len(cases) == 2207,
                "complete frozen recipe and unchanged maximum case limit")
        public_plan = [case_public_plan(case) for case in cases]
        plan_raw = json_bytes({"schema": "heptakernel.linux-percpu-counter-compare-source-inputs.v1",
                               "ordinary_case_count": len(cases), "preentry_alias_attempts": 6,
                               "cases": public_plan, "subject_execution_during_enumeration": 0})
        write_checked(output / "case-inventory.json", plan_raw)

        core = load_original_core(original[CORE_PATH], root / CORE_PATH)
        parser_calls += 1
        program = core.parse_program(original[SUBJECT_PATH])
        require(program.exports == EXPORTS and program.structure["functions"] == 4
                and program.structure["blocks"] == 27 and program.structure["statements"] == 121
                and program.structure["internal_call_sites"] == 9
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
                        print(json.dumps({"event": "percpu-counter-compare-source-progress",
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
            "schema": "heptakernel.linux-percpu-counter-compare-source-model.v1",
            "status": "SOURCE_MODEL_NUMERIC_PASS",
            "source": subject_id, "source_inputs": source_ids, "source_input_count": len(source_ids),
            "original_source_model": {"path": CORE_PATH, **FROZEN[CORE_PATH],
                                      "loaded_from_same_verified_raw_bytes": True,
                                      "cached_project_code_loaded": False, "modified": False,
                                      "step_limit": 2000000, "call_depth_limit": 32},
            "source_structure_from_original_parser": program.structure,
            "ordinary_case_count": len(cases), "actual_invocations": actual,
            "source_parser_calls": parser_calls, "private_export_calls": 0,
            "pure_integer_oracle": "Independent Python signed integers: low32 product modulo2^32, signed modulo64 difference and minimum-aware magnitude, strict rough threshold and direct exact three-way order; no HIA xor-ordering helper or dispatch",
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
            "actual_READ_ONCE_or_atomic_read_qualified": False,
            "actual_count_producer_authenticated": False,
            "actual_configuration_authenticated": False,
            "actual_caller_export_selection_qualified": False,
            "actual_num_online_cpus_authenticated": False,
            "actual_batch_observation_authenticated": False,
            "actual_sum_capture_authority_authenticated": False,
            "actual_precise_sum_fallback_performed": False,
            "actual_C_abs_MIN_equivalence": False,
            "actual_C_signed_overflow_equivalence": False,
            "route1_placeholder_is_not_equality": True,
            "live_lock_IRQ_migration_qualified": False,
            "actual_counter_update": False,
            "actual_percpu_or_vm_committed_as_publication": False,
            "full_linux_acceptance": "HOLD",
            "limitations": [
                "Finite ordinary source-model observations are separate from original compiler and native behavior.",
                "All fixtures are synthetic captured numeric words, not authenticated live CPU or counter state.",
                "SMP plan route1 requires an actual raw precise sum and another exact call; its zero placeholder is not equality.",
                "This campaign calls the two closed exports separately and does not perform or prove the original live sum fallback.",
                "The SMP positive-clamped sum must not replace the raw precise sum used for comparison.",
                "The UP caller uses exact directly and ignores batch/CPU count; this campaign does not authenticate that caller selection.",
                "Only the low32 batch/CPU bits contribute to the unsigned32 product; all64 count and rhs bits remain significant.",
                "The wrapping subtraction and S64_MIN magnitude are defined HIA extensions; original C overflow and abs-MIN equivalence remain OPEN.",
                "No actual num_online_cpus momentary observation, cpuhp protection or default batch producer is authenticated.",
                "Bytewise captured-snapshot reads do not implement a live atomic READ_ONCE or its memory-ordering semantics.",
                "No CPU ownership, task/MM lifetime, lock, IRQ or migration authority is established.",
                "Guarded output bytes are not atomic publication or an update of a live counter.",
                "No source consumer, active kernel path, original compiler, validator, profile or limit is changed.",
                "The original model does not replace native compilation, object verification or actual runtime acceptance."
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
        failure = {"schema": "heptakernel.linux-percpu-counter-compare-source-model-failure.v1",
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
