#!/usr/bin/env python3
"""Finite ordinary-bytearray campaign for frozen per-CPU captured-sum snapshots.

A future authorized run uses only the whole original17640 Python source model.
An independent Python integer sum combines a captured global signed64 value
with captured low32 signed local carriers, followed by one modulo64 encoding.
Only the positive-SMP export clamps the final signed result. Intermediate
negative totals are retained. Tests outside representable C intermediates
qualify only the explicit HIA modulo extension; C overflow remains OPEN.
No live CPU selection, lock, atomic capture, publication or kernel caller is
established. No compiler, linker, library, guest or provider runs here.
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

OWN_PATH = "tools/check_linux_percpu_counter_sum_source.py"
CORE_PATH = "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py"
SUBJECT_PATH = "src/linux_percpu_counter_sum.hepta"
ABI_PATH = "compatibility/linux-percpu-counter-sum-abi.json"
RELATION_PATH = "compatibility/linux-percpu-counter-sum-source-relation.json"
CONFIG_PATH = "compatibility/linux-percpu-counter-sum-config-map.json"
DOCUMENT_PATH = "docs/linux-percpu-counter-sum.md"
REVIEW_PATH = "validation/linux-percpu-counter-sum-source-review-8180/independent-review.json"
SUM_EXPORT = "native_linux_percpu_counter_sum_smp_snapshot"
POSITIVE_EXPORT = "native_linux_percpu_counter_sum_positive_smp_snapshot"
EXPORTS = (SUM_EXPORT, POSITIVE_EXPORT)
U64 = (1 << 64) - 1
SIGN64 = 1 << 63
GUARD = 32
MAX_CASES = 3000
MAX_RAW_TRACE_BYTES = 64 * 1024 * 1024
MAX_SAVED_LINE_BYTES = 65536

FROZEN = json.loads(r'''{
  "src/linux_percpu_counter_sum.hepta": {
    "bytes": 7509,
    "sha256": "ed8f4eba9de31bfd4fd4b3dbfb06385bb86e420c2faa5bc2d22ffef37e8403be",
    "git_blob": "e28872288d33fec8e39065e8949f563e14586c33"
  },
  "compatibility/linux-percpu-counter-sum-abi.json": {
    "bytes": 14206,
    "sha256": "0b1c70621f62512bf01b958bff152ce4466fa13ced4e3a1c5948ccbd392e6869",
    "git_blob": "0ebafe46f922d1d221ca336e6f37fda2d1f46903"
  },
  "compatibility/linux-percpu-counter-sum-config-map.json": {
    "bytes": 11469,
    "sha256": "edeefc8f38c8f2aee2fbb8129ec9b15f1e85c2d71678d7dc4deb92f95631f025",
    "git_blob": "51aee56e0b6290568d334038a07977bf3a7cbb59"
  },
  "compatibility/linux-percpu-counter-sum-source-relation.json": {
    "bytes": 36224,
    "sha256": "245efd1a86ec4707659b0aecb055fd8c51fa0451112f0d1a5c15b578773547f9",
    "git_blob": "f01aa7e259a29974f6fa75762b0dd973e7854896"
  },
  "validation/linux-percpu-counter-sum-source-8180/repository-source-inventory.json": {
    "bytes": 76866,
    "sha256": "1b35d519c80478aa79a3f372343dd23df5ff40279b59f810a999702712dfb97a",
    "git_blob": "9cc35ffa63cb57d3371f487eed8dc1b5bc44b883"
  },
  "docs/linux-percpu-counter-sum.md": {
    "bytes": 9860,
    "sha256": "b902f6e17b92347bd8accc0e3baf3eabb213a59c66a2d425e4e5d0206ab3440d",
    "git_blob": "ad2843901cec13346b651686000525afd00ddf21"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/linux/include/linux/percpu_counter.h": {
    "bytes": 6977,
    "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896",
    "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/linux/lib/percpu_counter.c": {
    "bytes": 10932,
    "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d",
    "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/linux/mm/util.c": {
    "bytes": 43965,
    "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2",
    "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_percpu_counter_fold.hepta": {
    "bytes": 5300,
    "sha256": "c2f1e7ad951fbdf696e96d6623b10eb7232451b9031a146976dda4a1f14c8efe",
    "git_blob": "33a2d22c66ee75466e992dd2f8aa278023b9ebe7"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_percpu_counter_read.hepta": {
    "bytes": 5192,
    "sha256": "c9911c542dcaac1af41015eb19776cb5076763a7d671566c91b4a36aae8f6af7",
    "git_blob": "194197f3b1a5be924c018c2ea7ea2894670f3e2c"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/compatibility/linux-percpu-counter-read-abi.json": {
    "bytes": 9810,
    "sha256": "9e098945692c6eb390b774a73d9150fd475a34a1cb1b6ededc4510848c1643ee",
    "git_blob": "743884a9dd93a5e10b3edea882c61d7148bbc1f4"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_percpu_counter_add_batch.hepta": {
    "bytes": 10249,
    "sha256": "5561a260183576ed5ab72ced61ea224bfff49b1b1aa03473a94d85c89cc48fa1",
    "git_blob": "eac465e7da9c0ec804cbb77770ebc1e69dabf91a"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_vm_commit_policy.hepta": {
    "bytes": 17426,
    "sha256": "7a935c73839507bbf9aa323a592e610de8729858bfe82626eb4817464416fc0a",
    "git_blob": "11efcc3e6e56253c1996d1fbfa4c3f66c72429f5"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_vm_committed_as_batch.hepta": {
    "bytes": 9090,
    "sha256": "ec45d4e46d6b513e7d397551a5e942a4fcf21dd3bc15a879546784fc153f1981",
    "git_blob": "ef5b80a8861c05dd3da110f24e3698f73291370f"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
    "bytes": 13305,
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/hepta/tools/generate_hia_selfhost.py": {
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
  },
  "validation/linux-percpu-counter-sum-source-8180/delivery-manifest.json": {
    "bytes": 15757,
    "sha256": "dd89a4fefc3ca89ee3fd236f13097ef00bd1466a32381ff499acf5bd53d38e00",
    "git_blob": "7bffe89746064b2c055e0dbc5712101484dc2bb3"
  },
  "validation/linux-percpu-counter-sum-source-review-8180/independent-review.json": {
    "bytes": 14719,
    "sha256": "f2ebc0f2a3775cd851ee426b973f089ba507bddd11815150a0bf8ac1f3668e5f",
    "git_blob": "5dd03f5aad19a71bcde4ca589b5eb709c572935a"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
  },
  "tools/check_linux_percpu_counter_read_source.py": {
    "bytes": 54095,
    "sha256": "03021b72050d691bd4f7da84844527a1aeb13d8b67754c3df35e296e54267afe",
    "git_blob": "07d3ba97b118ee5e5527a475d13b1b05acf84aaa"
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


def counter_sum_integer_oracle(export, observed):
    """Independent unbounded signed integer sum; no HIA helper or dispatch."""
    require(export in EXPORTS and len(observed) >= 1,
            "one captured global and zero or more complete local carriers")
    global_signed = signed(observed[0], 64)
    locals_signed = tuple(signed(word & 0xFFFFFFFF, 32) for word in observed[1:])
    mathematical_sum = global_signed + sum(locals_signed)
    final_bits = mathematical_sum % (1 << 64)
    final_signed = signed(final_bits, 64)
    final_negative = final_signed < 0
    projected = max(final_signed, 0) if export == POSITIVE_EXPORT else final_signed
    prefix = global_signed
    representable = True
    for contribution in locals_signed:
        prefix += contribution
        representable = representable and -SIGN64 <= prefix < SIGN64
    return {"word": projected % (1 << 64), "negative": final_negative,
            "local_count": len(locals_signed),
            "negative_local_count": sum(value < 0 for value in locals_signed),
            "C_intermediates_representable": representable,
            "decision": ("smp-final-negative-to-zero" if final_negative else
                         "smp-final-nonnegative-preserved")
                        if export == POSITIVE_EXPORT else
                        ("sum-final-negative-preserved" if final_negative else
                         "sum-final-nonnegative-preserved")}


def snapshot_oracle(export, payload, output):
    """Independent final sum, private status and complete byte-capture schedule."""
    require(export in EXPORTS, "only the fixed sum and final-positive SMP snapshots")
    if len(payload) < 8 or len(payload) % 8 or len(output) != 8:
        return {"status": 1, "output": output, "read_word_offsets": [],
                "decision": "shape-refusal", "projection_used": False,
                "local_count": None, "negative_local_count": None,
                "C_intermediates_representable": None, "negative": None}
    result = counter_sum_integer_oracle(export, unpack_words(payload))
    return {"status": 0, "output": pack_words((result["word"],)),
            "read_word_offsets": list(range(0, len(payload), 8)),
            "decision": result["decision"], "projection_used": True,
            "local_count": result["local_count"],
            "negative_local_count": result["negative_local_count"],
            "C_intermediates_representable": result["C_intermediates_representable"],
            "negative": result["negative"]}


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
                    "bit.and": 1, "bool.and": 2, "buffer.len": 2,
                    "compare.eq": 2, "compare.ge": 1, "const": 5}
                and receipt["buffer_byte_reads"] == {} and receipt["buffer_byte_writes"] == {}
                and receipt["steps"] == 18 and receipt["maximum_call_depth"] == 1,
                "shape refusal precedes every payload access and private helper")
        return
    require(expected["status"] == 0 and expected["projection_used"] is True,
            "only success or shape refusal in the frozen captured-sum ABI")
    n = expected["local_count"]
    negative_locals = expected["negative_local_count"]
    require(type(n) is int and n >= 0 and type(negative_locals) is int
            and 0 <= negative_locals <= n and len(payload) == 8 + 8 * n,
            "complete word count and independent low32 sign count")
    words = n + 1
    positive = export == POSITIVE_EXPORT
    clamped = positive and expected["negative"]
    blocks = {
        export + ".shape": 1, export + ".capture": 1,
        "percpu_sum_capture.start": 1, "percpu_sum_capture.loop": n + 1,
        "percpu_sum_capture.done": 1,
        "data_rlimit_read_word.start": words,
        "data_rlimit_read_word.loop": 9 * words,
        "data_rlimit_read_word.byte": 8 * words,
        "data_rlimit_read_word.done": words,
        "data_rlimit_write_word.start": 1, "data_rlimit_write_word.loop": 9,
        "data_rlimit_write_word.byte": 8, "data_rlimit_write_word.done": 1}
    branches = {
        export + ".shape:true": 1, "percpu_sum_capture.loop:false": 1,
        "data_rlimit_read_word.loop:true": 8 * words,
        "data_rlimit_read_word.loop:false": words,
        "data_rlimit_write_word.loop:true": 8, "data_rlimit_write_word.loop:false": 1}
    if n:
        blocks["percpu_sum_capture.local"] = n
        blocks["percpu_sum_capture.add"] = n
        branches["percpu_sum_capture.loop:true"] = n
    if negative_locals:
        blocks["percpu_sum_capture.negative"] = negative_locals
        branches["percpu_sum_capture.local:true"] = negative_locals
    if n - negative_locals:
        branches["percpu_sum_capture.local:false"] = n - negative_locals
    operations = {
        "bit.and": 1, "bit.or": 8 * words, "bool.and": 2, "buffer.len": 3,
        "buffer.load": 8 * words, "buffer.store": 8, "call": words + 2,
        "compare.eq": 2, "compare.ge": n + 1, "compare.lt": 10 * words + 9,
        "const": 27 * words + 35 + 2 * n + negative_locals,
        "int.add.wrap": 16 * words + 16 + 2 * n,
        "int.cast": 16 * words + 16 + 2 * n,
        "int.mul.wrap": 8 * words + 8, "int.shl.checked": 8 * words,
        "int.shr.checked": 8}
    if negative_locals:
        operations["int.sub.wrap"] = negative_locals
    if positive:
        blocks[export + ".publish"] = 1
        branches[export + (".capture:true" if clamped else ".capture:false")] = 1
        operations["compare.ge"] += 1
        operations["const"] += 1
        if clamped:
            blocks[export + ".negative"] = 1
            operations["const"] += 1
    require(receipt["function_entries"] == {
                export: 1, "percpu_sum_capture": 1,
                "data_rlimit_read_word": words, "data_rlimit_write_word": 1}
            and receipt["block_entries"] == blocks and receipt["branch_counts"] == branches
            and receipt["operation_counts"] == operations,
            "all public/aggregate blocks and original byte-helper operations are exact")
    expected_steps = ((307 + 3 * int(clamped)) if positive else 303) + 154 * n + 4 * negative_locals
    require(receipt["steps"] == expected_steps
            and receipt["steps"] == sum(receipt["function_entries"].values())
                + 2 * sum(receipt["block_entries"].values())
                + sum(receipt["operation_counts"].values())
            and receipt["maximum_call_depth"] == 3,
            "original tick algebra; all complete input bytes precede eight output writes")


def enumerate_cases():
    """Finite synthetic list fixtures; no HIA or live CPU selection occurs here."""
    result, used = [], set()

    def add(export, phase, name, words=None, *, payload=None, output_bytes=8, output=None):
        require(export in EXPORTS, "one of the two fixed public sum projections")
        phase = ("sum-" if export == SUM_EXPORT else "positive-smp-") + phase
        key = phase + ":" + name
        require(key not in used and len(result) < MAX_CASES, "unique bounded finite input")
        used.add(key)
        require((words is None) != (payload is None), "one input representation")
        data = pack_words(words) if words is not None else payload
        require(type(data) is bytes and 0 <= len(data) <= 2056
                and type(output_bytes) is int and 0 <= output_bytes <= 64,
                "finite fully allocated fixtures; this is not an HIA list-length limit")
        before = pattern(output_bytes, 0xA9) if output is None else output
        require(type(before) is bytes and len(before) == output_bytes, "exact initial output bytes")
        result.append({"name": key, "phase": phase, "export": export,
                       "payload": data, "output": before})

    baselines = (0, 1, 2, 0x7FFFFFFE, 0x7FFFFFFF, 0x80000000,
                 0xFFFFFFFE, 0xFFFFFFFF, 0x100000000, 0x100000001,
                 SIGN64 - 2, SIGN64 - 1, SIGN64, SIGN64 + 1,
                 U64 - 1, U64, 0x0123456789ABCDEF, 0xFEDCBA9876543210)
    globals_at_edges = (0, 1, U64, SIGN64 - 1, SIGN64, SIGN64 + 1,
                        (-0x80000000) & U64, 0x80000000, 0x100000000,
                        (-0x100000000) & U64, 0x0123456789ABCDEF, 0xFEDCBA9876543210)
    local_edges = (0, 1, 2, 0x7FFFFFFE, 0x7FFFFFFF,
                   0x80000000, 0x80000001, 0xFFFFFFFD, 0xFFFFFFFE, 0xFFFFFFFF)
    halves = (0, 1, 0x7FFFFFFE, 0x7FFFFFFF,
              0x80000000, 0x80000001, 0xFFFFFFFE, 0xFFFFFFFF)
    uppers = (0, 1, 2, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF, 0x89ABCDEF)
    length_cases = (0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256)
    sequences = ((-1, 1), (1, -1), (-5, 10), (5, -10),
                 (-0x80000000, 0x7FFFFFFF, 1),
                 (0x7FFFFFFF, 1, -0x80000000), (-1, -1, 3), (1, 1, -3))
    cancellation_globals = (0, 1, 5, U64, U64 - 4, SIGN64 - 1, SIGN64, SIGN64 + 1)
    for export in EXPORTS:
        for index, global_bits in enumerate(baselines):
            add(export, "empty-local-list", str(index), (global_bits,))
        for global_bits in globals_at_edges:
            for local in local_edges:
                add(export, "one-local-signed-boundaries", f"g-{global_bits}-l-{local}",
                    (global_bits, local))
        for global_bits in ((-17) & U64, 17):
            for high in uppers:
                for low in halves:
                    add(export, "ignored-local-high32", f"g-{global_bits}-h-{high}-l-{low}",
                        (global_bits, (high << 32) | low))
        for bit in range(64):
            for complemented in (False, True):
                global_bits = (U64 ^ (1 << bit)) if complemented else (1 << bit)
                add(export, "global-walking-bits", f"bit-{bit}-not-{int(complemented)}",
                    (global_bits, 0x80000000, 0x7FFFFFFF, 1))
                carrier = (U64 ^ (1 << bit)) if complemented else (1 << bit)
                add(export, "local-carrier-walking-bits", f"bit-{bit}-not-{int(complemented)}",
                    (5, carrier))
        for global_bits in cancellation_globals:
            for index, contributions in enumerate(sequences):
                add(export, "ordered-cancellation-final-sign", f"g-{global_bits}-s-{index}",
                    (global_bits,) + tuple(value & 0xFFFFFFFF for value in contributions))
        for count in length_cases:
            for flavor in range(4):
                if flavor == 0:
                    contributions = (0,) * count
                elif flavor == 1:
                    contributions = (1,) * count
                elif flavor == 2:
                    contributions = (0xFFFFFFFF,) * count
                else:
                    contributions = tuple((0xA5A5A5A5 << 32) |
                                          (0xFFFFFFFF if index % 2 == 0 else 1)
                                          for index in range(count))
                for global_bits in (SIGN64 - 1, SIGN64):
                    add(export, "list-length-and-wrap", f"n-{count}-f-{flavor}-g-{global_bits}",
                        (global_bits,) + contributions)
        for global_bits in (0, SIGN64 - 1, SIGN64, U64):
            for octet in (0, 0xFF, 0x39, 0xA6):
                add(export, "complete-output", f"g-{global_bits}-p-{octet}",
                    (global_bits, 0xFFFFFFFF, 1), output=bytes([octet]) * 8)

    state = 0xC0A17EAD8180F01D
    def random_word():
        nonlocal state
        state = (state * 6364136223846793005 + 1442695040888963407) & U64
        return state
    for export in EXPORTS:
        for index in range(128):
            count = length_cases[index % len(length_cases)]
            global_bits = random_word()
            contributions = tuple(random_word() for _ in range(count))
            add(export, "mixed-full-width-lists", str(index), (global_bits,) + contributions)

    for export in EXPORTS:
        for size in tuple(range(26)) + (31, 33, 63, 65, 127, 129, 255, 257, 1023, 1025, 2055):
            if size < 8 or size % 8:
                add(export, "shape-input", str(size), payload=pattern(size, 0x62))
        for count in (0, 1, 8, 256):
            for size in tuple(range(17)) + (32, 64):
                if size != 8:
                    add(export, "shape-output", f"n-{count}-out-{size}",
                        (0xFEDCBA9876543210,) + (0xFFFFFFFF,) * count, output_bytes=size)
        for in_size, out_size in ((0, 0), (7, 8), (8, 0), (9, 7), (16, 9), (24, 16)):
            add(export, "paired-shape-cases", f"{in_size}-{out_size}",
                payload=pattern(in_size, 0x71), output_bytes=out_size)
        for global_bits in (0, SIGN64 - 1, SIGN64, U64):
            for count in (0, 2, 256):
                for out_size in (0, 7, 9):
                    add(export, "shape-before-fold-or-clamp",
                        f"g-{global_bits}-n-{count}-out-{out_size}",
                        (global_bits,) + (0x80000000,) * count, output_bytes=out_size)
    return result


def case_public_plan(case):
    expected = snapshot_oracle(case["export"], case["payload"], case["output"])
    return {"name": case["name"], "phase": case["phase"], "export": case["export"],
            "input": identity(case["payload"]), "initial_output": identity(case["output"]),
            "expected_status": expected["status"], "expected_output": identity(expected["output"]),
            "expected_decision": expected["decision"],
            "expected_read_word_offsets": expected["read_word_offsets"],
            "projection_used": expected["projection_used"],
            "captured_local_words": expected["local_count"],
            "negative_local_words": expected["negative_local_count"],
            "final_sum_negative": expected["negative"],
            "C_intermediates_representable": expected["C_intermediates_representable"]}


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
            "captured_local_words": expected["local_count"],
            "negative_local_words": expected["negative_local_count"],
            "final_sum_negative": expected["negative"],
            "C_intermediates_representable": expected["C_intermediates_representable"],
            "complete_postcall_allocation_bytes_compared": sum(map(len, before_bytes)),
            "readonly_input_unchanged": True, "all_actual_guards_retained": True,
            "separate_python_allocations": True, "status": "PASS"}


def check_alias(core, program, export, variant, index, ledger, actual):
    require(export in EXPORTS, "fixed public sum or final-positive SMP export")
    in_len, out_len = 24, 8
    storage = bytearray(pattern(256, 0xB7))
    input_at = 64
    output_at = {"same-start": input_at, "one-byte-tail": input_at + in_len - 1,
                 "one-byte-head": input_at - out_len + 1}[variant]
    require(0 <= output_at and output_at + out_len <= len(storage)
            and input_at + in_len <= len(storage), "all alias views stay allocated")
    before = bytes(storage)
    name = ("sum:" if export == SUM_EXPORT else "positive-smp:") + variant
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
                        and row["projection_used"] == expected["projection_used"]
                        and row["captured_local_words"] == expected["local_count"]
                        and row["negative_local_words"] == expected["negative_local_count"]
                        and row["final_sum_negative"] == expected["negative"]
                        and row["C_intermediates_representable"] == expected["C_intermediates_representable"],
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
                if expected["projection_used"]:
                    stats["captured_local_words"] += expected["local_count"]
                    stats["negative_local_words"] += expected["negative_local_count"]
                    stats["maximum_local_words"] = max(stats["maximum_local_words"], expected["local_count"])
                    stats["C_representable_success_rows"] += int(expected["C_intermediates_representable"])
                    stats["HIA_modulo_extension_success_rows"] += int(not expected["C_intermediates_representable"])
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
                in_len, out_len = 24, 8
                output_at = {"same-start": 64, "one-byte-tail": 64 + in_len - 1,
                             "one-byte-head": 64 - out_len + 1}[variant]
                before = pattern(256, 0xB7)
                receipt = row["source_model_receipt"]
                require(row["kind"] == "preentry-alias" and row["export"] == export
                        and row["name"] == ("sum:" if export == SUM_EXPORT else "positive-smp:") + variant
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
            name = ("sum:" if export == SUM_EXPORT else "positive-smp:") + variant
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
                    and public["input_bytes"]["minimum"] == 8
                    and public["input_bytes"]["stride"] == 8
                    and public["input_bytes"]["length_formula"] == "8 + 8*N"
                    and public["output_bytes"] == 8
                    and public["exact_read_word_order"]
                        == "0,8,16,...,L-8, where L is the admitted input byte length"
                    and public["exact_write_word_order"] == [0],
                    "frozen variable-list shape, word capture order and effect contract")
        access = abi["access_contract"]
        require(access["all_input_bytes_read_before_first_store"] is True
                and access["private_aggregate_has_no_mutable_argument"] is True
                and access["all_input_octets_read_once_in_ascending_order"] is True
                and access["all_output_octets_written_once_in_ascending_order"] is True
                and access["success_byte_reads"] == "L = 8 + 8*N"
                and access["success_byte_writes"] == 8
                and access["shape_failure_payload_reads"] == 0
                and access["shape_failure_payload_stores"] == 0,
                "complete eight-byte output follows every captured input carrier")
        config = exact_json(original[CONFIG_PATH])
        require(abi["configuration_map"] == {"path": CONFIG_PATH, **FROZEN[CONFIG_PATH]}
                and relation["configuration_map"] == {"path": CONFIG_PATH, **FROZEN[CONFIG_PATH]}
                and config["schema"] == "heptakernel.linux-percpu-counter-sum-config-map.v1"
                and config["source"] == {"path": SUBJECT_PATH, **subject_id}
                and config["configuration_authenticated"] is False
                and config["live_producer_authenticated"] is False
                and config["actual_CPU_mask_selection"] is False
                and config["actual_lock_or_IRQ_execution"] is False,
                "same frozen captured-sum relation, not configuration or CPU authority")
        require([(row["configuration"], row["function"], row["export"])
                 for row in config["mappings"]] == [
                    ("CONFIG_SMP=y", "percpu_counter_sum", SUM_EXPORT),
                    ("CONFIG_SMP=y", "percpu_counter_sum_positive", POSITIVE_EXPORT),
                    ("CONFIG_SMP=n", "percpu_counter_sum", "native_linux_percpu_counter_read_snapshot"),
                    ("CONFIG_SMP=n", "percpu_counter_sum_positive", "native_linux_percpu_counter_read_snapshot")],
                "UP sum roles reuse existing identity; only final SMP-positive sum is clamped")
        review = exact_json(original[REVIEW_PATH])
        require(review["schema"] == "heptakernel.linux-percpu-counter-sum-independent-source-review.v1"
                and review["status"] == "STATIC_SOURCE_REVIEW_PASS"
                and review["blocking_findings"] == []
                and {key: review["candidate"][key] for key in subject_id} == subject_id,
                "exact prior source review")
        require(len(relation["original_inputs"]) == 14,
                "all fourteen original source derivation inputs retained")
        for row in relation["original_inputs"]:
            require(FROZEN[row["path"]] == {key: row[key] for key in ("bytes", "sha256", "git_blob")},
                    "original relation dependency remains fixed: " + row["path"])
        cases = enumerate_cases()
        require(0 < len(cases) <= MAX_CASES, "nonempty bounded independent inventory")
        public_plan = [case_public_plan(case) for case in cases]
        plan_raw = json_bytes({"schema": "heptakernel.linux-percpu-counter-sum-source-inputs.v1",
                               "ordinary_case_count": len(cases), "preentry_alias_attempts": 6,
                               "cases": public_plan, "subject_execution_during_enumeration": 0})
        write_checked(output / "case-inventory.json", plan_raw)

        core = load_original_core(original[CORE_PATH], root / CORE_PATH)
        parser_calls += 1
        program = core.parse_program(original[SUBJECT_PATH])
        require(program.exports == EXPORTS and program.structure["functions"] == 5
                and program.structure["blocks"] == 22 and program.structure["statements"] == 101
                and program.structure["internal_call_sites"] == 6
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
                        print(json.dumps({"event": "percpu-counter-sum-source-progress",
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
            "schema": "heptakernel.linux-percpu-counter-sum-source-model.v1",
            "status": "SOURCE_MODEL_NUMERIC_PASS",
            "source": subject_id, "source_inputs": source_ids, "source_input_count": len(source_ids),
            "original_source_model": {"path": CORE_PATH, **FROZEN[CORE_PATH],
                                      "loaded_from_same_verified_raw_bytes": True,
                                      "cached_project_code_loaded": False, "modified": False,
                                      "step_limit": 2000000, "call_depth_limit": 32},
            "source_structure_from_original_parser": program.structure,
            "ordinary_case_count": len(cases), "actual_invocations": actual,
            "source_parser_calls": parser_calls, "private_export_calls": 0,
            "pure_integer_oracle": "Unbounded Python signed64 global plus sum of signed32 low local carriers; one final modulo64, then optional final signed clamp; no HIA dispatch",
            "expected_read_order": "Every captured word in ascending order, all complete input bytes before eight output stores",
            "C_signed_overflow_equivalence": "OPEN_OUTSIDE_REPRESENTABLE_INTERMEDIATES",
            "synthetic_fixture_maximum_local_words": 256,
            "component_has_local_count_cap": False,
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
            "live_lock_IRQ_migration_qualified": False,
            "actual_counter_update": False,
            "actual_percpu_or_vm_committed_as_publication": False,
            "actual_CPU_mask_selection": False,
            "actual_sum_capture_authority_authenticated": False,
            "actual_vm_memory_committed_integration": False,
            "full_linux_acceptance": "HOLD",
            "limitations": [
                "Finite ordinary source-model observations are separate from original compiler and native behavior.",
                "All fixtures are synthetic already-captured values, not authenticated live CPU or counter state.",
                "Only the two new SMP captured-sum exports are invoked; UP sum and UP-positive reuse existing identity and are not reimplemented here.",
                "The independent oracle sums signed integers before one final modulo64 encoding and clamps only the final signed result for SMP-positive.",
                "Intermediate negative totals are retained; high32 local-carrier bits are read but ignored numerically.",
                "Each successful case records whether all signed C intermediate sums are representable. Cases outside that domain check HIA modulo extension only.",
                "C signed-overflow build semantics remain OPEN; no C compiler flags, HIA profile, validator or lock is changed.",
                "The finite recipe uses at most256 local words solely to bound this campaign. The authored HIA admits any fully backed finite aligned input and has no component-specific CPU-count cap.",
                "A zero-local numerical packet does not establish that a real Linux SMP CPU selection can be empty.",
                "No input record authenticates cpu_online_mask OR cpu_dying_mask, CPU identity, capture order, CONFIG_SMP or caller export selection.",
                "Ordinary bytewise reads do not implement live atomic s32/s64 loads, locking, IRQ state, migration exclusion, hotplug or a simultaneous CPU snapshot.",
                "Guarded bytearray stores are ordinary output writes, not a per-CPU reset, atomic publication or a live counter update.",
                "No source consumer, active vm_memory_committed call, task/MM lifetime, kernel path or limit is changed.",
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
        failure = {"schema": "heptakernel.linux-percpu-counter-sum-source-model-failure.v1",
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
