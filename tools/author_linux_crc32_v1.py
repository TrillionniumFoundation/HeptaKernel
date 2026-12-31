#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the three pinned Linux CRC32 functions, without implicit inversion."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from author_linux_bitmap_complement_dynamic_v2 import Function

SOURCE = ROOT / "src/linux_crc32_v1.hepta"
ABI = ROOT / "compatibility/native-linux-crc32-v1-abi.json"
LOCK = ROOT / "compatibility/native-linux-crc32-v1-linux-source-lock.json"
LICENSE = ROOT / "src/linux_crc32_v1.LICENSE"
GENERATED = ROOT / "tests/linux_reference/crc32_v1_generated/crc32table.h"
COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
MASK, U32 = (1 << 64) - 1, (1 << 32) - 1
POLYNOMIALS = dict(crc32_le=0xEDB88320, crc32_be=0x04C11DB7, crc32c=0x82F63B78)
TABLES = dict(crc32_le="crc32table_le", crc32_be="crc32table_be", crc32c="crc32ctable_le")
OPERATIONS = {kind: "native_linux_" + kind + "_v1" for kind in POLYNOMIALS}
EXPORTS = {name: dict(parameters=[6, 1, 1], effects=10) for name in OPERATIONS.values()}
PINS = {
    "lib/crc/crc32-main.c": (2763, "83cf1aab62cf8a05e352fb4acc1fa8cda514ebd4f5601c95e42fa9126a7fb2cb", "fbb90c9006e5e4aa85260ffe152722859ac85869"),
    "include/linux/crc32.h": (4172, "1e9d1d38fecd017f477975f5da59a6ae6c81e9b55274c33dc1f39302ac6ce9ca", "da78b215ff2e9365188cf6318c111163c0c7af32"),
    "include/linux/crc32poly.h": (453, "c977dc568f0d746b6184dd1230cc922fd1a300c6813892f40b3a2efffd76c92f", "ccab711295fab8d78f9c1dae81dc553dad9ce3a9"),
    "lib/crc/gen_crc32table.c": (2032, "b2d4fe27ca5ae1cdd14bc3fc2919b62568817dd9dccd9da8a35b41a24f3df3fe", "9a7f31658e3554f386ccc2b90fb99694203469d4"),
    "lib/crc/Makefile": (2266, "4739d839c474123c6073c6950d78d7a273b3fc107e1f9d612b2b85241ed45d71", "386e9c1752632015fb22357c00828774e338f555"),
}
GENERATED_PIN = (9648, "8992943fad11324c5d86cb156ea3ec26e91829ae3bacf181636eed9459101971")
NOTICE = """SPDX-License-Identifier: GPL-2.0-only

The corresponding .hepta source implements the pinned Linux CRC32 semantics.
The complete original translation unit, public and polynomial headers, table
generator and Makefile retain their original SPDX and attribution notices in
tests/linux_reference/crc32_v1_locked/. The retained lookup header is produced
by that original generator. Host-only configuration/adapters are separate.
"""


def original_tables():
    lock = json.loads(LOCK.read_text())
    assert lock["repository"] == "gregkh/linux" and lock["commit"] == COMMIT
    assert {row["upstream_path"] for row in lock["files"]} == set(PINS)
    for row in lock["files"]:
        assert row["local_path"] == "tests/linux_reference/crc32_v1_locked/" + row["upstream_path"]
        raw = (ROOT / row["local_path"]).read_bytes()
        observed = (len(raw), hashlib.sha256(raw).hexdigest(),
                    hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())
        assert observed == PINS[row["upstream_path"]] == (row["bytes"], row["sha256"], row["git_blob"])
    raw = GENERATED.read_bytes()
    assert (len(raw), hashlib.sha256(raw).hexdigest()) == GENERATED_PIN
    assert lock["generated_table"]["sha256"] == GENERATED_PIN[1]
    tables = {}
    for kind, symbol in TABLES.items():
        match = re.search(symbol + r"\[256\] = \{([^}]+)\};", raw.decode()); assert match is not None
        tables[kind] = tuple(int(value, 16) for value in re.findall(r"0x[0-9a-fA-F]+", match[1]))
        assert len(tables[kind]) == 256 and all(0 <= value <= U32 for value in tables[kind])
    return tables


def body(kind):
    be = kind == "crc32_be"
    f = Function(OPERATIONS[kind], [("data", "readbuf"), ("nbytes", "u64"), ("raw_seed", "u64")], "read,trap")
    f.c("mask", U32); f.op("crc", "u64", "bit.and", "raw_seed", "mask")
    f.op("length", "usize", "buffer.len", "data")
    f.op("available", "u64", "int.cast", "length", attrs={"mode": "wrap"})
    f.op("fits", "bool", "compare.le", "nbytes", "available")
    state = [("data", "readbuf"), ("nbytes", "u64"), ("crc", "u64")]
    f.branch("fits", "empty", ("data", "nbytes", "crc"), "invalid")
    f.block("empty", state); f.c("zero", 0)
    f.op("empty", "bool", "compare.eq", "nbytes", "zero")
    f.branch("empty", "result", ("crc",), "initialize", ("data", "nbytes", "crc"))
    f.block("initialize", state); f.c("at", 0, "usize")
    f.jump("read", "data", "at", "nbytes", "crc")
    loop = [("data", "readbuf"), ("at", "usize"), ("remaining", "u64"), ("crc", "u64")]
    f.block("read", loop)
    f.op("byte", "u8", "buffer.load", "data", "at")
    f.op("wide", "u64", "int.cast", "byte", attrs={"mode": "wrap"})
    f.c("byte_shift", 24 if be else 0)
    f.op("aligned", "u64", "int.shl.checked", "wide", "byte_shift")
    f.op("mixed", "u64", "bit.xor", "crc", "aligned")
    f.c("bits", 8); f.jump("bit", "data", "at", "remaining", "mixed", "bits")
    f.block("bit", loop + [("bits", "u64")])
    f.c("one", 1); f.c("zero", 0); f.c("polynomial", POLYNOMIALS[kind]); f.c("mask", U32)
    f.c("feedback_mask", 1 << 31 if be else 1)
    f.op("feedback_bit", "u64", "bit.and", "crc", "feedback_mask")
    f.op("feedback", "bool", "compare.ne", "feedback_bit", "zero")
    f.op("term", "u64", "select", "feedback", "polynomial", "zero")
    f.op("shifted", "u64", "int.shl.checked" if be else "int.shr.checked", "crc", "one")
    f.op("combined", "u64", "bit.xor", "shifted", "term")
    f.op("next_crc", "u64", "bit.and", "combined", "mask")
    f.op("left_bits", "u64", "int.sub.wrap", "bits", "one")
    f.op("more_bits", "bool", "compare.ne", "left_bits", "zero")
    f.branch("more_bits", "bit", ("data", "at", "remaining", "next_crc", "left_bits"),
             "advance", ("data", "at", "remaining", "next_crc"))
    f.block("advance", loop); f.c("step", 1, "usize"); f.c("one", 1); f.c("zero", 0)
    f.op("next_at", "usize", "int.add.wrap", "at", "step")
    f.op("left", "u64", "int.sub.wrap", "remaining", "one")
    f.op("more", "bool", "compare.ne", "left", "zero")
    f.branch("more", "read", ("data", "next_at", "left", "crc"), "result", ("crc",))
    f.block("result", [("crc", "u64")]); f.ret("crc")
    f.block("invalid"); f.c("status", (-22) & MASK); f.ret("status")
    return f.finish()


def render():
    original_tables()
    return "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(" + ",".join(EXPORTS) + ")\n" + "".join(body(kind) for kind in OPERATIONS)


def contract(source):
    return dict(schema="heptakernel.native-linux-crc32-abi.v1", source=str(SOURCE.relative_to(ROOT)),
        source_sha256=hashlib.sha256(source.encode()).hexdigest(), exports=EXPORTS, operations=OPERATIONS,
        linux_commit=COMMIT, linux_repository="gregkh/linux", source_lock=str(LOCK.relative_to(ROOT)),
        original_C_arguments=["u32 crc", "const void *p", "size_t len"],
        arguments=["data:readbuf", "nbytes:u64", "raw_seed:u64"], physical_argument_words=4,
        raw_seed_domain=[0, MASK], seed_normalization="Take low32 of the complete u64 carrier", count_domain=[0, MASK],
        success_domain=[0, U32], refusal_u64=(-22) & MASK, polynomial_constants=POLYNOMIALS,
        initial_xor=0, final_xor=0, zero_length="Return exactly low32(seed) without accessing input",
        admission="Require nbytes <= full captured input length before any load", readonly_owner_unchanged=True,
        arbitrary_policy_cap=None, hia_alignment=1, imports=[],
        original_C_configuration="CONFIG_CRC32_ARCH undefined; complete generic translation unit",
        header_ethernet_macros_qualified=False, optimization_detection_qualified=False,
        architecture_acceleration_qualified=False, default_runtime_integrated=False,
        actual_kernel_caller_integration=False, full_linux_acceptance="HOLD")


def source_paths():
    return [Path(__file__).resolve(), SOURCE, ABI, LOCK, LICENSE, GENERATED,
            ROOT / "tools/author_linux_bitmap_complement_dynamic_v2.py",
            *(ROOT / "tests/linux_reference/crc32_v1_locked" / name for name in PINS)]


def check():
    text = render()
    assert SOURCE.read_text() == text and json.loads(ABI.read_text()) == contract(text)
    assert LICENSE.read_text() == NOTICE
    return dict(status="SOURCE_PASS", exports=3, original_table_entries=768,
                source_sha256=hashlib.sha256(text.encode()).hexdigest(), native_calls=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument("--write", action="store_true")
    if parser.parse_args().write:
        text = render()
        for path, contents in [(SOURCE, text), (ABI, json.dumps(contract(text), sort_keys=True, indent=2) + "\n"), (LICENSE, NOTICE)]:
            with path.open("x") as stream: stream.write(contents)
    print(json.dumps(check(), sort_keys=True))
