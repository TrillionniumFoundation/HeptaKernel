#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author Linux's left-aligned CRC7, preserving the original full-u8 seed."""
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

SOURCE = ROOT / "src/linux_crc7_v1.hepta"
ABI = ROOT / "compatibility/native-linux-crc7-v1-abi.json"
LOCK = ROOT / "compatibility/native-linux-crc7-v1-linux-source-lock.json"
LICENSE = ROOT / "src/linux_crc7_v1.LICENSE"
COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
MASK = (1 << 64) - 1
BULK, BYTE = "native_linux_crc7_be_v1", "native_linux_crc7_be_byte_v1"
EXPORTS = {BULK: dict(parameters=[6, 1, 1], effects=10), BYTE: dict(parameters=[1, 1], effects=8)}
PINS = {
    "tests/linux_reference/crc7_v1_locked/lib/crc/crc7.c":
        (2566, "9f7d560bd9a699e0e6f45aa8846463ab0fba1f7d642195869001acd87abc5065", "46b95d7ac6ce0a3ce85392f4793393d29dde2c98"),
    "tests/linux_reference/crc7_v1_locked/include/linux/crc7.h":
        (174, "906df5912afaa72fb825a1aaaf0ea6f701ac23a42d5981b1e7a225e95f0fea43", "61d34749e437ddebb819278409569ba736999270"),
}
NOTICE = """SPDX-License-Identifier: GPL-2.0-only

The corresponding .hepta source implements the pinned Linux crc7_be semantics.
Unmodified original C/header bytes and their original SPDX notices are retained
in tests/linux_reference/crc7_v1_locked/.
"""


def original_table():
    lock = json.loads(LOCK.read_text())
    assert lock["repository"] == "gregkh/linux" and lock["commit"] == COMMIT
    assert {row["local_path"] for row in lock["files"]} == set(PINS)
    for row in lock["files"]:
        raw = (ROOT / row["local_path"]).read_bytes()
        observed = (len(raw), hashlib.sha256(raw).hexdigest(),
                    hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())
        assert observed == PINS[row["local_path"]]
        assert observed == (row["bytes"], row["sha256"], row["git_blob"])
    text = (ROOT / next(iter(PINS))).read_text()
    match = re.search(r"static const u8 crc7_be_syndrome_table\[256\] = \{([^}]+)\};", text)
    assert match is not None
    table = tuple(int(v, 16) for v in re.findall(r"0x[0-9a-fA-F]+", match[1]))
    assert len(table) == 256
    return table


def bit_step(f):
    f.c("one", 1); f.c("zero", 0); f.c("polynomial", 0x12)
    f.c("high", 128); f.c("mask", 255)
    f.op("top", "u64", "bit.and", "crc", "high")
    f.op("feedback", "bool", "compare.ne", "top", "zero")
    f.op("term", "u64", "select", "feedback", "polynomial", "zero")
    f.op("shifted", "u64", "int.shl.checked", "crc", "one")
    f.op("combined", "u64", "bit.xor", "shifted", "term")
    f.op("next_crc", "u64", "bit.and", "combined", "mask")
    f.op("left_bits", "u64", "int.sub.wrap", "bits", "one")
    f.op("more_bits", "bool", "compare.ne", "left_bits", "zero")


def checksum():
    f = Function(BULK, [("data", "readbuf"), ("nbytes", "u64"), ("raw_crc", "u64")], "read,trap")
    f.c("mask", 255); f.c("zero", 0)
    f.op("crc", "u64", "bit.and", "raw_crc", "mask")
    f.op("empty", "bool", "compare.eq", "nbytes", "zero")
    state = [("data", "readbuf"), ("nbytes", "u64"), ("crc", "u64")]
    f.branch("empty", "result", ("crc",), "extent", ("data", "nbytes", "crc"))
    f.block("extent", state)
    f.op("length", "usize", "buffer.len", "data")
    f.op("available", "u64", "int.cast", "length", attrs={"mode": "wrap"})
    f.op("fits", "bool", "compare.le", "nbytes", "available")
    f.branch("fits", "initialize", ("data", "nbytes", "crc"), "invalid")
    f.block("initialize", state); f.c("at", 0, "usize")
    f.jump("read", "data", "at", "nbytes", "crc")
    loop = [("data", "readbuf"), ("at", "usize"), ("remaining", "u64"), ("crc", "u64")]
    f.block("read", loop)
    f.op("byte", "u8", "buffer.load", "data", "at")
    f.op("wide", "u64", "int.cast", "byte", attrs={"mode": "wrap"})
    f.op("mixed", "u64", "bit.xor", "crc", "wide")
    f.c("bits", 8); f.jump("bit", "data", "at", "remaining", "mixed", "bits")
    f.block("bit", loop + [("bits", "u64")]); bit_step(f)
    f.branch("more_bits", "bit", ("data", "at", "remaining", "next_crc", "left_bits"),
             "advance", ("data", "at", "remaining", "next_crc"))
    f.block("advance", loop)
    f.c("step", 1, "usize"); f.c("one", 1); f.c("zero", 0)
    f.op("next_at", "usize", "int.add.wrap", "at", "step")
    f.op("left", "u64", "int.sub.wrap", "remaining", "one")
    f.op("more", "bool", "compare.ne", "left", "zero")
    f.branch("more", "read", ("data", "next_at", "left", "crc"), "result", ("crc",))
    f.block("result", [("crc", "u64")]); f.ret("crc")
    f.block("invalid"); f.c("status", (-22) & MASK); f.ret("status")
    return f.finish()


def byte_update():
    f = Function(BYTE, [("raw_crc", "u64"), ("raw_byte", "u64")], "trap")
    f.c("mask", 255)
    f.op("crc", "u64", "bit.and", "raw_crc", "mask")
    f.op("byte", "u64", "bit.and", "raw_byte", "mask")
    f.op("mixed", "u64", "bit.xor", "crc", "byte")
    f.c("bits", 8); f.jump("bit", "mixed", "bits")
    f.block("bit", [("crc", "u64"), ("bits", "u64")]); bit_step(f)
    f.branch("more_bits", "bit", ("next_crc", "left_bits"), "result", ("next_crc",))
    f.block("result", [("crc", "u64")]); f.ret("crc")
    return f.finish()


def render():
    for index, expected in enumerate(original_table()):
        value = index
        for _ in range(8): value = ((value << 1) ^ (0x12 if value & 0x80 else 0)) & 255
        assert value == expected, index
    return "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(" + ",".join(EXPORTS) + ")\n" + checksum() + byte_update()


def contract(source):
    return dict(schema="heptakernel.native-linux-crc7-abi.v1", source=str(SOURCE.relative_to(ROOT)),
        source_sha256=hashlib.sha256(source.encode()).hexdigest(), exports=EXPORTS,
        linux_commit=COMMIT, linux_repository="gregkh/linux", source_lock=str(LOCK.relative_to(ROOT)),
        original_C_arguments=["u8 crc", "const u8 *buffer", "size_t len"],
        bulk_arguments=["data:readbuf", "nbytes:u64", "raw_crc:u64"],
        byte_arguments=["raw_crc:u64", "raw_byte:u64"], physical_argument_words=[4, 2],
        crc_normalization="low8 of full u64, including the original least significant bit",
        byte_normalization="low8 of full u64", representation="left-aligned CRC7",
        polynomial="x^7 + x^3 + 1", shifted_feedback_polynomial=0x12,
        zero_length="Return the full low8 seed, including odd seeds, without accessing data",
        extent="Reject nbytes greater than the full captured length before any load",
        nbytes_domain=[0, MASK], arbitrary_policy_cap=None, refusal_u64=(-22) & MASK,
        success_domain=[0, 255], nonempty_output_low_bit=0, readonly_owner_unchanged=True,
        hia_alignment=1, imports=[], default_runtime_integrated=False,
        actual_kernel_caller_integration=False, full_linux_acceptance="HOLD")


def source_paths():
    return [Path(__file__).resolve(), SOURCE, ABI, LOCK, LICENSE,
            ROOT / "tools/author_linux_bitmap_complement_dynamic_v2.py", *(ROOT / p for p in PINS)]


def check():
    text = render()
    assert SOURCE.read_text() == text and json.loads(ABI.read_text()) == contract(text)
    assert LICENSE.read_text() == NOTICE
    return dict(status="SOURCE_PASS", exports=2, original_table_entries=256,
                source_sha256=hashlib.sha256(text.encode()).hexdigest(), native_calls=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument("--write", action="store_true")
    if parser.parse_args().write:
        text = render()
        for path, body in [(SOURCE, text), (ABI, json.dumps(contract(text), sort_keys=True, indent=2) + "\n"), (LICENSE, NOTICE)]:
            with path.open("x") as stream: stream.write(body)
    print(json.dumps(check(), sort_keys=True))
