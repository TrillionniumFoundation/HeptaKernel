#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author both pinned Linux CRC64 functions with a separate full-width result."""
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

SOURCE = ROOT / "src/linux_crc64_v1.hepta"
ABI = ROOT / "compatibility/native-linux-crc64-v1-abi.json"
LOCK = ROOT / "compatibility/native-linux-crc64-v1-linux-source-lock.json"
LICENSE = ROOT / "src/linux_crc64_v1.LICENSE"
GENERATED = ROOT / "tests/linux_reference/crc64_v1_generated/crc64table.h"
COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
MASK = (1 << 64) - 1
POLYNOMIALS = dict(be=0x42F0E1EBA9EA3693, nvme=0x9A6C9329AC4BC9B5)
OPERATIONS = {kind: "native_linux_crc64_" + kind + "_v1" for kind in POLYNOMIALS}
EXPORTS = {name: dict(parameters=[6, 7, 1, 1], effects=14) for name in OPERATIONS.values()}
PINS = {
    "include/linux/crc64.h": (923, "763e55e2284fdbc3a757c3f774e6c21c1b359da80c8d86e356f094a005b86db7", "fc0c06ab1993c39bf90fac1ce6b461dc8aa82fef"),
    "lib/crc/crc64-main.c": (2654, "27420790eecde795e2d89bfc01cd0656908dd6bc67d30cab84b8459fc6c1272d", "1337036010fe04b32e406ba93913589358afa182"),
    "lib/crc/gen_crc64table.c": (1864, "30e9ddcb7129731454037eb1c21312ea30e03adf0d5b333068be0ee1ad6ce2f8", "f2be9f62bab716bea0f445b5df78d951502e6f0a"),
    "lib/crc/Makefile": (2266, "4739d839c474123c6073c6950d78d7a273b3fc107e1f9d612b2b85241ed45d71", "386e9c1752632015fb22357c00828774e338f555"),
}
GENERATED_PIN = (12512, "290010b18d2e8dce79a222c5894364878ba10e15a04501de5ebd5a04c04bbd66")
NOTICE = """SPDX-License-Identifier: GPL-2.0-only

The corresponding .hepta source implements the pinned Linux CRC64 semantics.
The complete unmodified original C, public header, table generator and Makefile
retain their original SPDX and copyright notices in crc64_v1_locked/.
The retained lookup header is produced by that original C generator.
"""


def original_tables():
    lock = json.loads(LOCK.read_text())
    assert lock["repository"] == "gregkh/linux" and lock["commit"] == COMMIT
    assert {row["upstream_path"] for row in lock["files"]} == set(PINS)
    for row in lock["files"]:
        assert row["local_path"] == "tests/linux_reference/crc64_v1_locked/" + row["upstream_path"]
        raw = (ROOT / row["local_path"]).read_bytes()
        observed = (len(raw), hashlib.sha256(raw).hexdigest(),
                    hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())
        assert observed == PINS[row["upstream_path"]] == (row["bytes"], row["sha256"], row["git_blob"])
    raw = GENERATED.read_bytes()
    assert (len(raw), hashlib.sha256(raw).hexdigest()) == GENERATED_PIN
    assert lock["generated_table"]["sha256"] == GENERATED_PIN[1]
    tables = {}
    for kind, symbol in (("be", "crc64table"), ("nvme", "crc64nvmetable")):
        match = re.search(symbol + r"\[256\] = \{([^}]+)\};", raw.decode())
        assert match is not None
        tables[kind] = tuple(int(value, 16) for value in re.findall(r"0x[0-9a-fA-F]+", match[1]))
        assert len(tables[kind]) == 256
    return tables


def body(kind):
    params = [("data", "readbuf"), ("result", "mutbuf"), ("nbytes", "u64"), ("seed", "u64")]
    keys = tuple(name for name, _ in params)
    f = Function(OPERATIONS[kind], params, "read,write,trap")
    f.c("eight", 8, "usize"); f.op("length", "usize", "buffer.len", "result")
    f.op("shape", "bool", "compare.eq", "length", "eight")
    f.branch("shape", "extent", keys, "invalid")
    f.block("extent", params)
    f.op("length", "usize", "buffer.len", "data")
    f.op("available", "u64", "int.cast", "length", attrs={"mode": "wrap"})
    f.op("fits", "bool", "compare.le", "nbytes", "available")
    f.branch("fits", "empty", keys, "invalid")
    f.block("empty", params); f.c("zero", 0)
    f.op("empty", "bool", "compare.eq", "nbytes", "zero")
    f.branch("empty", "publish", ("result", "seed"), "initialize", keys)
    f.block("initialize", params); f.c("at", 0, "usize")
    f.c("initial_xor", MASK if kind == "nvme" else 0)
    f.op("crc", "u64", "bit.xor", "seed", "initial_xor")
    f.jump("read", "data", "result", "at", "nbytes", "crc")
    loop = [("data", "readbuf"), ("result", "mutbuf"), ("at", "usize"), ("remaining", "u64"), ("crc", "u64")]
    f.block("read", loop)
    f.op("byte", "u8", "buffer.load", "data", "at")
    f.op("wide", "u64", "int.cast", "byte", attrs={"mode": "wrap"})
    f.c("byte_shift", 56 if kind == "be" else 0)
    f.op("aligned", "u64", "int.shl.checked", "wide", "byte_shift")
    f.op("mixed", "u64", "bit.xor", "crc", "aligned")
    f.c("bits", 8); f.jump("bit", "data", "result", "at", "remaining", "mixed", "bits")
    f.block("bit", loop + [("bits", "u64")])
    f.c("one", 1); f.c("zero", 0); f.c("polynomial", POLYNOMIALS[kind])
    f.c("feedback_mask", 1 << 63 if kind == "be" else 1)
    f.op("feedback_bit", "u64", "bit.and", "crc", "feedback_mask")
    f.op("feedback", "bool", "compare.ne", "feedback_bit", "zero")
    f.op("term", "u64", "select", "feedback", "polynomial", "zero")
    f.c("shift_mask", (1 << 63) - 1 if kind == "be" else MASK)
    f.op("shift_input", "u64", "bit.and", "crc", "shift_mask")
    f.op("shifted", "u64", "int.shl.checked" if kind == "be" else "int.shr.checked", "shift_input", "one")
    f.op("next_crc", "u64", "bit.xor", "shifted", "term")
    f.op("left_bits", "u64", "int.sub.wrap", "bits", "one")
    f.op("more_bits", "bool", "compare.ne", "left_bits", "zero")
    f.branch("more_bits", "bit", ("data", "result", "at", "remaining", "next_crc", "left_bits"),
             "advance", ("data", "result", "at", "remaining", "next_crc"))
    f.block("advance", loop); f.c("step", 1, "usize"); f.c("one", 1); f.c("zero", 0)
    f.op("next_at", "usize", "int.add.wrap", "at", "step")
    f.op("left", "u64", "int.sub.wrap", "remaining", "one")
    f.op("more", "bool", "compare.ne", "left", "zero")
    f.branch("more", "read", ("data", "result", "next_at", "left", "crc"), "finalize", ("result", "crc"))
    f.block("finalize", [("result", "mutbuf"), ("crc", "u64")])
    f.c("final_xor", MASK if kind == "nvme" else 0)
    f.op("value", "u64", "bit.xor", "crc", "final_xor"); f.jump("publish", "result", "value")
    f.block("publish", [("result", "mutbuf"), ("value", "u64")])
    for index in range(8):
        f.c("at_" + str(index), index, "usize"); f.c("shift_" + str(index), index * 8)
        f.op("wide_" + str(index), "u64", "int.shr.checked", "value", "shift_" + str(index))
        f.op("byte_" + str(index), "u8", "int.cast", "wide_" + str(index), attrs={"mode": "wrap"})
        f.lines.append("  _ = buffer.store(" + ",".join(f.names[n] for n in ("result", "at_" + str(index), "byte_" + str(index))) + ")")
    f.c("status", 0); f.ret("status")
    f.block("invalid"); f.c("status", (-22) & MASK); f.ret("status")
    return f.finish()


def render():
    original_tables()
    return "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(" + ",".join(EXPORTS) + ")\n" + "".join(body(kind) for kind in OPERATIONS)


def contract(source):
    return dict(schema="heptakernel.native-linux-crc64-abi.v1", source=str(SOURCE.relative_to(ROOT)),
        source_sha256=hashlib.sha256(source.encode()).hexdigest(), exports=EXPORTS, operations=OPERATIONS,
        linux_commit=COMMIT, linux_repository="gregkh/linux", source_lock=str(LOCK.relative_to(ROOT)),
        original_C_arguments=["u64 crc", "const void *p", "size_t len"],
        arguments=["data:readbuf", "result8:mutbuf", "nbytes:u64", "seed:u64"], physical_argument_words=6,
        seed_domain=[0, MASK], count_domain=[0, MASK], seed_normalization="None; retain all 64 bits",
        success_u64=0, refusal_u64=(-22) & MASK, result_encoding="Exactly 8 bytes, little endian, full u64",
        polynomial_constants=POLYNOMIALS, nvme_initial_and_final_xor=MASK, be_initial_and_final_xor=0,
        zero_length="Publish the exact seed without accessing the input owner",
        admission="Require result captured length exactly 8 and nbytes <= full input captured length before any load or store",
        invalid_owners_unchanged=True, readonly_input_unchanged=True, result_guards_unchanged=True,
        arbitrary_policy_cap=None, hia_alignment=1, disjoint_input_result_owners_required=True,
        cross_owner_overlap_qualified=False, concurrent_use_qualified=False, imports=[],
        original_C_configuration="CONFIG_CRC64_ARCH undefined; complete generic translation unit",
        architecture_acceleration_qualified=False, default_runtime_integrated=False,
        actual_kernel_caller_integration=False, full_linux_acceptance="HOLD")


def source_paths():
    return [Path(__file__).resolve(), SOURCE, ABI, LOCK, LICENSE, GENERATED,
            ROOT / "tools/author_linux_bitmap_complement_dynamic_v2.py",
            *(ROOT / "tests/linux_reference/crc64_v1_locked" / name for name in PINS)]


def check():
    text = render()
    assert SOURCE.read_text() == text and json.loads(ABI.read_text()) == contract(text)
    assert LICENSE.read_text() == NOTICE
    return dict(status="SOURCE_PASS", exports=2, original_table_entries=512,
                source_sha256=hashlib.sha256(text.encode()).hexdigest(), native_calls=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument("--write", action="store_true")
    if parser.parse_args().write:
        text = render()
        for path, contents in [(SOURCE, text), (ABI, json.dumps(contract(text), sort_keys=True, indent=2) + "\n"), (LICENSE, NOTICE)]:
            with path.open("x") as stream: stream.write(contents)
    print(json.dumps(check(), sort_keys=True))
