#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Render the fixed HIA implementation of Linux unsigned integer powers."""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions are required")

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_int_pow_v1.hepta"
ABI = ROOT / "compatibility/native-linux-int-pow-v1-abi.json"
EXPORT = "native_linux_int_pow_v1"
EXPORTS = (EXPORT,)
VARIANTS = ("correct", "initial-zero", "no-exp-mask", "multiply-add")
MASK64 = (1 << 64) - 1
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"

TEMPLATE = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_int_pow_v1)\nfn native_linux_int_pow_v1(base:u64,exponent:u64) -> (u64) effects(trap) entry(start)\nblock start(base:u64,exponent:u64)\n  v0:u64 = const() {\"value\":4294967295}\n  v1:u64 = bit.and(exponent,v0)\n  v2:u64 = const() {\"value\":1}\n  jump loop(base,v1,v2)\nblock loop(loop_base:u64,loop_exponent:u64,loop_result:u64)\n  v3:u64 = const() {\"value\":0}\n  v4:bool = compare.eq(loop_exponent,v3)\n  branch v4 done(loop_result) test(loop_base,loop_exponent,loop_result)\nblock test(test_base:u64,test_exponent:u64,test_result:u64)\n  v5:u64 = const() {\"value\":1}\n  v6:u64 = bit.and(test_exponent,v5)\n  v7:bool = compare.eq(v6,v5)\n  branch v7 odd(test_base,test_exponent,test_result) even(test_base,test_exponent,test_result)\nblock odd(odd_base:u64,odd_exponent:u64,odd_result:u64)\n  v8:u64 = int.mul.wrap(odd_result,odd_base)\n  jump advance(odd_base,odd_exponent,v8)\nblock even(even_base:u64,even_exponent:u64,even_result:u64)\n  jump advance(even_base,even_exponent,even_result)\nblock advance(advance_base:u64,advance_exponent:u64,advance_result:u64)\n  v9:u64 = int.mul.wrap(advance_base,advance_base)\n  v10:u64 = const() {\"value\":1}\n  v11:u64 = int.shr.checked(advance_exponent,v10)\n  jump loop(v9,v11,advance_result)\nblock done(result:u64)\n  ret(result)\nend\n"

def generate(variant="correct"):
    if variant not in VARIANTS:
        raise ValueError("Unknown implementation variant")
    text = TEMPLATE
    mutations = {
        "initial-zero": (
            '  v2:u64 = const() {"value":1}',
            '  v2:u64 = const() {"value":0}',
        ),
        "no-exp-mask": (
            '  v0:u64 = const() {"value":4294967295}',
            '  v0:u64 = const() {"value":18446744073709551615}',
        ),
        "multiply-add": (
            "  v8:u64 = int.mul.wrap(odd_result,odd_base)",
            "  v8:u64 = int.add.wrap(odd_result,odd_base)",
        ),
    }
    if variant != "correct":
        before, after = mutations[variant]
        if text.count(before) != 1:
            raise ValueError("Incorrect-control mutation no longer has one exact site")
        text = text.replace(before, after)
    return text.encode("ascii")

def contract(raw):
    return {
        "schema": "heptakernel.native-linux-int-pow-abi.v1",
        "source": "src/linux_int_pow_v1.hepta",
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "profile": "hepta.hia.program.disjoint.v1",
        "exports": {EXPORT: {"parameters": [1, 1], "effects": 8}},
        "arguments": ["base:u64", "raw_exponent:u64"],
        "register_words": 2,
        "result": "base ** (raw_exponent & 0xffffffff) modulo 2**64",
        "zero_to_zero": 1,
        "numeric_normalization": {
            "base_bits": 64,
            "upstream_unsigned_int_bits": 32,
            "raw_exponent_retained_in_observations": True,
            "selected_exponent_mask": (1 << 32) - 1,
        },
        "iteration_limit_for_correct_implementation": 32,
        "external_imports": 0,
        "buffer_arguments": 0,
        "memory_effects": [],
        "checked_shift_amount": 1,
        "qualification_variants": list(VARIANTS[1:]),
        "reference": {
            "repository": "gregkh/linux",
            "commit": LINUX_COMMIT,
            "paths": ["lib/math/int_pow.c", "include/linux/math.h"],
        },
        "scope": "The fixed Linux unsigned numeric contract through two u64 words; ordinary x86-64 host qualification is separate from integration into any kernel caller or another architecture ABI.",
        "default_runtime_adopted": False,
        "guest_calls": 0,
        "full_linux_acceptance": "HOLD",
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.write == args.check:
        raise ValueError("Choose exactly one of --write and --check")
    if args.report.exists():
        raise ValueError("A fresh report path is required")
    raw = generate()
    abi = (json.dumps(contract(raw), indent=2, sort_keys=True) + "\n").encode()
    if args.write:
        for path, data in ((SOURCE, raw), (ABI, abi)):
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(data)
    if SOURCE.read_bytes() != raw or ABI.read_bytes() != abi:
        raise ValueError("Source or canonical ABI differs from the fixed author")
    variants = {variant: hashlib.sha256(generate(variant)).hexdigest() for variant in VARIANTS}
    if len(set(variants.values())) != len(VARIANTS):
        raise ValueError("Qualification variants must have distinct complete source bytes")
    result = {
        "schema": "heptakernel.linux-int-pow-author.v1",
        "status": "PASS",
        "source_bytes": len(raw),
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "abi_bytes": len(abi),
        "abi_sha256": hashlib.sha256(abi).hexdigest(),
        "exports": list(EXPORTS),
        "variant_sha256": variants,
        "compiler_calls": 0,
        "native_calls": 0,
        "guest_calls": 0,
        "full_linux_acceptance": "HOLD",
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(result, sort_keys=True))

if __name__ == "__main__":
    main()
