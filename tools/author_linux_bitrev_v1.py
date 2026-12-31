#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Render the four closed HIA Linux generic bit-reversal primitives."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_bitrev_v1.hepta"
ABI = ROOT / "compatibility/native-linux-bitrev-v1-abi.json"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
WIDTHS = {"8": 8, "16": 16, "32": 32, "8x4": 32}
EXPORTS = {"native_linux_bitrev" + name + "_v1": {"parameters": [1], "effects": 8}
           for name in WIDTHS}
VARIANTS = ("correct", "bitrev8-skip-pairs", "bitrev16-high-return",
            "bitrev32-skip-halfwords", "bitrev8x4-reverse-bytes")


def render(variant="correct"):
    if variant not in VARIANTS:
        raise ValueError("Unknown variant")
    lines = ["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
             "exports(" + ",".join(EXPORTS) + ")"]
    for name, width in WIDTHS.items():
        lines += [f"fn native_linux_bitrev{name}_v1(value:u64) -> (u64) effects(trap) entry(start)",
                  "block start(value:u64)",
                  f'  input_mask:u64 = const() {{"value":{(1 << width) - 1}}}',
                  "  word:u64 = bit.and(value,input_mask)"]
        previous = "word"
        stages = [1, 2, 4] if name == "8x4" else [1 << i for i in range(width.bit_length() - 1)]
        if variant == "bitrev8-skip-pairs" and name == "8":
            stages.remove(1)
        if variant == "bitrev32-skip-halfwords" and name == "32":
            stages.remove(16)
        if variant == "bitrev8x4-reverse-bytes" and name == "8x4":
            stages += [8, 16]
        for shift in stages:
            low_mask = sum(((1 << shift) - 1) << position for position in range(0, width, 2 * shift))
            high_mask = low_mask << shift
            lines += [f'  shift_{shift}:u64 = const() {{"value":{shift}}}',
                      f'  low_mask_{shift}:u64 = const() {{"value":{low_mask}}}',
                      f'  high_mask_{shift}:u64 = const() {{"value":{high_mask}}}',
                      f"  low_{shift}:u64 = bit.and({previous},low_mask_{shift})",
                      f"  high_{shift}:u64 = bit.and({previous},high_mask_{shift})",
                      f"  up_{shift}:u64 = int.shl.checked(low_{shift},shift_{shift})",
                      f"  down_{shift}:u64 = int.shr.checked(high_{shift},shift_{shift})",
                      f"  stage_{shift}:u64 = bit.or(up_{shift},down_{shift})"]
            previous = f"stage_{shift}"
        if variant == "bitrev16-high-return" and name == "16":
            lines += ['  contamination:u64 = const() {"value":1099511627776}',
                      f"  contaminated:u64 = bit.or({previous},contamination)"]
            previous = "contaminated"
        lines += [f"  ret({previous})", "end"]
    return ("\n".join(lines) + "\n").encode("ascii")


def contract():
    return {
        "schema": "heptakernel.native-linux-bitrev-abi.v1",
        "source": "src/linux_bitrev_v1.hepta",
        "source_sha256": hashlib.sha256(render()).hexdigest(),
        "profile": "hepta.hia.program.disjoint.v1",
        "exports": EXPORTS,
        "arguments": ["raw_value:u64"],
        "input_widths": {"native_linux_bitrev" + key + "_v1": value for key, value in WIDTHS.items()},
        "result": "Zero-extended reversal of the low 8/16/32 input bits; bitrev8x4 reverses bits within each low32 byte without reordering byte lanes.",
        "upstream_narrowing": "The upstream public macros assign their argument to u8, u16 or u32 before reversal; the HIA u64 ABI masks the corresponding input bits.",
        "buffer_arguments": 0,
        "memory_effects": [],
        "external_imports": 0,
        "algorithm": "Fixed pair, nibble, byte and halfword exchanges with checked constant shifts",
        "reference": {"repository": "gregkh/linux", "commit": LINUX_COMMIT,
                      "paths": ["include/linux/bitrev.h", "include/asm-generic/bitops/__bitrev.h", "lib/bitrev.c"],
                      "configuration": "CONFIG_HAVE_ARCH_BITREVERSE unset; generic table and constant macro paths"},
        "qualification_variants": list(VARIANTS[1:]),
        "default_runtime_adopted": False,
        "full_linux_acceptance": "HOLD",
    }


def check():
    if SOURCE.read_bytes() != render():
        raise ValueError("HIA source differs from deterministic author")
    if json.loads(ABI.read_bytes()) != contract():
        raise ValueError("ABI differs from deterministic author")
    return {"status": "SOURCE_PASS", "exports": list(EXPORTS),
            "source_sha256": hashlib.sha256(render()).hexdigest(),
            "compiler_calls": 0, "native_calls": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write:
        SOURCE.write_bytes(render())
        ABI.write_text(json.dumps(contract(), sort_keys=True, indent=2) + "\n")
    print(json.dumps(check(), sort_keys=True))


if __name__ == "__main__":
    main()
