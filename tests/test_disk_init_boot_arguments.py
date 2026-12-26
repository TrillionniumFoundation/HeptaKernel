#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the boot argument constructor against independent guest layout encodings."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from disk_init_boot_observe import require
import disk_init_boot_arguments as args
from hia_link_views_support import GuardedView


def probe(fn, symbols, guard, *, valid=False, size=args.LINK_BYTES, extent=args.EXTENT):
    raw = args.layout(symbols)
    poison = bytes([0xa5 if guard else 0x5a]) * args.EXTENT
    table = GuardedView(raw, readonly=True, guard_end=guard)
    output = GuardedView(poison, guard_end=guard)
    try:
        result = fn(table.address, size, output.address, extent)
        require(result == (args.EXTENT if valid else (1 << 64) - 22), "wrong argument constructor status")
        table.check(raw)
        output.check(args.expected(symbols) if valid else poison)
    finally:
        output.close()
        table.close()


def suite(output, compiler):
    fn = args.compile_owner(output, compiler)
    roots = (0x380010, 0x4d2000, 0x400000, 0x42d000, 0x4c1000, 0x5f0000, 0x800000,
             4194304, 0x610000, 0x10011c, 0x220020)
    initial = dict(zip(args.NAMES, roots, strict=True))
    valid = extents = fixed = addresses = 0
    for guard in (False, True):
        for delta in (0, 1, 16, 4096, 0x20111):
            symbols = initial.copy()
            for name in (args.NAMES[0], *args.NAMES[-2:]):
                symbols[name] += delta
            probe(fn, symbols, guard, valid=True)
            valid += 1
        for bit in range(64):
            probe(fn, initial, guard, size=args.LINK_BYTES ^ (1 << bit))
            probe(fn, initial, guard, extent=args.EXTENT ^ (1 << bit))
            extents += 2
            for name in args.NAMES[1:9]:
                probe(fn, {**initial, name: initial[name] ^ (1 << bit)}, guard)
                fixed += 1
        for i, values in ((0, (0, roots[-1], 4193984, 0x400000, 1 << 32)),
                          (-2, (0, 0xfffff, roots[-1], roots[0], 1 << 32)),
                          (-1, (0, 0xfffff, roots[-2], roots[0], 1 << 32))):
            for value in values:
                probe(fn, {**initial, args.NAMES[i]: value}, guard)
                addresses += 1
    return dict(status="PASS", accepted=valid, shape_refusals=extents, fixed_link_refusals=fixed,
                address_refusals=addresses, total=valid + extents + fixed + addresses,
                guest_executions=0, object_sha256=args.OBJECT)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bootstrap-compiler", required=True, type=Path)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args().bootstrap_compiler), sort_keys=True))
