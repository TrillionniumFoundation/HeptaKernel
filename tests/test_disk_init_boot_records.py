#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise every vector, exact x86 root and full-width malformed record input."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from disk_init_boot_observe import require
import disk_init_boot_records as records
from hia_link_views_support import GuardedView


def layout(delta):
    roots = (0x100000, 0x4d2000, 0x400000, 0x425000, 0x426000, 0x43d000, 0x441000,
             0x481000, 0x4c1000, 0x100110 + delta, 0x441000, 0x481000, 0x4c1000,
             0x240090 + delta, 0x4c1500, 0x380010 + delta, 0x230020 + delta)
    symbols = dict(zip(records.NAMES, roots, strict=True))
    symbols.update({name: 0x101000 + 13 * i + delta for i, name in enumerate(records.VECTORS)})
    return symbols


def probe(fn, source, guard, valid=None, size=records.LINK_BYTES, extent=records.EXTENT):
    initial = bytes([0xa5]) * records.EXTENT
    data = GuardedView(source, readonly=True, guard_end=guard)
    target = GuardedView(initial, guard_end=guard)
    try:
        value = fn(data.address, size, target.address, extent)
        require(value == (records.EXTENT if valid is not None else (1 << 64) - 22),
                "wrong boot record constructor status")
        data.check(source)
        target.check(valid if valid is not None else initial)
    finally:
        target.close()
        data.close()


def suite(output, compiler):
    fn = records.compile_owner(output, compiler)
    valid = malformed = roots = vectors = 0
    for guard in (False, True):
        for shift in (0, 1, 16, 4096, 0x10111):
            symbols = layout(shift)
            probe(fn, records.layout(symbols), guard, records.expected(symbols))
            valid += 1
        symbols = layout(0)
        data = records.layout(symbols)
        for bit in range(64):
            probe(fn, data, guard, size=len(data) ^ (1 << bit))
            probe(fn, data, guard, extent=records.EXTENT ^ (1 << bit))
            malformed += 2
        for name in records.NAMES:
            if name in ("native_disk_init_timer_irq", "native_disk_init_irq_user", "syscall_callback", "idt_ptr"):
                values = (0, 0xfffff, 0x400000, (1 << 64) - 1)
            else:
                values = [symbols[name] ^ (1 << i) for i in range(64)]
            for value in values:
                changed = symbols | {name: value}
                probe(fn, records.layout(changed), guard)
                roots += 1
        for index, name in enumerate(records.VECTORS):
            previous = records.VECTORS[index - 1] if index else "syscall_callback"
            for bad in (symbols[previous], symbols["native_disk_init_irq_user"]):
                changed = symbols | {name: bad}
                probe(fn, records.layout(changed), guard)
                vectors += 1
    return dict(status="PASS", total=valid + malformed + roots + vectors, valid=valid,
                invalid_extents=malformed, invalid_links=roots, invalid_vectors=vectors,
                privileged_host_executions=0, object_sha256=records.OBJECT)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bootstrap-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(suite(Path(directory), parser.parse_args().bootstrap_compiler), sort_keys=True))
