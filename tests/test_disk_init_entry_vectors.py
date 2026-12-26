#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the HIA entry view table against the fixed callback layout."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_entry_vectors as vectors
from disk_init_boot_observe import require
from hia_link_views_support import GuardedView


def suite(output, compiler, *, stop=False):
    fn = vectors.compile_owner(output, compiler, stop=stop)
    expected = (struct.pack("<4Q", 0x400070, 512, 0x4c14a0, 16) if stop else
                struct.pack("<5Q", 160, 0x600000, 4096, 0x400070, 126864))
    accepted = refused = 0
    for guard in (False, True):
        for bit in range(-1, 64):
            poison = bytes([0xaa if guard else 0x55]) * len(expected)
            view = GuardedView(poison, guard_end=guard)
            try:
                if bit < 0:
                    require(fn(view.address, len(expected)) == len(expected), "entry table refused")
                    view.check(expected)
                    accepted += 1
                else:
                    require(fn(view.address, len(expected) ^ (1 << bit)) == (1 << 64) - 22, "extent admitted")
                    view.check(poison)
                    refused += 1
            finally:
                view.close()
    return dict(status="PASS", accepted=accepted, extent_refusals=refused, object_sha256=vectors.STOP_OBJECT if stop else vectors.OBJECT,
                guest_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bootstrap-compiler", required=True, type=Path)
    parser.add_argument("--stop", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), args.bootstrap_compiler, stop=args.stop), sort_keys=True))
