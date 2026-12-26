#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Probe the HIA trap generator and independently decode the complete entry region."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_trap_stubs as stubs
from disk_init_boot_observe import require
from hia_link_views_support import GuardedView


def suite(output, compiler):
    fn = stubs.compile_owner(output, compiler)
    stubs.materialize(output, compiler)
    data = (output / "trap-stubs.bin").read_bytes()
    stubs.metadata(output)
    accepted = refused = mutations = 0
    for guard in (False, True):
        for bit in range(-1, 64):
            poison = bytes([0x55 if guard else 0xaa]) * stubs.EXTENT
            view = GuardedView(poison, guard_end=guard)
            try:
                if bit < 0:
                    require(fn(view.address, stubs.EXTENT) == stubs.EXTENT, "correct extent refused")
                    view.check(data)
                    accepted += 1
                else:
                    require(fn(view.address, stubs.EXTENT ^ (1 << bit)) == (1 << 64) - 22, "wrong extent admitted")
                    view.check(poison)
                    refused += 1
            finally:
                view.close()
    base = 0x10011f
    addresses = {name: base + offset for name, offset in
                 zip((*stubs.VECTORS, "fatal_trap"), stubs.offsets(data), strict=True)}
    text = dict(data=data[:stubs.CODE], address=base, type=1)
    image = {"sections": {".text": text}}
    rows = stubs.fault.bind_stubs(image, addresses)
    require(len(rows) == 256 and [r["vector"] for r in rows if r["jump_bytes"] == 2] == list(range(241, 256))
            and {r["vector"] for r in rows if r["hardware_error_code_expected"]} == stubs.fault.ERROR_VECTORS
            and sum(r["bytes"] for r in rows) == stubs.CODE, "incomplete trap entries")
    for i in range(stubs.EXTENT):
        changed = bytearray(data)
        changed[i] ^= 1
        try:
            if i < stubs.CODE:
                text["data"] = changed[:stubs.CODE]
                stubs.fault.bind_stubs(image, addresses)
            else:
                stubs.offsets(changed)
        except ValueError:
            mutations += 1
        else:
            raise AssertionError(f"changed trap byte accepted at {i}")
    return dict(status="PASS", accepted=accepted, extent_refusals=refused, byte_refusals=mutations,
                vectors=len(rows), code_bytes=stubs.CODE, guest_executions=0, object_sha256=stubs.OBJECT)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bootstrap-compiler", required=True, type=Path)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args().bootstrap_compiler), sort_keys=True))
