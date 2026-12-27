#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Link all six host constructors from a native disk-init build."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_native_constructors as host
from disk_init_boot_observe import require


def suite(build, output):
    results = {}
    refusals = 0
    for stem in host.providers():
        obj = output / (stem + ".o")
        lib = obj.with_suffix(".so")
        raw = (build / obj.name).read_bytes()
        obj.write_bytes(raw)
        results[stem] = host.link(obj, lib)
        linked = lib.read_bytes()
        require(host.link(obj, lib) == results[stem] and lib.read_bytes() == linked, "unstable host link")
        sections = host.elf(linked)["sections"]
        positions = [16, 18, sections[".dynsym"]["offset"] + 28, sections[".dynamic"]["offset"]]
        for section in (".text", ".hia.abi"):
            row = sections[section]
            positions.extend(row["offset"] + delta for delta in (0, row["size"]//2, row["size"]-1))
        ph, = struct.unpack_from("<Q", linked, 32)
        count, = struct.unpack_from("<H", linked, 56)
        for pos in range(ph, ph+56*count, 56):
            kind, flags = struct.unpack_from("<II", linked, pos)
            if kind == 0x6474e551 or (kind == 1 and flags == 5):
                positions.append(pos+4)
        for pos in positions:
            changed = bytearray(linked)
            if pos == sections[".dynamic"]["offset"]:
                struct.pack_into("<Q", changed, pos, 1)
            else:
                changed[pos] ^= 1
            try:
                host.verify(stem, raw, changed)
            except ValueError:
                refusals += 1
            else:
                raise AssertionError(f"changed {stem} shared byte {pos} accepted")
        try:
            host.verify(stem, raw[:-1], linked)
        except ValueError:
            refusals += 1
        else:
            raise AssertionError("changed HIA object accepted")
    require(host.metadata(output) == results, "host link report differs")
    return dict(status="PASS", native_constructors=len(results), refusals=refusals,
                linked_text_bytes=sum(r["text_bytes"] for r in results.values()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        print(json.dumps(suite(args.build, Path(temp)), sort_keys=True))
