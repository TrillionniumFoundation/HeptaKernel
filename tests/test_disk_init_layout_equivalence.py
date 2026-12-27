#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the entire loaded disk image before and after native data layout."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from test_guest_disk_init_boot_observe import checked_symbols, elf
from disk_init_boot_observe import require


def allocated(raw):
    image = elf(raw)
    sections = {}
    for label, row in image["sections"].items():
        if not row["flags"] & 2:
            continue
        size = row["size"]
        if row["type"] == 8:
            require(label == ".bss", "unexpected uninitialized section")
            data = bytes(size)
        else:
            pos = row["offset"]
            data = raw[pos:pos + size]
        require(len(data) == size and size > 0, "short allocated section")
        sections[label] = (row["address"], size, row["type"], row["flags"], data)
    require(set(sections) == {".multiboot", ".text", ".rodata", ".data", ".bss"},
            "allocated section set")
    return image["entry"], sections


def compare(before, after):
    require(before[0] == after[0] and before[1].keys() == after[1].keys(), "entry or sections differ")
    for name, row in before[1].items():
        require(after[1][name] == row, "different loaded section " + name)


def validate(before, after):
    _, old, _ = checked_symbols(before)
    _, new, _ = checked_symbols(after)
    require("trapbank" in old and "bootdata" not in old and (before / "runtime.S").is_file()
            and "trapbank" in new and "bootdata" in new and not (after / "runtime.S").exists()
            and (after / "runtime.hepta").is_file() and new["bootdata"]["executable_bytes"] == 0,
            "different disk layout transition")
    require(old["native_objects"] == new["native_objects"] and old["assembly_calls"] == new["assembly_calls"] == 0,
            "provider count or assembly calls changed")
    first = allocated((before / "guest.elf").read_bytes())
    for root in (before, after):
        for name in ("guest.elf", "guest32.elf"):
            compare(first, allocated((root / name).read_bytes()))
    rejected = 0
    for name, row in first[1].items():
        for field in range(5):
            changed = list(row)
            if field < 4:
                changed[field] ^= 1
            else:
                changed[field] = bytes([row[field][0] ^ 1]) + row[field][1:]
            try:
                compare(first, (first[0], {**first[1], name: tuple(changed)}))
            except ValueError as exc:
                require(str(exc) == "different loaded section " + name, "unexpected check failure")
                rejected += 1
    require(rejected == 25, "accepted altered mapping")
    return dict(entry=first[0], negative_checks=rejected, providers=new["native_objects"],
                sections={k: dict(address=v[0], size=v[1], kind=v[2], flags=v[3], sha256=sha256(v[4]).hexdigest())
                          for k, v in first[1].items()}, status="PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, required=True)
    parser.add_argument("--after", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(validate(args.before.resolve(), args.after.resolve()), sort_keys=True))
