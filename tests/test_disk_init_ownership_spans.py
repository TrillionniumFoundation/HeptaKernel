#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the bounded ownership scanner against the independent owner-set model."""
import argparse
from itertools import product
import json
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import digest, require, run
import disk_init_ownership_spans as spans
import test_disk_init_anon_ownership as reference


def scans(campaign):
    # Deliberately include one-byte bitmaps, partial final bytes, multiple
    # disjoint physical ranges and holes between page spans.
    page = reference.PAGE
    base = reference.LOW
    fixture = reference.fixture([(base, 9 * page, 1, 1), (base + 16 * page, 5 * page, 1, 1),
                                 (base + 25 * page, page, 1, 1)])
    original = reference.roots(fixture, sorted(fixture["available"])[-3:])
    used = fixture["pool"]["used_metadata_bytes"]
    campaign.check("span-reference", original, status=0, phase="spans")
    for root, offset in enumerate((4416, 320, 0)):
        for position, bit in product(range(used), (0, 7)):
            data = bytearray(original[root])
            data[offset + position] ^= 1 << bit
            campaign.check(f"span-{root}-{position}-{bit}", reference.replace_root(original, root, bytes(data)),
                           phase="spans")
        for slot in (24, 32, 40, 48):
            for value in (0, 55, 56, used, used + 1, 1 << 32, reference.U64):
                data = reference.at(original[root], offset + slot, value)
                campaign.check(f"span-boundary-{root}-{slot}-{value}", reference.replace_root(original, root, data),
                               phase="bounds")
        for region, address in ((0, base + 10 * page), (1, base), (2, base + 16 * page)):
            entry = int.from_bytes(original[root][offset + 24 + region * 8:offset + 32 + region * 8], "little")
            data = reference.at(original[root], offset + entry + 16, address)
            campaign.check(f"span-placement-{root}-{region}", reference.replace_root(original, root, data),
                           phase="placement")


def suite(output, compiler):
    _, objects, _ = inputs(output)
    old = spans.deep.compile_provider(output, compiler, "ownership", objects[60])
    obj = spans.compile_provider(output, compiler, old)
    raw = spans.bind_inputs(output, {"compact14_ownership": spans.evidence()})
    require(raw == obj.read_bytes(), "ownership span input binding differs")
    library = output / "ownership.so"
    run("cc", "-shared", "-nostdlib", "-Wl,-z,defs,-z,noexecstack", obj, "-o", library)
    with open(os.devnull, "wt") as trace:
        campaign = reference.Campaign({"shared_library": {"path": str(library)}}, None, trace)
        reference.positive_cases(campaign)
        reference.admission_cases(campaign)
        reference.owned_state_cases(campaign)
        reference.lifetime_cases(campaign)
        scans(campaign)
    require(set(campaign.statuses) == {0, -22, -5} and len(campaign.lifetimes) == 4,
            "ownership reference coverage differs")
    require(digest(obj) == spans.OBJECT and digest(compiler) == spans.deep.COMPILER, "ownership inputs changed")
    return dict(status="PASS", counts=dict(campaign.counts), statuses=dict(campaign.statuses),
                phases=dict(campaign.phases), object_sha256=digest(obj))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compact14-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args().compact14_compiler), sort_keys=True))
