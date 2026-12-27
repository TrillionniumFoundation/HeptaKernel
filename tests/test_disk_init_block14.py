#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run block14 ownership, ext2 fetch, ABI and machine code checks on the host."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from disk_init_boot_observe import require, digest, run
import disk_init_block14 as local
from test_disk_init_import_exec import check_fetch
from test_disk_init_ownership_spans import reference, scans

LINK = ("ld", "-shared", "-nostdlib", "-z", "defs", "-z", "noexecstack", "-Bsymbolic")


def ownership(obj, output):
    library = output / "ownership.so"
    run(*LINK, obj, "-o", library)
    with open(os.devnull, "wt") as trace:
        campaign = reference.Campaign({"shared_library": {"path": str(library)}}, None, trace)
        reference.positive_cases(campaign)
        reference.admission_cases(campaign)
        reference.owned_state_cases(campaign)
        reference.lifetime_cases(campaign)
        scans(campaign)
    require(set(campaign.statuses) == {0, -22, -5} and len(campaign.lifetimes) == 4,
            "ownership reference coverage differs")
    return dict(statuses=dict(campaign.statuses), phases=dict(campaign.phases))


def fetch(caller, parser, target):
    require(digest(caller) == local.previous.fetch.OBJECT, "compact fetch caller differs")
    run(*LINK, caller, parser, "-o", target)
    return {"linked": {"path": str(target)}}


def suite(build, compiler, output):
    instructions = branches = accesses = refused = 0
    for kind, old in (("parser", "compact14-parser.o"), ("ownership", "ownership-spans.o")):
        prior = build / old
        obj = local.compile_provider(output, compiler, kind, prior)
        raw = local.checked_object(output, {"block14_" + kind: local.evidence(kind)}, kind)
        proof = local.compare(prior.read_bytes(), raw, kind)
        require(proof == json.loads(obj.with_suffix(".json").read_bytes()), "unstable block14 proof")
        instructions += proof["complete_instructions"]
        branches += proof["checked_branches"]
        accesses += proof["remapped_accesses"]
        sections = local.slots.frames.elf(raw)["sections"]
        text = sections[".text"]
        for at in (text["offset"] + 7, text["offset"] + 32, text["offset"] + text["size"] - 1,
                   sections[".hia.abi"]["offset"]):
            changed = bytearray(raw)
            changed[at] ^= 1
            try:
                local.compare(prior.read_bytes(), bytes(changed), kind)
            except (ValueError, AssertionError):
                refused += 1
            else:
                raise AssertionError(f"changed {kind} code or ABI accepted at {at}")
        if kind == "ownership":
            checks = ownership(obj, output)
        else:
            caller = build / "compact-fetch.o"
            cases = check_fetch(fetch(caller, prior, output / "old.so"), fetch(caller, obj, output / "new.so"))
    require(digest(compiler) == local.COMPILER and cases == 473, "incomplete parser coverage")
    return dict(status="PASS", instructions=instructions, branches=branches, remapped_accesses=accesses,
                refused=refused, fetch_cases=cases, ownership=checks)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--block14-compiler", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        print(json.dumps(suite(args.build, args.block14_compiler, Path(temp)), sort_keys=True))
