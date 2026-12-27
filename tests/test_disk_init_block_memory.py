#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare memory admission, E820 and reservation paths with the interval model."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import require, run
import disk_init_block_memory as memory
import test_disk_init_memory_admit as reference


def suite(output, compact, compiler):
    _, inputs_by_slot, _ = inputs(output)
    paths = memory.compile_group(output, compact, compiler, [inputs_by_slot[i] for i in memory.SLOTS])
    instructions = accesses = branches = refused = 0
    for i, path in enumerate(paths):
        raw = memory.checked_object(output, i)
        archived = inputs_by_slot[memory.SLOTS[i]].read_bytes()
        prior = path.with_suffix(".compact.o").read_bytes()
        proof = memory.compare(i, archived, prior, raw)
        require(proof == json.loads(path.with_suffix(".json").read_bytes()), "memory proof changed")
        instructions += proof["block"]["complete_instructions"]
        accesses += proof["block"]["remapped_accesses"]
        branches += proof["block"]["checked_branches"]
        sections = memory.blocks.frames.elf(raw)["sections"]
        text = sections[".text"]
        for offset in (text["offset"] + 7, text["offset"] + 32, text["offset"] + text["size"] - 1,
                       sections[".hia.abi"]["offset"]):
            changed = bytearray(raw)
            changed[offset] ^= 1
            try:
                memory.compare(i, archived, prior, bytes(changed))
            except (ValueError, AssertionError):
                refused += 1
            else:
                raise AssertionError(f"changed boot memory code or ABI accepted at {offset}")
    library = output / "memory.so"
    run("ld", "-shared", "-nostdlib", "-z", "defs", "-z", "noexecstack", "-Bsymbolic", *paths, "-o", library)
    _, function, reread = reference.load_function(library, memory.SYMBOLS[0])
    _, owner, reread_owner = reference.load_function(library, memory.SYMBOLS[1])
    statuses = Counter()
    direct_calls = compared = 0
    blobs = reference.BlobStore(output)
    with open(os.devnull, "wt") as trace:
        for case in reference.real_cases():
            row, after = reference.invoke(function, owner, case, trace, blobs)
            statuses[row["actual"]] += 1
            direct_calls += row["direct_provider_calls"]
            compared += row["exact_root_bytes"]
            if case.get("replay"):
                replay = dict(label=case["label"] + "-again", before=after)
                row, _ = reference.invoke(function, owner, replay, trace, blobs)
                require(row["actual"] == (-16 & reference.MASK), "duplicate memory publication accepted")
                statuses[row["actual"]] += 1
                direct_calls += row["direct_provider_calls"]
                compared += row["exact_root_bytes"]
    reread()
    reread_owner()
    require(len(statuses) >= 4 and statuses[0] and direct_calls >= 40, "missing memory cases")
    return dict(status="PASS", cases=sum(statuses.values()), direct_calls=direct_calls, root_bytes=compared,
                statuses=dict(statuses), instructions=instructions, branches=branches,
                remapped_accesses=accesses, refused=refused)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compact12-compiler", type=Path, required=True)
    parser.add_argument("--block12-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), args.compact12_compiler, args.block12_compiler), sort_keys=True))
