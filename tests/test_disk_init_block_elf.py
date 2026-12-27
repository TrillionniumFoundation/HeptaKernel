#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test block-local ELF admission against independent metadata and layout models."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import require, run
import disk_init_block_elf as elf
import test_disk_init_exec_prepare as reference


def suite(output, compact, compiler):
    _, inputs_by_slot, _ = inputs(output)
    paths = elf.compile_group(output, compact, compiler, [inputs_by_slot[i] for i in elf.SLOTS])
    instructions = accesses = branches = refused = 0
    for i, kind in enumerate(elf.KINDS):
        raw = elf.checked_object(output, i)
        prior = (output / ("compact14-" + kind + ".o")).read_bytes()
        proof = elf.blocks.compare(prior, raw, kind)
        require(proof == json.loads(paths[i].with_suffix(".json").read_bytes()), "ELF proof changed")
        instructions += proof["complete_instructions"]
        accesses += proof["remapped_accesses"]
        branches += proof["checked_branches"]
        sections = elf.blocks.slots.frames.elf(raw)["sections"]
        text = sections[".text"]
        for offset in (text["offset"] + 7, text["offset"] + 32, text["offset"] + text["size"] - 1,
                       sections[".hia.abi"]["offset"]):
            changed = bytearray(raw)
            changed[offset] ^= 1
            try:
                elf.blocks.compare(prior, bytes(changed), kind)
            except (ValueError, AssertionError):
                refused += 1
            else:
                raise AssertionError(f"changed ELF provider code or ABI accepted at {offset}")
    library = output / "prepare.so"
    run("ld", "-shared", "-nostdlib", "-z", "defs", "-z", "noexecstack", "-Bsymbolic", *paths, "-o", library)
    _, function, reread = reference.load_function(library)
    statuses = Counter()
    compared = 0
    for index, case in enumerate(reference.real_cases()):
        row = reference.invoke(function, case, index)
        statuses[row["actual"]] += 1
        compared += row["complete_root_bytes_compared"]
    reread()
    require(sum(statuses.values()) == 118 and statuses[0] and len(statuses) >= 4, "missing ELF cases")
    return dict(status="PASS", cases=sum(statuses.values()), statuses=dict(statuses), root_bytes=compared,
                instructions=instructions, branches=branches, remapped_accesses=accesses, refused=refused)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compact14-compiler", type=Path, required=True)
    parser.add_argument("--block14-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), args.compact14_compiler, args.block14_compiler), sort_keys=True))
