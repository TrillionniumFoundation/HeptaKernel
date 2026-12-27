#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the admitted HIA page graph and verify runtime, workspace and every page."""
import argparse
from collections import Counter
import json
from pathlib import Path
import random
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import require
import disk_init_block_pages as pages
import test_disk_init_pages_start as oracle


def examples():
    rng = random.Random(0x14ea)
    valid = oracle.provider_model.image()
    for size in (0, 1, 1024, 4095, 4096, 4097, 8192, 12288, 16383, 16384):
        for count in oracle.COUNTS:
            yield oracle.provider_model.image(data_bytes=size, seed=size), count, None, oracle.SIZES
    for offset in (0, 4, 6, 16, 18, 32, 54, 56, 64, 68, 72, 80, 96, 104, 112, 120, 124, 128, 136, 152, 160, 168):
        altered = bytearray(valid)
        altered[offset] ^= 0x81
        yield bytes(altered), 41, None, oracle.SIZES
    for length in (0, 1, 175, 176, 4096, 65535, 65536, 65537):
        yield (valid + rng.randbytes(65537))[:length], 0, None, oracle.SIZES
    for index in (0, 79, 80, 279, 280, 319, 320, 399, 400, 439, 440, 487):
        yield valid, 42, index, oracle.SIZES
    for i, base in enumerate(oracle.SIZES):
        for length in (0, base - 1, base + 1):
            lengths = list(oracle.SIZES)
            lengths[i] = length
            yield valid, 7, None, lengths


def suite(output, compact, compiler, core):
    _, archived, _ = inputs(output)
    paths, graph = pages.compile_group(output, compact, compiler, core, [archived[i] for i in pages.SLOTS])
    instructions = accesses = branches = refused = 0
    for i, kind in enumerate(pages.KINDS):
        raw = pages.checked_object(output, i)
        prior = (output / ("compact14-" + kind + ".o")).read_bytes()
        proof = pages.blocks.compare(prior, raw, kind)
        require(proof == json.loads(paths[i].with_suffix(".json").read_bytes()), "page proof differs")
        instructions += proof["complete_instructions"]
        accesses += proof["remapped_accesses"]
        branches += proof["checked_branches"]
        sections = pages.blocks.slots.frames.elf(raw)["sections"]
        text = sections[".text"]
        for offset in (text["offset"] + 7, text["offset"] + 32, text["offset"] + text["size"] - 1,
                       sections[".hia.abi"]["offset"]):
            changed = bytearray(raw)
            changed[offset] ^= 1
            try:
                pages.blocks.compare(prior, bytes(changed), kind)
            except (AssertionError, ValueError):
                refused += 1
            else:
                raise ValueError("accepted changed provider " + kind)
    linked = Path(graph["linked"]["path"])
    protections = oracle.provider_model.protection_cases(oracle.provider_model.load(linked))
    _, function, reread = oracle.load_function(linked)
    results, compared = Counter(), 0
    rng = random.Random(0x5000)
    for image, count, busy, lengths in examples():
        runtime, late, page_data = (bytearray(rng.randbytes(max(want, actual)))
                                    for want, actual in zip(oracle.SIZES, lengths, strict=True))
        oracle.put(runtime, 160, len(image))
        oracle.put(late, 752, count)
        late[160:648] = bytes(488)
        if busy is not None:
            late[160 + busy] = 1
        late[1256:1256 + min(len(image), 65536)] = image[:65536]
        before = [bytes(runtime), bytes(late), bytes(page_data)]
        roots = [oracle.Root(data) for data in before]
        expected, after, _ = oracle.prediction(before, lengths)
        args = [arg for root, length in zip(roots, lengths, strict=True) for arg in (root.pointer, length)]
        reread()
        actual = int(function(*args))
        reread()
        require(actual == expected and [root.read() for root in roots] == after, "page model mismatch")
        compared += sum(map(len, before))
        results[actual] += 1
    require({0, 64, 65, oracle.MASK - 21} <= results.keys(), "missing page outcomes")
    return dict(cases=sum(results.values()), root_bytes=compared, statuses=dict(results),
                protected=len(protections), rejected=refused, instructions=instructions,
                remapped=accesses, branches=branches, status="PASS")


def main():
    parser = argparse.ArgumentParser()
    for option in ("compact14-compiler", "block14-compiler", "core-compiler"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        report = suite(Path(tmp), args.compact14_compiler, args.block14_compiler, args.core_compiler)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
