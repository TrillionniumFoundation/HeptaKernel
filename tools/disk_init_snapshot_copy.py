# SPDX-License-Identifier: GPL-2.0-only
"""Hoist the HIA disk snapshot destination and keep an ordered 32-bit DMA transfer."""
from hashlib import sha256
import json

import disk_init_snapshot_direct as direct
from disk_init_boot_observe import COMPILER, ROOT, digest, require, run
from virtio_blk_legacy_support import elf

COPY = ROOT / "src/disk_init_virtio_copy.inc.hepta"
COPY_SHA = "ef7a7fc2e59c8cb888cb4839fc881f3b79768654137d07574bc7f02c641e1340"
LOOP = "snapshot_copy"
READER = direct.READER


def source():
    original = direct.source()
    require(sha256(original).hexdigest() == direct.SOURCE and digest(COPY) == COPY_SHA,
            "snapshot copy inputs differ")
    before, rest = original.decode().split("  s10_first_byte:u64 = ")
    removed, after = rest.split("block complete()\n", 1)
    require(removed.count("x86.mmio.read32(") == removed.count("x86.mmio.write32(") == 1 and
            removed.endswith("jump next_sector(s13_copied_first,s13_copied_count,s13_copied_budget,s13_next_index)\n"),
            "old copy loop differs")
    # Keep the guard on successful completion and carry the sector ordinal
    # independently from the selected LBA. No advancing on timeout or error.
    body = before + """  branch s10_completed copied(s10_observed_first,s10_observed_count,s10_observed_budget,s10_observed_index) done(s10_observed_result)
block copied(s13_copied_first:u64,s13_copied_count:u64,s13_copied_budget:u64,s13_copied_index:u64)
  s13_next_index:u64 = call(s13_copied_index) {"function":"snapshot_copy"}
  jump next_sector(s13_copied_first,s13_copied_count,s13_copied_budget,s13_next_index)
block complete()
""" + after
    head, tail = body.split("fn snapshot_begin()")
    return (head + COPY.read_text() + "fn snapshot_begin()" + tail).encode()


def compare(previous, current):
    require(sha256(previous).hexdigest() == direct.OBJECT, "wrong snapshot predecessor")
    old, _, prior, _, old_count = direct.stages.inventory(direct.source(), previous)
    now, calls, frames, starts, count = direct.stages.inventory(source(), current)
    require(set(now) == set(old) | {LOOP} and all(now[k] == old[k] for k in old if k != READER),
            "snapshot helper changed outside reader")
    expected = (direct.STEPS[0], "ctx_read", *direct.STEPS[1:], LOOP)
    require(tuple(callee for _, callee in calls[READER]) == expected and not calls[LOOP],
            "wrong sector completion target")
    sites = {}
    for name in (READER, *direct.STEPS, *direct.OPERATIONS, *direct.stages.STAGES, LOOP):
        returns = [pc for edges in calls.values() for pc, target in edges if target == name]
        require(len(returns) == 1, "ambiguous copy provider boundary")
        sites[name] = [starts[name], returns[0]]
    return dict(instructions=count, previous_instructions=old_count, unchanged_functions=len(old) - 1,
                previous_frame=prior[READER], reader_frame=frames[READER], transfer_frame=frames[LOOP], sites=sites)


SOURCE = "930cb35187b52caa2d3a47abb9efd5cd951e6140b8c1952abdafd8811073a219"
RAW = "e94af1b375153aa3ac327d14d837b30b58158d85a78a9ed7e26867124ac194da"
OBJECT = "6742aa6510d3ab33422251864158a9c24a2500c09ccea2b5096b3b13d97e3c72"
PROOF = "d017f656d4171ed55494287159e4d89aabec7e0ef04b7d3da986b059e9cd1050"
FILES = {"snapshot-copy.hepta": SOURCE, "snapshot-copy.raw.o": RAW,
         "snapshot-copy.o": OBJECT, "snapshot-copy.json": PROOF}


def evidence():
    return dict(previous_sha256=direct.OBJECT, source_sha256=SOURCE, copy_sha256=COPY_SHA,
                compiler_sha256=COMPILER, raw_sha256=RAW, object_sha256=OBJECT, proof_sha256=PROOF)


def verified(build, record):
    require(record == evidence(), "snapshot copy evidence changed")
    for name, pinned in FILES.items():
        require(digest(build / name) == pinned, "snapshot copy input differs: " + name)
    require((build / "snapshot-copy.hepta").read_bytes() == source(), "sector copy composition changed")
    return (build / "snapshot-copy.o").read_bytes(), json.loads((build / "snapshot-copy.json").read_bytes())


def compile_owner(output, compiler, predecessor, *, writer=None):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == COMPILER and digest(predecessor) == direct.OBJECT, "unexpected copy inputs")
    data = source()
    require(sha256(data).hexdigest() == SOURCE, "wrong snapshot copy source")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == RAW and raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            source() == data and digest(compiler) == COMPILER, "unstable sector copy compilation")
    obj = direct.stages.reader.alias(output, raw, "snapshot-copy", direct.stages.reader.VIEWS, writer=writer)
    proof = compare(predecessor.read_bytes(), obj.read_bytes())
    (output / "snapshot-copy.hepta").write_bytes(data)
    (output / "snapshot-copy.json").write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n")
    verified(output, evidence())
    return obj


def bind(build, image, symbols, record):
    _, staged = direct.stages.verified(build, record["snapshot_start"])
    _, previous = direct.verified(build, record["snapshot_direct"])
    obj, proof = verified(build, record["snapshot_copy"])
    require(record["object_sha256"] == OBJECT and staged["sites"][READER] == previous["sites"][READER],
            "sector copy predecessor differs")
    return bind_text(image, symbols, record, obj, proof, previous)


def bind_text(image, symbols, record, obj, proof, previous):
    points = direct.bind_text(image, symbols, record, obj, proof, previous)
    # Copy runs 8192 times in an ordinary complete snapshot. Use this marker
    # to select the reader frame and the separate disk read-back checks.
    addr, after = proof["sites"][LOOP]
    origin = symbols[direct.stages.reader.VIEWS] - elf(obj)["symbols"][direct.stages.reader.VIEWS]["value"]
    require("snapshot_copy_entry" not in symbols and "snapshot_copy_return" not in symbols,
            "copy marker shadows a symbol")
    return dict(points, snapshot_copy_entry=origin + addr, snapshot_copy_return=origin + after)
