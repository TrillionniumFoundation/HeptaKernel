# SPDX-License-Identifier: GPL-2.0-only
"""Specialize the three private calls from the HIA disk reader to the virtio driver."""
from hashlib import sha256
import json

import disk_init_snapshot_start as stages
from disk_init_boot_observe import COMPILER, ROOT, digest, require, run
from virtio_blk_legacy_support import elf

DIRECT = ROOT / "src/disk_init_virtio_direct.inc.hepta"
DIRECT_SHA = "2e5dd27a1fc5a8434af7d133b41efc219424391da0d34470b9df6e6e64cbc6e5"
READER = "disk_init_read_snapshot"
DRIVER = "snapshot_block_driver"
STEPS = ("snapshot_begin", "snapshot_submit", "snapshot_poll")
RESTORE = "snapshot_restore"
OPERATIONS = ("initialize", "submit_request", "poll_request")
SIGNATURE = "fn snapshot_block_driver("


def source():
    original = stages.source()
    require(sha256(original).hexdigest() == stages.SOURCE and digest(DIRECT) == DIRECT_SHA,
            "direct snapshot inputs changed")
    before, body = original.decode().split(SIGNATURE)
    _, after = body.split("fn ctx_read(")
    require(before.count(DRIVER) == 3 and DRIVER not in body,
            "unexpected caller of private block driver")
    for prefix, opcode, result, entry in zip(("s3", "s6", "s8"), (0, 1, 3),
                                             ("initialized", "submitted", "polled"), STEPS, strict=True):
        def const(field, value):
            return f'  {prefix}_{field}:u64 = const() {{"value":{value}}}\n'

        # The checks eliminated by specialization are true for every call.
        # All roots and opcodes are literal. Only READ takes a dynamic sector.
        fixed = const("op", opcode) + const("ctx", 6225920) + const("ctx_bytes", 256)
        fixed += const("dma", 6160384) + const("dma_bytes", 36864)
        sector = "  s6_sector:u64 = int.add.wrap(s6_submit_first,s6_submit_index)\n"
        fixed += sector if opcode == 1 else const("zero" if opcode == 3 else "sector", 0)
        fields = ["op", "ctx", "ctx_bytes", "dma", "dma_bytes", "zero" if opcode == 3 else "sector"]
        args = ",".join(prefix + "_" + name for name in fields)
        fixed += f'  {prefix}_{result}:u64 = call({args}) {{"function":"{DRIVER}"}}\n'
        require(before.count(fixed) == 1, "nonconstant block driver site " + prefix)
        kept = sector if opcode == 1 else const("op" if opcode == 0 else "zero", 0)
        arg = "s6_sector" if opcode == 1 else ""
        kept += f'  {prefix}_{result}:u64 = call({arg}) {{"function":"{entry}"}}\n'
        before = before.replace(fixed, kept)
    return (before + DIRECT.read_text() + "fn ctx_read(" + after).encode()


def compare(previous, current):
    require(sha256(previous).hexdigest() == stages.OBJECT, "wrong staged snapshot")
    old, _, prior_sizes, _, _ = stages.inventory(stages.source(), previous)
    now, calls, sizes, starts, count = stages.inventory(source(), current)
    require(set(now) == (set(old) - {DRIVER}) | set(STEPS) | {RESTORE} and
            all(now[name] == old[name] for name in old if name not in (DRIVER, READER)),
            "other driver functions changed")
    require(tuple(target for _, target in calls[READER]) == (STEPS[0], "ctx_read", *STEPS[1:]) and
            tuple(target for _, target in calls[RESTORE]) == ("ctx_read", "ctx_write", "ctx_write") and
            all([target for _, target in calls[name]] == [op, RESTORE]
                for name, op in zip(STEPS, OPERATIONS, strict=True)), "snapshot dispatch graph changed")
    sites = {}
    for name in (READER, *STEPS, *OPERATIONS, *stages.STAGES):
        returns = [pc for entries in calls.values() for pc, target in entries if target == name]
        require(len(returns) == 1, "unexpected number of driver calls")
        sites[name] = [starts[name], returns[0]]
    return dict(instructions=count, calls=sum(map(len, calls.values())), unchanged_functions=len(old) - 2,
                previous_frames={name: prior_sizes[name] for name in (READER, DRIVER)},
                frames={name: sizes[name] for name in (READER, *STEPS, RESTORE)}, sites=sites)


SOURCE = "0311eb41f2e93ef54560864c326a675f20fa4c2037b12d04174265fdae854b6a"
RAW = "2ccbc7c3aa1ec0d26d32832450d738d4dbda62444452a34d9125a75a903e5e30"
OBJECT = "3b2b90acfa59dd78a3942b65ed9012ed645dd4f8301bbeefe7d8aec5530ec614"
PROOF = "332983179cf739b43c07ca7f892f5b82483067c34e5708278867c9adf9faa956"
FILES = {"snapshot-direct.hepta": SOURCE, "snapshot-direct.raw.o": RAW,
         "snapshot-direct.o": OBJECT, "snapshot-direct.json": PROOF}


def evidence():
    return dict(previous_sha256=stages.OBJECT, source_sha256=SOURCE, direct_sha256=DIRECT_SHA,
                compiler_sha256=COMPILER, raw_sha256=RAW, object_sha256=OBJECT, proof_sha256=PROOF)


def verified(build, record):
    require(record == evidence(), "snapshot direct evidence changed")
    for name, pinned in FILES.items():
        require(digest(build / name) == pinned, "direct snapshot input differs: " + name)
    require((build / "snapshot-direct.hepta").read_bytes() == source(), "snapshot specialization changed")
    return (build / "snapshot-direct.o").read_bytes(), json.loads((build / "snapshot-direct.json").read_bytes())


def compile_owner(output, compiler, predecessor, *, writer=None):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == COMPILER and digest(predecessor) == stages.OBJECT, "unexpected snapshot inputs")
    data = source()
    require(sha256(data).hexdigest() == SOURCE, "wrong direct snapshot source")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == RAW and raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            source() == data and digest(compiler) == COMPILER, "unstable direct snapshot compilation")
    obj = stages.reader.alias(output, raw, "snapshot-direct", stages.reader.VIEWS, writer=writer)
    proof = compare(predecessor.read_bytes(), obj.read_bytes())
    (output / "snapshot-direct.hepta").write_bytes(data)
    (output / "snapshot-direct.json").write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n")
    verified(output, evidence())
    return obj


def bind(build, image, symbols, record):
    original, old_proof = stages.verified(build, record["snapshot_start"])
    obj, proof = verified(build, record["snapshot_direct"])
    require(record["object_sha256"] == OBJECT and sha256(original).hexdigest() == stages.OBJECT,
            "wrong snapshot selection")
    return bind_text(image, symbols, record, obj, proof, old_proof)


def bind_text(image, symbols, record, obj, proof, old_proof):
    parsed = elf(obj)
    origin = symbols[stages.reader.VIEWS] - parsed["symbols"][stages.reader.VIEWS]["value"]
    text = parsed["sections"][".text"]["data"]
    require(stages.reader.binding.section_bytes(image, origin, len(text)) == text, "linked snapshot changed")
    sites = proof["sites"]
    require([record["snapshot_offset"], record["snapshot_return"]] ==
            old_proof["sites"][READER] == sites[READER], "private reader moved")
    points = {}
    for name in ("snapshot_begin", "initialize", *stages.STAGES):
        site, after = sites[name]
        points[name + "_entry"] = origin + site
        points[name + "_return"] = origin + after
    require(not symbols.keys() & points.keys(), "direct snapshot markers shadow a symbol")
    return points
