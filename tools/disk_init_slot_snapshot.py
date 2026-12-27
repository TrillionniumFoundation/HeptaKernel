# SPDX-License-Identifier: GPL-2.0-only
"""Compile a block-local slot variant of the split HIA virtio startup."""
from functools import lru_cache
from hashlib import sha256
import json

import disk_init_slot_proof as slots
import disk_init_snapshot_start as baseline
from disk_init_boot_observe import ROOT, digest, require, run
from virtio_blk_legacy_support import elf

COMPILER = "7fd669f2df202892d4fb9e14852f8de02818579c340d8080801f9986bc10206b"
LOCK = ROOT / "compatibility/hia-short-views/slot-tlb-lock.json"
LOCK_SHA = "ca6b9e8e6436afaf3edf68b40ee15ae19693780c5f3b92084a15d7336327df5a"
SOURCE = "9850fb1e0cd046c9445d49a5cfd99a47cb5cf873239f3c8f641257b33457750e"
RAW = "57565a181ca8c68caed803b8d00f307b3e6e67938d162b009cf0136f97f7b444"
OBJECT = "f636f7cc30ad3aee9737b9cc886ec3c25a6ddf72054a2b0e3a55b98725d405fc"
PROOF = "2ac85780d31da7a5b6d59a83b8746c7ad0c03562eaca416d25157645afc36e6e"
STEM = "slot-snapshot"
FILES = {STEM + ".hepta": SOURCE, STEM + ".raw.o": RAW, STEM + ".o": OBJECT, STEM + ".json": PROOF}


def source():
    data = baseline.source()
    require(sha256(data).hexdigest() == baseline.SOURCE and data.count(b".kernel-tlb.") == 1,
            "snapshot slot predecessor source")
    active = data.replace(b".kernel-tlb.", b".slot-tlb.", 1)
    require(sha256(active).hexdigest() == SOURCE, "snapshot slot source")
    return active


def evidence():
    return dict(compiler_sha256=COMPILER, lock_sha256=LOCK_SHA, source_sha256=SOURCE,
                raw_sha256=RAW, object_sha256=OBJECT, proof_sha256=PROOF,
                previous=baseline.evidence())


@lru_cache(maxsize=1)
def compare(previous, current, raw, active):
    # Compare the actual emitted objects before symbol aliasing. No new
    # calls, probes or relocations are permitted. Retain every old PC.
    proof = dict(slots.compare(raw, active, abi=None))
    require(proof["probes_removed"] == proof["relocations"] == 0 and
            proof["text_before"] == proof["text_after"] and proof["smaller_frames"] > 0,
            "snapshot slot control layout")
    for obj, emitted in ((previous, raw), (current, active)):
        require(elf(obj)["sections"][".text"]["data"] == elf(emitted)["sections"][".text"]["data"],
                "snapshot slot alias code")
    _, calls, before, starts, count = baseline.inventory(baseline.source(), previous)
    _, actual, after, targets, size = baseline.inventory(source(), current)
    require(starts == targets and calls == actual and count == size and
            all(before[k] >= after[k] for k in before), "snapshot slot call graph or frame growth")
    return json.dumps(dict(slots=proof, before=before, after=after, offsets=starts,
                           calls=sum(map(len, calls.values()))), sort_keys=True, indent=2) + "\n"


def verified(build, record):
    require(record == evidence() and digest(LOCK) == LOCK_SHA and
            json.loads(LOCK.read_bytes())["compiler_sha256"] == COMPILER, "snapshot slot evidence")
    previous, proof = baseline.verified(build, record["previous"])
    for name, expected in FILES.items():
        require(digest(build / name) == expected, "snapshot slot file changed: " + name)
    obj = (build / (STEM + ".o")).read_bytes()
    calculated = compare(previous, obj, (build / "snapshot-start.raw.o").read_bytes(),
                         (build / (STEM + ".raw.o")).read_bytes())
    require(calculated.encode() == (build / (STEM + ".json")).read_bytes() and
            source() == (build / (STEM + ".hepta")).read_bytes(), "snapshot slot replay")
    return obj, proof


def compile_owner(output, compiler, predecessor, *, writer=None):
    previous, _ = baseline.verified(output, baseline.evidence())
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == COMPILER and digest(predecessor) == baseline.OBJECT,
            "unexpected snapshot slot inputs")
    data = source()
    raw = (output / "snapshot-start.raw.o").read_bytes()
    require(run(compiler, input=baseline.source(), cwd=output, env={"PATH": ""}) == raw,
            "legacy kernel-tlb output differs")
    active = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(active).hexdigest() == RAW and digest(compiler) == COMPILER and
            active == run(compiler, input=data, cwd=output, env={"PATH": ""}), "unstable slot compilation")
    obj = baseline.reader.alias(output, active, STEM, baseline.reader.VIEWS, writer=writer)
    proof = compare(previous, obj.read_bytes(), raw, active)
    (output / (STEM + ".hepta")).write_bytes(data)
    (output / (STEM + ".json")).write_text(proof)
    verified(output, evidence())
    return obj


def bind(build, image, symbols, record):
    obj, proof = verified(build, record["slot_tlb"])
    require(record["snapshot_start"] == baseline.evidence(), "missing staged snapshot evidence")
    return baseline.bind_object(obj, proof, image, symbols, record)
