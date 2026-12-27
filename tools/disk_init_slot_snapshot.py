# SPDX-License-Identifier: GPL-2.0-only
"""Compile a block-local slot variant of the split HIA virtio startup."""
from functools import lru_cache
from hashlib import sha256
import json

import disk_init_slot_proof as slots
import disk_init_snapshot_start as baseline
import disk_init_snapshot_direct as direct
import disk_init_snapshot_copy as copy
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


PINS = {
    baseline: ("snapshot-start", SOURCE, RAW, OBJECT, PROOF),
    direct: ("snapshot-direct",
             "9e62ff53608f6be6e75700534e5462ce750aaa3d277da956d8073f4601737759",
             "cdce0e62bbdcb944d738c78de6a7ed2a969ec5beb044c133616250a1555eb295",
             "e9dedd00bf5ebceee2f71d4e3a223d831297973b01033513b194e643784c890e",
             "8ee905713b3584a41a7423a978de833f331adc2ed5e8f0c07f53bda6ff63e918"),
    copy: ("snapshot-copy",
           "7da4a7c214aad3b9c716d35b2576f6055627c00ce7cdc25d13a0cfd6f8bc1651",
           "d13242bb31d9cce0c87115c35e3aed6df3c01b8d70f194d35032cb42053c10f8",
           "c6643fb3920e2147b93adbf010d532979e5e94b97774be6fc560a49007777515",
           "cfc7eef6e1326fade4542c1629a730cfbe4ffe74dcd396b9e5e161b42e733065"),
}


def predecessor(record):
    require(record.get("snapshot_start") == baseline.evidence(), "missing split startup")
    if "snapshot_direct" in record:
        require(record["snapshot_direct"] == direct.evidence(), "wrong direct predecessor")
        if "snapshot_copy" in record:
            require(record["snapshot_copy"] == copy.evidence(), "wrong copy predecessor")
            return copy
        return direct
    require("snapshot_copy" not in record, "missing direct predecessor")
    return baseline


def terminal(record):
    expected = evidence(predecessor(record))
    require(record.get("slot_tlb") == expected and record.get("object_sha256") == expected["object_sha256"],
            "slot snapshot selection differs")
    return expected["object_sha256"]


def source(prior=baseline):
    data = prior.source()
    require(sha256(data).hexdigest() == prior.SOURCE and data.count(b".kernel-tlb.") == 1,
            "snapshot slot predecessor source")
    active = data.replace(b".kernel-tlb.", b".slot-tlb.", 1)
    require(sha256(active).hexdigest() == PINS[prior][1], "snapshot slot source")
    return active


def evidence(prior=baseline):
    _, src, raw, obj, proof = PINS[prior]
    return dict(compiler_sha256=COMPILER, lock_sha256=LOCK_SHA, source_sha256=src,
                raw_sha256=raw, object_sha256=obj, proof_sha256=proof, previous=prior.evidence())


@lru_cache(maxsize=3)
def compare(previous, current, raw, active, prior=baseline):
    # Compare the actual emitted objects before symbol aliasing. No new
    # calls, probes or relocations are permitted. Retain every old PC.
    proof = dict(slots.compare(raw, active, abi=None))
    require(proof["probes_removed"] == proof["relocations"] == 0 and
            proof["text_before"] == proof["text_after"] and proof["smaller_frames"] > 0,
            "snapshot slot control layout")
    for obj, emitted in ((previous, raw), (current, active)):
        require(elf(obj)["sections"][".text"]["data"] == elf(emitted)["sections"][".text"]["data"],
                "snapshot slot alias code")
    _, calls, before, starts, count = baseline.inventory(prior.source(), previous)
    _, actual, after, targets, size = baseline.inventory(source(prior), current)
    require(starts == targets and calls == actual and count == size and
            all(before[k] >= after[k] for k in before), "snapshot slot call graph or frame growth")
    return json.dumps(dict(slots=proof, before=before, after=after, offsets=starts,
                           calls=sum(map(len, calls.values()))), sort_keys=True, indent=2) + "\n"


def verified(build, record, prior=baseline):
    require(record == evidence(prior) and digest(LOCK) == LOCK_SHA and
            json.loads(LOCK.read_bytes())["compiler_sha256"] == COMPILER, "snapshot slot evidence")
    previous, proof = prior.verified(build, record["previous"])
    stem, *pinned = PINS[prior]
    for name, expected in zip(FILES, pinned, strict=True):
        require(digest(build / name) == expected, "snapshot slot file changed: " + name)
    obj = (build / (STEM + ".o")).read_bytes()
    calculated = compare(previous, obj, (build / (stem + ".raw.o")).read_bytes(),
                         (build / (STEM + ".raw.o")).read_bytes(), prior)
    require(calculated.encode() == (build / (STEM + ".json")).read_bytes() and
            source(prior) == (build / (STEM + ".hepta")).read_bytes(), "snapshot slot replay")
    return obj, proof


def compile_owner(output, compiler, predecessor, *, prior=baseline, writer=None):
    previous, _ = prior.verified(output, prior.evidence())
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == COMPILER and digest(predecessor) == prior.OBJECT,
            "unexpected snapshot slot inputs")
    data = source(prior)
    raw = (output / (PINS[prior][0] + ".raw.o")).read_bytes()
    require(run(compiler, input=prior.source(), cwd=output, env={"PATH": ""}) == raw,
            "legacy kernel-tlb output differs")
    active = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(active).hexdigest() == PINS[prior][2] and digest(compiler) == COMPILER and
            active == run(compiler, input=data, cwd=output, env={"PATH": ""}), "unstable slot compilation")
    obj = baseline.reader.alias(output, active, STEM, baseline.reader.VIEWS, writer=writer)
    proof = compare(previous, obj.read_bytes(), raw, active, prior)
    (output / (STEM + ".hepta")).write_bytes(data)
    (output / (STEM + ".json")).write_text(proof)
    verified(output, evidence(prior), prior)
    return obj


def bind(build, image, symbols, record):
    prior = predecessor(record)
    terminal(record)
    obj, proof = verified(build, record["slot_tlb"], prior)
    if prior is baseline:
        return baseline.bind_object(obj, proof, image, symbols, record)
    _, staged = baseline.verified(build, record["snapshot_start"])
    if prior is direct:
        return direct.bind_text(image, symbols, record, obj, proof, staged)
    _, previous = direct.verified(build, record["snapshot_direct"])
    require(staged["sites"][direct.READER] == previous["sites"][direct.READER], "copy reader moved")
    return copy.bind_text(image, symbols, record, obj, proof, previous)
