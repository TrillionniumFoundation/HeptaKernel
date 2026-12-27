# SPDX-License-Identifier: GPL-2.0-only
"""Bind HIA block-local parser and anonymous ownership provider pairs."""
from hashlib import sha256
import json

from disk_init_boot_observe import ROOT, digest, require, run
import disk_init_block12 as slots
import disk_init_compact14 as previous
import disk_init_ownership_spans as spans

LOCK = ROOT / "compatibility/hia-block14/toolchain-lock.json"
LOCK_SHA = "79c23a8af1e7b28405754d8efb6f812c455690ce67115589431f1d1f8e1dc3d4"
COMPILER = "fea0295b36b2661ec3a4c37c260f1cfd18d9d7e965c2e26b72d6e86c5cc47a7c"
PREVIOUS = {"parser": previous.OBJECTS["parser"], "ownership": spans.OBJECT}
OBJECTS = {
    "parser": "a3658501ed34e18f3c3daa8d04b1a5c44d8740e91bd03b07da657b5a6c8988f2",
    "ownership": "99defb73c385760bbf5e347f62dc134049e30b7d20511b3e5cb98039863283ad",
}
SOURCES = {
    "parser": "5029ff422ca16cae9d84325870ea5172267a7137ba1798a02b5b0f6fc5a8a468",
    "ownership": "6f0c357829532cd71cfcd564ce2ee6343a64b48f85a9569f6f6aacbc779ac1b3",
}
PROOFS = {
    "parser": "ac39f850217f10565de45861f5089df3769cf23d5aa3563d67b96c2dab272069",
    "ownership": "0b02219423e459f046d9ab190f0402f915f5277e8cb291bf5c7af4b51e754d05",
}


def evidence(kind):
    return dict(compiler_sha256=COMPILER, source_sha256=SOURCES[kind], previous_sha256=PREVIOUS[kind],
                object_sha256=OBJECTS[kind], proof_sha256=PROOFS[kind], private_scratch_bytes=240)


def source(kind):
    require(kind in PREVIOUS and digest(LOCK) == LOCK_SHA, "invalid block14 input")
    prior = previous.source("parser")[1] if kind == "parser" else spans.source()
    data = prior.replace(b".compact14.v1", b".block14.v1", 1)
    require(sha256(data).hexdigest() == SOURCES[kind], "block14 source differs")
    return prior, data


def compare(old, raw, kind):
    require(sha256(old).hexdigest() == PREVIOUS[kind], "block14 reference object differs")
    proof = slots.compare_layout(old, raw, source(kind)[0], capacity=14)
    if kind == "ownership":
        require(proof["removed_probes"] == 0 and proof["frames"]["f4"] == [608, 384] and
                proof["frames"][previous.SYMBOLS[kind]] == [3856, 400], "ownership scan geometry differs")
    return proof


def checked_object(output, component, kind):
    prefix = output / ("block14-" + kind)
    require(component.get("block14_" + kind) == evidence(kind) and
            prefix.with_suffix(".hepta").read_bytes() == source(kind)[1] and
            digest(prefix.with_suffix(".json")) == PROOFS[kind], "block14 evidence changed")
    raw = prefix.with_suffix(".o").read_bytes()
    require(sha256(raw).hexdigest() == OBJECTS[kind], "block14 object changed")
    return raw


def compile_provider(output, compiler, kind, reference):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == COMPILER and digest(reference) == PREVIOUS[kind], "wrong block14 inputs")
    prior, data = source(kind)
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECTS[kind] and
            raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and digest(compiler) == COMPILER and
            source(kind) == (prior, data), "unstable block14 compiler")
    proof = compare(reference.read_bytes(), raw, kind)
    prefix = output / ("block14-" + kind)
    prefix.with_suffix(".hepta").write_bytes(data)
    prefix.with_suffix(".o").write_bytes(raw)
    prefix.with_suffix(".json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    require(digest(prefix.with_suffix(".json")) == PROOFS[kind], "block14 comparison differs")
    return prefix.with_suffix(".o")
