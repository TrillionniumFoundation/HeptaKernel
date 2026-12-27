# SPDX-License-Identifier: GPL-2.0-only
"""Verify the loader's HIA claim in sibling frames before alias retirement."""
from hashlib import sha256
import json

import disk_init_loader_context as loader
from disk_init_snapshot_start import inventory
from disk_init_boot_observe import COMPILER, ROOT, digest, require, run
from virtio_blk_legacy_support import elf
from loadcall_contract import VIEW_OBJECT

CLAIM = ROOT / "src/disk_init_loader_claim.inc.hepta"
CLAIM_SHA = "c07f6ac33445adb1f7a3f3c9843c33aa21cde5b3f22c2c66a5aaadfaeeecadf5"
CHECK = "las_retire_claim_valid"
GROUPS = ("las_claim_header", "las_claim_layout", "las_claim_frames", "las_claim_indices")
HELPERS = ("las_retire_extent", "las_retire_load64")
CHAIN = ("loader_context_retire", "las_provider", "las_retire_request", CHECK, *GROUPS)


def source():
    data = loader.source(True)
    require(digest(CLAIM) == CLAIM_SHA, "loader claim differs")
    prefix, rest = data.split(b"fn las_retire_claim_valid(")
    _, suffix = rest.split(b"fn las_retire_extent(")
    return prefix + CLAIM.read_bytes() + b"fn las_retire_extent(" + suffix


def claim_source(current):
    data = source() if current else loader.source(True)
    body = data[data.index(b"fn las_retire_claim_valid("):data.index(b"fn las_retire_disjoint(")]
    load = data[data.index(b"fn las_retire_load64("):data.index(b"fn las_retire_store64(")]
    # The host exercise exports only the read-only predicate and its helpers.
    return data[:data.index(b"fn f0(")] + b"""fn f0(request:u64) -> (u64) effects(privilege,read,trap) entry(start)
block start(request:u64)
  ok:bool = call(request) {"function":"las_retire_claim_valid"}
  branch ok accepted() refused()
block accepted()
  yes:u64 = const() {"value":1}
  ret(yes)
block refused()
  no:u64 = const() {"value":0}
  ret(no)
end
""" + body + load


def compare(original, selected):
    require(sha256(original).hexdigest() == VIEW_OBJECT, "wrong loader implementation")
    prior, _, old, _, _ = inventory(loader.source(True), original, loader.VIEWS)
    now, calls, frames, starts, count = inventory(source(), selected, loader.VIEWS)
    require(set(now) == set(prior).union(GROUPS) and
            all(prior[k] == now[k] for k in prior if k != CHECK), "non-claim loader code changed")
    require(tuple(k for _, k in calls[CHECK]) == (GROUPS[0], HELPERS[1], *GROUPS[1:]) and
            all(tuple(k for _, k in calls[name]) == (HELPERS[1],) * loads + (HELPERS[0],) * pure
                for name, loads, pure in zip(GROUPS, (5, 10, 6, 10), (0, 0, 6, 0), strict=True)),
            "wrong loader claim read sequence")
    sites = {}
    for name in CHAIN:
        returns = [pc for edges in calls.values() for pc, target in edges if target == name]
        require(len(returns) == 1, "ambiguous loader claim invocation")
        sites[name] = [starts[name], returns[0]]
    return dict(instructions=count, calls=sum(map(len, calls.values())), unchanged_functions=len(prior)-1,
                previous_frame=old[CHECK], frames={k: frames[k] for k in CHAIN}, sites=sites)


SOURCE = "812eb3c41b431ae052f0c2bf68b645e3ab7d6464c211e16454ffc007d3b430cb"
RAW = "3aecb2e650ed4bd89bab79ba5895abf4e863043623ebacbd4179d9b3c55dda9f"
OBJECT = "988c2ea738bf412c7148c9aa447190653b1fd5beabbb9456b3242ea47d8d3638"
PROOF = "14f62d5c10bfa207537ed84d9c276397d3a774200dc69f590127fadb6a44ba5a"
FILES = {"loader-context.o": VIEW_OBJECT, "loader-claim.hepta": SOURCE, "loader-claim.raw.o": RAW,
         "loader-claim.o": OBJECT, "loader-claim.json": PROOF}


def evidence():
    return dict(previous_sha256=VIEW_OBJECT, source_sha256=SOURCE, claim_sha256=CLAIM_SHA,
                compiler_sha256=COMPILER, raw_sha256=RAW, object_sha256=OBJECT, proof_sha256=PROOF)


def verified(build, record):
    require(record == evidence(), "loader claim evidence differs")
    for name, pinned in FILES.items():
        require(digest(build / name) == pinned, "loader claim input differs: " + name)
    require((build / "loader-claim.hepta").read_bytes() == source(), "loader claim composition changed")
    return (build / "loader-claim.o").read_bytes(), json.loads((build / "loader-claim.json").read_bytes())


def compile_owner(output, compiler, predecessor, *, writer=None):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == COMPILER and digest(predecessor) == VIEW_OBJECT, "unexpected loader inputs")
    data = source()
    require(sha256(data).hexdigest() == SOURCE, "wrong loader claim source")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == RAW and raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            source() == data and digest(compiler) == COMPILER, "unstable loader claim compilation")
    obj = loader.alias(output, raw, "loader-claim", loader.VIEWS, writer=writer)
    proof = compare(predecessor.read_bytes(), obj.read_bytes())
    (output / "loader-claim.hepta").write_bytes(data)
    (output / "loader-claim.json").write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n")
    verified(output, evidence())
    return obj


def bind(build, image, symbols, record):
    obj, proof = verified(build, record["loader_claim"])
    require(record["object_sha256"] == OBJECT, "wrong loader selection")
    parsed = elf(obj)
    origin = symbols[loader.VIEWS] - parsed["symbols"][loader.VIEWS]["value"]
    text = parsed["sections"][".text"]["data"]
    require(loader.binding.section_bytes(image, origin, len(text)) == text, "linked loader differs")
    sites = proof["sites"]
    require([record["retire_offset"], record["retire_return"]] == sites[CHAIN[0]],
            "retirement entry changed")
    points = {}
    for name in CHAIN[1:]:
        site, after = sites[name]
        points[name + "_entry"] = origin + site
        points[name + "_return"] = origin + after
    require(not symbols.keys() & points.keys(), "loader markers shadow a symbol")
    return points
