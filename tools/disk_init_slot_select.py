# SPDX-License-Identifier: GPL-2.0-only
"""Validate block-local lowering of both original select dispatcher variants."""
from functools import lru_cache
import json
from pathlib import Path

from disk_init_boot_observe import ROOT, digest, require, run
import disk_init_direct_edges as edges
import disk_init_short_select as bridge
import disk_init_short_views as short
import disk_init_slot_proof as slots
import rebuild_disk_init_slot_views as compiler_lock

COMPILER = "70adc8090cab2cc7de0986671b05de7870c346d5548b164395c91b3ff8d207fa"
STAGED = "d751e633e10967699b6cac24a1d2f51ff6355f98bbbd4bd9986ec9b675aec42b"
ACTIVE = "1910db7721da9bb840236e004eb371f3cfa9bab4670ae21ea44c6787efd6f762"
PROGRAMS = ("d608181191825e883a95b0199c080f78427a283237fd53a4b6a18c93a391beb6",
            "b8f56ecf1b35a8b6ffd6a573411ab1598bbbd92b04206da934f6a7abc8eb6ff8")
ARCHIVE = ("short-parent.o", "short-staged.o", "slot-staged.o")


def programs(pin):
    lock = ROOT / compiler_lock.LOCK
    require(digest(lock) == compiler_lock.LOCK_SHA and
            json.loads(lock.read_bytes())["compiler_sha256"] == COMPILER, "slot compiler lock")
    parent = bridge.sources(pin)[1]
    staged = bridge.sources(bridge.PLAIN)[1]
    local = tuple(staged.replace(b".shortdis.", b"." + label + b".", 1) for label in (b"slotdis", b"slotedge"))
    require(tuple(map(short.sha, local)) == PROGRAMS, "select slot sources changed")
    return parent, staged, *local


@lru_cache(maxsize=2)
def check(old, parent, staged, local, raw):
    pin = short.sha(old)
    require(pin in bridge.SOURCES and tuple(map(short.sha, (parent, staged, local, raw))) ==
            (bridge.OBJECTS[pin], bridge.OBJECTS[bridge.PLAIN], STAGED, ACTIVE), "select slot objects changed")
    address = bridge.proof(old, parent)
    incoming = edges.compare(staged, parent) if pin == bridge.EDGE else ()
    assignment = slots.compare(staged, local, abi=".hia.abi")
    outgoing = edges.compare(local, raw, forward=True)
    require(dict(assignment)["largest_before"] > dict(assignment)["largest_after"] and
            dict(address)["text_after"] > dict(outgoing)["text_after"], "select frame did not shrink")
    return address, incoming, assignment, outgoing


def provider(build, objects, short_compiler, compiler, pin):
    short_compiler = Path(short_compiler).resolve(strict=True)
    compiler = Path(compiler).resolve(strict=True)
    directory = build / "short-select"
    path = directory / bridge.NAME
    original = build / "native" / bridge.NAME
    payloads = programs(pin)
    require(digest(short_compiler) == short.COMPILER and digest(compiler) == COMPILER and
            objects[bridge.SLOT] == path and path.with_suffix(".hepta").read_bytes() == payloads[0] and
            digest(original) == pin, "wrong select predecessor")
    old = original.read_bytes()
    require(run(compiler, input=bridge.sources(pin)[0], cwd=directory, env={"PATH": ""}) == old,
            "slot compiler cannot reproduce select predecessor")
    variants = [path.read_bytes()]
    for tool, payload in zip((short_compiler, compiler, compiler), payloads[1:], strict=True):
        variants.append(run(tool, input=payload, cwd=directory, env={"PATH": ""}))
    check(old, *variants)
    require(digest(short_compiler) == short.COMPILER and digest(compiler) == COMPILER,
            "select compilers changed")
    archive = directory / "slots"
    archive.mkdir()
    for target, data, raw in zip([archive / name for name in ARCHIVE] + [path], payloads, variants, strict=True):
        target.with_suffix(".hepta").write_bytes(data)
        target.write_bytes(raw)


def metadata(build, images):
    old = (build / "native" / bridge.NAME).read_bytes()
    pin = short.sha(old)
    directory = build / "short-select"
    archive = directory / "slots"
    paths = [archive / name for name in ARCHIVE] + [directory / bridge.NAME]
    payloads = programs(pin)
    require(tuple(p.with_suffix(".hepta").read_bytes() for p in paths) == payloads, "select sources changed")
    variants = [p.read_bytes() for p in paths]
    address, incoming, assignment, outgoing = map(dict, check(old, *variants))
    bindings = [short.bind(image, variants[-1]) for image in images]
    require(len(bindings) == 2 and bindings[0] == bindings[1], "slot select image pair differs")
    a, b = address["text_before"], outgoing["text_after"]
    return dict(slot=bridge.SLOT, compiler_sha256=COMPILER, lock_sha256=compiler_lock.LOCK_SHA,
                previous_sha256=pin, previous_source_sha256=bridge.SOURCES[pin],
                source_sha256=PROGRAMS[-1], object_sha256=ACTIVE,
                proof=outgoing, text_savings=a-b, aligned_savings=((a+15) & ~15)-((b+15) & ~15),
                slots=dict(short_compiler_sha256=short.COMPILER, address=address, incoming=incoming,
                           assignment=assignment, parent_sha256=bridge.OBJECTS[pin],
                           parent_staged_sha256=bridge.OBJECTS[bridge.PLAIN], slot_staged_sha256=STAGED),
                **bindings[0])
