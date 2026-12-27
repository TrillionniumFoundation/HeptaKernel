# SPDX-License-Identifier: GPL-2.0-only
"""Select the block-local UserViews frame after validating both edge lowerings."""
from functools import lru_cache
import json
from pathlib import Path

from disk_init_boot_observe import ROOT, digest, require, run
import disk_init_direct_edges as edges
import disk_init_slot_proof as slots
import disk_init_short_user_views as user
import disk_init_short_views as short
import rebuild_disk_init_slot_user_views as compiler_lock

COMPILER = "13747a21db9f0a63473aad39c7ebd8d115babf764a3c3f22a779534606c1772f"
ARCHIVE = ("short-parent.o", "short-staged.o", "slot-staged.o")


def programs(source):
    lock = ROOT / compiler_lock.LOCK
    require(digest(lock) == compiler_lock.LOCK_SHA and
            json.loads(lock.read_bytes())["compiler_sha256"] == COMPILER, "slot compiler lock")
    head, body = source.split(b"\n", 1)
    require(head in (b"hia-asm.v1 hepta.hia.program.shortuser.v1 selfhost_elf",
                     b"hia-asm.v1 hepta.hia.program.shortuedge.v1 selfhost_elf"), "short header")
    return (source,) + tuple(b"hia-asm.v1 hepta.hia.program." + name + b".v1 selfhost_elf\n" + body
                             for name in (b"shortuser", b"slotuser", b"slotuedge"))


@lru_cache(maxsize=2)
def check(original, parent, staged, local, selected, directed):
    address = user.proof(original, parent)
    if directed:
        incoming = edges.compare(staged, parent, abi=".hia.uabi")
    else:
        require(staged == parent, "staged parent changed")
        incoming = ()
    assignment = slots.compare(staged, local)
    outgoing = edges.compare(local, selected, abi=".hia.uabi", forward=True)
    require(dict(assignment)["largest_before"] > dict(assignment)["largest_after"] and
            dict(address)["text_after"] > dict(outgoing)["text_after"], "slot lowering did not shrink")
    return address, incoming, assignment, outgoing


def provider(build, objects, short_compiler, compiler, info):
    short_compiler = Path(short_compiler).resolve(strict=True)
    compiler = Path(compiler).resolve(strict=True)
    original, source, data, _ = user.inputs(build, info)
    directory = build / "short-user-views"
    path = directory / user.NAME
    require(digest(short_compiler) == user.COMPILER and digest(compiler) == COMPILER and
            objects[user.SLOT] == path and path.with_suffix(".hepta").read_bytes() == data,
            "wrong active UserViews provider")
    old = original.read_bytes()
    require(run(compiler, input=source, cwd=directory, env={"PATH": ""}) == old,
            "slot compiler cannot reproduce original")
    payloads = programs(data)
    variants = [path.read_bytes()]
    for tool, payload in zip((short_compiler, compiler, compiler), payloads[1:], strict=True):
        result = run(tool, input=payload, cwd=directory, env={"PATH": ""})
        require(result == run(tool, input=payload, cwd=directory, env={"PATH": ""}),
                "unstable slot compiler output")
        variants.append(result)
    check(old, *variants, payloads[0] != payloads[1])
    require(digest(short_compiler) == user.COMPILER and digest(compiler) == COMPILER,
            "UserViews compilers changed")
    archive = directory / "slots"
    archive.mkdir()
    for target, payload, raw in zip([archive / name for name in ARCHIVE] + [path], payloads, variants, strict=True):
        target.with_suffix(".hepta").write_bytes(payload)
        target.write_bytes(raw)
    return short.sha(variants[-1])


def metadata(build, images, info):
    original, source, data, pin = user.inputs(build, info)
    directory = build / "short-user-views"
    archive = directory / "slots"
    paths = [archive / name for name in ARCHIVE] + [directory / user.NAME]
    payloads = programs(data)
    require(tuple(p.with_suffix(".hepta").read_bytes() for p in paths) == payloads,
            "slot sources changed")
    variants = [p.read_bytes() for p in paths]
    address, incoming, assignment, outgoing = map(dict, check(original.read_bytes(), *variants,
                                                               payloads[0] != payloads[1]))
    raw = variants[-1]
    bindings = [short.bind(image, raw) for image in images]
    require(len(bindings) == 2 and bindings[0] == bindings[1], "UserViews image pair differs")
    section = short.frames.elf(raw)["sections"][".hia.uabi"]["data"]
    require(all(image["sections"][".hia.uabi"]["data"] == section for image in images),
            "linked UserViews ABI changed")
    a, b = address["text_before"], outgoing["text_after"]
    return dict(slot=user.SLOT, compiler_sha256=COMPILER, lock_sha256=compiler_lock.LOCK_SHA,
                previous_sha256=pin, previous_source_sha256=short.sha(source),
                source_sha256=short.sha(payloads[-1]), object_sha256=short.sha(raw),
                proof=outgoing, text_savings=a-b, aligned_savings=((a+15) & ~15)-((b+15) & ~15),
                slots=dict(short_compiler_sha256=user.COMPILER, address=address,
                           incoming=incoming, assignment=assignment,
                           providers=[dict(name=p.name, source_sha256=short.sha(payload),
                                           object_sha256=short.sha(obj))
                                      for p, payload, obj in zip(paths[:-1], payloads[:-1], variants[:-1],
                                                                 strict=True)]), **bindings[0])
