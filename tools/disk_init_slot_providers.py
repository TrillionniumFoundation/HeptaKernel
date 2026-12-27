# SPDX-License-Identifier: GPL-2.0-only
"""Apply checked block-local lowering to the direct VFS, I/O and VM providers."""
from functools import lru_cache
import json
from pathlib import Path

from disk_init_boot_observe import ROOT, digest, require, run
import disk_init_slot_proof as slots
import disk_init_direct_edges as edges
import disk_init_short_views as short
import rebuild_disk_init_slot_views as compiler_lock

LOCK = ROOT / "compatibility/hia-short-views/slot-providers.json"
LOCK_SHA = "b679ff63165edba8f4772457e27e0b5125b613269c4bad3b6c5ace115e97f358"
COMPILER = "70adc8090cab2cc7de0986671b05de7870c346d5548b164395c91b3ff8d207fa"
ARCHIVE = ("short-parent", "short-staged", "slot-staged")


def lock():
    data = LOCK.read_bytes()
    require(short.sha(data) == LOCK_SHA, "slot provider lock changed")
    return json.loads(data)


def pin(index):
    return lock()["providers"][str(index)]["object_sha256"]


def programs(data):
    head, body = data.split(b"\n", 1)
    require(head == b"hia-asm.v1 hepta.hia.program.shortedge.v1 selfhost_elf", "expected direct provider")
    return (data,) + tuple(head.replace(b".shortedge.", b"." + mode + b".") + b"\n" + body
                           for mode in (b"shortdis", b"slotdis", b"slotedge"))


@lru_cache(maxsize=40)
def check(index, parent, staged, local, active):
    row = lock()["providers"][str(index)]
    keys = ("parent_sha256", "staged_sha256", "slot_staged_sha256", "object_sha256")
    require(tuple(map(short.sha, (parent, staged, local, active))) == tuple(row[k] for k in keys),
            "slot provider object changed")
    incoming = edges.compare(staged, parent)
    assignment = slots.compare(staged, local, abi=".hia.abi")
    outgoing = edges.compare(local, active, forward=True)
    require(dict(incoming)["text_after"] > dict(outgoing)["text_after"], "provider failed to shrink")
    return incoming, assignment, outgoing


def directory(build, group):
    return build / ("short-" + group) / "slots"


def begin(build, group, compiler):
    compiler = Path(compiler).resolve(strict=True)
    path = ROOT / compiler_lock.LOCK
    require(digest(path) == compiler_lock.LOCK_SHA and
            json.loads(path.read_bytes())["compiler_sha256"] == COMPILER and digest(compiler) == COMPILER,
            "wrong slot compiler")
    for name in ARCHIVE:
        (directory(build, group) / name).mkdir(parents=True)
    return compiler


def provider(build, group, row, short_compiler, compiler, program, parent):
    payloads = programs(program)
    archive = directory(build, group)
    variants = [parent]
    for tool, source in zip((short_compiler, compiler, compiler), payloads[1:], strict=True):
        variants.append(run(tool, input=source, env={"PATH": ""}, cwd=archive))
    check(row["slot"], *variants)
    for name, source, obj in zip(ARCHIVE, payloads[:-1], variants[:-1], strict=True):
        path = archive / name / row["filename"]
        path.write_bytes(obj)
        path.with_suffix(".hepta").write_bytes(source)
    return payloads[-1], variants[-1]


def read(build, group, row, program, raw):
    archive = directory(build, group)
    paths = [archive / name / row["filename"] for name in ARCHIVE]
    payloads = programs(program)
    require(tuple(p.with_suffix(".hepta").read_bytes() for p in paths) == payloads[:-1],
            "archived slot programs changed")
    parent, staged, local = (path.read_bytes() for path in paths)
    incoming, assignment, outgoing = map(dict, check(row["slot"], parent, staged, local, raw))
    return parent, payloads[-1], dict(slot=row["slot"], parent_sha256=short.sha(parent),
                                     incoming=incoming, assignment=assignment, outgoing=outgoing)


def receipt(rows):
    require(rows and len({r["slot"] for r in rows}) == len(rows), "slot receipt inventory")
    return dict(lock_sha256=LOCK_SHA, compiler_sha256=COMPILER, compiler_lock_sha256=compiler_lock.LOCK_SHA,
                providers=rows, frames=sum(r["assignment"]["frames"] for r in rows),
                smaller_frames=sum(r["assignment"]["smaller_frames"] for r in rows),
                loads=sum(r["assignment"]["loads"] for r in rows),
                stores=sum(r["assignment"]["stores"] for r in rows))
