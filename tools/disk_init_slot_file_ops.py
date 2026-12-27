# SPDX-License-Identifier: GPL-2.0-only
"""Apply block-local HIA slots to the selected split file operations."""
from functools import lru_cache
from pathlib import Path

from disk_init_boot_observe import digest, require, run
import disk_init_direct_edges as edges
import disk_init_short_file_ops as files
import disk_init_short_views as short
import disk_init_slot_proof as slots
import disk_init_slot_providers as providers

GROUP = "file-ops"


def programs(source):
    parent = files.mode(source)
    staged = parent.replace(b".shortedge.", b".shortdis.", 1)
    return (parent, staged, staged.replace(b".shortdis.", b".slotdis.", 1),
            staged.replace(b".shortdis.", b".slotedge.", 1))


@lru_cache(maxsize=8)
def check(old, parent, staged, local, raw, directed):
    address = files.proof(old, parent)
    if directed:
        incoming = edges.compare(staged, parent)
    else:
        require(staged == parent, "file staged predecessor changed")
        incoming = ()
    assignment = slots.compare(staged, local, abi=".hia.abi")
    outgoing = edges.compare(local, raw, forward=True)
    require(dict(address)["text_after"] >= dict(outgoing)["text_after"], "file frame text grew")
    return address, incoming, assignment, outgoing


def paths(build, name):
    archive = providers.directory(build, GROUP)
    return [archive / folder / name for folder in providers.ARCHIVE] + [archive.parent / name]


def compile_group(build, objects, short_compiler, compiler, info):
    rows = files.inputs(build, info)
    short_compiler = Path(short_compiler).resolve(strict=True)
    require(digest(short_compiler) == short.COMPILER, "wrong short file compiler")
    compiler = providers.begin(build, GROUP, compiler)
    for i, (_, original, source, _) in enumerate(rows):
        chain = paths(build, original.name)
        active = chain[-1]
        payloads = programs(source)
        require(objects[files.START+i] == active and active.with_suffix(".hepta").read_bytes() == payloads[0],
                "wrong selected file provider")
        old = original.read_bytes()
        require(run(compiler, input=source, cwd=active.parent, env={"PATH": ""}) == old,
                "file predecessor compilation changed")
        objects_for_proof = [active.read_bytes()]
        for tool, program in zip((short_compiler, compiler, compiler), payloads[1:], strict=True):
            raw = run(tool, input=program, cwd=active.parent, env={"PATH": ""})
            require(raw == run(tool, input=program, cwd=active.parent, env={"PATH": ""}),
                    "file compiler output unstable")
            objects_for_proof.append(raw)
        check(old, *objects_for_proof, payloads[0] != payloads[1])
        for path, data, obj in zip(chain, payloads, objects_for_proof, strict=True):
            path.with_suffix(".hepta").write_bytes(data)
            path.write_bytes(obj)
    require(digest(short_compiler) == short.COMPILER and digest(compiler) == providers.COMPILER,
            "file compilers changed during slot lowering")


def metadata(build, images, info):
    result, receipts = {}, []
    saved = aligned = 0
    for i, (kind, original, source, pin) in enumerate(files.inputs(build, info)):
        chain = paths(build, original.name)
        payloads = programs(source)
        require(tuple(p.with_suffix(".hepta").read_bytes() for p in chain) == payloads,
                "file slot programs changed")
        variants = [p.read_bytes() for p in chain]
        address, incoming, assignment, outgoing = map(dict, check(original.read_bytes(), *variants,
                                                                   payloads[0] != payloads[1]))
        raw = variants[-1]
        bindings = [short.bind(image, raw) for image in images]
        require(len(bindings) == 2 and bindings[0] == bindings[1], "file slot bindings differ")
        a, b = address["text_before"], outgoing["text_after"]
        require(a > b, "file provider did not shrink")
        saved += a-b
        aligned += ((a+15) & ~15) - ((b+15) & ~15)
        result[kind] = dict(slot=files.START+i, previous_sha256=pin, source_sha256=short.sha(payloads[-1]),
                            object_sha256=short.sha(raw), proof=outgoing, **bindings[0])
        receipts.append(dict(slot=files.START+i, address=address, incoming=incoming,
                             assignment=assignment, outgoing=outgoing,
                             archived_sha256=[short.sha(p) for p in variants[:-1]]))
    return dict(compiler_sha256=short.COMPILER, toolchain_sha256=short.toolchain.LOCK_SHA,
                providers=result, text_savings=saved, aligned_savings=aligned,
                slots=dict(compiler_sha256=providers.COMPILER,
                           compiler_lock_sha256=providers.compiler_lock.LOCK_SHA, providers=receipts))
