# SPDX-License-Identifier: GPL-2.0-only
"""Compile the two-terminal VM frame using block-local HIA slots."""
from functools import lru_cache
import json

from disk_init_boot_observe import digest, require, run
import disk_init_short_vm_frame as base
from disk_init_short_vm_frame import NAME, SLOT, PREVIOUS, short, direct, frame
import disk_init_slot_proof as proof
import rebuild_disk_init_slot_vm_views as compiler_lock

COMPILER = "82eac837f2bea7b22095b9e155522960930bc825c12700f6a379241fc08d5b13"
STAGED = "3498c80fad451cee4d72a20e13a7978944574bb36432bb8b0bc7150392f5def5"
ACTIVE = "07ed27f11b86e24c469d91a0553c05f2beee728c9b4e311bb6956ed90fdebdad"
PROGRAMS = (base.PROGRAMS[0], "35c2d102a6b206cabd0b9615a0cd728413f1c2e3072a5ddee788ec78b0d06abb",
            "e4b80743409e689be8505092ee24ed733422f9d197f3c85dfb49c0f089dbc8c8")
RETURNS = (0x4af6, 0x4bc4)
DIRECTORY = "slot-vm-frame"


def sources():
    original = base.sources()[0]
    programs = tuple(original.replace(b".vmviews.", b"." + name + b".", 1)
                     for name in (b"vmviews", b"slotvm", b"slotvmedge"))
    require(tuple(map(short.sha, programs)) == PROGRAMS and
            digest(compiler_lock.LOCK) == compiler_lock.LOCK_SHA and
            json.loads(compiler_lock.LOCK.read_bytes())["compiler_sha256"] == COMPILER,
            "VM slot source or compiler lock")
    return programs


@lru_cache(maxsize=1)
def check(old, staged, parent, local, raw):
    first, previous = base.check(old, staged, parent)
    require(short.sha(local) == STAGED and short.sha(raw) == ACTIVE, "VM slot object changed")
    slots = dict(proof.compare(staged, local, abi=".hia.vabi"))
    outgoing = dict(direct.compare(local, raw, abi=".hia.vabi", forward=True))
    require(dict(first)["instructions"] == slots["instructions_before"] and
            slots["instructions_after"] == outgoing["instructions_before"] and
            dict(first)["abi_sha256"] == slots["abi_sha256"] == outgoing["abi_sha256"] and
            slots["smaller_frames"] == 25 and outgoing["edges"] == 134, "VM slot proof")
    for obj in (local, raw):
        result = frame.contract.inspect_object(obj, imports=frame.IMPORTS, exports=frame.EXPORTS)
        require(result["exact_privileged_imports_only"] and len(result["records"]) == 10 and
                len(result["relocations"]) == 11, "VM slot ABI or terminal imports differ")
    require(tuple(r["offset"] + 4 for r in result["relocations"]
                  if r["target"] == "native_disk_init_anon_ownership") == RETURNS, "VM slot ownership calls")
    return first, previous, tuple(slots.items()), tuple(outgoing.items())


def provider(build, objects, compiler):
    compiler = compiler.resolve(strict=True)
    previous = build / "short-vm-frame"
    require(objects[SLOT] == previous / NAME and digest(compiler) == COMPILER, "VM slot input")
    directory = build / DIRECTORY
    directory.mkdir()
    old = (build / "native" / NAME).read_bytes()
    programs = sources()
    def emit(data):
        return run(compiler, input=data, env={"PATH": ""}, cwd=directory)
    require(emit(programs[0]) == old, "original VM frame does not reproduce")
    local, active = map(emit, programs[1:])
    check(old, (previous / "staged.o").read_bytes(), objects[SLOT].read_bytes(), local, active)
    for name, data, raw in (("staged.o", programs[1], local), (NAME, programs[2], active)):
        require(emit(data) == raw, "unstable VM slot emission")
        (directory / name).write_bytes(raw)
        (directory / name).with_suffix(".hepta").write_bytes(data)
    require(digest(compiler) == COMPILER, "VM slot compiler changed")
    objects[SLOT] = directory / NAME


def metadata(build, images):
    old = (build / "native" / NAME).read_bytes()
    previous = build / "short-vm-frame"
    current = build / DIRECTORY
    for folder, source in ((previous, base.sources()), (current, sources())):
        require(((folder / "staged.hepta").read_bytes(), (folder / NAME).with_suffix(".hepta").read_bytes())
                == source[1:], "VM slot source changed")
    raw = (current / NAME).read_bytes()
    first, parent, slots, direct_proof = map(dict, check(
        old, (previous / "staged.o").read_bytes(), (previous / NAME).read_bytes(),
        (current / "staged.o").read_bytes(), raw))
    evidence = dict(compiler_lock_sha256=compiler_lock.LOCK_SHA, previous_compiler_sha256=base.COMPILER,
                    previous_staged_sha256=base.STAGED, previous_object_sha256=base.ACTIVE,
                    previous_direct_proof=parent, **slots)
    binding = base.image_binding(raw, images)
    return dict(compiler_sha256=COMPILER, source_sha256=PROGRAMS[-1], slot=SLOT, previous_sha256=PREVIOUS,
                staged_sha256=STAGED, object_sha256=ACTIVE, address_proof=first, direct_proof=direct_proof,
                text_savings=first["text_before"] - direct_proof["text_after"],
                aligned_savings=((first["text_before"] + 15) & ~15) - ((direct_proof["text_after"] + 15) & ~15),
                ownership_returns=[binding["base"] + k for k in RETURNS], slots=evidence, **binding)


def ownership_returns(build, image, symbols):
    raw = (build / DIRECTORY / NAME).read_bytes()
    require(short.sha(raw) == ACTIVE, "VM slot ownership input")
    return base.call_returns(raw, image, symbols, RETURNS)
