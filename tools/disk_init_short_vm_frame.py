# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild slot 63 with the exact two privileged VM terminal imports."""
from functools import lru_cache
import json

from disk_init_boot_observe import ROOT, digest, require, run
import disk_init_direct_edges as direct
import disk_init_short_views as short
import disk_init_vm_frame_build_support as frame
import rebuild_disk_init_short_vm_views as compiler_lock

NAME = "063-vm-frame.o"
SLOT = 63
DIRECTORY = "short-vm-frame"
PREVIOUS = "7ae28a6d2a7dafaa9beab69c44d3f5dff0e3ec69dce12dc94d1e0d52823b30c0"
STAGED = "1bb8de36c432f3a21a3baa9a04efcc387208d320e92c4760d1df9f2227a5bad4"
ACTIVE = "d28792f00f8ff3517256865eb914b3ea03f8f6c10f8ede694bf4d087fcdfcafc"
PROGRAMS = ("58cccecc2d6810245e03d35ef57f0a0850a5cf587df2bc7e5c47a8635dccd774",
            "21ad2deffe6cb67b35210376848d72a500010e390293a45f8ffb362d9dbdb836",
            "e3825e305e268b18d038a2715d764b7a9c92fea3b4631d28a1fddb347a1413d6")
COMPILER = "c5771ed133f52d79b5a5020c18dfadbbf9d5d1a2ac94ff4ac980bb02def66b1d"
RETURNS = (0x55b4, 0x5682)


def sources():
    original = (ROOT / "src/disk_init_vm_frame.hepta").read_bytes()
    programs = tuple(original.replace(b".vmviews.", b"." + name + b".", 1)
                     for name in (b"vmviews", b"shortvm", b"shortvmedge"))
    require(tuple(map(short.sha, programs)) == PROGRAMS, "VM frame source differs")
    require(digest(compiler_lock.LOCK) == compiler_lock.LOCK_SHA and
            json.loads(compiler_lock.LOCK.read_bytes())["compiler_sha256"] == COMPILER,
            "wrong VM compiler lock")
    return programs


@lru_cache(maxsize=1)
def check(old, staged, raw):
    require(tuple(map(short.sha, (old, staged, raw))) == (PREVIOUS, STAGED, ACTIVE), "VM frame object changed")
    first = short.compare(old, staged, abi=".hia.vabi")
    second = dict(direct.compare(staged, raw, abi=".hia.vabi"))
    require(first["instructions"] == second["instructions_before"] and
            first["abi_sha256"] == second["abi_sha256"] and second["edges"] == 136, "VM frame proof")
    for obj in (old, staged, raw):
        result = frame.contract.inspect_object(obj, imports=frame.IMPORTS, exports=frame.EXPORTS)
        require(result["exact_privileged_imports_only"] and len(result["records"]) == 10 and
                len(result["relocations"]) == 11, "VM ABI or terminal imports differ")
    after = tuple(r["offset"] + 4 for r in result["relocations"]
                  if r["target"] == "native_disk_init_anon_ownership")
    require(after == RETURNS, "ownership call inventory differs")
    return tuple(first.items()), tuple(second.items())


def provider(build, objects, compiler):
    compiler = compiler.resolve(strict=True)
    previous = build / "native" / NAME
    require(digest(compiler) == COMPILER and objects[SLOT] == previous and digest(previous) == PREVIOUS,
            "wrong VM frame or compiler")
    directory = build / "short-vm-frame"
    directory.mkdir()
    original, intermediate, program = sources()
    old = previous.read_bytes()
    require(run(compiler, input=original, env={"PATH": ""}, cwd=directory) == old,
            "original VM frame does not reproduce")
    staged = run(compiler, input=intermediate, env={"PATH": ""}, cwd=directory)
    raw = run(compiler, input=program, env={"PATH": ""}, cwd=directory)
    check(old, staged, raw)
    for name, data, expected in (("staged.o", intermediate, staged), (NAME, program, raw)):
        require(run(compiler, input=data, env={"PATH": ""}, cwd=directory) == expected,
                "VM frame does not reproduce")
        (directory / name).write_bytes(expected)
        (directory / name).with_suffix(".hepta").write_bytes(data)
    require(digest(compiler) == COMPILER, "VM frame compiler changed")
    objects[SLOT] = directory / NAME


def metadata(build, images):
    directory = build / "short-vm-frame"
    old = (build / "native" / NAME).read_bytes()
    staged = (directory / "staged.o").read_bytes()
    raw = (directory / NAME).read_bytes()
    require(((directory / "staged.hepta").read_bytes(), (directory / NAME).with_suffix(".hepta").read_bytes())
            == sources()[1:], "VM frame sources changed")
    first, second = map(dict, check(old, staged, raw))
    binding = image_binding(raw, images)
    return dict(compiler_sha256=COMPILER, source_sha256=PROGRAMS[-1], slot=SLOT, previous_sha256=PREVIOUS,
                staged_sha256=STAGED, object_sha256=ACTIVE, address_proof=first, direct_proof=second,
                text_savings=first["text_before"] - second["text_after"],
                aligned_savings=((first["text_before"] + 15) & ~15) - ((second["text_after"] + 15) & ~15),
                ownership_returns=[binding["base"] + k for k in RETURNS], **binding)


def image_binding(raw, images):
    bindings = [short.bind(image, raw) for image in images]
    require(len(bindings) == 2 and bindings[0] == bindings[1], "VM frame image pair differs")
    for image in images:
        section = image["sections"][".hia.vabi"]
        require(section["data"] == short.frames.elf(raw)["sections"][".hia.vabi"]["data"],
                "VM view records differ in the final image")
    return bindings[0]


def ownership_returns(build, image, symbols):
    raw = (build / "short-vm-frame" / NAME).read_bytes()
    require(short.sha(raw) == ACTIVE, "VM frame ownership input")
    return call_returns(raw, image, symbols, RETURNS)


def call_returns(raw, image, symbols, returns):
    origin = short.bind(image, raw)["base"]
    init = "native_disk_init_anon_init"
    owner = "native_disk_init_anon_ownership"
    require(symbols[owner] == image["symbols"][owner]["value"], "wrong ownership provider")
    require(origin == symbols[init] - short.frames.elf(raw)["symbols"][init]["value"],
            "wrong VM initialization base")
    return [origin + offset for offset in returns]


def selected(report):
    if "slots" in report.get("short_vm_frame", {}):
        import disk_init_slot_vm_frame as mode
    else:
        import disk_init_short_vm_frame as mode
    return mode


def verify(build, images, report):
    mode = selected(report)
    require((build / "slot-vm-frame").exists() == (mode.DIRECTORY == "slot-vm-frame"),
            "VM slot evidence presence")
    active = "short_vm_frame" in report
    stack = report.get("anon_stack", {})
    if not active:
        require(stack.get("vm_sha256", PREVIOUS) == PREVIOUS and not (build / "short-vm-frame").exists(),
                "missing VM frame receipt")
        if stack:
            old = (build / "native" / NAME).read_bytes()
            require(short.sha(old) == PREVIOUS, "wrong original VM frame")
            short.bind(images[0], old)
        return
    require(stack.get("vm_sha256") == mode.ACTIVE and report["short_vm_frame"] == mode.metadata(build, images),
            "VM frame evidence differs")


def select(build, objects, report):
    from virtio_blk_legacy_support import elf
    require("short_vm_frame" in report and objects[SLOT] == build / "native" / NAME,
            "wrong VM frame predecessor")
    verify(build, [elf((build / name).read_bytes()) for name in ("guest.elf", "guest32.elf")], report)
    objects[SLOT] = build / selected(report).DIRECTORY / NAME
