# SPDX-License-Identifier: GPL-2.0-only
"""Recreate all original disk-init inputs using HIA and the runtime102 ABI inventory."""
from hashlib import sha256
import json

from disk_init_boot_observe import ROOT, digest, require, run
import disk_init_native_sources as unchanged
import disk_init_short_user_views as user
import disk_init_short_vm_frame as vm

INVENTORY = ROOT / "tools/disk_init_runtime102.json"
INVENTORY_SHA = "3bb274d8c4c5cb172c5a04e38a26da3e4211b7dd82194f486bf878542a0ccbad"
SOURCE_SET_SHA = "4128ff26b1d26381e8fdd4d7cb4cac5a73d7e96e9ea9db4f29463add4cf8eb85"
SCRIPT = ROOT / "arch/x86_64/disk_init_boot.ld"
PRIOR = "rebuilt-predecessors"
COUNT = 102
# These original objects are replaced in place after the initial construction.
REPLACED = (26, 75, 91)
COMPILERS = {"disjoint": unchanged.COMPILERS["disjoint"], "bootcall": unchanged.COMPILERS["bootcall"],
             "short-user-views": user.COMPILER, "short-vm-views": vm.COMPILER}


def read_inventory():
    raw = INVENTORY.read_bytes()
    require(sha256(raw).hexdigest() == INVENTORY_SHA, "unexpected runtime102 inventory")
    info = json.loads(raw)
    require(len(info["providers"]) == COUNT and digest(SCRIPT) == info["script_sha256"],
            "runtime102 linker script or provider count")
    return info


def baseline(info):
    """Expose only the fields needed for the existing ABI and transport checks."""
    providers = info["providers"]
    return dict(sealed_inputs=dict(object_sha256=[row["object_sha256"] for row in providers]),
                executable=dict(executable_binding=dict(images=[
                    dict(native=[dict(exports=row["exports"]) for row in providers])])),
                physical_binding=dict(resident_roots=info["resident_roots"]),
                physical_transport=dict(all_actual_direct_calls={
                    name: dict(target=target) for name, target in info["direct_calls"].items()}))


def sources():
    import disk_init_short_views as views
    import disk_init_short_io as io
    import disk_init_short_vm as memory
    import disk_init_block_memory as boot
    import disk_init_block_elf as elf
    import disk_init_block_pages as pages
    import disk_init_compact_pmm as pmm
    import disk_init_compact14 as deep

    programs = {}
    for group in (views.records(0), memory.records()["providers"], io.records()["providers"]):
        for row in group:
            programs[row["slot"]] = views.source(row)[0]
    for group in (boot, elf, pages):
        for j, slot in enumerate(group.SLOTS):
            programs[slot] = group.sources(j)[0]
    for j, slot in enumerate(pmm.SLOTS):
        programs[slot] = pmm.source(j)[0]
    programs[27] = deep.source("parser")[0]
    programs[60] = deep.source("ownership")[0]
    programs[63] = vm.sources()[0]
    for slot, name in ((25, "ext2_vfs_import"), (26, "x86_vfs_frame_bridge"),
                       (56, "disk_init_user_memory_claim"), (75, "disk_init_usercopy_frame"),
                       (77, "disk_init_exec_fetch"), (79, "disk_init_memory_start"), (91, "disk_init_stop_start")):
        programs[slot] = (ROOT / "src" / (name + ".hepta")).read_bytes()
    require(programs.keys() == set(range(COUNT)) - unchanged.SLOTS.keys(),
            "unexpected predecessor source set")
    signatures = b"".join(sha256(programs[i]).digest() for i in sorted(programs))
    require(sha256(signatures).hexdigest() == SOURCE_SET_SHA, "predecessor programs changed")
    return programs


def profile(slot):
    return {63: "short-vm-views", 75: "short-user-views", 91: "bootcall"}.get(slot, "disjoint")


def materialize(output, initial, paths, user_views, vm_views):
    info = read_inventory()
    require(initial.keys() == unchanged.SLOTS.keys() and user_views and vm_views,
            "source runtime needs all entry, startup and view compilers")
    compilers = {"disjoint": paths["disjoint"], "bootcall": paths["bootcall"],
                 "short-user-views": user_views.resolve(strict=True), "short-vm-views": vm_views.resolve(strict=True)}
    require({name: digest(path) for name, path in compilers.items()} == COMPILERS, "predecessor compilers")
    native, prior = output / "native", output / PRIOR
    native.mkdir()
    prior.mkdir()
    programs = sources()
    objects = []
    for i, row in enumerate(info["providers"]):
        if i in initial:
            raw = initial[i]
        else:
            source = programs[i]
            tool = compilers[profile(i)]
            raw = run(tool, input=source, env={"PATH": ""}, cwd=prior)
            require(raw == run(tool, input=source, env={"PATH": ""}, cwd=prior),
                    "unstable provider " + row["filename"])
            (prior / f"{i:03d}.hepta").write_bytes(source)
        require(sha256(raw).hexdigest() == row["object_sha256"], "provider changed: " + row["filename"])
        target = native / row["filename"]
        target.write_bytes(raw)
        objects.append(target)
        if i in REPLACED:
            (prior / target.name).write_bytes(raw)
    require({name: digest(path) for name, path in compilers.items()} == COMPILERS and programs == sources(),
            "predecessor inputs changed")
    linker = output / "runtime.ld"
    linker.write_bytes(SCRIPT.read_bytes())
    require(digest(linker) == info["script_sha256"], "runtime script changed")
    return baseline(info), objects, linker


def metadata(directory):
    info = read_inventory()
    prior = directory / PRIOR
    programs = sources()
    expected = set()
    total = 0
    for i, row in enumerate(info["providers"]):
        if i in programs:
            name = f"{i:03d}.hepta"
            expected.add(name)
            require((prior / name).read_bytes() == programs[i], "predecessor source copy differs")
        if i in REPLACED:
            expected.add(row["filename"])
        path = (prior if i in REPLACED else directory / "native") / row["filename"]
        require(digest(path) == row["object_sha256"], "original object changed: " + path.name)
        total += path.stat().st_size
    require({p.name for p in prior.iterdir()} == expected and digest(directory / "runtime.ld") == info["script_sha256"],
            "source runtime inventory changed")
    return dict(compilers=COMPILERS, inventory_sha256=INVENTORY_SHA, predecessor_sources_sha256=SOURCE_SET_SHA,
                rebuilt=len(programs), originals=COUNT, object_bytes=total, archived_objects_read=0)


def verify(directory, report):
    active = "native_predecessors" in report
    require((directory / PRIOR).is_dir() == active, "native predecessor evidence")
    if active:
        require(report["native_sources"]["rebuilt"] == len(unchanged.SLOTS) and
                report["archive_sha256"] == read_inventory()["archive_sha256"] and
                report["native_predecessors"] == metadata(directory), "native predecessor bindings")
