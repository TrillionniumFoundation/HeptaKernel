#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the shortened VM frame with HIA arithmetic doubles for privileged terminals."""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from disk_init_boot_observe import digest, require, run
import disk_init_short_vm_frame as vm
import test_disk_init_compat_matrix as matrix
import test_disk_init_anon_coordinator as coordinator
from hia_link_views_support import abi_records
from virtio_blk_legacy_support import elf


def double(name, result):
    views, sizes, kind = {
        "native_disk_init_anon_publish": (("readbuf", "mutbuf", "readbuf"), (128, 4096, 4096), "u64"),
        "native_disk_init_anon_zero": (("readbuf", "readbuf", "readbuf"), (64, 4096, 4096), "u64"),
        "native_vfs_frame_bridge": (("mutbuf",) * 3, (160, 4096, 13712), "u32"),
    }[name]
    parameters = ",".join(f"v{i}:{t}" for i, t in enumerate(views))
    source = ("hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n"
              f"exports({name})\n"
              f"fn {name}({parameters}) -> ({kind}) effects(read,write,trap) entry(start)\n"
              f"block start({parameters})\n")
    for i, size in enumerate(sizes):
        source += (f"  len{i}:usize = buffer.len(v{i})\n"
                   f"  size{i}:usize = const() " + json.dumps({"value": size}, separators=(",", ":")) + "\n"
                   f"  ok{i}:bool = compare.eq(len{i},size{i})\n")
    source += ("  pair:bool = bool.and(ok0,ok1)\n  valid:bool = bool.and(pair,ok2)\n"
               "  branch valid ok() refused()\nblock ok()\n"
               f"  answer:{kind} = const() " + json.dumps({"value": result}, separators=(",", ":")) +
               "\n  ret(answer)\nblock refused()\n"
               f'  error:{kind} = const() {{"value":6}}\n  ret(error)\nend\n')
    return source.encode()


def controls(compiler, output, staged, raw, *, slots=False):
    rejected = 0
    if slots:
        import disk_init_slot_vm_frame as active
    else:
        active = vm
    for data in active.sources()[1:]:
        for bad in (data.replace(b"anon_publish", b"anon_unknown"),
                    data.replace(b"anon_zero", b"anon_other"),
                    data.replace(b"anon_publish(readbuf,mutbuf,readbuf)", b"anon_publish(readbuf,readbuf,readbuf)"),
                    data.replace(b"anon_zero(readbuf,readbuf,readbuf)", b"anon_zero(mutbuf,readbuf,readbuf)")):
            require(bad != data, "missing VM terminal mutation")
            result = subprocess.run([compiler], input=bad, cwd=output, env={"PATH": ""},
                                    capture_output=True, timeout=90)
            require(result.returncode != 0 and not result.stdout.startswith(b"\x7fELF"),
                    "invalid VM terminal accepted")
            rejected += 1
    sections = vm.short.frames.elf(raw)["sections"]
    for name in (".text", ".rela.text", ".hia.vabi"):
        changed = bytearray(raw)
        changed[sections[name]["offset"]] ^= 1
        try:
            vm.direct.compare(staged, bytes(changed), abi=".hia.vabi", forward=slots)
        except ValueError:
            rejected += 1
            continue
        raise AssertionError("damaged VM frame accepted")
    return rejected


def route(lib):
    fn = lib.native_disk_init_vm_frame
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    count = 0
    for number in (*range(32), 0xffffffff, (1 << 64) - 1):
        for high in (0, 0x123400000000):
            full = number | high
            raw = bytearray(160)
            struct.pack_into("<Q", raw, 112, full)
            context = bytearray(81920)
            struct.pack_into("<Q", context, 79280, 1)
            for invalid in (-1, 0, 1, 2):
                values = [bytes(raw), bytes(4096), bytes(context)]
                if invalid >= 0:
                    values[invalid] = values[invalid][:-1]
                args = [coordinator.Buffer(value, 0x71 + i) for i, value in enumerate(values)]
                result = fn(*[v for a in args for v in (a.address, a.size)])
                expected = 1 if invalid >= 0 else 17 if full & 0xffffffff in (9, 10, 11) else 77
                require(result == expected and [a.read() for a in args] == values, "VM frame dispatch changed")
                count += 1
    return count


def exercise(base, compiler, output, *, slot_compiler=None):
    parent = matrix.verify(base)
    image = base / "image"
    (output / "native").mkdir()
    archived = output / "native" / vm.NAME
    archived.write_bytes((image / "native" / vm.NAME).read_bytes())
    objects = [None] * vm.SLOT + [archived]
    vm.provider(output, objects, compiler)
    if slot_compiler is not None:
        import disk_init_slot_vm_frame as local
        local.provider(output, objects, slot_compiler)
        compiler = slot_compiler
    frame = objects[vm.SLOT]
    raw = frame.read_bytes()
    rejected = controls(compiler, output, (frame.parent / "staged.o").read_bytes(), raw,
                        slots=slot_compiler is not None)
    # Use the actual selected anonymous VM and PMM objects. Neither privileged
    # terminal is mapped into this process.
    ordinary = []
    for name in ("block12-pmm-pages.o", "058-map.o", "059-shadow.o", "block14-ownership.o"):
        pin = parent["providers"][name]
        paths = [p for p in image.rglob(name) if p.name == name and digest(p) == pin]
        require(bool(paths), "missing ordinary VM provider")
        ordinary.append(paths[0])
    doubles = {}
    for name, status in (("publish", 0), ("publish", 9), ("zero", 0), ("zero", 10), ("bridge", 77)):
        symbol = "native_vfs_frame_bridge" if name == "bridge" else "native_disk_init_anon_" + name
        source = double(symbol, status)
        obj = run(compiler, input=source, cwd=output, env={"PATH": ""})
        path = output / f"{name}-{status}.o"
        path.write_bytes(obj)
        records = abi_records(path)
        require(len(records) == 1 and records[0]["name"] == symbol and not records[0]["effects"] & 16,
                "test double is not an ordinary HIA export")
        doubles[name, status] = path
    ordinary.append(doubles["bridge", 77])
    caller = vm.frame.contract.inspect_object(raw, imports=vm.frame.IMPORTS, exports=vm.frame.EXPORTS)
    bound = vm.frame.contract.bind_ordinary_providers(caller, [r for p in ordinary for r in abi_records(p)])
    require(len(bound) == 5, "VM ordinary bindings")
    variants = {}
    for label, publish, zero in (("success", 0, 0), ("publish_refusal", 9, 0), ("zero_refusal", 0, 10)):
        shared = output / (label + ".so")
        run("ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-z", "defs", "-o", shared,
            frame, *ordinary, doubles["publish", publish], doubles["zero", zero])
        vm.short.bind(elf(shared.read_bytes()), raw)
        vm.frame.contract.linked_binding(raw, shared, imports=vm.frame.IMPORTS, exports=vm.frame.EXPORTS)
        variants[label] = dict(shared_library={"path": str(shared)})
    with gzip.open(output / "calls.gz", "wt", compresslevel=1) as stream:
        campaign = coordinator.Campaign({"variants": variants}, stream)
        for cases in (coordinator.normal_cases, coordinator.errno_cases, coordinator.refusal_cases,
                      coordinator.terminal_cases, coordinator.lifetime_cases, coordinator.protect_cases,
                      coordinator.protect_lifetime_cases):
            cases(campaign)
        dispatch = route(campaign.libraries["success"])
    return dict(status="PASS", coordinator_calls=campaign.counts["native_entry_calls"],
                route_calls=dispatch, rejected=rejected, privileged_terminal_calls=0,
                full_linux_acceptance="HOLD")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build", type=Path, required=True)
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--slot-vm-views-compiler", type=Path)
    args = p.parse_args()
    selected = args.slot_vm_views_compiler.resolve() if args.slot_vm_views_compiler else None
    with tempfile.TemporaryDirectory(prefix="short-vm-frame-") as tmp:
        print(json.dumps(exercise(args.build.resolve(), args.compiler.resolve(), Path(tmp), slot_compiler=selected), sort_keys=True))
