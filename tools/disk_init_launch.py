# SPDX-License-Identifier: GPL-2.0-only
"""Bind the fixed syscall and timer setup path immediately before user entry."""
from hashlib import sha256
import json
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import disk_init_timer_handoff as timer
import launchcall_contract as contract

ENTRY = ROOT / "src/disk_init_launch.inc.hepta"
LOCK = ROOT / "compatibility/hia-launchcall/toolchain-lock.json"
SOURCE_SHA = "923189f95159d63b090f93d04ec74f5e9c722feef5b8df71c307c75069360fd8"
MARK = "launch_arguments_site"


def source_paths():
    return {Path(__file__).resolve(), Path(contract.__file__).resolve(), Path(timer.__file__).resolve(),
            ENTRY, LOCK, timer.ACTIVATE, timer.FIXED_SOURCE, ROOT / "tools/disk_init_boot_observe.py"}


def source():
    header, body = timer.source(True).split(b"fn ", 1)
    require(header.count(b".timercall.v1") == header.count(b"import native") == 1 and
            body.count(timer.SYMBOL.encode()) == 1, "timer coordinator source changed")
    startup = b"import native_disk_init_syscall_start(u64,u64,u64,u64,u64) -> (u64) effects(privilege,read,trap)\n"
    header = header.replace(b".timercall.v1", b".launchcall.v1").replace(b"import native", startup + b"import native")
    data = header + ENTRY.read_bytes() + b"fn " + body.replace(timer.SYMBOL.encode(), b"launch_timer")
    require(sha256(data).hexdigest() == SOURCE_SHA, "launch composition changed")
    return data


def compile_owner(output, compiler, previous):
    compiler = compiler.resolve(strict=True)
    require(json.loads(LOCK.read_bytes())["compiler_sha256"] == digest(compiler) == contract.COMPILER,
            "wrong Launch-call compiler")
    require(digest(previous) == contract.PREVIOUS and
            (output / "timer-handoff.hepta").read_bytes() == timer.source(True), "timer predecessor differs")
    data = source()
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == contract.COMPILER and source() == data, "unstable Launch-call build")
    contract.inspect_object(raw)
    obj = output / "launch.o"
    obj.write_bytes(raw)
    (output / "launch.hepta").write_bytes(data)
    return obj


def metadata(objects, pinned, images, symbols, obj):
    require(pinned[43] == timer.PROVIDER and pinned[97] == contract.SYSCALL_OBJECT and
            pinned[98] == timer.PARENT and pinned[objects.index(obj)] == contract.OBJECT,
            "launch providers differ")
    # Object 098 is retained for original ABI coverage but is unreachable.
    raw = objects[98].read_bytes()
    timer.contract.inspect_object(raw, imports=timer.IMPORTS, exports=timer.PREVIOUS)
    original = timer.contract.elf(raw)["sections"][timer.contract.SECTION]["data"]
    for image in images:
        section = image["sections"][timer.contract.SECTION]
        require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
                section["data"] == original, "retained Timer-call metadata differs")
    contract.bind_images(images, symbols, obj.read_bytes())
    return dict(launch=True, metadata_sha256=sha256(contract.metadata()).hexdigest(), metadata_records=3,
                relocations=2, provider_sha256=pinned[43], syscall_sha256=pinned[97], original_sha256=pinned[98],
                previous_sha256=contract.PREVIOUS, previous_compiler_sha256=timer.COMPILER,
                compiler_sha256=contract.COMPILER, object_sha256=contract.OBJECT, source_sha256=SOURCE_SHA)


def compose(assembly):
    first, last = "syscall_start_arguments_site:", "timer_fixed_roots:"
    require(assembly.count(first) == assembly.count(last) == 1, "missing setup sites")
    start, end = assembly.index(first), assembly.index(last)
    old = assembly[start:end]
    require(old.count("    call ") == old.count("    call native_disk_init_syscall_start\n") ==
            old.count("    jne fatal_status") == 1, "original setup differs")
    site = "timer_handoff_call_site:"
    require(assembly.count(site) == 1, "timer handoff site differs")
    roots = "    leaq syscall_callback(%rip),%r8\n    leaq native_syscall_capture(%rip),%r9\n"
    return assembly[:start] + first + "\n" + MARK + ":\n" + assembly[end:].replace(site, roots + site)


def bind(image, s):
    start = s["syscall_start_arguments_site"]
    require(s.get(MARK) == start == s["user_context_guard_return"] == s.get("timer_fixed_roots") ==
            s["timer_activate_arguments_site"] == s["timer_handoff_arguments_site"], "unexpected launch boundary")
    require(s["irq_top"] == s["gs_descriptor"] == 0x4C1000 and s["irq_state"] == 0x4C1500 and
            s["timer_start_state"] == 0x4C1600 and s["pmm_init_state"] == s["timer_start_state"] + 16 and
            s["runtime_state"] == 0x400070 and s["initial_frame"] == s["gs_descriptor"] + 32 and
            s["syscall_top"] == 0x481000 and s["gdt"] == 0x400000, "launch roots changed")
    removed = ("syscall_start_call_", "timer_activate_call_", "boot_observe_handoff_", "syscall_start_guard_return")
    require(not any(name.startswith(removed) for name in (*s, *image["symbols"])), "duplicate launch path")
    code = bytearray()

    def rel(opcode, target):
        code.extend(bytes.fromhex(opcode))
        code.extend(struct.pack("<i", s[target] - start - len(code) - 4))

    rel("48 8d 3d", "timer_start_state")
    code.extend(b"\xbe" + struct.pack("<I", 16))
    rel("48 8d 15", "runtime_state")
    code.extend(b"\xb9" + struct.pack("<I", 512))
    rel("4c 8d 05", "syscall_callback")
    rel("4c 8d 0d", "native_syscall_capture")
    require(start + len(code) == s["timer_handoff_call_site"], "launch setup differs")
    rel("e8", timer.SYMBOL)
    require(start + len(code) == s["timer_handoff_call_return"], "launch call differs")
    code.extend(bytes.fromhex("48 85 c0"))
    rel("0f 85", "fatal_status")
    rel("48 8d 3d", "initial_frame")
    require(start + len(code) == s["enter_call_site"] < s["boot_flow_end"] and
            binding.section_bytes(image, start, len(code)) == code, "launch guard or frame differs")
    return bytes(code)


def bind_setup(images, symbols, rows, *, prepared=False, entrycall=False):
    if prepared:
        import disk_init_prepare_user as ready
        transport = ready.bind_setup(images, symbols, rows, entrycall=entrycall)
    else:
        for image in images:
            transport = bind(image, symbols)
    owner = None
    for export, expected in ((timer.SYMBOL, contract.OBJECT), (contract.SYSCALL, contract.SYSCALL_OBJECT),
                             (timer.TIMER, timer.PROVIDER)):
        matches = [row for row in rows if export in row["exports"]]
        require(len(matches) == 1 and matches[0]["object_sha256"] == expected, "launch provider differs")
        if export == timer.SYMBOL:
            owner = Path(matches[0]["path"]).read_bytes()
    returns = contract.bind_images(images, symbols, owner)
    require(sha256(source()).hexdigest() == SOURCE_SHA, "launch source changed")
    return dict(launch_export=timer.SYMBOL, launch_object_sha256=contract.OBJECT,
                launch_source_sha256=SOURCE_SHA, launch_transport_hex=transport.hex(),
                syscall_return=returns[0], timer_return=returns[1], full_width_syscall_refusal_before_timer=True)
