# SPDX-License-Identifier: GPL-2.0-only
"""Join anonymous initialization to the original syscall and timer handoff."""
from hashlib import sha256
import json
from pathlib import Path
import struct

import disk_init_native_callback as native_callback
from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import disk_init_anon_stack as anon
import disk_init_launch as launch
import readycall_contract as contract

SOURCE = ROOT / "src/disk_init_prepare_user.hepta"
SOURCE_SHA = "a18fd59dd61f992a7baeb6e9157fd9727b60c4f7bab992b960cbdaefc68df725"
LOCK = ROOT / "compatibility/hia-readycall/toolchain-lock.json"
SLOTS = ("prepare_callback", "prepare_capture")
TARGETS = ("syscall_callback", "native_syscall_capture")


def source_paths():
    return {SOURCE, LOCK, Path(__file__).resolve(), Path(contract.__file__).resolve(),
            Path(anon.__file__).resolve(), anon.PREPARE, anon.CONTEXT_SOURCE, anon.ANON}


def compile_owner(output, compiler, initializer, handoff):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == json.loads(LOCK.read_bytes())["compiler_sha256"] == contract.COMPILER and
            digest(initializer) == contract.ANON_SHA and digest(handoff) == launch.contract.OBJECT,
            "prepare-user compiler or provider differs")
    source = SOURCE.read_bytes()
    require(sha256(source).hexdigest() == SOURCE_SHA, "prepare-user source differs")
    raw = run(compiler, input=source, cwd=output, env={"PATH": ""})
    require(raw == run(compiler, input=source, cwd=output, env={"PATH": ""}) and
            digest(compiler) == contract.COMPILER and digest(SOURCE) == SOURCE_SHA, "unstable prepare-user build")
    contract.inspect_object(raw)
    contract.providers(initializer.read_bytes(), handoff.read_bytes())
    obj = output / "prepare-user.o"
    obj.write_bytes(raw)
    return obj


def compose(assembly):
    first, last = "anon_stack_arguments_site:", "    leaq initial_frame(%rip),%rdi"
    data = ".balign 4096\nsystem_context:"
    require(all(assembly.count(s) == 1 for s in (first, last, data)), "missing preparation boundaries")
    a, b = assembly.index(first), assembly.index(last)
    old = assembly[a:b]
    require([line.strip()[5:] for line in old.splitlines() if line.startswith("    call ")] ==
            [contract.ANON, contract.LAUNCH] and old.count("    jne fatal_status") == 2,
            "unexpected preparation sequence")
    joined = """anon_stack_arguments_site:
launch_arguments_site:
timer_fixed_roots:
timer_activate_arguments_site:
timer_handoff_arguments_site:
    leaq runtime_state(%rip),%rdi
    movl $69584,%esi
    leaq user_context(%rip),%rdx
    movl $1680,%ecx
    movq user_memory_work+128(%rip),%r8
    movl $4096,%r9d
anon_stack_call_site:
timer_handoff_call_site:
    call native_disk_init_prepare_user
anon_stack_call_return:
timer_handoff_call_return:
    testq %rax,%rax
    jne fatal_status
user_context_guard_return:
syscall_start_arguments_site:
"""
    roots = """.fill 744-(.-exec_fetch_context),1,0
prepare_callback: .quad syscall_callback
prepare_capture: .quad native_syscall_capture
"""
    return (assembly[:a] + joined + assembly[b:]).replace(data, roots + data)


def bind(image, s, *, entrycall=False):
    start = s["anon_stack_arguments_site"]
    require(start == s.get(launch.MARK) == s.get("timer_fixed_roots") == s["timer_activate_arguments_site"] ==
            s["timer_handoff_arguments_site"], "prepare-user boundaries differ")
    tail = "boot_transfer_site" in s
    if tail:
        import disk_init_boot_transfer as transfer
        require(entrycall, "boot transfer requires HIA entry")
        transfer.bind(image, s)
    else:
        require(s["anon_stack_call_site"] == s["timer_handoff_call_site"] and
                s["anon_stack_call_return"] == s["timer_handoff_call_return"], "prepare-user calls differ")
    require(s["irq_top"] == s["gs_descriptor"] == s["user_context"] == 0x4C1000 and
            s["irq_state"] == 0x4C1500 and s["timer_start_state"] == s["user_context"] + 1536 and
            s["pmm_init_state"] == s["timer_start_state"] + 16 and s["runtime_state"] == 0x400070 and
            s["initial_frame"] == s["gs_descriptor"] + 32 and s["syscall_top"] == 0x481000 and
            s["gdt"] == 0x400000, "prepare-user roots changed")
    removed = ("syscall_start_call_", "timer_activate_call_", "boot_observe_handoff_", "syscall_start_guard_return")
    require(not any(name.startswith(removed) for name in (*s, *image["symbols"])), "duplicate launch path")
    for i, (name, target) in enumerate(zip(SLOTS, native_callback.names(s, TARGETS), strict=True)):
        slot = image["symbols"][name]
        addr = s["runtime_state"] + 744 + 8 * i
        require(s[name] == slot["value"] == addr and slot["section"] == image["sections"][".data"]["index"]
                and s[target] == image["symbols"][target]["value"] and
                binding.section_bytes(image, addr, 8, section=".data") == struct.pack("<Q", s[target]),
                "prepared syscall entry address differs")
    anon.bind(image, s, context=True, loader="context_request_copy_site" not in s, prepared=True, entrycall=entrycall)
    end = s["user_context_guard_return"]
    if entrycall:
        require("enter_call_site" not in s and "enter_call_site" not in image["symbols"] and
                end == s["syscall_start_arguments_site"] and
                (end == s["boot_flow_end"] if tail else end == s["enter_call_return"] == s["stop_outcome_returned"]),
                "obsolete direct handoff or untagged entry return")
        return binding.section_bytes(image, start, end - start)
    require(end == s["syscall_start_arguments_site"] == s["enter_call_site"] - 7 and
            binding.section_bytes(image, end, 7) == bytes.fromhex("48 8d 3d") +
            struct.pack("<i", s["initial_frame"] - end - 7), "initial frame selection differs")
    return binding.section_bytes(image, start, s["enter_call_site"] - start)


def verify(images, symbols, raw, initializer, handoff, *, entrycall=False):
    require(sha256(initializer).hexdigest() == contract.ANON_SHA and
            sha256(handoff).hexdigest() == launch.contract.OBJECT and digest(SOURCE) == SOURCE_SHA,
            "prepare-user provider or source differs")
    contract.providers(initializer, handoff)
    for image in images:
        bind(image, symbols, entrycall=entrycall)
    launch.contract.bind_images(images, symbols, handoff)
    return contract.bind_images(images, symbols, raw)


def bind_setup(images, symbols, rows, *, entrycall=False):
    objects = []
    for export, expected in ((contract.SYMBOL, contract.OBJECT), (contract.ANON, contract.ANON_SHA),
                             (contract.LAUNCH, launch.contract.OBJECT)):
        matches = [row for row in rows if export in row["exports"]]
        require(len(matches) == 1 and matches[0]["object_sha256"] == expected, "preparation owner differs")
        objects.append(Path(matches[0]["path"]).read_bytes())
    verify(images, symbols, *objects, entrycall=entrycall)
    if entrycall:
        import disk_init_user_entry as entry
        entry.bind_owners(images, symbols, rows)
    return bind(images[0], symbols, entrycall=entrycall)
