# SPDX-License-Identifier: GPL-2.0-only
"""Capture the boot stack pointer before admitting loader memory in one HIA entry."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
from disk_init_memory_paging import CORE, PROFILE, check_compiler
import build_hia_linux_vfs_dispatch as admission
import check_disk_init_fault_stack as binding

SOURCE = ROOT / "src/disk_init_capture_admit.hepta"
SYMBOL = "native_disk_init_capture_admit"
PROVIDER = "native_disk_init_memory_admit"
OBJECT_INDICES = (80, 45, 46, 47, 48)


def compile_capture(output, compiler, core, objects, baseline, *, compact12_compiler=None, block12_compiler=None, admitter=None):
    compiler, core = compiler.resolve(strict=True), core.resolve(strict=True)
    check_compiler(compiler, PROFILE)
    check_compiler(core, CORE)
    data = SOURCE.read_bytes()
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw and run(compiler, input=data, cwd=output, env={"PATH": ""}) == raw,
            "different capture compiler outputs")
    obj = output / "capture-admit.o"
    obj.write_bytes(raw)
    paths = [obj, *(objects[i] for i in OBJECT_INDICES)]
    hashes = [digest(obj), *(baseline["sealed_inputs"]["object_sha256"][i] for i in OBJECT_INDICES)]
    require((compact12_compiler is None) == (block12_compiler is None), "incomplete boot memory compilers")
    if block12_compiler is not None:
        import disk_init_block_memory as memory
        require(memory.SLOTS == OBJECT_INDICES and memory.SYMBOLS[0] == PROVIDER and
                hashes[1:] == list(memory.pins("archived_sha256")), "boot memory slot order differs")
        group = memory.compile_group(output, compact12_compiler, block12_compiler, paths[1:])
        for index, path in zip(OBJECT_INDICES, group, strict=True):
            objects[index] = path
        paths[1:] = group
        hashes[1:] = memory.pins()
    directory = output / "capture-admission"
    directory.mkdir()
    graph = (admitter or admission.admit_and_link)(core, directory, paths, exported=SYMBOL,
                                     expected_object_sha256=hashes)
    gate = graph["prelink"]
    require((gate["code"], gate["objects"], gate["records"], gate["relocations"]) == (0, 6, 11, 5)
            and gate["admitted_object_sha256"] == hashes, "memory admission closure differs")
    check_compiler(compiler, PROFILE)
    check_compiler(core, CORE)
    require(SOURCE.read_bytes() == data and [digest(p) for p in paths] == hashes, "capture inputs changed")
    (directory / "graph.json").write_text(json.dumps(graph, indent=2, sort_keys=True) + "\n")
    info = dict(source_sha256=sha256(data).hexdigest(), object_sha256=hashes[0],
                compiler_sha256=digest(compiler), core_sha256=digest(core), admitted_object_sha256=hashes,
                admitted_records=gate["records"], admitted_relocations=gate["relocations"])
    if block12_compiler is not None:
        info["block12_memory"] = memory.evidence()
    return obj, graph, info


def compose(source):
    first, after = "memory_rsp_capture_site:", "memory_call_return:"
    require(source.count(first) == source.count(after) == 1, "lost memory admission")
    left, right = source.index(first), source.index(after)
    calls = [line.strip()[5:] for line in source[left:right].splitlines() if line.startswith("    call ")]
    require(calls in ([PROVIDER], ["native_disk_init_boot_observe", PROVIDER]),
            "unexpected memory admission calls")
    # Derive the extent from the actual BSP stack pointer. Only the exact
    # extent can reach a memory operation in the HIA owner.
    return source[:left] + """memory_rsp_capture_site:
capture_admit_arguments_site:
    xorl %edi,%edi
    movl $1048576,%esi
    leaq __kernel_end(%rip),%rdx
    movl $0x5df000,%ecx
    subq %rdx,%rcx
    leaq boot_request(%rip),%r8
    movq %rsp,%r9
    subq %r8,%r9
    subq $65536,%r9
capture_admit_call_site:
    call native_disk_init_capture_admit
""" + source[right:]


def bind_roots(s):
    root = s["boot_request"]
    require(root == 0x400050 and s["runtime_state"] == root + 32 and
            s["boot_work"] == root + 167856 and s["boot_stack"] == root + 184240 and
            s["boot_top"] == s["boot_stack"] + 65536 and
            s["boot_top"] <= s["__kernel_end"] <= 0x5DF000, "memory admission geometry differs")


def bind(image, s):
    bind_roots(s)
    start = s["capture_admit_arguments_site"]
    require(start == s["memory_rsp_capture_site"] == s["descriptor_activate_return"] and
            "memory_call_site" not in s and "boot_observe_capture_call" not in s,
            "duplicate or misplaced memory admission")
    code = bytearray(b"\x31\xff\xbe" + struct.pack("<I", 1048576))

    def rel(prefix, name):
        code.extend(prefix)
        code.extend(struct.pack("<i", s[name] - start - len(code) - 4))

    rel(b"\x48\x8d\x15", "__kernel_end")
    code.extend(b"\xb9" + struct.pack("<I", 0x5DF000) + b"\x48\x29\xd1")
    rel(b"\x4c\x8d\x05", "boot_request")
    code.extend(b"\x49\x89\xe1\x4d\x29\xc1\x49\x81\xe9" + struct.pack("<I", 65536))
    require(start + len(code) == s["capture_admit_call_site"], "capture arguments differ")
    rel(b"\xe8", SYMBOL)
    require(start + len(code) == s["memory_call_return"], "capture call differs")
    code.extend(b"\x48\x85\xc0")
    rel(b"\x0f\x85", "fatal_status")
    require(binding.section_bytes(image, start, len(code)) == code, "capture and admission transport differs")
