# SPDX-License-Identifier: GPL-2.0-only
"""Join first physical allocation and fixed user paging in one disjoint HIA caller."""
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import build_hia_linux_vfs_dispatch as admission
import check_disk_init_fault_stack as binding

SOURCE = ROOT / "src/disk_init_memory_paging.hepta"
SYMBOL = "native_disk_init_memory_paging"
PROVIDERS = ("native_disk_init_memory_start", "native_disk_init_paging_start")
PROFILE = ("compatibility/hia-link-disjoint-toolchain-lock.json",
           "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07")
CORE = ("compatibility/hia-toolchain-lock.json",
        "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54")
OBJECT_INDICES = (79, 86, 53, 56, 54, 55, 50)


def check_compiler(path, profile):
    lock, expected = profile
    require(digest(path) == json.loads((ROOT / lock).read_bytes())["compiler_sha256"] == expected,
            "wrong compiler for " + lock)


def compile_coordinator(output, compiler, core, objects, baseline, *, short_vm=False, direct_edges=False, admitter=None):
    compiler, core = compiler.resolve(strict=True), core.resolve(strict=True)
    check_compiler(compiler, PROFILE)
    check_compiler(core, CORE)
    data = SOURCE.read_bytes()
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw and run(compiler, input=data, cwd=output, env={"PATH": ""}) == raw,
            "memory/paging compiler outputs differ")
    coordinator = output / "memory-paging.o"
    coordinator.write_bytes(raw)
    paths = [coordinator, *(objects[i] for i in OBJECT_INDICES)]
    hashes = [digest(coordinator), *(baseline["sealed_inputs"]["object_sha256"][i] for i in OBJECT_INDICES)]
    if short_vm:
        import disk_init_short_vm as vm
        index = 1 + OBJECT_INDICES.index(50)
        hashes[index] = vm.paging_pin(output, objects[50], hashes[index], direct_edges=direct_edges)
    directory = output / "memory-paging-admission"
    directory.mkdir()
    graph = (admitter or admission.admit_and_link)(core, directory, paths, exported=SYMBOL,
                                     expected_object_sha256=hashes)
    gate = graph["prelink"]
    require((gate["code"], gate["objects"], gate["records"], gate["relocations"]) == (0, 8, 16, 8)
            and gate["admitted_object_sha256"] == hashes, "wrong memory/paging provider closure")
    check_compiler(compiler, PROFILE)
    check_compiler(core, CORE)
    require(SOURCE.read_bytes() == data and digest(coordinator) == hashes[0], "coordinator inputs changed")
    (directory / "graph.json").write_text(json.dumps(graph, indent=2, sort_keys=True) + "\n")
    return coordinator, graph


def compose(source):
    start = "    /* HIA owns PMM publication, first claim, and both observation records."
    end = "paging_cr3_reload_site:"
    require(source.count(start) == source.count(end) == 1, "lost startup handoff")
    first, last = source.index(start), source.index(end)
    original = source[first:last]
    require(original.count("    call ") == 2 and
            all(original.count("    call " + name + "\n") == 1 for name in PROVIDERS),
            "unexpected original memory/paging calls")
    return source[:first] + """    /* HIA releases both startup subviews before paging. Only success
     * reaches the existing privileged CR3 and PIC activation sequence. */
memory_paging_arguments_site:
    leaq boot_request(%rip),%rdi
    movl $184240,%esi
    leaq pmm_init_state(%rip),%rdx
    movl $32,%ecx
    leaq paging_receipt(%rip),%r8
    movl $32,%r9d
memory_paging_call_site:
    call native_disk_init_memory_paging
memory_paging_call_return:
    testq %rax,%rax
    jne fatal_status
""" + source[last:]


def bind(image, s):
    origin = s["boot_request"]
    require(s["boot_work"] == origin + 167856 and s["boot_stack"] == origin + 184240 and
            s["pmm_metadata"] == origin + 8112 and s["user_memory_work_end"] == origin + 8112 + 61504
            and s["paging_request"] == origin + 57264 and s["user_memory_work"] == origin + 57328
            and s["pml4"] == origin + 126896 and s["pml4"] + 24576 <= s["boot_work"]
            and s["irq_top"] <= s["paging_receipt"] == s["paging_reload_state"] - 32
            and s["paging_reload_state"] <= s["pmm_init_state"] == s["memory_start_counters_end"] - 32,
            "memory/paging loan geometry changed")
    require(not any(name in s for name in ("memory_start_call_site", "paging_call_site")),
            "duplicate direct memory or paging call")
    start = s["memory_paging_arguments_site"]
    code = bytearray()

    def rel(prefix, name):
        code.extend(prefix)
        code.extend(struct.pack("<i", s[name] - start - len(code) - 4))

    rel(b"\x48\x8d\x3d", "boot_request")
    code.extend(b"\xbe" + struct.pack("<I", 184240))
    rel(b"\x48\x8d\x15", "pmm_init_state")
    code.extend(b"\xb9" + struct.pack("<I", 32))
    rel(b"\x4c\x8d\x05", "paging_receipt")
    code.extend(b"\x41\xb9" + struct.pack("<I", 32))
    require(start + len(code) == s["memory_paging_call_site"], "memory argument boundary differs")
    rel(b"\xe8", SYMBOL)
    require(start + len(code) == s["memory_paging_call_return"], "coordinator call boundary differs")
    code.extend(b"\x48\x85\xc0")
    rel(b"\x0f\x85", "fatal_status")
    require(start + len(code) == s["paging_cr3_reload_site"] and
            binding.section_bytes(image, start, len(code)) == code, "memory caller transport differs")
