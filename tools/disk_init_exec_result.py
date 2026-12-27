# SPDX-License-Identifier: GPL-2.0-only
"""Run exec fetch, ELF preparation, and full-width refusal reporting in disjoint HIA."""
from hashlib import sha256
import json
import struct

import disk_init_native_callback as native_callback
from disk_init_boot_observe import ROOT, digest, require, run
from disk_init_memory_paging import CORE, PROFILE, check_compiler
import build_hia_linux_vfs_dispatch as admission
import check_disk_init_fault_stack as binding

SOURCE = ROOT / "src/disk_init_exec_result.inc.hepta"
ORIGINAL = ROOT / "src/disk_init_exec_start.hepta"
ORIGINAL_SHA = "6a3942781fcd66b487ce81dd87d5cc34442730c503ecc0f79ff56af6b01e5957"
SYMBOL = "native_disk_init_exec_result"
OLD = "native_disk_init_exec_start"
PROVIDERS = ("native_disk_init_exec_fetch", "native_disk_init_exec_prepare")
OBJECT_INDICES = (77, 27, 78, 28, 49)


def source():
    old = ORIGINAL.read_bytes()
    require(sha256(old).hexdigest() == ORIGINAL_SHA, "exec startup source differs")
    header, body = old.split(b"fn ", 1)
    _, helpers = body.split(b"\nend\n", 1)
    return header.replace(OLD.encode(), SYMBOL.encode()) + SOURCE.read_bytes() + helpers


def compile_exec(output, compiler, core, objects, baseline, *, admitter=None):
    compiler, core = compiler.resolve(strict=True), core.resolve(strict=True)
    check_compiler(compiler, PROFILE)
    check_compiler(core, CORE)
    previous = run(compiler, input=ORIGINAL.read_bytes(), cwd=output, env={"PATH": ""})
    originals = baseline["sealed_inputs"]["object_sha256"]
    require(previous == objects[81].read_bytes() and sha256(previous).hexdigest() == originals[81],
            "exec coordinator differs from the archive")
    data = source()
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw and run(compiler, input=data, cwd=output, env={"PATH": ""}) == raw, "exec compilation differs")
    (output / "exec-result.hepta").write_bytes(data)
    obj = output / "exec-result.o"
    obj.write_bytes(raw)
    paths = [obj, *(objects[i] for i in OBJECT_INDICES)]
    hashes = [digest(obj), *(originals[i] for i in OBJECT_INDICES)]
    directory = output / "exec-result-admission"
    directory.mkdir()
    graph = (admitter or admission.admit_and_link)(core, directory, paths, exported=SYMBOL,
                                     expected_object_sha256=hashes)
    gate = graph["prelink"]
    require((gate["code"], gate["objects"], gate["records"], gate["relocations"]) == (0, 6, 11, 6)
            and gate["admitted_object_sha256"] == hashes, "exec admission closure differs")
    check_compiler(compiler, PROFILE)
    check_compiler(core, CORE)
    require(source() == data and [digest(p) for p in paths] == hashes, "exec inputs changed")
    (directory / "graph.json").write_text(json.dumps(graph, indent=2, sort_keys=True) + "\n")
    info = dict(source_sha256=sha256(data).hexdigest(), object_sha256=hashes[0], previous_sha256=originals[81],
                compiler_sha256=digest(compiler), core_sha256=digest(core), admitted_object_sha256=hashes,
                admitted_records=gate["records"], admitted_relocations=gate["relocations"])
    return obj, graph, info


def compose(assembly):
    first, after = "exec_start_arguments_site:", "elf_pages_arguments_site:"
    tail, end = "exec_start_refusal:", "boot_flow_end:"
    require(all(assembly.count(k) == 1 for k in (first, after, tail, end)), "lost exec startup boundaries")
    left, right = assembly.index(first), assembly.index(after)
    dead, resume = assembly.index(tail), assembly.index(end)
    require(left < right < dead < resume and assembly[left:right].count("    call " + OLD + "\n") == 1,
            "exec call differs")
    return assembly[:left] + """exec_result_arguments_site:
    movl $DISK,%edi
    movl $DISK_BYTES,%esi
    leaq exec_fetch_context(%rip),%rdx
    movl $512,%ecx
    leaq startup(%rip),%r8
    movl $66792,%r9d
exec_result_call_site:
    call native_disk_init_exec_result
exec_result_call_return:
    testq %rax,%rax
    jne fatal_status
""" + assembly[right:dead] + assembly[resume:]


def bind_roots(s, *, imported=False):
    require(s["DISK"] == 0x800000 and s["DISK_BYTES"] == 4194304 and
            s["exec_fetch_context"] == s["runtime_state"] == 0x400070 and
            s["exec_fetch_context_end"] == 0x400270 and s["startup"] == 0x4C11D0 and
            s["startup"] + 152 == s["exec_prepare_startup_end"] and
            s["startup"] + 1256 == s["elf_file"] == s["elf_envelope"] + 40 and
            s["elf_file"] + 65536 <= s["__kernel_end"], "exec roots differ")
    start = s["exec_result_arguments_site"]
    predecessor = "import_exec_arguments_site" if imported else "import_guard_return"
    require(start == s[predecessor] and s["boot_flow_end"] == s["trap_0" if native_callback.direct(s) else "syscall_callback"] and
            all(k not in s for k in ("exec_start_refusal", "exec_start_call_site", "boot_observe_refusal_call")),
            "old exec refusal retained")


def bind(image, s, *, imported=False):
    bind_roots(s, imported=imported)
    start = s["exec_result_arguments_site"]
    code = bytearray(b"\xbf" + struct.pack("<I", s["DISK"]) + b"\xbe" + struct.pack("<I", s["DISK_BYTES"]))

    def rel(prefix, name):
        code.extend(prefix)
        code.extend(struct.pack("<i", s[name] - start - len(code) - 4))

    rel(b"\x48\x8d\x15", "exec_fetch_context")
    code.extend(b"\xb9" + struct.pack("<I", 83120 if imported else 512))
    rel(b"\x4c\x8d\x05", "startup")
    code.extend(b"\x41\xb9" + struct.pack("<I", 66792))
    require(start + len(code) == s["exec_result_call_site"], "exec argument transport differs")
    rel(b"\xe8", SYMBOL)
    require(start + len(code) == s["exec_result_call_return"], "exec result call differs")
    code.extend(b"\x48\x85\xc0")
    rel(b"\x0f\x85", "fatal_status")
    require(start + len(code) == s["elf_pages_arguments_site"] and
            binding.section_bytes(image, start, len(code)) == code, "exec result guard differs")
