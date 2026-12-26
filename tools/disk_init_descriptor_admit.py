# SPDX-License-Identifier: GPL-2.0-only
"""Bind the first native HIA entry for table activation and memory admission."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import disk_init_capture_admit as capture
import disk_init_descriptor_activate as tables
import admitcall_contract as contract

SOURCE = ROOT / "src/disk_init_descriptor_admit.hepta"
SOURCE_SHA = "2048de4f1c4cb54a310b34a6df2630a473938ff1e5f253fe5e36bba089596892"
LOCK = ROOT / "compatibility/hia-admitcall/toolchain-lock.json"


def compile_owner(output, compiler, descriptor, admit):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == json.loads(LOCK.read_bytes())["compiler_sha256"] == contract.COMPILER and
            digest(descriptor) == contract.DESCRIPTOR_SHA and digest(admit) == contract.CAPTURE_SHA,
            "descriptor-admit compiler or provider differs")
    source = SOURCE.read_bytes()
    require(sha256(source).hexdigest() == SOURCE_SHA, "descriptor-admit source differs")
    raw = run(compiler, input=source, cwd=output, env={"PATH": ""})
    require(raw == run(compiler, input=source, cwd=output, env={"PATH": ""}) and
            digest(compiler) == contract.COMPILER and digest(SOURCE) == SOURCE_SHA, "unstable Admit-call build")
    contract.inspect_object(raw)
    contract.providers(descriptor.read_bytes(), admit.read_bytes())
    obj = output / "descriptor-admit.o"
    obj.write_bytes(raw)
    return obj


def compose(assembly):
    first = "descriptor_activate_arguments_site:"
    last = "memory_call_return:\n    testq %rax,%rax\n    jne fatal_status\n"
    require(assembly.count(first) == assembly.count(last) == 1, "missing early activation boundaries")
    a, b = assembly.index(first), assembly.index(last) + len(last)
    old = assembly[a:b]
    require([line.strip()[5:] for line in old.splitlines() if line.startswith("    call ")] ==
            [tables.SYMBOL, capture.SYMBOL] and old.count("    jne fatal_status") == 2, "early calls differ")
    return assembly[:a] + """descriptor_activate_arguments_site:
memory_rsp_capture_site:
capture_admit_arguments_site:
    xorl %edi,%edi
    leaq user_context_request(%rip),%rsi
    leaq __kernel_end(%rip),%rdx
    movl $0x5df000,%ecx
    subq %rdx,%rcx
    leaq gdt(%rip),%r8
    movq %rsp,%r9
    subq %r8,%r9
    subq $65536,%r9
descriptor_activate_call_site:
capture_admit_call_site:
    call native_disk_init_descriptor_admit
descriptor_activate_call_return:
memory_call_return:
    testq %rax,%rax
    jne fatal_status
descriptor_activate_return:
""" + assembly[b:]


def bind_roots(image, s):
    tables.bind_roots(image, s)
    capture.bind_roots(s)
    require(s["__kernel_start"] == 1048576 and
            s["__kernel_start"] <= s["descriptor_request"] == s["user_context_request"] - 2136 and
            s["user_context_request"] <= s["__writable_start"] == s["gdt"] == s["boot_request"] - 80 and
            s["idt"] == s["gdt"] + 151552 and s["boot_stack"] == s["gdt"] + 184320,
            "admission root geometry changed")
    vectors = [s["native_disk_init_irq_user" if i == 32 else "trap_" + str(i)] for i in range(256)]
    request = struct.pack("<267Q", 2, s["__kernel_start"], s["__kernel_end"], s["gdt"], s["idt"],
                          s["tss"], s["fault_stack"], s["fault_top"], s["irq_stack"], s["irq_top"],
                          *vectors, s["idt_ptr"])
    require(binding.section_bytes(image, s["descriptor_request"], len(request), section=".rodata") == request,
            "descriptor request or interrupt vectors changed")
    start = s["descriptor_activate_arguments_site"]
    require(start == s["memory_rsp_capture_site"] == s["capture_admit_arguments_site"] and
            "memory_call_site" not in s and "boot_observe_capture_call" not in s,
            "duplicate or misplaced early admission")


def bind(image, s):
    bind_roots(image, s)
    start = s["descriptor_activate_arguments_site"]
    code = bytearray(bytes.fromhex("31 ff"))

    def rel(opcode, target):
        code.extend(bytes.fromhex(opcode))
        code.extend(struct.pack("<i", s[target] - start - len(code) - 4))

    rel("48 8d 35", "user_context_request")
    rel("48 8d 15", "__kernel_end")
    code.extend(b"\xb9" + struct.pack("<I", 0x5DF000) + bytes.fromhex("48 29 d1"))
    rel("4c 8d 05", "gdt")
    code.extend(bytes.fromhex("49 89 e1 4d 29 c1 49 81 e9") + struct.pack("<I", 65536))
    require(start + len(code) == s["capture_admit_call_site"] == s["descriptor_activate_call_site"],
            "descriptor admission arguments differ")
    rel("e8", contract.SYMBOL)
    require(start + len(code) == s["memory_call_return"] == s["descriptor_activate_call_return"],
            "descriptor admission call differs")
    code.extend(bytes.fromhex("48 85 c0"))
    rel("0f 85", "fatal_status")
    require(start + len(code) == s["descriptor_activate_return"] and
            binding.section_bytes(image, start, len(code)) == code, "descriptor admission guard differs")


def verify(images, symbols, raw, descriptor, admit, *, earlycall=False):
    require(sha256(descriptor).hexdigest() == contract.DESCRIPTOR_SHA and
            sha256(admit).hexdigest() == contract.CAPTURE_SHA and digest(SOURCE) == SOURCE_SHA,
            "descriptor-admit provider or source differs")
    contract.providers(descriptor, admit)
    transport = bind
    if earlycall:
        from disk_init_early_start import bind as transport
    for image in images:
        transport(image, symbols)
    return contract.bind_images(images, symbols, raw)
