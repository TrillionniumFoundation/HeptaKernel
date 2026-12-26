# SPDX-License-Identifier: GPL-2.0-only
"""Construct the original tables, then activate IDT and TSS on the boot CPU."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import disk_init_device_activate as device
import check_disk_init_fault_stack as binding
import bootcall_contract as contract
from hia_link_views_support import abi_records

SYMBOL = "native_disk_init_descriptor_activate"
INNER = "native_disk_init_activation_start"
START = "native_disk_init_descriptor_start"
TABLES = "native_disk_init_descriptor_tables"
IDT = "native_disk_init_idt_activate"
TSS = "native_disk_init_tss_activate"
SOURCE = ROOT / "src/disk_init_descriptor_activate.inc.hepta"
ACTIVATE = ROOT / "src/disk_init_activation_start.hepta"
ACTIVATE_SHA = "20a1b479107148c6d68be6923790a8ec2139ca9df86af5f137b1a734655e063a"
PINNED = {
    37: "b30a11c42e6f35987135fddabe00c69df71130e10c3a52c9339dcf54d145c84f",
    38: "a2de87a0a17a46a30110bf82433d94c63c70430df87181e3a8cbe312ba17647e",
    51: "2ab9444e84d7a866c623e06ac2a7c4872c4af0a4ae988b7fbb3f218632a250ee",
    92: "b4c75de4b08970657254fec18199fd2d34df76a7a50bf28b89526f28cd927972",
    94: "3e3f728236938e9e4cbd8dd8d7f4850bddc30f0112c700723ec7526392a64714",
}
IMPORTS = {IDT: ([1], 1, 26, 1), TSS: ([10], 1, 24, 1), START: ([6, 7, 7], 1, 14, 1)}
EXPORTS = {SYMBOL: ([6, 7, 7], 1, 30, 0)}
ROOTS = (("descriptor_idtr_address", 8, "readonly"), ("descriptor_activation_state", 32, "mutable"))


def source():
    old = ACTIVATE.read_bytes()
    require(sha256(old).hexdigest() == ACTIVATE_SHA, "activation source changed")
    header, body = old.split(b"fn ", 1)
    return header.replace(INNER.encode(), SYMBOL.encode()) + SOURCE.read_bytes() + b"fn " + body


def compile_descriptor(output, compiler, objects):
    compiler = compiler.resolve(strict=True)
    lock = json.loads((ROOT / "compatibility/hia-bootcall/toolchain-lock.json").read_bytes())
    require(digest(compiler) == lock["compiler_sha256"] == device.COMPILER, "wrong Boot-call compiler")
    require(all(digest(objects[i]) == value for i, value in PINNED.items()), "descriptor input differs")
    prior = run(compiler, input=ACTIVATE.read_bytes(), cwd=output, env={"PATH": ""})
    require(prior == objects[92].read_bytes(), "archived activation coordinator differs")
    data = source()
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw and raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == device.COMPILER and source() == data, "unstable Boot-call input or output")
    observed = contract.inspect_object(raw, imports=IMPORTS, exports=EXPORTS)
    ordinary = contract.bind_ordinary_providers(observed, abi_records(objects[94]))
    require([b["name"] for b in ordinary] == [START], "descriptor ordinary binding differs")
    obj = output / "descriptor-activate.o"
    obj.write_bytes(raw)
    (output / "descriptor-activate.hepta").write_bytes(data)
    return obj, dict(source_sha256=sha256(data).hexdigest(), compiler_sha256=device.COMPILER,
                     object_sha256=sha256(raw).hexdigest(), ordinary_bindings=ordinary,
                     provider_sha256=PINNED[94], previous_sha256=PINNED[92])


def compose(assembly):
    first, after = "descriptor_start_arguments_site:", "descriptor_activate_return:"
    require(assembly.count(first) == assembly.count(after) == 1, "lost descriptor sites")
    start, end = assembly.index(first), assembly.index(after)
    calls = [row.strip()[5:] for row in assembly[start:end].splitlines() if row.startswith("    call ")]
    require(calls == [START, INNER], "unexpected table or activation caller")
    caller = assembly[:start] + """descriptor_activate_arguments_site:
    leaq descriptor_request(%rip),%rdi
    movl $2136,%esi
    leaq idt(%rip),%rdx
    movl $4248,%ecx
    leaq gdt(%rip),%r8
    movl $72,%r9d
descriptor_activate_call_site:
    call native_disk_init_descriptor_activate
descriptor_activate_call_return:
    testq %rax,%rax
    jne fatal_status
""" + assembly[end:]
    for label, extra in (("user_context_request:", "descriptor_idtr_address: .quad idt_ptr"),
                         (".if descriptor_state-idt != 4200", "descriptor_activation_state: .skip 32")):
        require(caller.count(label) == 1, "descriptor extension anchor differs")
        caller = caller.replace(label, extra + "\n" + label)
    return caller


def bind_roots(image, s):
    request, idt = s["descriptor_request"], s["idt"]
    require(s["descriptor_idtr_address"] == request + 2128 == s["user_context_request"] - 8 and
            s["idt_ptr"] + 10 <= request and request + 2136 <= s["__writable_start"] and
            binding.section_bytes(image, request + 2128, 8, section=".rodata") == struct.pack("<Q", s["idt_ptr"]),
            "wrong IDTR address or request extent")
    require(s["gdt"] == 0x400000 and s["gdt"] + 72 <= s["boot_request"] < s["pml4"] and
            idt == 0x425000 == s["pml4"] + 6 * 4096 and s["tss"] == idt + 4096 and
            s["descriptor_state"] == idt + 4200 and s["descriptor_tables_observation_end"] ==
            s["descriptor_activation_state"] == idt + 4216 and
            idt + 4248 <= s["user_first"] == 0x427000 < s["boot_stack"] and
            s["activation_state"] == 0x4C14D0, "unexpected table, observation or reserved layout")
    loads = [row for row in image["segments"] if row["type"] == 1 and row["flags"] == 6]
    require(len(loads) == 1 and loads[0]["physical"] + loads[0]["file_bytes"] <= idt and
            s["activation_state"] + 32 <= loads[0]["physical"] + loads[0]["memory_bytes"],
            "activation observations outside zero-filled writable extent")
    require("descriptors_call_site" not in s and "activation_start_call_site" not in s,
            "old table caller present")


def bind(image, s):
    bind_roots(image, s)
    start = s["descriptor_activate_arguments_site"]
    code = bytearray()

    def rel(prefix, name):
        code.extend(prefix)
        code.extend(struct.pack("<i", s[name] - start - len(code) - 4))

    rel(b"\x48\x8d\x3d", "descriptor_request")
    code.extend(b"\xbe" + struct.pack("<I", 2136))
    rel(b"\x48\x8d\x15", "idt")
    code.extend(b"\xb9" + struct.pack("<I", 4248))
    rel(b"\x4c\x8d\x05", "gdt")
    code.extend(b"\x41\xb9" + struct.pack("<I", 72))
    require(start + len(code) == s["descriptor_activate_call_site"], "descriptor argument span differs")
    rel(b"\xe8", SYMBOL)
    require(start + len(code) == s["descriptor_activate_call_return"], "descriptor call differs")
    code.extend(b"\x48\x85\xc0")
    rel(b"\x0f\x85", "fatal_status")
    require(start + len(code) == s["descriptor_activate_return"] == s["memory_rsp_capture_site"] and
            binding.section_bytes(image, start, len(code)) == code, "descriptor guard or capture differs")
