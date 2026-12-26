# SPDX-License-Identifier: GPL-2.0-only
"""Link timer activation and success-only phase 11 publication through contract 10."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import timercall_contract as contract

SYMBOL = "native_disk_init_timer_handoff"
INNER = "native_disk_init_timer_activate"
TIMER = "native_disk_init_timer_start"
SOURCE = ROOT / "src/disk_init_timer_handoff.inc.hepta"
FIXED_SOURCE = ROOT / "src/disk_init_timer_roots.inc.hepta"
ACTIVATE = ROOT / "src/disk_init_timer_activate.hepta"
ACTIVATE_SHA = "0241034faa5f9a48dff1015b865cf207ad8c8d67f254d2598fb51d38c72bf580"
COMPILER = "04a20a8b458e8ce7fff5e1b87dc2adc4fd26998c024c3a2d656e6a0b509f4759"
PARENT = "210db95c1b08bd8906638c4cd20760285d68d0f5f392c0fbef8b612e21956cac"
PROVIDER = "59ceac9cdeb1c7e48ed3efff83c00f6e3fcef3891c25304e610b8b66bf28ba80"
IMPORTS = {TIMER: ([1, 1, 1], 1, 30, 1)}
EXPORTS = {SYMBOL: ([7, 7, 1, 1], 1, 30, 0)}
FIXED_EXPORTS = {SYMBOL: ([7, 7], 1, 30, 0)}
PREVIOUS = {INNER: ([7, 1, 1, 1], 1, 30, 0)}


def source(fixed=False):
    old = ACTIVATE.read_bytes()
    require(sha256(old).hexdigest() == ACTIVATE_SHA, "timer activation source changed")
    header, body = old.split(b"fn ", 1)
    entry = FIXED_SOURCE if fixed else SOURCE
    return header.replace(INNER.encode(), SYMBOL.encode()) + entry.read_bytes() + b"fn " + body


def compile_timer(output, compiler, *, fixed=False):
    compiler = compiler.resolve(strict=True)
    lock = json.loads((ROOT / "compatibility/hia-timercall/toolchain-lock.json").read_bytes())
    require(digest(compiler) == lock["compiler_sha256"] == COMPILER, "wrong Timer-call compiler")
    data = source(fixed)
    previous = run(compiler, input=ACTIVATE.read_bytes(), cwd=output, env={"PATH": ""})
    require(sha256(previous).hexdigest() == PARENT, "original timer coordinator differs")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw and raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == COMPILER and source(fixed) == data, "unstable Timer-call inputs or outputs")
    contract.inspect_object(raw, imports=IMPORTS, exports=FIXED_EXPORTS if fixed else EXPORTS)
    (output / "timer-handoff.hepta").write_bytes(data)
    obj = output / "timer-handoff.o"
    obj.write_bytes(raw)
    return obj


def metadata(objects, pinned, images, timer_object, *, fixed=False):
    require(pinned[43] == PROVIDER and pinned[98] == PARENT, "timer predecessor differs")
    current = objects.index(timer_object)
    blocks = []
    for i, (obj, expected) in enumerate(zip(objects, pinned, strict=True)):
        raw = obj.read_bytes()
        require(sha256(raw).hexdigest() == expected, "Timer-call inventory changed")
        parsed = contract.elf(raw)
        if contract.SECTION not in parsed["sections"]:
            continue
        require(i in (98, current), "unexpected Timer-call metadata contributor")
        current_exports = FIXED_EXPORTS if fixed else EXPORTS
        observed = contract.inspect_object(raw, imports=IMPORTS, exports=PREVIOUS if i == 98 else current_exports)
        require([r["target"] for r in observed["relocations"]] == [TIMER], "timer terminal differs")
        blocks.append(parsed["sections"][contract.SECTION]["data"])
    require([len(block) for block in blocks] == [672, 672], "missing Timer-call contributor")
    combined = b"".join(blocks)
    for image in images:
        section = image["sections"][contract.SECTION]
        require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
                section["data"] == combined, "ordered Timer-call metadata differs")
    return dict(metadata_sha256=sha256(combined).hexdigest(), metadata_records=4,
                relocations=2, provider_sha256=pinned[43], previous_sha256=pinned[98],
                compiler_sha256=COMPILER, source_sha256=sha256(source(fixed)).hexdigest(),
                object_sha256=pinned[current])


def compose(assembly, observe, *, fixed=False):
    start = "timer_activate_arguments_site:"
    after = "    leaq initial_frame(%rip),%rdi\nenter_call_site:"
    require(assembly.count(start) == assembly.count(after) == 1, "lost timer or user entry")
    first, last = assembly.index(start), assembly.index(after)
    original = assembly[first:last]
    names = [row.strip()[5:] for row in original.splitlines() if row.startswith("    call ")]
    expected = [INNER, "native_disk_init_boot_observe"] if observe else [INNER]
    require(names == expected and ("boot_observe_handoff_call:" if observe else "    PHASE 11") in original,
            "unexpected handoff sequence")
    roots = "" if fixed else """    leaq irq_state(%rip),%r8
    leaq gs_descriptor(%rip),%r9
"""
    marker = "timer_fixed_roots:\n" if fixed else ""
    return assembly[:first] + marker + f"""timer_activate_arguments_site:
timer_handoff_arguments_site:
    leaq timer_start_state(%rip),%rdi
    movl $16,%esi
    leaq runtime_state(%rip),%rdx
    movl $512,%ecx
{roots}timer_handoff_call_site:
    call native_disk_init_timer_handoff
timer_handoff_call_return:
    testq %rax,%rax
    jne fatal_status
""" + assembly[last:]


def bind(image, s, *, fixed=False):
    require(s["irq_top"] == s["gs_descriptor"] == 0x4C1000 and
            s["irq_state"] == 0x4C1500 and s["timer_start_state"] == s["irq_state"] + 256 and
            s["pmm_init_state"] == s["timer_start_state"] + 16 and
            s["runtime_state"] == 0x400070 and s["initial_frame"] == s["gs_descriptor"] + 32,
            "timer roots or IRQ top alias differ")
    require(not any(name.startswith(("boot_observe_handoff_", "timer_activate_call_")) for name in s),
            "duplicate handoff path")
    start = s["timer_handoff_arguments_site"]
    # The syscall stack verifier uses the start of timer setup as the
    # boundary immediately after its own successful setup guard.
    require(start == s["timer_activate_arguments_site"] == s["syscall_start_guard_return"],
            "unexpected instruction before timer setup")
    require((s.get("timer_fixed_roots") == start) if fixed else "timer_fixed_roots" not in s,
            "timer argument profile differs")
    code = bytearray()

    def rel(prefix, name):
        code.extend(prefix)
        code.extend(struct.pack("<i", s[name] - start - len(code) - 4))

    rel(b"\x48\x8d\x3d", "timer_start_state")
    code.extend(b"\xbe" + struct.pack("<I", 16))
    rel(b"\x48\x8d\x15", "runtime_state")
    code.extend(b"\xb9" + struct.pack("<I", 512))
    if not fixed:
        rel(b"\x4c\x8d\x05", "irq_state")
        rel(b"\x4c\x8d\x0d", "gs_descriptor")
    require(start + len(code) == s["timer_handoff_call_site"], "timer setup differs")
    rel(b"\xe8", SYMBOL)
    require(start + len(code) == s["timer_handoff_call_return"], "timer call differs")
    code.extend(b"\x48\x85\xc0")
    rel(b"\x0f\x85", "fatal_status")
    rel(b"\x48\x8d\x3d", "initial_frame")
    require(start + len(code) == s["enter_call_site"] and
            binding.section_bytes(image, start, len(code)) == code, "timer guard or frame differs")
