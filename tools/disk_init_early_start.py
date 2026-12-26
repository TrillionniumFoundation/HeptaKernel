# SPDX-License-Identifier: GPL-2.0-only
"""Bind the five-view startup and its two pinned HIA providers."""
from hashlib import sha256
import json
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import disk_init_descriptor_admit as admit
import disk_init_resource_snapshot as snapshot
import earlycall_contract as contract

SOURCE = ROOT / "src/disk_init_early_start.hepta"
SOURCE_SHA = "5ade4a7c5704e0a1f35a6376265a8cde2292d139d092e88af608cc366699198b"
LOCK = ROOT / "compatibility/hia-earlycall/toolchain-lock.json"
LOCK_SHA = "44f9cd7ba0caee9a223bb010508cb65fcf95563f465cc4fda0636469c3d495db"
EXTERNAL = (contract.SYMBOL, contract.ADMIT, contract.RESOURCES)
PINS = (contract.OBJECT, admit.contract.OBJECT, snapshot.contract.OBJECTS[True])
SITES = ("early_start_arguments_site", "early_start_call_site", "early_start_call_return",
         "descriptor_activate_return", "snapshot_arguments_site")
READS = ((71, 16), (85, 24), (99, 32), (113, 40))
LIVE = "early_records_site"


def pins(initialized):
    return (contract.INITIALIZED_OBJECT, *PINS[1:]) if initialized else PINS


def source_paths():
    modules = (contract, admit, admit.contract, admit.capture, admit.tables, snapshot, snapshot.resource,
               snapshot.contract)
    return {Path(__file__).resolve(), SOURCE, LOCK, *(Path(module.__file__).resolve() for module in modules)}


def compile_owner(output, compiler, descriptor, resources, *, initialized=False):
    compiler = compiler.resolve(strict=True)
    require(digest(LOCK) == LOCK_SHA and digest(compiler) == json.loads(LOCK.read_bytes())["compiler_sha256"]
            == contract.COMPILER and (digest(descriptor), digest(resources)) == PINS[1:], "startup inputs differ")
    admit.contract.inspect_object(descriptor.read_bytes())
    snapshot.contract.inspect_object(resources.read_bytes(), True)
    data = SOURCE.read_bytes()
    require(sha256(data).hexdigest() == SOURCE_SHA, "early startup source changed")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == contract.COMPILER and digest(SOURCE) == SOURCE_SHA, "unstable early startup build")
    contract.inspect_object(raw)
    if initialized:
        import disk_init_early_records as records
        raw = records.compile_owner(output, compiler, raw)
    obj = output / "early-start.o"
    obj.write_bytes(raw)
    return obj


def compose(assembly):
    start, end = "descriptor_activate_arguments_site:", "snapshot_arguments_site:"
    require(assembly.count(start) == assembly.count(end) == 1, "missing startup boundaries")
    left, right = assembly.index(start), assembly.index(end)
    old = assembly[left:right]
    names = [line.strip()[5:] for line in old.splitlines() if line.startswith("    call ")]
    require(names == list(EXTERNAL[1:]) and old.count("    jne fatal_status") == 2 and
            old.count("boot_resources_owns_phase:") == 1, "unexpected startup calls")
    return assembly[:left] + """descriptor_activate_arguments_site:
memory_rsp_capture_site:
capture_admit_arguments_site:
early_start_arguments_site:
    xorl %edi,%edi
    leaq user_context_request(%rip),%rsi
    leaq __kernel_end(%rip),%rdx
    movl $0x5df000,%ecx
    subq %rdx,%rcx
    leaq gdt(%rip),%r8
    movq %rsp,%r9
    subq %r8,%r9
    subq $65536,%r9
    movl $256,%r10d
    pushq %r10
    movl $CTX,%r10d
    pushq %r10
    movl $464,%r10d
    pushq %r10
    leaq paging_receipt(%rip),%r10
    pushq %r10
early_start_call_site:
    call native_disk_init_early_start
early_start_call_return:
    addq $32,%rsp
    testq %rax,%rax
    jne fatal_status
descriptor_activate_return:
boot_resources_owns_phase:
""" + assembly[right:]


def bind(image, s):
    require((LIVE in s) == (LIVE in image["symbols"]), "early record profile differs")
    if LIVE in s:
        import disk_init_early_records as records
        records.bind(image, s)
    if "native_disk_init_bootflow" in s:
        from disk_init_bootflow import bind as bind_bootflow
        return bind_bootflow(image, s)
    if "native_disk_init_pipeline" in s:
        from disk_init_pipeline import bind as bind_pipeline
        return bind_pipeline(image, s)
    admit.bind_roots(image, s)
    snapshot.resource.bind_roots(s)
    start, call, after, end, continuation = [s[name] for name in SITES]
    require(start == s["descriptor_activate_arguments_site"] and end == continuation == s["boot_resources_owns_phase"]
            and all(image["symbols"][key]["value"] == s[key] for key in (*SITES, *EXTERNAL))
            and not any(k in image["symbols"] for k in ("descriptor_activate_call_site", "capture_admit_call_site",
                     "boot_resources_arguments_site", "boot_resources_call_site", "boot_observe_admitted_call")),
            "early startup transport differs")
    code = bytearray(bytes.fromhex("31 ff"))

    def rel(opcode, target):
        code.extend(bytes.fromhex(opcode))
        code.extend(struct.pack("<i", s[target] - start - len(code) - 4))

    rel("48 8d 35", "user_context_request")
    rel("48 8d 15", "__kernel_end")
    code.extend(b"\xb9" + struct.pack("<I", 0x5DF000) + bytes.fromhex("48 29 d1"))
    rel("4c 8d 05", "gdt")
    code.extend(bytes.fromhex("49 89 e1 4d 29 c1 49 81 e9") + struct.pack("<I", 65536))
    for value in (256, s["CTX"], 464):
        code.extend(b"\x41\xba" + struct.pack("<I", value) + b"\x41\x52")
    rel("4c 8d 15", "paging_receipt")
    code.extend(bytes.fromhex("41 52"))
    require(start + len(code) == call, "early argument transport differs")
    rel("e8", contract.SYMBOL)
    require(start + len(code) == after, "early startup call differs")
    code.extend(bytes.fromhex("48 83 c4 20 48 85 c0"))
    rel("0f 85", "fatal_status")
    require(start + len(code) == end and binding.section_bytes(image, start, len(code)) == code,
            "early startup arguments or guard differ")


def verify(images, symbols, raw):
    require(digest(SOURCE) == SOURCE_SHA and digest(LOCK) == LOCK_SHA, "early startup source changed")
    returns = contract.bind_images(images, symbols, raw, initialized=LIVE in symbols)
    for image in images:
        bind(image, symbols)
        for offset, disp in READS:
            site = symbols[contract.SYMBOL] + offset
            require(binding.section_bytes(image, site, 7) == b"\x48\x8b\x85" + struct.pack("<I", disp),
                    "stack argument load changed")
    return returns


def bind_owners(images, symbols, rows):
    payloads = []
    for name, expected in zip(EXTERNAL, pins(LIVE in symbols), strict=True):
        owners = [row for row in rows if name in row["exports"]]
        require(len(owners) == 1 and owners[0]["object_sha256"] == expected and
                owners[0]["exports"][name] == symbols[name], "wrong early owner")
        raw = Path(owners[0]["path"]).read_bytes()
        require(sha256(raw).hexdigest() == expected, "early owner bytes differ")
        payloads.append(raw)
    admit.contract.bind_images(images, symbols, payloads[1])
    snapshot.contract.bind_images(images)
    return verify(images, symbols, payloads[0])
