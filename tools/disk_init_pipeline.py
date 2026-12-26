# SPDX-License-Identifier: GPL-2.0-only
"""Bind the seven-view pipeline and its two pinned HIA providers."""
from hashlib import sha256
import json
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import disk_init_early_start as initial
import disk_init_image_prepare as prepare
import pipeline_contract as contract

SOURCE = ROOT / "src/disk_init_pipeline.hepta"
SOURCE_SHA = "33f0d079210e9d01db59bc974b7fc092cbb6fd567da01f22658d2be52b3c40e3"
LOCK = ROOT / "compatibility/hia-pipeline/toolchain-lock.json"
LOCK_SHA = "8aaa6ee0cac9e3a5761d755e05b6a4b14855fbdd888643233757f40256e42dfb"
EXTERNAL = (contract.SYMBOL, contract.EARLY, contract.IMAGE)
PINS = (contract.OBJECT, initial.contract.OBJECT, prepare.contract.OBJECT)
SITES = ("pipeline_arguments_site", "pipeline_call_site", "pipeline_call_return",
         "loader_alias_retire_guard_return", "anon_stack_arguments_site")
READS = tuple((71 + i * 14, 16 + i * 8) for i in range(8))
BEGIN = ("descriptor_activate_arguments_site", "memory_rsp_capture_site", "capture_admit_arguments_site",
         "early_start_arguments_site")
END = ("descriptor_activate_return", "boot_resources_owns_phase", "snapshot_arguments_site",
       "snapshot_resources_guard_return", "import_arguments_site", "import_exec_arguments_site",
       "exec_result_arguments_site", "image_prepare_arguments_site")


def source_paths():
    return ({Path(__file__).resolve(), Path(contract.__file__).resolve(), SOURCE, LOCK} |
            initial.source_paths() | prepare.source_paths())


def pins(initialized):
    return (contract.OBJECT, initial.pins(initialized)[0], *PINS[2:])


def compile_owner(output, compiler, startup, image, *, initialized=False):
    compiler = compiler.resolve(strict=True)
    require(digest(LOCK) == LOCK_SHA and digest(compiler) == json.loads(LOCK.read_bytes())["compiler_sha256"]
            == contract.COMPILER and (digest(startup), digest(image)) == pins(initialized)[1:], "pipeline inputs differ")
    initial.contract.inspect_object(startup.read_bytes(), initialized=initialized)
    prepare.contract.inspect_object(image.read_bytes())
    data = SOURCE.read_bytes()
    require(sha256(data).hexdigest() == SOURCE_SHA, "pipeline source changed")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == contract.COMPILER and digest(SOURCE) == SOURCE_SHA, "unstable pipeline build")
    contract.inspect_object(raw)
    obj = output / "pipeline.o"
    obj.write_bytes(raw)
    return obj


def compose(assembly):
    start, end = BEGIN[0] + ":", SITES[3] + ":"
    require(assembly.count(start) == assembly.count(end) == 1, "missing pipeline boundaries")
    left, right = assembly.index(start), assembly.index(end)
    old = assembly[left:right]
    names = [line.strip()[5:] for line in old.splitlines() if line.startswith("    call ")]
    require(names == list(EXTERNAL[1:]) and old.count("    jne fatal_status") == 2 and
            old.count("boot_resources_owns_phase:") == 1, "unexpected pipeline calls")
    return assembly[:left] + """descriptor_activate_arguments_site:
memory_rsp_capture_site:
capture_admit_arguments_site:
early_start_arguments_site:
pipeline_arguments_site:
    xorl %edi,%edi
    leaq user_context_request(%rip),%rsi
    leaq __kernel_end(%rip),%rdx
    movl $0x5df000,%ecx
    subq %rdx,%rcx
    leaq gdt(%rip),%r8
    movq %rsp,%r9
    subq %r8,%r9
    subq $65536,%r9
    movl $20480,%r10d
    pushq %r10
    movl $USER_LOAD,%r10d
    pushq %r10
    movl $DISK_BYTES,%r10d
    pushq %r10
    movl $DISK,%r10d
    pushq %r10
    movl $256,%r10d
    pushq %r10
    movl $CTX,%r10d
    pushq %r10
    movl $66792,%r10d
    pushq %r10
    leaq startup(%rip),%r10
    pushq %r10
pipeline_call_site:
    call native_disk_init_pipeline
pipeline_call_return:
    addq $64,%rsp
    testq %rax,%rax
    jne fatal_status
descriptor_activate_return:
boot_resources_owns_phase:
snapshot_arguments_site:
snapshot_resources_guard_return:
import_arguments_site:
import_exec_arguments_site:
exec_result_arguments_site:
image_prepare_arguments_site:
""" + assembly[right:]


def bind(image, s):
    initial.admit.bind_roots(image, s)
    initial.snapshot.resource.bind_roots(s)
    prepare.execute.execute.bind_roots(s, imported=True)
    prepare.execute.bind(image, s, initialize=True)
    prepare.pages.bind_roots(image, s)
    contract.bind_nested(image, s)
    start, call, after, end, continuation = [s[name] for name in SITES]
    roots = ("gdt", "boot_top", "boot_stack", "user_context_request", "__kernel_end", "CTX",
             "DISK", "DISK_BYTES", "USER_LOAD", "startup", "exec_fetch_context", "paging_receipt")
    require(all(image["symbols"][key]["value"] == s[key] for key in
                (*SITES, *EXTERNAL, *BEGIN, *END, *roots, *initial.EXTERNAL, *prepare.EXTERNAL))
            and all(s[key] == start for key in BEGIN) and all(s[key] == end == continuation for key in END)
            and s["boot_stack"] - s["gdt"] == 184320 and s["boot_top"] - s["boot_stack"] == 65536
            and s["paging_receipt"] - s["startup"] == 656 and s["exec_fetch_context"] - s["gdt"] == 112
            and s["CTX"] == 0x5f0000 and s["USER_LOAD"] == 0x610000
            and not any(k in image["symbols"] for k in (
                "descriptor_activate_call_site", "capture_admit_call_site", "boot_resources_arguments_site",
                "boot_resources_call_site", "boot_observe_admitted_call", "early_start_call_site",
                "early_start_call_return", "image_prepare_call_site", "image_prepare_call_return",
                "exec_result_call_site", "pages_loader_call_site", "loader_context_call_site",
                "context_request_copy_site", "loader_alias_retire_call_site", "pages_call_site",
                "native_disk_init_loader_context")), "pipeline transport differs")
    code = bytearray(bytes.fromhex("31 ff"))

    def rel(opcode, target):
        code.extend(bytes.fromhex(opcode))
        code.extend(struct.pack("<i", s[target] - start - len(code) - 4))

    rel("48 8d 35", "user_context_request")
    rel("48 8d 15", "__kernel_end")
    code.extend(b"\xb9" + struct.pack("<I", 0x5DF000) + bytes.fromhex("48 29 d1"))
    rel("4c 8d 05", "gdt")
    code.extend(bytes.fromhex("49 89 e1 4d 29 c1 49 81 e9") + struct.pack("<I", 65536))
    for value in (20480, s["USER_LOAD"], s["DISK_BYTES"], s["DISK"], 256, s["CTX"], 66792):
        code.extend(b"\x41\xba" + struct.pack("<I", value) + b"\x41\x52")
    rel("4c 8d 15", "startup")
    code.extend(bytes.fromhex("41 52"))
    require(start + len(code) == call, "pipeline argument transport differs")
    rel("e8", contract.SYMBOL)
    require(start + len(code) == after, "pipeline call differs")
    code.extend(bytes.fromhex("48 83 c4 40 48 85 c0"))
    rel("0f 85", "fatal_status")
    require(start + len(code) == end and binding.section_bytes(image, start, len(code)) == code,
            "pipeline arguments or guard differ")


def verify(images, symbols, raw):
    require(digest(SOURCE) == SOURCE_SHA and digest(LOCK) == LOCK_SHA, "pipeline source changed")
    returns = contract.bind_images(images, symbols, raw)
    for image in images:
        bind(image, symbols)
        for offset, disp in READS:
            site = symbols[contract.SYMBOL] + offset
            require(binding.section_bytes(image, site, 7) == b"\x48\x8b\x85" + struct.pack("<I", disp),
                    "stack argument load changed")
    return returns


def bind_owners(images, symbols, rows):
    payloads = []
    for name, expected in zip(EXTERNAL, pins(initial.LIVE in symbols), strict=True):
        owners = [row for row in rows if name in row["exports"]]
        require(len(owners) == 1 and owners[0]["object_sha256"] == expected and
                owners[0]["exports"][name] == symbols[name], "wrong pipeline owner")
        raw = Path(owners[0]["path"]).read_bytes()
        require(sha256(raw).hexdigest() == expected, "pipeline owner bytes differ")
        payloads.append(raw)
    initial.contract.bind_images(images, symbols, payloads[1], initialized=initial.LIVE in symbols)
    prepare.contract.bind_images(images, symbols, payloads[2])
    return verify(images, symbols, payloads[0])
