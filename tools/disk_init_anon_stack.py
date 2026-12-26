# SPDX-License-Identifier: GPL-2.0-only
"""Link the HIA anonymous-memory initializer and first user stack through contract 5."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import anoncall_contract as contract
import disk_init_vm_frame_build_support as vm
from hia_link_views_support import abi_records

SYMBOL = "native_disk_init_anon_stack"
INNER = "native_disk_init_anon_start"
INIT = "native_disk_init_anon_init"
STACK = "native_disk_init_stack_start"
PROVIDER = "native_disk_exec_stack"
SOURCE = ROOT / "src/disk_init_anon_stack.inc.hepta"
ANON = ROOT / "src/disk_init_anon_start.hepta"
ANON_SHA = "fe49863909dbea08cf2825a8c5a1b6e6d0968af7b47ec62ad8c79d6644ee1954"
COMPILER = "73196576952764fbe49bc92a97fd451590a05608049008692fbf4260d739d594"
PINNED = {
    31: "68c749a016577de8e7c47b5ceccf75083658678efbf1ffaf630bcb78bae51257",
    63: "7ae28a6d2a7dafaa9beab69c44d3f5dff0e3ec69dce12dc94d1e0d52823b30c0",
    82: "890b6f1d84a728e7b28bf9d2a240af8ca0b1ce3f003b4aa42ef09ac0f71a87be",
    85: "adb76bbaf54e8971ee735cff6a1858a94dfe190c734035a258ea4fd4d433bd9e",
}
PRIOR_IMPORTS = {INIT: ([6, 6, 7], 1, 30, 1)}
PRIOR_EXPORTS = {INNER: ([7, 7], 1, 30, 0)}
IMPORTS = {**PRIOR_IMPORTS, STACK: ([7, 7, 7], 1, 14, 1)}
EXPORTS = {SYMBOL: ([7, 7, 7], 1, 30, 0)}


def source():
    old = ANON.read_bytes()
    require(sha256(old).hexdigest() == ANON_SHA, "anonymous initialization source changed")
    header, body = old.split(b"fn ", 1)
    return header.replace(INNER.encode(), SYMBOL.encode()) + SOURCE.read_bytes() + b"fn " + body


def compile_owner(output, compiler, objects):
    compiler = compiler.resolve(strict=True)
    lock = json.loads((ROOT / "compatibility/hia-anoncall/toolchain-lock.json").read_bytes())
    require(digest(compiler) == lock["compiler_sha256"] == COMPILER, "wrong Anon-call compiler")
    require(all(digest(objects[i]) == expected for i, expected in PINNED.items()), "provider differs")
    previous = run(compiler, input=ANON.read_bytes(), cwd=output, env={"PATH": ""})
    require(previous == objects[85].read_bytes(), "original anonymous initializer differs")
    data = source()
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw and raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == COMPILER and source() == data, "unstable Anon-call inputs or outputs")
    observed = contract.inspect_object(raw, imports=IMPORTS, exports=EXPORTS)
    ordinary = contract.bind_ordinary_providers(observed, abi_records(objects[82]))
    require([row["name"] for row in ordinary] == [STACK], "ordinary stack binding differs")
    provider = vm.contract.inspect_object(objects[63].read_bytes(), imports=vm.IMPORTS, exports=vm.EXPORTS)
    incoming, = [r for r in observed["records"] if r["name"] == INIT and r["kind"] == 1]
    outgoing, = [r for r in provider["records"] if r["name"] == INIT and r["kind"] == 2]
    require(incoming["contract"] == 5 and outgoing["contract"] == 3 and
            all(incoming[k] == outgoing[k] for k in ("parameters", "result", "effects", "register_words")),
            "VM initializer binding differs")
    (output / "anon-stack.hepta").write_bytes(data)
    obj = output / "anon-stack.o"
    obj.write_bytes(raw)
    return obj, dict(source_sha256=sha256(data).hexdigest(), compiler_sha256=COMPILER, ordinary_bindings=ordinary,
                     object_sha256=digest(obj), previous_sha256=PINNED[85], vm_sha256=PINNED[63],
                     stack_sha256=PINNED[82], stack_provider_sha256=PINNED[31])


def metadata(objects, pinned, images, obj):
    current = objects.index(obj)
    blocks = []
    for i, (path, expected) in enumerate(zip(objects, pinned, strict=True)):
        raw = path.read_bytes()
        require(sha256(raw).hexdigest() == expected, "changed Anon-call input")
        parsed = contract.elf(raw)
        if contract.SECTION not in parsed["sections"]:
            continue
        require(i in (85, current), "unknown Anon-call contributor")
        if i == 85:
            contract.inspect_object(raw, imports=PRIOR_IMPORTS, exports=PRIOR_EXPORTS)
        else:
            contract.inspect_object(raw, imports=IMPORTS, exports=EXPORTS)
        blocks.append(parsed["sections"][contract.SECTION]["data"])
    require([len(x) for x in blocks] == [672, 992], "missing Anon-call metadata")
    records = b"".join(blocks)
    for image in images:
        section = image["sections"][contract.SECTION]
        require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
                section["data"] == records, "Anon-call metadata differs in the loaded image")
    return dict(metadata_sha256=sha256(records).hexdigest(), metadata_records=5, relocations=3)


def compose(assembly):
    first, after = "anon_init_arguments_site:", "user_context_arguments_site:"
    require(assembly.count(first) == assembly.count(after) == 1, "lost initializer or user context")
    left, right = assembly.index(first), assembly.index(after)
    require([row.strip()[5:] for row in assembly[left:right].splitlines()
             if row.startswith("    call ")] == [INNER, STACK], "old anonymous startup differs")
    return assembly[:left] + """anon_stack_arguments_site:
    leaq runtime_state(%rip),%rdi
    movl $69584,%esi
    leaq startup(%rip),%rdx
    movl $1216,%ecx
    movq user_memory_work+128(%rip),%r8
    movl $4096,%r9d
anon_stack_call_site:
    call native_disk_init_anon_stack
anon_stack_call_return:
    testq %rax,%rax
    jne fatal_status
""" + assembly[right:]


def bind(image, s):
    early, late = s["runtime_state"], s["startup"]
    require(early == 0x400070 and early + 3984 == s["system_context"] and
            early + 44944 == s["anon_context_end"] == s["pmm_work"] and
            early + 57232 == s["paging_request"] and early + 57296 == s["user_memory_work"] and
            early + 69584 == s["user_memory_work_end"] == s["frame_bridge_context"] < s["pml4"],
            "initialization or stack roots differ")
    require(late == 0x4C11D0 == s["fault_record"] + 256 > s["irq_top"] and
            s["stack_receipt"] == late + 72 and s["startup_end"] == late + 88 and
            s["anon_init_state"] == late + 1200 and late + 1216 == s["elf_envelope"] and
            "anon_init_call_site" not in s and "stack_call_site" not in s, "late observation layout differs")
    start = s["anon_stack_arguments_site"]
    require(start == s["loader_alias_retire_guard_return"], "unexpected pre-initialization code")
    code = bytearray()

    def rel(prefix, name, offset=0):
        code.extend(prefix)
        code.extend(struct.pack("<i", s[name] + offset - start - len(code) - 4))

    rel(b"\x48\x8d\x3d", "runtime_state")
    code.extend(b"\xbe" + struct.pack("<I", 69584))
    rel(b"\x48\x8d\x15", "startup")
    code.extend(b"\xb9" + struct.pack("<I", 1216))
    rel(b"\x4c\x8b\x05", "user_memory_work", 128)
    code.extend(b"\x41\xb9" + struct.pack("<I", 4096))
    require(start + len(code) == s["anon_stack_call_site"], "claimed stack page transport differs")
    rel(b"\xe8", SYMBOL)
    require(start + len(code) == s["anon_stack_call_return"], "anonymous stack call differs")
    code.extend(b"\x48\x85\xc0")
    rel(b"\x0f\x85", "fatal_status")
    require(start + len(code) == s["user_context_arguments_site"] and
            binding.section_bytes(image, start, len(code)) == code, "anonymous stack return guard differs")
