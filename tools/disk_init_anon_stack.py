# SPDX-License-Identifier: GPL-2.0-only
"""Link the HIA anonymous-memory initializer and first user stack through contract 5."""
from hashlib import sha256
import json
import struct

import disk_init_native_callback as native_callback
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
CONTEXT_SOURCE = ROOT / "src/disk_init_anon_context.inc.hepta"
CONTEXT = "native_disk_init_context_start"
CONSTRUCTOR = "native_disk_init_user_context"
ANON = ROOT / "src/disk_init_anon_start.hepta"
ANON_SHA = "fe49863909dbea08cf2825a8c5a1b6e6d0968af7b47ec62ad8c79d6644ee1954"
COMPILER = "73196576952764fbe49bc92a97fd451590a05608049008692fbf4260d739d594"
PINNED = {
    31: "68c749a016577de8e7c47b5ceccf75083658678efbf1ffaf630bcb78bae51257",
    63: "7ae28a6d2a7dafaa9beab69c44d3f5dff0e3ec69dce12dc94d1e0d52823b30c0",
    82: "890b6f1d84a728e7b28bf9d2a240af8ca0b1ce3f003b4aa42ef09ac0f71a87be",
    85: "adb76bbaf54e8971ee735cff6a1858a94dfe190c734035a258ea4fd4d433bd9e",
}
CONTEXT_PINNED = {
    52: "f63c1af8dcaf0ddcfc0b93bf8c11e6ccd4b8df8999dc07720cc0f31003c4b472",
    83: "c0830a098e5606a4b6d1e6ff8c7e03488041cdafc1fde359b8b95790bd2e443a",
}
PRIOR_IMPORTS = {INIT: ([6, 6, 7], 1, 30, 1)}
PRIOR_EXPORTS = {INNER: ([7, 7], 1, 30, 0)}
IMPORTS = {**PRIOR_IMPORTS, STACK: ([7, 7, 7], 1, 14, 1)}
EXPORTS = {SYMBOL: ([7, 7, 7], 1, 30, 0)}


def imports(context):
    return {**IMPORTS, CONTEXT: ([6, 7], 1, 14, 1)} if context else IMPORTS


PREPARE = ROOT / "src/disk_init_prepare_anon.inc.hepta"
PREPARE_SHA = "2ffe8ad8208dd88887a16cb48d6abc5b3d79693809c584cf884e33ff443e5436"


def source(context=False, *, prepared=False):
    old = ANON.read_bytes()
    require(sha256(old).hexdigest() == ANON_SHA, "anonymous initialization source changed")
    header, body = old.split(b"fn ", 1)
    entry = CONTEXT_SOURCE if context else SOURCE
    data = header.replace(INNER.encode(), SYMBOL.encode()) + entry.read_bytes() + b"fn " + body
    if not prepared:
        return data
    require(context, "prepared user entry needs a context")
    # Keep the stack and context subcalls off the live VM initializer frame.
    a, b, c, e, f = [data.index(token) for token in (
        b"block anon(", b"block stack(", b"block invalid(", b"fn native_disk_init_anon_start(", b"fn anon_start_read_word(")]
    signature = b"fn prepare_anon_context(boot:mutbuf,image:mutbuf,admitted:mutbuf) -> (u64) effects(read,write,trap) entry(start)\n"
    result = (data[:a] + PREPARE.read_bytes() + data[c:e] + signature +
              data[b:c].replace(b"block stack(", b"block start(", 1) + b"end\n" + data[f:])
    require(sha256(result).hexdigest() == PREPARE_SHA, "anonymous preparation source differs")
    return result


def compile_owner(output, compiler, objects, *, context=False, prepared=False, short_vm_frame=False, slot_vm_frame=False):
    compiler = compiler.resolve(strict=True)
    lock = json.loads((ROOT / "compatibility/hia-anoncall/toolchain-lock.json").read_bytes())
    require(digest(compiler) == lock["compiler_sha256"] == COMPILER, "wrong Anon-call compiler")
    pins = dict(PINNED)
    require(not slot_vm_frame or short_vm_frame, "VM slot provider without short parent")
    if short_vm_frame:
        if slot_vm_frame:
            import disk_init_slot_vm_frame as vm_frame
        else:
            import disk_init_short_vm_frame as vm_frame
        require(objects[63] == output / vm_frame.DIRECTORY / vm_frame.NAME and
                digest(output / "native" / vm_frame.NAME) == pins[63] == vm_frame.PREVIOUS,
                "wrong archived VM frame")
        pins[63] = vm_frame.ACTIVE
    require(all(digest(objects[i]) == expected for i, expected in pins.items()), "provider differs")
    previous = run(compiler, input=ANON.read_bytes(), cwd=output, env={"PATH": ""})
    require(previous == objects[85].read_bytes(), "original anonymous initializer differs")
    if context:
        require(all(digest(objects[i]) == v for i, v in CONTEXT_PINNED.items()), "context provider differs")
    data = source(context, prepared=prepared)
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw and raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == COMPILER and source(context, prepared=prepared) == data, "unstable Anon-call inputs or outputs")
    observed = contract.inspect_object(raw, imports=imports(context), exports=EXPORTS)
    providers = abi_records(objects[82])
    if context:
        providers += abi_records(objects[83])
    ordinary = contract.bind_ordinary_providers(observed, providers)
    require({row["name"] for row in ordinary} == ({STACK, CONTEXT} if context else {STACK}),
            "ordinary stack or context binding differs")
    provider = vm.contract.inspect_object(objects[63].read_bytes(), imports=vm.IMPORTS, exports=vm.EXPORTS)
    incoming, = [r for r in observed["records"] if r["name"] == INIT and r["kind"] == 1]
    outgoing, = [r for r in provider["records"] if r["name"] == INIT and r["kind"] == 2]
    require(incoming["contract"] == 5 and outgoing["contract"] == 3 and
            all(incoming[k] == outgoing[k] for k in ("parameters", "result", "effects", "register_words")),
            "VM initializer binding differs")
    (output / "anon-stack.hepta").write_bytes(data)
    obj = output / "anon-stack.o"
    obj.write_bytes(raw)
    info = dict(source_sha256=sha256(data).hexdigest(), compiler_sha256=COMPILER, ordinary_bindings=ordinary,
                object_sha256=digest(obj), previous_sha256=PINNED[85], vm_sha256=pins[63],
                stack_sha256=PINNED[82], stack_provider_sha256=PINNED[31])
    if context:
        info.update(context_sha256=CONTEXT_PINNED[83], context_provider_sha256=CONTEXT_PINNED[52])
    return obj, info


def metadata(objects, pinned, images, obj, *, context=False):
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
            contract.inspect_object(raw, imports=imports(context), exports=EXPORTS)
        blocks.append(parsed["sections"][contract.SECTION]["data"])
    require([len(x) for x in blocks] == [672, 1312 if context else 992], "missing Anon-call metadata")
    records = b"".join(blocks)
    for image in images:
        section = image["sections"][contract.SECTION]
        require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8) and
                section["data"] == records, "Anon-call metadata differs in the loaded image")
    return dict(metadata_sha256=sha256(records).hexdigest(), metadata_records=5 + context, relocations=3 + context)


def compose(assembly, *, context=False):
    first = "anon_init_arguments_site:"
    after = "user_context_guard_return:" if context else "user_context_arguments_site:"
    if context:
        anchor = "exec_fetch_context_end:"
        require(assembly.count(anchor) == 1, "lost context slot")
        assembly = assembly.replace(anchor, anchor + "\ncontext_request_copy: .fill 80,1,0")
    require(assembly.count(first) == assembly.count(after) == 1, "lost initializer or user context")
    left, right = assembly.index(first), assembly.index(after)
    calls = [INNER, STACK, CONTEXT] if context else [INNER, STACK]
    require([row.strip()[5:] for row in assembly[left:right].splitlines()
             if row.startswith("    call ")] == calls, "old anonymous startup differs")
    copy = """context_request_copy_site:
    cld
    leaq user_context_request(%rip),%rsi
    leaq context_request_copy(%rip),%rdi
    movl $10,%ecx
    rep movsq
""" if context else ""
    root, size = ("user_context", 1680) if context else ("startup", 1216)
    return assembly[:left] + copy + f"""anon_stack_arguments_site:
    leaq runtime_state(%rip),%rdi
    movl $69584,%esi
    leaq {root}(%rip),%rdx
    movl ${size},%ecx
    movq user_memory_work+128(%rip),%r8
    movl $4096,%r9d
anon_stack_call_site:
    call native_disk_init_anon_stack
anon_stack_call_return:
    testq %rax,%rax
    jne fatal_status
""" + assembly[right:]


def bind(image, s, *, context=False, loader=False, prepared=False, entrycall=False):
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
    start = s["context_request_copy_site" if context and not loader else "anon_stack_arguments_site"]
    require(start == s["loader_alias_retire_guard_return"], "unexpected pre-initialization code")
    code = bytearray()

    def rel(prefix, name, offset=0):
        code.extend(prefix)
        code.extend(struct.pack("<i", s[name] + offset - start - len(code) - 4))

    if context:
        require(s["context_request_copy"] == s["exec_fetch_context_end"] == early + 512 and
                s["context_request_copy"] + 80 <= s["system_context"] and
                s["user_context"] == 0x4C1000 == late - 464 and s["user_context_state"] == late + 800 and
                s["user_context_guard_return"] == s["syscall_start_arguments_site"] and
                "user_context_call_site" not in s, "context call or view geometry differs")
        expected = struct.pack("<10Q", 2, s["__kernel_start"], s["__kernel_end"], s[native_callback.name(s)],
                               s["syscall_stack"], s["syscall_top"], s["user_context"], 0,
                               s["native_disk_init_timer_irq"], s["irq_state"])
        require(binding.section_bytes(image, s["user_context_request"], 80, section=".rodata") == expected and
                binding.section_bytes(image, s["context_request_copy"], 80, section=".data") == bytes(80),
                "context request or destination differs")
    if "native_disk_init_bootflow" in s:
        from disk_init_bootflow import bind as bind_bootflow
        require(context and loader and prepared and entrycall, "incomplete bootflow context")
        return bind_bootflow(image, s)
    if context and not loader:
        code.extend(b"\xfc")
        rel(b"\x48\x8d\x35", "user_context_request")
        rel(b"\x48\x8d\x3d", "context_request_copy")
        code.extend(b"\xb9\x0a\x00\x00\x00\xf3\x48\xa5")
        require(start + len(code) == s["anon_stack_arguments_site"], "context copy differs")
    rel(b"\x48\x8d\x3d", "runtime_state")
    code.extend(b"\xbe" + struct.pack("<I", 69584))
    rel(b"\x48\x8d\x15", "user_context" if context else "startup")
    code.extend(b"\xb9" + struct.pack("<I", 1680 if context else 1216))
    rel(b"\x4c\x8b\x05", "user_memory_work", 128)
    code.extend(b"\x41\xb9" + struct.pack("<I", 4096))
    require(start + len(code) == s["anon_stack_call_site"], "claimed stack page transport differs")
    require(not entrycall or prepared, "user entry requires prepared stack")
    target = "native_disk_init_prepare_user" if prepared else SYMBOL
    rel(b"\xe8", "native_disk_init_user_entry" if entrycall else target)
    require(start + len(code) == s["anon_stack_call_return"], "anonymous stack call differs")
    code.extend(b"\x48\x85\xc0")
    rel(b"\x0f\x85", "fatal_status")
    require(start + len(code) == s["user_context_guard_return" if context else "user_context_arguments_site"] and
            binding.section_bytes(image, start, len(code)) == code, "anonymous stack return guard differs")
