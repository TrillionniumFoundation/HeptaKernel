# SPDX-License-Identifier: GPL-2.0-only
"""Sequence page publication and success-only alias retirement through Load-call."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
from hia_link_views_support import abi_records
import loadcall_contract as contract
from loadcall_contract import SYMBOL, PAGES, VIEWS

SOURCE = ROOT / "src/disk_init_pages_loader.hepta"
LOCK = ROOT / "compatibility/hia-loadcall/toolchain-lock.json"


def compile_owner(output, compiler, objects, terminal):
    compiler = compiler.resolve(strict=True)
    require(digest(LOCK) == "4fd9860e3211f6b76cf930692ed247e4284e342352b81f970740c48dc767b3a1" and
            digest(compiler) == json.loads(LOCK.read_bytes())["compiler_sha256"] == contract.COMPILER,
            "wrong Load-call compiler")
    require(digest(objects[84]) == contract.PAGE_OBJECT and digest(terminal) == contract.VIEW_OBJECT,
            "unexpected page or loader implementation")
    exports = [row for row in abi_records(objects[84]) if row["kind"] == 2]
    require(exports == [dict(name=PAGES, kind=2, parameters=[7, 7, 7], result=1, effects=14,
                             register_words=6, symbol=2, calls=0, contract=1)], "page ABI differs")
    data = SOURCE.read_bytes()
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw and raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == contract.COMPILER and SOURCE.read_bytes() == data, "unstable Load-call build")
    record = contract.inspect_object(raw)
    obj = output / "pages-loader.o"
    obj.write_bytes(raw)
    return obj, dict(compiler_sha256=contract.COMPILER, object_sha256=contract.OBJECT,
                     source_sha256=sha256(data).hexdigest(), pages_sha256=contract.PAGE_OBJECT,
                     views_sha256=contract.VIEW_OBJECT, **record)


def compose(assembly):
    slot = "context_request_copy: .fill 80,1,0\n"
    start, end = "elf_pages_arguments_site:", "anon_stack_arguments_site:"
    require(assembly.count(start) == assembly.count(end) == assembly.count(slot) == 1,
            "lost ELF page boundaries or context slot")
    left, right = assembly.index(start), assembly.index(end)
    names = [line.strip()[5:] for line in assembly[left:right].splitlines() if line.startswith("    call ")]
    require(names == [PAGES, "native_disk_init_loader_context"], "old page/retirement path differs")
    caller = assembly[:left] + """elf_pages_arguments_site:
pages_loader_arguments_site:
    leaq runtime_state(%rip),%rdi
    movl $600,%esi
    leaq startup(%rip),%rdx
    movl $66792,%ecx
    movl $USER_LOAD,%r8d
    movl $20480,%r9d
pages_loader_call_site:
    call native_disk_init_pages_loader
pages_loader_call_return:
    testq %rax,%rax
    jne fatal_status
loader_alias_retire_guard_return:
""" + assembly[right:]
    return caller.replace(slot, slot + "loader_request_address: .quad user_context_request\n")


def bind_roots(image, s):
    require(s["paging_request"] == 0x40E000 and s["pml4"] == 0x41F000 and
            s["runtime_state"] == 0x400070 and s["startup"] == 0x4C11D0 and s["USER_LOAD"] == 0x610000 and
            s["loader_alias_retire_state"] == 0x4C1630 and s["loader_alias_retire_receipt"] == 0x4C1640 and
            s["context_request_copy"] == 0x400270 and s["loader_request_address"] == 0x4002C0 and
            0x100000 <= s["user_context_request"] <= 0x400000 - 80 and s["user_context_request"] % 8 == 0,
            "page, retirement or context geometry differs")
    require(binding.section_bytes(image, s["loader_request_address"], 8, section=".data")
            == struct.pack("<Q", s["user_context_request"]), "wrong context request pointer")


def bind(image, s):
    bind_roots(image, s)
    start = s["pages_loader_arguments_site"]
    require(start == s["elf_pages_arguments_site"] and not any(k in s for k in
            ("pages_call_site", "loader_context_call_site", "context_request_copy_site",
             "loader_alias_retire_call_site", "native_disk_init_loader_context")),
            "unexpected duplicate page or loader transport")
    code = bytearray()

    def rel(prefix, name):
        code.extend(prefix)
        code.extend(struct.pack("<i", s[name] - start - len(code) - 4))

    rel(b"\x48\x8d\x3d", "runtime_state")
    code.extend(b"\xbe" + struct.pack("<I", 600))
    rel(b"\x48\x8d\x15", "startup")
    code.extend(b"\xb9" + struct.pack("<I", 66792))
    code.extend(b"\x41\xb8" + struct.pack("<I", s["USER_LOAD"]) + b"\x41\xb9" + struct.pack("<I", 20480))
    require(start + len(code) == s["pages_loader_call_site"], "page loader arguments differ")
    rel(b"\xe8", SYMBOL)
    require(start + len(code) == s["pages_loader_call_return"], "page loader call differs")
    code.extend(b"\x48\x85\xc0")
    rel(b"\x0f\x85", "fatal_status")
    require(start + len(code) == s["loader_alias_retire_guard_return"] == s["anon_stack_arguments_site"]
            and binding.section_bytes(image, start, len(code)) == code, "page loader guard differs")
