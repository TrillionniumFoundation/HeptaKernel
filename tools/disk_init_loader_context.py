# SPDX-License-Identifier: GPL-2.0-only
"""Retire the five loader aliases before transferring the context request in HIA."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import COMPILER, ROOT, digest, require, run
from disk_init_snapshot_import import alias
import check_disk_init_fault_stack as binding
from virtio_blk_legacy_support import elf

SYMBOL = "native_disk_init_loader_context"
VIEWS = "native_disk_init_loader_views"
VIEW_ENTRY = ROOT / "src/disk_init_loader_views.inc.hepta"
PREVIOUS = "native_disk_init_loader_alias_retire_start"
SOURCE = ROOT / "src/disk_init_loader_context.inc.hepta"
RETIRE = ROOT / "src/disk_init_loader_alias_retire_start.hepta"
RETIRE_SHA = "1a6c169a1e9fbfd7df9df7fb0101642e31c869e0f5a898aae6eea779c40b03b8"
PARENT = "26ba471f8e976c25ba2a04c75da234dfb483e14cd34f7be26655c222e57a075a"


def source(views=False):
    old = RETIRE.read_bytes()
    require(sha256(old).hexdigest() == RETIRE_SHA, "alias retirement source changed")
    header, private = old.split(b"fn f0(", 1)
    caller = SOURCE.read_bytes()
    if views:
        require(caller.startswith(b"fn f0("), "lost context transfer")
        caller = VIEW_ENTRY.read_bytes() + caller.replace(b"fn f0(", b"fn loader_context_copy(", 1)
    return header + caller + b"fn loader_context_retire(" + private


def private_binding(original, obj, *, views=False):
    require(digest(original) == PARENT, "unexpected alias retirement object")
    prior, new = elf(original.read_bytes()), elf(obj.read_bytes())
    old = prior["sections"][".text"]["data"][:prior["symbols"][PREVIOUS]["value"]]
    end = new["symbols"][VIEWS if views else SYMBOL]["value"]
    first = end - len(old)
    code = new["sections"][".text"]["data"]
    require(first > 0 and code[first:end] == old, "retirement implementation changed")
    calls = [i for i in range(first - 4)
             if code[i] == 0xe8 and i + 5 + struct.unpack_from("<i", code, i + 1)[0] == first]
    require(len(calls) == 1, "expected one private alias retirement call")
    return dict(retire_offset=first, retire_return=calls[0] + 5,
                retire_bytes=len(old), retire_sha256=sha256(old).hexdigest())


def compile_loader(output, compiler, objects, *, views=False, writer=None):
    compiler = compiler.resolve(strict=True)
    lock = json.loads((ROOT / "compatibility/hia-kernel-toolchain-lock.json").read_bytes())
    require(digest(compiler) == lock["compiler_sha256"] == COMPILER, "wrong loader compiler")
    old = run(compiler, input=RETIRE.read_bytes(), cwd=output, env={"PATH": ""})
    previous = alias(output, old, "loader-original", PREVIOUS, writer=writer)
    require(digest(previous) == digest(objects[99]) == PARENT, "original retirement was not reproduced")
    data = source(views)
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw and raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == COMPILER and source(views) == data, "unstable loader compilation")
    obj = alias(output, raw, "loader-context", VIEWS if views else SYMBOL, writer=writer)
    (output / "loader-context.hepta").write_bytes(data)
    return obj, dict(source_sha256=sha256(data).hexdigest(), object_sha256=digest(obj),
                     compiler_sha256=COMPILER, previous_sha256=PARENT,
                     **private_binding(objects[99], obj, views=views))


def compose(assembly):
    first, after = "loader_alias_retire_arguments_site:", "anon_stack_arguments_site:"
    require(assembly.count(first) == assembly.count(after) == 1, "lost loader handoff")
    left, right = assembly.index(first), assembly.index(after)
    old = assembly[left:right]
    require(old.count("    call ") == old.count("    call " + PREVIOUS + "\n") ==
            old.count("context_request_copy_site:") == old.count("    rep movsq\n") == 1,
            "unexpected loader or copy transport")
    return assembly[:left] + """loader_context_arguments_site:
    leaq user_context_request(%rip),%rdi
    movl $80,%esi
loader_context_call_site:
    call native_disk_init_loader_context
loader_context_call_return:
    testq %rax,%rax
    jne fatal_status
loader_alias_retire_guard_return:
""" + assembly[right:]


def bind(image, s):
    require(s["paging_request"] == 0x40E000 and s["pml4"] == 0x41F000 and
            s["loader_alias_retire_state"] == 0x4C1630 and s["loader_alias_retire_receipt"] == 0x4C1640 and
            s["context_request_copy"] == 0x400270 and
            0x100000 <= s["user_context_request"] <= 0x400000 - 80 and s["user_context_request"] % 8 == 0,
            "loader or context geometry differs")
    start = s["loader_context_arguments_site"]
    require(start == s["elf_pages_guard_return"] and "loader_alias_retire_call_site" not in s and
            "context_request_copy_site" not in s, "duplicate or misplaced loader transport")
    code = bytearray(b"\x48\x8d\x3d" + struct.pack("<i", s["user_context_request"] - start - 7))
    code.extend(b"\xbe" + struct.pack("<I", 80))
    require(start + len(code) == s["loader_context_call_site"], "loader arguments differ")
    code.extend(b"\xe8" + struct.pack("<i", s[SYMBOL] - start - len(code) - 5))
    require(start + len(code) == s["loader_context_call_return"], "loader call differs")
    code.extend(b"\x48\x85\xc0\x0f\x85")
    code.extend(struct.pack("<i", s["fatal_status"] - start - len(code) - 4))
    require(start + len(code) == s["loader_alias_retire_guard_return"] == s["anon_stack_arguments_site"]
            and binding.section_bytes(image, start, len(code)) == code, "retirement return guard differs")
