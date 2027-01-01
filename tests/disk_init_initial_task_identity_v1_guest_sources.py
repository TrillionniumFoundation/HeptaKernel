#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author raw inputs for the boot-owned initial-task identity guest.

This producer supplies no expected PID, errno, rusage bytes, or exit result.
It observes complete user-return frames and output guards. The terminal raw
exit syscall has a user pause fallback so an unexpected return remains visible.
The independent oracle derives every expected result from the bound runtime.
"""
from __future__ import annotations

import secrets
import struct
import time
from pathlib import Path

import disk_init_runtime_support as support

MASK = (1 << 64) - 1
CODE, STACK, DATA = 0x40000000, 0x40002000, 0x40004000
DATA_BYTES, USER_RSP = 16384, 0x40002f40
RESULT_OFFSET, SCRATCH_OFFSET = 512, 14976
COUNTER_OFFSET, DONE_OFFSET = 15200, 15208
GUARD_OFFSET, GUARD_BYTES, OUTPUT_OFFSET = 8224, 208, 8256
TAIL_OFFSET, TAIL_BYTES, PARTIAL_OFFSET = 16256, 128, 16320
HISTORY_OFFSET, HISTORY_STRIDE = 9008, 336
R15 = 0xa1b2c3d4e5f60718


def stimulus(variant):
    assert variant in ("a", "b")
    fake_pid = 0xfeedc0de24681357 if variant == "a" else 0xfedcba9876543210
    fake_pointer = 0xbad0facefffffff0 if variant == "a" else 0x80001234abcd9876
    exit_number = 60 if variant == "a" else 231
    exit_status = 0x12345678000000d3 if variant == "a" else 0xfedcba98ffffff92
    rows = [
        ("identity-getpid", 39, fake_pid, fake_pointer),
        ("identity-gettid", 186, fake_pid ^ 0x13579bdf, fake_pointer),
        ("identity-getppid", 110, fake_pid ^ 0x2468ace0, fake_pointer),
        ("identity-getpid-high-number", 0x1122334400000027, fake_pid ^ 0x400000001, fake_pointer),
        ("identity-gettid-high-number", 0xffeeddcc000000ba, fake_pid ^ 0x800000002, fake_pointer),
        ("identity-getppid-high-number", 0x800000010000006e, fake_pid ^ 0x1000000003, fake_pointer),
        ("children-between-identity-queries", 98, MASK, DATA + OUTPUT_OFFSET),
        ("identity-getpid-after-children", 39, fake_pid ^ 0x2000000004, fake_pointer),
        ("children-noncanonical-low32-valid", 98, MASK, 0x0000800040006040),
        ("identity-gettid-after-bad-child-pointer", 186, fake_pid ^ 0x4000000005, fake_pointer),
        ("self-retained", 98, 0, DATA + OUTPUT_OFFSET),
        ("identity-getppid-after-self", 110, fake_pid ^ 0x8000000006, fake_pointer),
        ("thread-retained", 98, 1, DATA + OUTPUT_OFFSET),
        ("children-high-number-and-who", 0x1122334400000062, 0x11223344ffffffff, DATA + OUTPUT_OFFSET),
        ("identity-getpid-before-exit", 39, fake_pid ^ 0x10000000007, fake_pointer),
        ("identity-gettid-before-exit", 186, fake_pid ^ 0x20000000008, fake_pointer),
        ("terminal-exit" if variant == "a" else "terminal-exit-group",
         exit_number, exit_status, fake_pointer),
    ]
    return [
        dict(index=i, label=label, nr=nr, rdi=argument0, rsi=argument1,
             rdx=0x73a9000000000000 + i, r10=0x1942000000000000 + i,
             r8=0x2873000000000000 + i, r9=0x3964000000000000 + i)
        for i, (label, nr, argument0, argument1) in enumerate(rows)
    ]

def user_program(output, frozen, variant, *, probe_address=None):
    assert variant in ("a", "b") and time.monotonic_ns() > frozen
    output = Path(output)
    output.mkdir()
    rows = stimulus(variant)
    assert len(rows) == 17 and HISTORY_OFFSET + len(rows) * HISTORY_STRIDE <= SCRATCH_OFFSET
    nonce, token = secrets.randbits(64), secrets.randbits(64) | 1
    data = secrets.token_bytes(256)
    dollar = "$"
    registers = ("r15", "r14", "r13", "r12", "r11", "r10", "r9", "r8",
                 "rsi", "rdi", "rbp", "rdx", "rcx", "rbx", "rax")
    capture = "\n".join(
        f"    movq %{name},USER_SCRATCH+{8 * i}"
        for i, name in enumerate(registers))
    table = "\n".join(
        "    .quad " + ",".join(str(row[name]) for name in
                               ("nr", "rdi", "rsi", "rdx", "r10", "r8", "r9"))
        for row in rows)
    source = f"""/* Raw guest stimuli and user-owned observation storage only. */
.set USER_DATA,{DATA}
.set USER_RESULTS,{DATA + RESULT_OFFSET}
.set USER_SCRATCH,{DATA + SCRATCH_OFFSET}
.set USER_COUNTER,{DATA + COUNTER_OFFSET}
.set USER_DONE,{DATA + DONE_OFFSET}
.set USER_GUARD,{DATA + GUARD_OFFSET}
.set USER_TAIL,{DATA + TAIL_OFFSET}
.set USER_HISTORY,{DATA + HISTORY_OFFSET}
.section .text,"ax",@progbits
.global _start,user_page,user_syscall,user_return,user_pause,user_pause_end,user_plan
_start:
user_page:
    movabsq {dollar}{nonce},%rax
    movl {dollar}USER_DATA,%edi
    movl {dollar}32,%ecx
1:  rolq {dollar}7,%rax
    xorq (%rdi),%rax
    addq {dollar}8,%rdi
    loop 1b
    movq USER_DATA+256,%r8
    movq %r8,USER_DATA+288
    movq %rsp,USER_DATA+264
    movq 104(%rsp),%rsi
    movq %rsi,USER_DATA+272
    movq 40(%rsp),%rdx
    movq %rdx,USER_DATA+280
    xorq %rsi,%rax
    movq %rax,USER_DATA+256
    movabsq {dollar}{token},%rax
    movq %rax,USER_DATA+296
    movq (%rsp),%rax
    movq %rax,USER_DATA+304
    movq 8(%rsp),%rsi
    movq %rsi,USER_DATA+312
    movq (%rsi),%rax
    movq %rax,USER_DATA+320
    movzwl 8(%rsi),%eax
    movw %ax,USER_DATA+328
user_loop:
    cld
    movabsq {dollar}0xa5a5a5a5a5a5a5a5,%rax
    movl {dollar}USER_GUARD,%edi
    movl {dollar}26,%ecx
    rep stosq
    movabsq {dollar}0xb6b6b6b6b6b6b6b6,%rax
    movl {dollar}USER_TAIL,%edi
    movl {dollar}16,%ecx
    rep stosq
    movq USER_COUNTER,%r13
    imulq {dollar}56,%r13,%rbx
    leaq user_plan(%rip),%rax
    addq %rax,%rbx
    movabsq {dollar}{R15},%r15
    movabsq {dollar}{nonce},%r14
    movabsq {dollar}{token},%r12
    movl {dollar}USER_HISTORY,%ebp
    movq 8(%rbx),%rdi
    movq 16(%rbx),%rsi
    movq 24(%rbx),%rdx
    movq 32(%rbx),%r10
    movq 40(%rbx),%r8
    movq 48(%rbx),%r9
    movq (%rbx),%rax
    pushq {dollar}0x202
    popfq
user_syscall:
    syscall
user_return:
{capture}
    leaq user_return(%rip),%rax
    movq %rax,USER_SCRATCH+120
    movw %cs,%ax
    movzwl %ax,%eax
    movq %rax,USER_SCRATCH+128
    pushfq
    popq %rax
    movq %rax,USER_SCRATCH+136
    movq %rsp,USER_SCRATCH+144
    movw %ss,%ax
    movzwl %ax,%eax
    movq %rax,USER_SCRATCH+152
    movq USER_COUNTER,%rdi
    imulq {dollar}160,%rdi,%rdi
    addq {dollar}USER_RESULTS,%rdi
    movl {dollar}USER_SCRATCH,%esi
    movl {dollar}20,%ecx
    rep movsq
    movq USER_COUNTER,%rdi
    imulq {dollar}{HISTORY_STRIDE},%rdi,%rdi
    addq {dollar}USER_HISTORY,%rdi
    movl {dollar}USER_GUARD,%esi
    movl {dollar}26,%ecx
    rep movsq
    movl {dollar}USER_TAIL,%esi
    movl {dollar}16,%ecx
    rep movsq
    incq USER_COUNTER
    cmpq {dollar}{len(rows)},USER_COUNTER
    jb user_loop
    movabsq {dollar}{token},%rax
    movq %rax,USER_DONE
user_pause:
    pause
    jmp user_pause
user_pause_end:
.balign 8
user_plan:
{table}
.section .note.GNU-stack,"",@progbits
"""
    if probe_address is not None:
        assert type(probe_address) is int and 0 < probe_address < 0xc01000 and probe_address % 4096 == 0
        source = source.split("user_loop:\n", 1)[0] + f"""    movabsq {dollar}{probe_address},%rbx
    movabsq {dollar}0x61728394a5b6c7d8,%rax
    pushq {dollar}0x202
    popfq
.global user_probe,user_probe_after
user_probe:
    movb (%rbx),%al
user_probe_after:
    movabsq {dollar}{token},%rax
    movq %rax,USER_DONE
user_pause:
    pause
    jmp user_pause
user_pause_end:
.section .note.GNU-stack,"",@progbits
"""
    source_path = output / "user.S"
    obj, linked = output / "user.o", output / "user-linked.elf"
    source_path.write_text(source)
    commands = []
    support.fixtures.command(output, "assemble-user",
        ["as", "--64", "-o", obj, source_path], commands)
    entry_offset = 0x100 if variant == "a" else 0x180
    entry = CODE + entry_offset
    support.fixtures.command(output, "link-user",
        ["ld", "-nostdlib", "-z", "noexecstack", "-Ttext=" + hex(entry),
         "--entry=_start", "-o", linked, obj], commands)
    support.fixtures.command(output, "disassemble-user",
        ["objdump", "-dr", linked], commands)
    parsed = support.elf(linked.read_bytes())
    code = parsed["sections"][".text"]["data"]
    names = ("_start", "user_page", "user_pause", "user_pause_end") + (
        ("user_syscall", "user_return", "user_plan") if probe_address is None
        else ("user_probe", "user_probe_after"))
    symbols = {name: parsed["symbols"][name]["value"] for name in names}
    assert symbols["_start"] == symbols["user_page"] == entry
    assert entry_offset + len(code) <= 4096
    if probe_address is None:
        assert code[symbols["user_syscall"] - entry:symbols["user_return"] - entry] == b"\x0f\x05"
    else:
        assert code[symbols["user_probe"] - entry:symbols["user_probe_after"] - entry] == b"\x8a\x03"
    assert code[symbols["user_pause"] - entry:symbols["user_pause"] - entry + 2] == b"\xf3\x90"
    image = bytearray(4352)
    image[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<HHIQQQIHHHHHH", image, 16, 2, 62, 1, entry, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", image, 64, 1, 5, 0, CODE, CODE, entry_offset + len(code), 4096, 4096)
    struct.pack_into("<IIQQQQQQ", image, 120, 1, 6, 4096, DATA, DATA, 256, DATA_BYTES, 4096)
    image[entry_offset:entry_offset + len(code)] = code
    image[4096:] = data
    assert support.disk.elf_oracle.reference(bytes(image)) == 0
    path = output / "init.elf"
    path.write_bytes(image)
    computed = nonce
    for word, in struct.iter_unpack("<Q", data):
        computed = ((computed << 7) | (computed >> 57)) & MASK
        computed ^= word
    computed ^= entry
    result = dict(
        path=str(path), bytes=len(image), sha256=support.sha(bytes(image)),
        variant=variant, entry=entry, entry_offset=entry_offset, symbols=symbols,
        nonce=nonce, token=token, expected_hash=computed,
        actual_syscall_goal=len(rows) if probe_address is None else 0,
        plan=rows if probe_address is None else [], probe_address=probe_address,
        data_sha256=support.sha(data), code_sha256=support.sha(code),
        code_bytes=len(code), code_file_bytes=entry_offset + len(code),
        source=support.identity(source_path), object=support.identity(obj),
        linked=support.identity(linked), bad_magic=False, elf_kind=2,
        created_monotonic_ns=time.monotonic_ns(), frozen_monotonic_ns=frozen,
        initial_rsp=USER_RSP, initial_argc=1, initial_argv0="/bin/init",
        initial_argv0_address=STACK + 4032,
        output_record_bytes=144, guard_window_bytes=GUARD_BYTES,
        partial_window_bytes=TAIL_BYTES,
        history_offset=HISTORY_OFFSET, history_stride=HISTORY_STRIDE,
        completion=("terminal raw exit syscall; an unexpected return reaches the user pause loop"
                    if probe_address is None else
                    "CPL3 supervisor-page read; an unexpected success reaches the user pause loop"),
        terminal_call=rows[-1] if probe_address is None else None,
        full_frame_record_capacity=len(rows),
        commands=commands)
    support.write_json(output / "program.json", result)
    return result
