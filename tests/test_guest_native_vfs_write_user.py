#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native writes after actual exec, including a hardware-unmapped input.

Only copied historical fixtures are specialized. NON-HIA test observers
snapshot mapped bytes and revoke one real PTE around the native call. This is
fault injection, not a user-copy/VMM implementation. Writes do not stage or
copy out the user window.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools"), str(ROOT)]
import test_guest_native_vfs_unified_router as transport
import test_guest_open_native as opening
import build_hia_linux_vfs_dispatch as build
from build_guest_open import run, sha, symbols

combo, raw, scenario = transport.combo, transport.raw, transport.scenario
U64, PREFIX_CALLS = transport.U64, transport.PREFIX_CALLS
SOURCE, EXPORT = "src/x86_vfs_write_user.hepta", "native_vfs_write_user"
OBSERVER = transport.OBSERVER
CASES = ("ok", "eager-user-load", "zero-extend-errno")
FIRST_WRITE = 40
SIZES = dict(transport.SIZES, D=13520, W=13520, F=9424)
CALLS = {
    40: ("write", 1, 1, 0x600800, 1, 0, -9, b""),
    41: ("write", 1, 4, 0x600800, 1, 0, -9, b""),
    42: ("write", 1, 2, 0, 0, 0, 0, b""),
    43: ("write", 1, 2, 1 << 47, 0, 0, -14, b""),
    44: ("write", 1, -1, 0x600800, 0, 0, -9, b""),
    45: ("write", 1, 2, 0, 1, 0, -14, b""),
}

# NON-HIA observation/injection. No reply or canonical VFS state is authored.
DIRECT_OBSERVER = r"""
.pushsection .text.boot,"ax",@progbits
.code64
write_user_direct:
    movq unified_counter(%rip), %rax
    movq %rax, unified_observation(%rip)
    movq gopen_phase(%rip), %rax
    movq %rax, unified_observation+8(%rip)
    movq gopen_state+9008(%rip), %rax
    movq %rax, unified_observation+72(%rip)
    leaq unified_call(%rip), %rax
    movq %rax, unified_observation+16(%rip)
    movq $224, unified_observation+24(%rip)
    movq $0x600000, unified_observation+32(%rip)
    movq $4096, unified_observation+40(%rip)
    leaq gopen_state(%rip), %rax
    movq %rax, unified_observation+48(%rip)
    movq $9024, unified_observation+56(%rip)
    movq $-1, unified_observation+64(%rip)
    call write_user_snapshot
    leaq write_user_mapping(%rip), %rdi
    movl $8, %ecx
    xorl %eax, %eax
    rep stosq
    movq %cr3, %rax
    movq %rax, write_user_mapping(%rip)
    movq pdpt(%rip), %rax
    movq %rax, write_user_mapping+8(%rip)
    andq $-4096, %rax
    movq %rax, write_user_mapping+16(%rip)
    cmpq gexec_newpd(%rip), %rax
    jne gopen_bad_state
    movq 24(%rax), %rax
    testq $0x80, %rax
    jnz gopen_bad_state
    andq $-4096, %rax
    movq %rax, write_user_mapping+24(%rip)
    movq (%rax), %rdx
    movq %rdx, write_user_mapping+32(%rip)
    movq %rdx, write_user_mapping+40(%rip)
    movq %rdx, write_user_mapping+48(%rip)
    cmpq $40, gopen_phase(%rip)
    jb 1f
    cmpq $45, gopen_phase(%rip)
    ja 1f
    /* TEST ONLY: revoke the fixed input page; keep user stack and kernel live. */
    movq $0, (%rax)
    movl $0x600000, %edx
    invlpg (%rdx)
    movq (%rax), %rdx
    movq %rdx, write_user_mapping+40(%rip)
    movq $1, write_user_mapping+56(%rip)
1:
    call write_user_copy_mapping
    movb $'D', %al
    leaq unified_observation(%rip), %rdi
    movl $13520, %esi
    call unified_emit
    movq unified_observation+16(%rip), %rdi
    movq unified_observation+24(%rip), %rsi
    movq unified_observation+32(%rip), %rdx
    movq unified_observation+40(%rip), %rcx
    movq unified_observation+48(%rip), %r8
    movq unified_observation+56(%rip), %r9
#ifdef HEPTAKERNEL_WRITE_USER_CONTROL
    cmpq $40, gopen_phase(%rip)
    jne 2f
    call native_vfs_write_user_control
    jmp write_user_returned
2:
#endif
    call native_vfs_write_user
write_user_returned:
    movq %rax, unified_result(%rip)
    movq %rax, unified_observation+64(%rip)
    cmpq $0, write_user_mapping+56(%rip)
    je 3f
    movq write_user_mapping+24(%rip), %rax
    cmpq $0, (%rax)
    jne gopen_bad_state
    movq write_user_mapping+32(%rip), %rdx
    movq %rdx, (%rax)
    movl $0x600000, %edx
    invlpg (%rdx)
    movq (%rax), %rdx
    movq %rdx, write_user_mapping+48(%rip)
3:
    call write_user_snapshot
    call write_user_copy_mapping
    movb $'W', %al
    leaq unified_observation(%rip), %rdi
    movl $13520, %esi
    call unified_emit
    movq unified_result(%rip), %rax
    jmp gopen_dispatch_return
write_user_snapshot:
    leaq unified_call_left(%rip), %rsi
    leaq unified_observation+80(%rip), %rdi
    movl $30, %ecx
    rep movsq
    movl $0x600000, %esi
    leaq unified_observation+320(%rip), %rdi
    movl $512, %ecx
    rep movsq
    leaq gopen_before(%rip), %rsi
    leaq unified_observation+4416(%rip), %rdi
    movl $1130, %ecx
    rep movsq
    ret
write_user_copy_mapping:
    leaq write_user_mapping(%rip), %rsi
    leaq unified_observation+13456(%rip), %rdi
    movl $8, %ecx
    rep movsq
    ret
/* Hardware fault frame and full canonical state; never touch unmapped input. */
write_user_fault:
    movq %rdi, unified_observation+16(%rip)
    movq gopen_phase(%rip), %rax
    movq %rax, unified_observation(%rip)
    movq %cr2, %rax
    movq %rax, unified_observation+8(%rip)
    movq %rdi, %rsi
    leaq unified_observation+24(%rip), %rdi
    movl $6, %ecx
    rep movsq
    movq write_user_mapping+56(%rip), %rax
    movq %rax, unified_observation+72(%rip)
    leaq unified_call_left(%rip), %rsi
    leaq unified_observation+80(%rip), %rdi
    movl $30, %ecx
    rep movsq
    leaq gopen_before(%rip), %rsi
    leaq unified_observation+320(%rip), %rdi
    movl $1130, %ecx
    rep movsq
    leaq write_user_mapping(%rip), %rsi
    leaq unified_observation+9360(%rip), %rdi
    movl $8, %ecx
    rep movsq
    movb $'F', %al
    leaq unified_observation(%rip), %rdi
    movl $9424, %esi
    call unified_emit
    ret
.popsection
.pushsection .bss.boot,"aw",@nobits
.balign 16
write_user_mapping: .skip 64
.popsection
"""


def frozen():
    names = set(transport.frozen())
    names.update((SOURCE, "tests/test_guest_native_vfs_write_user.py", "tools/vfs_write_user_guest.mk"))
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def derive(out):
    records = transport.derive(out)
    def change(name, before, after, reason):
        path = ROOT / name
        assert path.read_bytes() == before and before != after
        path.write_bytes(after)
        directory = out / "write-user-derivations" / str(len(records))
        directory.mkdir(parents=True)
        original, derived = directory / "original", directory / "derived"
        original.write_bytes(before)
        derived.write_bytes(after)
        records.append(dict(path=name, before_sha256=sha(before), after_sha256=sha(after),
                            original=str(original), derived=str(derived), reason=reason))
    name = "tests/guest_file_exec_program.S"
    before = after = (ROOT / name).read_bytes()
    baseline = transport.sequence(b"\x7fELF\x02" + bytes(2000))
    for phase, row in CALLS.items():
        number, old_row = phase - PREFIX_CALLS, baseline[phase]
        old = (f"    exec_call {number}, {old_row[1]}, {old_row[2]}, {old_row[3]}, "
               f"{old_row[4]}, {old_row[6]}, {old_row[5]}\n").encode()
        new = (f"    exec_call {number}, {row[1]}, {row[2]}, {row[3]}, "
               f"{row[4]}, {row[6]}, {row[5]}\n").encode()
        assert after.count(old) == 1, (phase, old)
        after = after.replace(old, new)
    change(name, before, after, "Six state-neutral getters become early-error/zero writes in the real static ELF.")
    before = (ROOT / OBSERVER).read_bytes()
    marker = b"    cmpq $0, unified_observation+64(%rip)\n    jne gopen_internal\n"
    assert before.count(marker) == 3
    after = before.replace(marker, marker + b"    cmpq $1, gopen_saved(%rip)\n    je write_user_direct\n", 1)
    after += DIRECT_OBSERVER.encode()
    change(OBSERVER, before, after, "Writes use native direct ownership before staging; observe roots and inject one absent user PTE.")
    name = "arch/x86_64/vfs_guest_file_exec.inc.S"
    before = (ROOT / name).read_bytes()
    marker = b"gexec_page_fault64:\n"
    assert before.count(marker) == 1
    after = before.replace(marker, marker + b"    movq %rsp, %rdi\n    call write_user_fault\n    jmp gopen_bad_state\n")
    change(name, before, after, "Record precise CPL0 faults from a separately compiled eager-load control.")
    return records


def sequence(image):
    rows = transport.sequence(image)
    for phase, row in CALLS.items():
        rows[phase] = row
    return rows


def history(image):
    model, generation, active, rows = raw.initial.Model(), 1, 0, []
    for phase, case in enumerate(sequence(image)):
        before = raw.initial.encode(model, generation, active)
        nr, wanted, read_bytes = case[1], case[6], b""
        if nr == 59 and wanted == 0:
            raw.initial.close_exec(model)
            generation, active, actual = 2, 1, 0
        elif nr in (17, 18):
            actual, read_bytes = scenario.positional.positional(model, case)
        elif nr in (0, 1):
            actual, user = scenario.sequential.io_result(model, case)
            read_bytes = user[:actual] if nr == 0 and actual > 0 else b""
        elif nr == 8:
            actual, _ = model.operate(7, case[2], case[3], case[4])
        else:
            scenario.positional.setter.advance(model, case)
            actual = wanted
        assert actual == wanted, (phase, case, actual)
        after = raw.initial.encode(model, generation, active)
        if phase in CALLS:
            assert before == after
        rows.append(dict(phase=phase, case=case, before=before, after=after, read_bytes=read_bytes))
    assert len(rows) == 73 and rows[-1]["after"] == transport.history(image)[-1]["after"]
    return rows


def prepare(case):
    payload, table, sites = transport.program()
    previous = raw.single_build.prefix
    try:
        raw.single_build.prefix = scenario.positional.prefix
        old, total = raw.single_build.make_calls(payload, table, sites)
    finally:
        raw.single_build.prefix = previous
    assert len(old) == PREFIX_CALLS and total == 73
    normal = history(payload)
    selected = [dict(row) for row in normal]
    if case != "ok":
        selected = selected[:FIRST_WRITE + 1]
        if case == "zero-extend-errno":
            row = selected[-1]
            row["case"] = row["case"][:6] + (row["case"][6] & 0xffffffff,) + row["case"][7:]
    Path("build/guest-file-exec-program.bin").write_bytes(payload)
    Path("build/guest-file-exec-initial-state.bin").write_bytes(raw.initial.encode(raw.initial.Model()))
    Path("build/guest-file-exec-expected-state.bin").write_bytes(normal[-1]["after"])
    return dict(case=case, profile="single", fault=None, mutant=None if case == "ok" else case,
                payloads={"parent": payload}, tables={"parent": table}, sites=sites,
                old_calls=len(old), calls=total, rows=[row["case"] for row in selected],
                expected_state=normal[-1]["after"], history=selected, normal_history=normal,
                private_address=None, refusal_generation=0)


def compile_base(args, out):
    base, config, existing = transport.compile_base(args, out)
    directory = out / "write-user-bundle"
    directory.mkdir()
    subject = build.strict.compile_twice(args.link_subviews_compiler_dir / "compiler-rebuilt-2",
                                         directory, "write-user", (ROOT / SOURCE).read_bytes())
    paths = [*existing["object_paths"], subject["path"]]
    expected = [*existing["expected_object_sha256"], subject["object_sha256"]]
    receipt = build.admit_and_link(args.compiler, directory, list(map(Path, paths)),
                                   expected_object_sha256=expected)
    production = dict(existing)
    production.update(object_paths=paths, expected_object_sha256=expected,
                      write_user_object=subject, **receipt)
    return base, config, production


def compile_control(args, out, case, production):
    if case == "ok":
        return None
    directory = out / (case + "-bundle")
    directory.mkdir()
    body = ('  at:usize = const() {"value":0}\n'
            '  byte:u8 = buffer.load(user,at)\n'
            '  extra:u64 = int.cast(byte) {"mode":"wrap"}\n') if case == "eager-user-load" else ""
    tail = ('  result:u64 = bit.or(value,extra)\n' if case == "eager-user-load" else
            '  mask:u64 = const() {"value":4294967295}\n  result:u64 = bit.and(value,mask)\n')
    source = ("hia-asm.v1 hepta.hia.program.subviews.v1 selfhost_elf\n"
              "exports(native_vfs_write_user_control)\n"
              "import native_vfs_write_user(mutbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n"
              "fn native_vfs_write_user_control(request:mutbuf,user:mutbuf,state:mutbuf) -> (u64) effects(read,write,trap) entry(start)\n"
              "block start(request:mutbuf,user:mutbuf,state:mutbuf)\n" + body +
              '  value:u64 = call(request,user,state) {"function":"native_vfs_write_user"}\n' + tail +
              "  ret(result)\nend\n").encode()
    subject = build.strict.compile_twice(args.link_subviews_compiler_dir / "compiler-rebuilt-2",
                                         directory, "control", source)
    assert subject["object_sha256"] != production["write_user_object"]["object_sha256"]
    paths = [*production["object_paths"], subject["path"]]
    expected = [*production["expected_object_sha256"], subject["object_sha256"]]
    receipt = build.admit_and_link(args.compiler, directory, list(map(Path, paths)),
                                   expected_object_sha256=expected)
    return dict(object_paths=paths, expected_object_sha256=expected, control_object=subject,
                tools=production["tools"], **receipt)


def link(out, prepared, base, config, production, control):
    selected = dict(prepared)
    if control:
        selected["additional_boot_flags"] = ["HEPTAKERNEL_WRITE_USER_CONTROL"]
    record = transport.link(out, selected, base, config, production, control)
    table = symbols(record["elf"])
    start = table["write_user_mapping"]
    assert 0x100000 <= start < start + 64 <= 0x400000
    assert all(start + 64 <= a or start >= b for a, b, _ in record["owned_spans"])
    record["owned_spans"].append((start, start + 64, "write_user_mapping"))
    disassembly = subprocess.check_output(["objdump", "-dr", str(out / (prepared["case"] + "-boot.o"))], text=True)
    assert disassembly.count(EXPORT + "-") == 1
    assert disassembly.count(EXPORT + "_control-") == int(control is not None)
    record.update(write_root_sizes=[224, 4096, 9024], direct_write_without_staging=True,
                  single_user_leaf_revocation_is_test_injection=True,
                  actual_kernel_arena_bytes_for_other_syscalls=4192)
    return record


def encode_records(records):
    return b"".join(tag.encode() + struct.pack("<Q", len(data)) + data for tag, data in records)


def capture(data, record, prepared):
    if prepared["case"] != "eager-user-load":
        return transport.capture_records(data, record, prepared)
    records = transport.common.parse(data)
    partial, complete = records[-5:], records[:-5]
    assert [tag for tag, _ in partial] == ["A", "H", "U", "N", "B"]
    earlier = dict(prepared, rows=prepared["rows"][:FIRST_WRITE])
    result = transport.capture_records(encode_records(complete), record, earlier)
    table = symbols(record["elf"])
    _, nr, a, b, c, d, wanted, _ = prepared["rows"][FIRST_WRITE]
    rip = prepared["tables"]["parent"]["exec_return_2"]
    regs = dict(raw.raw_capture.SEEDS, rax=combo.raw_number(FIRST_WRITE, nr), rdi=a, rsi=b, rdx=c, r10=d,
                rcx=rip, r11=0x202, rip=rip, flags=0x202, rsp=0x602000, cs=0x43, ss=0x3b)
    original = struct.pack("<20Q", *(regs[name] & U64 for name in raw.RAW))
    canonical = dict(regs, rax=nr)
    saved = struct.pack("<16Q", *(canonical[name] & U64 for name in raw.SAVED))
    assert partial[0] == ("A", original) and partial[4] == ("B", saved)
    context = struct.unpack("<7Q", partial[1][1])
    assert context[:3] == (41, table["stack_top"] - 160, table["stack_top"] - 224)
    assert context[3] & 0x600 == 0 and context[4:] == (table["gopen_capture_descriptor"], 0, table["stack_top"])
    startup = result["calls"][PREFIX_CALLS - 1]["selected_frame"]
    assert partial[2] == ("U", struct.pack("<20Q", *startup) + struct.pack("<2Q", 0, 0x45584543534e4150))
    assert partial[3] == ("N", struct.pack("<8Q", 41, table["gopen_saved"], transport.common.LEFT,
                                         transport.common.RIGHT, transport.common.LEFT, transport.common.RIGHT, 0, 0))
    result["calls"].append(dict(sequence=FIRST_WRITE, syscall=1, result=None, saved=saved.hex(),
                                raw_sha256=sha(original), native_owner_did_not_return=True))
    result["raw_captures"] += 1
    result["actual_cpl3_startup_witnesses"] += 1
    return result


def parse(data):
    at, records = 0, []
    while at < len(data):
        assert at + 9 <= len(data)
        tag, size = chr(data[at]), struct.unpack_from("<Q", data, at + 1)[0]
        assert tag in SIZES and size == SIZES[tag] and at + 9 + size <= len(data), (at, tag, size)
        records.append((tag, data[at + 9:at + 9 + size]))
        at += 9 + size
    return records


def direct_areas(data):
    assert len(data) == 13520
    return (transport.guarded(data[80:320], transport.CALL_GUARDS), data[320:4416],
            transport.guarded(data[4416:13456], transport.STATE_GUARDS),
            struct.unpack_from("<8Q", data, 13456))


def check_mapping(values, table, phase):
    cr3, parent, directory, pte, original, during, restored, revoked = values
    assert cr3 == table["pml4"] and parent & ~4095 == directory
    assert directory in (table["gexec_tables_a"], table["gexec_tables_b"])
    assert pte == directory + 8192
    assert original & 7 == 7 and original >> 63 == 1
    assert restored == original
    assert revoked == int(phase in CALLS)
    assert during == (0 if revoked else original)


def check_stages(data, captured, record, prepared):
    records, table = parse(data), symbols(record["elf"])
    at, joined, direct, previous_call, previous_arena = 0, [], [], b"\xa5" * 224, b"\xa6" * 4192
    indices = [i for i, row in enumerate(prepared["rows"]) if row[1] not in (59, 60)]
    for counter, phase in enumerate(indices, 1):
        row, normal = prepared["history"][phase], prepared["normal_history"][phase]
        _, nr, fd, address, count, offset, wanted, payload = row["case"]
        saved = bytes.fromhex(captured["calls"][phase]["saved"])
        packet_tag, packet = records[at]
        at += 1
        assert packet_tag == "P"
        assert struct.unpack_from("<10Q", packet) == (counter, phase, table["gopen_saved"], 128,
            table["gopen_namespace"], 96, table["unified_call"], 224, 0, int(phase >= PREFIX_CALLS))
        before, after = packet[80:544], packet[544:]
        assert before[:128] == after[:128] == saved
        assert before[128:224] == after[128:224] == opening.namespace()
        assert transport.guarded(before[224:], transport.CALL_GUARDS) == previous_call
        call = saved + opening.namespace()
        assert transport.guarded(after[224:], transport.CALL_GUARDS) == call
        previous_call = call
        if nr == 1:
            tag, incoming = records[at]
            at += 1
            assert tag == "D"
            args = (counter, phase, table["unified_call"], 224, 0x600000, 4096, table["gopen_state"], 9024)
            assert struct.unpack_from("<10Q", incoming) == args + (U64, 1)
            q, user, state, mapping = direct_areas(incoming)
            assert q == call and state == normal["before"]
            check_mapping(mapping, table, phase)
            if prepared["case"] == "eager-user-load":
                assert phase == FIRST_WRITE and records[at][0] == "F" and at + 1 == len(records)
                return joined, direct, records[at][1], incoming
            tag, outgoing = records[at]
            at += 1
            assert tag == "W"
            assert struct.unpack_from("<10Q", outgoing) == args + (wanted & U64, 1)
            q_after, user_after, state_after, mapping_after = direct_areas(outgoing)
            assert q_after == q and user_after == user and state_after == normal["after"]
            assert mapping_after == mapping
            if wanted > 0 and phase != FIRST_WRITE:
                assert user[address - 0x600000:address - 0x600000 + count] == payload
            if phase in CALLS:
                assert state_after == state
            direct.append(dict(phase=phase, result=wanted, model_result=normal["case"][6],
                               input_pte_absent_during_native_call=phase in CALLS, mapping=list(mapping),
                               complete_request_unchanged=True, complete_user4096_unchanged=True,
                               complete_state9024_matches_model=True,
                               executable_pin32_preserved=state[8992:] == state_after[8992:],
                               request_sha256=sha(q), user_sha256=sha(user),
                               state_before_sha256=sha(state), state_after_sha256=sha(state_after)))
            continue
        trio = records[at:at + 3]
        at += 3
        assert [tag for tag, _ in trio] == ["I", "R", "O"]
        arguments = ((0x600000, 4096, table["unified_arena"], 4192, 0, 0),
                     (table["unified_call"], 224, table["unified_arena"], 4192, table["gopen_state"], 9024),
                     (table["unified_arena"], 4192, 0x600000, 4096, 0, 0))
        for (tag, observed), args in zip(trio, arguments):
            assert struct.unpack_from("<10Q", observed) == (counter, phase, *args,
                         wanted & U64 if tag == "R" else 0, int(phase >= PREFIX_CALLS))
        incoming, route, outgoing = (observed for _, observed in trio)
        user, neighbour, arena = transport.stage_areas(incoming[80:8480])
        user_after, neighbour_after, stage_after = transport.stage_areas(incoming[8480:])
        assert arena == previous_arena and user_after == user and neighbour_after == neighbour
        assert stage_after == user + previous_arena[4096:]
        q_before, route_before, state_before = transport.route_areas(route[80:13568])
        q_after, route_after, state_after = transport.route_areas(route[13568:])
        assert q_before == q_after == call and route_before == stage_after
        assert (state_before, state_after) == (normal["before"], normal["after"])
        expected_user = bytearray(user)
        if nr in (0, 17) and normal["read_bytes"]:
            start = address - 0x600000
            expected_user[start:start + len(normal["read_bytes"])] = normal["read_bytes"]
        if nr == 18 and wanted > 0:
            assert expected_user[address - 0x600000:address - 0x600000 + count] == payload
        tail = (struct.pack("<Q", wanted & U64) + bytes(88)
                if nr in (3, 32, 8, 72, 77) else previous_arena[4096:])
        expected_arena = bytes(expected_user) + tail
        assert route_after == expected_arena
        out_before, adjacent_before, arena_before = transport.stage_areas(outgoing[80:8480])
        out_after, adjacent_after, arena_after = transport.stage_areas(outgoing[8480:])
        assert out_before == user and out_after == expected_user
        assert adjacent_before == adjacent_after == neighbour
        assert arena_before == arena_after == expected_arena
        previous_arena = expected_arena
        joined.append(dict(phase=phase, syscall=nr, result=wanted,
                           all_three_roots_match_independent_model=True,
                           private_reply_sha256=sha(tail), private_pin32_preserved=state_before[8992:] == state_after[8992:]))
    assert at == len(records)
    return joined, direct, None, None


def check_fault(fault, incoming, event, record, prepared, trace):
    table = symbols(record["elf"])
    header = struct.unpack_from("<10Q", fault)
    phase, cr2, frame, error, rip, cs, flags, rsp, ss, revoked = header
    assert (phase, cr2, frame, error, cs, revoked) == (FIRST_WRITE, 0x600000, table["ist_stack_top"] - 48, 0, 8, 1)
    assert table["stack_bottom"] <= rsp < table["stack_top"] and ss == 0x10
    assert (event["vector"], event["error"], event["cpl"], event["cs"], event["rip"], event["rsp"], event["ss"]) == (14, 0, 0, 8, rip, rsp, 0x10)
    assert "CR2=0000000000600000" in trace.read_text()
    control = next(row for row in record["binding"]["cross_object_bindings"] if row["exported"] == EXPORT + "_control")
    assert control["base"] <= rip < control["base"] + control["bytes"]
    instructions = subprocess.check_output(["objdump", "-d", "--no-show-raw-insn", record["elf"]], text=True)
    instruction = next(line for line in instructions.splitlines() if re.match(r"\s*" + format(rip, "x") + r":", line))
    assert re.search(r"\bmovzb[lq]\b", instruction), instruction
    before_q, _, before_state, mapping = direct_areas(incoming)
    assert transport.guarded(fault[80:320], transport.CALL_GUARDS) == before_q
    assert transport.guarded(fault[320:9360], transport.STATE_GUARDS) == before_state
    assert struct.unpack_from("<8Q", fault, 9360) == mapping
    return dict(status="DETECTED", phase=phase, cr2=cr2, hardware_frame=list(header[3:9]),
                instruction=instruction.strip(), fault_is_native_control_user_load=True,
                control_object_sha256=control["object_sha256"], request_and_complete_state_unchanged=True,
                no_syscall_return_for_faulted_call=True, actual_user_page_absent=True)


def observe(args, out, record, prepared, board):
    case, stem = prepared["case"], prepared["case"] + "-" + board
    trace, frames, stages = (out / (stem + suffix) for suffix in (".trace", ".frames", ".stages"))
    command = [args.qemu, "-accel", "tcg", "-machine", board, "-cpu", "max", "-m", "128M",
               "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot",
               "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", record["image"],
               "-d", "int", "-D", str(trace), "-chardev", "file,id=capture,path=" + str(frames),
               "-device", "isa-debugcon,iobase=0xe9,chardev=capture",
               "-chardev", "file,id=stages,path=" + str(stages), "-device", "isa-debugcon,iobase=0xe5,chardev=stages"]
    process = subprocess.run(command, capture_output=True, timeout=45)
    (out / (stem + ".log")).write_bytes(process.stdout)
    (out / (stem + ".stderr")).write_bytes(process.stderr)
    (out / (stem + ".process.json")).write_text(json.dumps(dict(command=command, returncode=process.returncode), indent=2) + "\n")
    assert not process.stderr, process.stderr
    captured = capture(frames.read_bytes(), record, prepared)
    ordinary, direct, fault, pending = check_stages(stages.read_bytes(), captured, record, prepared)
    lines, events = process.stdout.splitlines(), raw.trace_events(trace)
    assert lines.count(b"HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY") == 1
    assert lines.count(b"HIA GUEST OPEN FRAME ADMITTED") == captured["raw_captures"]
    assert lines.count(raw.old_single.PUBLISH) == 1
    assert lines.count(b"HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED") == 5
    fault_receipt = None
    if case == "ok":
        assert process.returncode == 45 and not events and fault is None
        assert captured["raw_captures"] == 73 and len(ordinary) == 59 and len(direct) == 7
        assert lines.count(raw.old_single.SUCCESS) == 1
        assert [row["result"] for row in direct] == [-9, -9, 0, -14, -9, -14, 1]
        assert sum(row["input_pte_absent_during_native_call"] for row in direct) == 6
        status = "PASS"
    elif case == "eager-user-load":
        assert process.returncode == 35 and len(events) == 1 and fault is not None
        assert captured["raw_captures"] == 41 and captured["selected_returns"] == 40
        assert lines.count(b"HIA GUEST OPEN STATE MISMATCH") == 1
        fault_receipt = check_fault(fault, pending, events[0], record, prepared, trace)
        status = "DETECTED"
    else:
        assert case == "zero-extend-errno" and process.returncode == 35 and len(events) == 1 and fault is None
        event = events[0]
        assert (event["vector"], event["error"], event["cpl"], event["cs"], event["rip"], event["rsp"], event["ss"]) == (
            6, 0, 3, 0x43, prepared["tables"]["parent"]["exec_bad"], 0x602000, 0x3b)
        assert lines.count(b"HIA GUEST OPEN USER MISMATCH") == 1
        assert len(direct) == 1 and direct[0]["result"] == 4294967287 and direct[0]["model_result"] == -9
        assert captured["calls"][-1]["selected_frame"][14] == 4294967287
        status = "DETECTED"
    table = symbols(record["elf"])
    msrs = raw.raw_capture.msr_snapshot({"expected_lstar": table["native_vfs_syscall_dispatch"] + raw.raw_capture.HIGH}, process.stdout.decode())
    assert combo.verify_linked(record, prepared) == record["binding"]
    return dict(case=case, board=board, status=status, exit_code=process.returncode,
                raw_captures=captured["raw_captures"], selected_returns=captured["selected_returns"],
                ordinary_routes=len(ordinary), direct_write_returns=len(direct),
                native_staging_calls=2 * len(ordinary), raw_evidence=captured,
                ordinary_records=ordinary, direct_write_records=direct, fault=fault_receipt,
                events=events, msrs=msrs, frames_sha256=sha(frames.read_bytes()),
                stages_sha256=sha(stages.read_bytes()), trace_sha256=sha(trace.read_bytes()),
                log_sha256=sha(process.stdout), stderr_sha256=sha(process.stderr))


def worker(args):
    os.chdir(ROOT)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    Path("build").mkdir(exist_ok=True)
    inputs = frozen()
    report = dict(schema="heptakernel.native-vfs-write-user-guest.v1", status="FAIL", inputs=inputs,
                  builds=[], observations=[], full_linux_acceptance="HOLD", all_target_code_hia=False,
                  general_faultable_user_copy=False, write_root_sizes=[224, 4096, 9024],
                  input_window=[0x600000, 4096], direct_write_avoids_staging_and_copyout=True,
                  non_hia_observer_temporarily_revokes_one_real_user_pte=True,
                  production_source_and_historical_guests_unchanged=True)
    try:
        identities = transport.identities(args)
        execution = raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        report.update(toolchains=identities, execution_tools=execution)
        derivations = derive(out)
        report["fixture_derivations"] = derivations
        run(sys.executable, "tools/pack_boot_cases.py", "tests/boot-cases.json", "build/boot-cases.bin")
        base, config, production = compile_base(args, out)
        report.update(native_entry=config, production_bundle=production)
        for case in CASES:
            control = compile_control(args, out, case, production)
            prepared = prepare(case)
            states = b"".join(row["before"] + row["after"] for row in prepared["normal_history"])
            model_path = out / (case + "-model.bin")
            model_path.write_bytes(states)
            record = link(out, prepared, base, config, production, control)
            record["independent_model"] = dict(path=str(model_path), sha256=sha(states),
                                               bytes=len(states), generated_before_guest_execution=True)
            report["builds"].append(record)
            if case == "ok":
                report["linux_reference"] = combo.linux_reference(prepared["payloads"]["parent"], out / "linux-reference.json")
            for board in ("pc", "q35"):
                observed = observe(args, out, record, prepared, board)
                report["observations"].append(observed)
                print(case + "/" + board + ": native direct write " + observed["status"], flush=True)
            (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        altered = {row["path"]: row["after_sha256"] for row in derivations}
        for name, digest in inputs.items():
            assert sha((ROOT / name).read_bytes()) == altered.get(name, digest), name
        assert identities == transport.identities(args)
        assert execution == raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        positive = [row for row in report["observations"] if row["case"] == "ok"]
        report.update(status="PASS", all_inputs_reread=True, guest_runs=len(report["observations"]),
                      positive_raw_captures=sum(row["raw_captures"] for row in positive),
                      positive_direct_write_returns=sum(row["direct_write_returns"] for row in positive),
                      positive_unmapped_write_returns=12, actual_exec_publications=len(report["observations"]))
    except BaseException as error:
        report["failure"] = dict(type=type(error).__name__, detail=str(error))
        raise
    finally:
        (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    names = ("compiler", "kernel-compiler-dir", "capture-compiler-dir", "link-views-compiler-dir", "link-subviews-compiler-dir")
    for name in names:
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--qemu-binary", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--workspace-worker", action="store_true")
    args = parser.parse_args()
    # Bind the launcher before the isolated worker changes its working directory.
    found = shutil.which(args.qemu)
    assert found, args.qemu
    args.qemu = str(Path(found).resolve())
    if args.qemu_binary:
        args.qemu_binary = args.qemu_binary.resolve()
    for name in names:
        attr = name.replace("-", "_")
        setattr(args, attr, getattr(args, attr).resolve())
    args.disjoint_compiler_dir = transport.disjoint_compiler_directory(args)
    names += ("disjoint-compiler-dir",)
    if args.workspace_worker:
        report = worker(args)
    else:
        out = args.output.resolve()
        out.mkdir(parents=True, exist_ok=False)
        workspace = out / "workspace"
        workspace.mkdir()
        inputs = frozen()
        for name in ("arch", "src", "tests", "tools", "compatibility"):
            shutil.copytree(ROOT / name, workspace / name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for name, digest in inputs.items():
            target = workspace / name
            if not target.exists():
                # The frozen source closure also owns patches outside the
                # standard workspace trees; copy and verify those exact bytes.
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, target)
            assert sha(target.read_bytes()) == digest, name
        command = [sys.executable, "-I", "-S", "-B", str(workspace / "tests/test_guest_native_vfs_write_user.py"), "--workspace-worker"]
        for name in names:
            command.extend(("--" + name, str(getattr(args, name.replace("-", "_")))))
        command.extend(("--qemu", args.qemu, "--output", str(out / "run")))
        if args.qemu_binary:
            command.extend(("--qemu-binary", str(args.qemu_binary.resolve())))
        process = subprocess.run(command, cwd=workspace)
        report = json.loads((out / "run/report.json").read_bytes())
        assert report["inputs"] == inputs
        for name, digest in inputs.items():
            assert sha((ROOT / name).read_bytes()) == digest, ("live input changed", name)
        report.update(isolated_workspace=str(workspace), live_inputs_reread=True, worker_exit=process.returncode)
        (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        assert process.returncode == 0 and report["status"] == "PASS"
    print(json.dumps({key: report[key] for key in ("status", "guest_runs", "positive_raw_captures", "positive_direct_write_returns", "positive_unmapped_write_returns")}))


if __name__ == "__main__":
    main()
