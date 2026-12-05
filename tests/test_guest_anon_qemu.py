#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute native-backed CPL3 mmap/munmap and independently reconstruct state."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import time

from test_pmm_multi_arena import (
    ROOT, U64, PAGE, COMPILER_SHA, compile_hia, text_bytes, sha, setword,
    model as pmm_model, request as pmm_request,
)
from test_pmm_multi_arena_qemu import run, symbol
from test_pmm_multi_init import model as init_model, discover
from test_multiboot_mmap import model as wire_model
from test_guest_anon_native import (
    VBASE, PTE_FLAGS, book, decode_book, map_model, transition,
    shadow_request, shadow_model,
)
from guest_anon_linux import linux_oracle, PATTERN

sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_kernel import validate_compiler

FIXTURE = ROOT / "tests/fixtures/guest_anon_map.S"
KERNEL_SHA = "b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78"
USER_BASE, USER_TOP = 0x80000000, 0x80002000
REFUSALS = {"stale-parent": ("REFUSE_PARENT", 9),
            "late-shadow": ("REFUSE_SHADOW", 10),
            "table-alias": ("REFUSE_ALIAS", 6),
            "interrupts-enabled": ("REFUSE_IF", 16),
            "parent-flags": ("REFUSE_FLAGS", 9),
            "stale-cr3": ("REFUSE_CR3", 9)}
PREFIX_REFUSALS = {"prefix-stale-parent": ("REFUSE_PREFIX_PARENT", 9),
                   "prefix-late-shadow": ("REFUSE_PREFIX_SHADOW", 10),
                   "prefix-stale-generation": ("REFUSE_PREFIX_EPOCH", 9)}
COMPONENTS = [
    ("pmm_multi_init", "init_f0", "f0"),
    ("pmm_multi_arena", "pmm_f0", "f0"),
    ("e820_region", "e820_f0", "f0"),
    ("multiboot_mmap", "mmap_f0", "f0"),
    ("guest_anon_map", "map_f0", "f0"),
    ("guest_anon_shadow", "shadow_f0", "f0"),
    ("page_zero", "zero_f0", "f0"),
    ("x86_guest_io_copy", "copy_f0", "f0"),
    ("x86_user_gdt", "user_gdt_f0", "f0"),
    ("x86_sysret_gdt", "sysret_gdt_f0", "f0"),
    ("x86_tss_gdt", "tss_gdt_f0", "f0"),
    ("x86_tss_state", "tss_state_f0", "f0"),
    ("x86_syscall_stack_admit", "stack_admit_f0", "syscall_stack_admit"),
    ("x86_syscall_return_frame", "return_admit_f0", "syscall_return_frame_admit"),
    ("x86_guest_anon_publish", "publish_f0", "f0"),
]


def build_objects(out, core, kernel):
    objects, evidence = {}, {}
    for name, _, _ in COMPONENTS:
        source = (ROOT / "src" / (name + ".hepta")).read_bytes()
        compiler = kernel if name == "x86_guest_anon_publish" else core
        first, second = (compile_hia(compiler, source) for _ in range(2))
        assert first == second
        obj = out / (name + ".o")
        obj.write_bytes(first)
        assert not run(["nm", "-u", obj]).strip()
        objects[name] = obj
        evidence[name] = dict(source_sha256=sha(source), object_sha256=sha(first),
                              text_sha256=sha(text_bytes(obj)), empty_path_rebuilds=2,
                              compiler_sha256=sha(compiler.read_bytes()))
    controls = {}
    for label, name, old, new in (
        ("omitted-protection-prefix", "guest_anon_map",
         b"compare.eq(f0__protect_hole__count,f0__protect_hole__z)",
         b"compare.eq(f0__protect_hole__count,f0__protect_hole__count)"),
        ("missing-none-revoke", "guest_anon_shadow",
         b"f0__write_permission__i,f0__write_permission__none) write_accessible",
         b"f0__write_permission__i,f0__write_permission__read_write) write_accessible"),
        ("missing-write-revoke", "guest_anon_shadow",
         b"bit.and(f0__write_permission__seen,f0__write_permission__mask)",
         b"bit.or(f0__write_permission__seen,f0__write_permission__write_bit)"),
        ("missing-flush", "x86_guest_anon_publish",
         b"  _ = x86.cr3.write(f0__published__root)\n", b""),
        ("missing-zero", "page_zero",
         b"  _ = buffer.fill_range(frame,beginning,frame_bytes,zero)\n", b""),
        ("missing-nx", "guest_anon_shadow",
         b'f0__write_changed__flags:u64 = const() {"value":9223372036854775815}',
         b'f0__write_changed__flags:u64 = const() {"value":7}'),
    ):
        original = (ROOT / "src" / (name + ".hepta")).read_bytes()
        assert original.count(old) == 1
        source = original.replace(old, new)
        compiler = kernel if name == "x86_guest_anon_publish" else core
        obj = out / (label + ".o")
        obj.write_bytes(compile_hia(compiler, source))
        assert text_bytes(obj) != text_bytes(objects[name])
        controls[label] = (name, obj)
        evidence[label] = dict(source_sha256=sha(source), object_sha256=sha(obj.read_bytes()),
                               text_sha256=sha(text_bytes(obj)), replaced_component=name)
    return objects, controls, evidence


def link_case(out, name, objects, define=None):
    directory = out / name
    directory.mkdir()
    renamed = []
    for label, entry, original_entry in COMPONENTS:
        obj = directory / (label + ".o")
        run(["objcopy", "--redefine-sym", original_entry + "=" + entry, objects[label], obj])
        assert text_bytes(obj) == text_bytes(objects[label])
        renamed.append(obj)
    observer = directory / "observer.o"
    command = ["cc", "-m64", "-c", "-nostdlib", "-fno-pie"]
    if define:
        command.append("-D" + define)
    run([*command, FIXTURE, "-o", observer])
    guest, image = directory / "guest.elf", directory / "guest32.elf"
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
         "-T", ROOT / "arch/x86_64/linker.ld", "-o", guest, observer, *renamed])
    assert not run(["nm", "-u", guest]).strip()
    run(["objcopy", "-O", "elf32-i386", guest, image])
    text = text_bytes(guest)
    assert text_bytes(image) == text
    header = [r.split() for r in run(["objdump", "-h", guest]).decode().splitlines()
              if len(r.split()) >= 6 and r.split()[1] == ".text"]
    assert len(header) == 1
    vma = int(header[0][3], 16)
    ranges, hashes = [], {}
    for label, entry, original_entry in COMPONENTS:
        raw = text_bytes(objects[label])
        at = symbol(guest, entry) - symbol(objects[label], original_entry) - vma
        assert at >= 0 and text[at:at + len(raw)] == raw
        ranges.append((at, at + len(raw)))
        hashes[label] = sha(raw)
    ranges.sort()
    assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
    names = ["pml4", "pdpt", "pd", "anon_pd", "anon_pt_a", "anon_pt_b",
             "anon_code_pd", "anon_code_pt", "anon_user_page", "anon_user_end",
             "anon_user_stack", "anon_book", "anon_before_book", "anon_stage_book",
             "state", "original_state", "anon_before_pmm", "anon_stage_pmm",
             "anon_before_pt", "anon_shadow_request", "anon_transition", "anon_request",
             "anon_reply", "anon_trace", "anon_tss", "anon_ist", "anon_ist_top", "stack",
             "stack_top", "__kernel_start", "__kernel_end", "anon_fault_load1",
             "anon_fault_load2", "anon_fault_store3", "anon_fault_store4", "anon_fault_none_read5", "anon_fault_none_write6",
             "anon_fault_restored_ro7", "anon_fault_prefix_ro", "anon_fault_prefix_none_read",
             "anon_fault_prefix_none_write", "anon_fault_window_boundary", "anon_user_done"]
    symbols = {label: symbol(guest, label) for label in names}
    assert symbols["__kernel_start"] == 0x100000 and symbols["__kernel_end"] <= 0x400000
    assert symbols["anon_user_page"] % PAGE == 0
    assert 0 < symbols["anon_user_end"] - symbols["anon_user_page"] <= PAGE
    extents = [(symbols[n], symbols[n] + PAGE, n) for n in names[:9]]
    extents += [(symbols[n], symbols[n] + length, n) for n, length in
                (("anon_user_stack", PAGE), ("anon_book", 544), ("anon_before_book", 544),
                 ("anon_stage_book", 544), ("state", 264480), ("original_state", 264480),
                 ("anon_before_pmm", 4120), ("anon_stage_pmm", 4120),
                 ("anon_before_pt", PAGE), ("anon_shadow_request", 5216),
                 ("anon_transition", 544), ("anon_request", 64), ("anon_reply", 32),
                 ("anon_trace", 112), ("anon_tss", 104), ("anon_ist", 16384),
                 ("stack", 131072))]
    extents.sort()
    assert all(a[1] <= b[0] for a, b in zip(extents, extents[1:])), extents
    assert all(0x100000 <= a < b <= 0x400000 for a, b, _ in extents)
    assert all(symbols[n] % PAGE == 0 for n in names[:8])
    assert symbols["pdpt"] == symbols["pml4"] + PAGE
    assert symbols["pd"] == symbols["pdpt"] + PAGE
    return image, symbols, dict(guest_sha256=sha(guest.read_bytes()),
                                image_sha256=sha(image.read_bytes()),
                                exact_native_text=hashes, owned_disjoint_extents=extents)


def parse(raw):
    assert raw[:1] == b"T"
    at, frames, terminal, failure = 1, [], None, None
    while at < len(raw):
        kind = chr(raw[at])
        at += 1
        if kind == "E":
            frames.append((kind, b""))
            continue
        if kind == "!":
            assert at + 16 < len(raw)
            failure = struct.unpack_from("<2Q", raw, at)
            at += 16
            continue
        if kind in "PFR":
            assert at == len(raw)
            terminal = kind
            break
        assert kind in "WVKCIMJSHGgqblsmutfzv", (kind, at)
        assert at + 8 <= len(raw)
        size = struct.unpack_from("<Q", raw, at)[0]
        at += 8
        assert size <= 1048576 and at + size <= len(raw)
        frames.append((kind, raw[at:at + size]))
        at += size
    assert terminal is not None
    return frames, terminal, failure


def validate_roots(raw, symbols):
    assert len(raw) == 3 * PAGE
    root, pdpt, pd = (list(struct.unpack_from("<512Q", raw, i * PAGE)) for i in range(3))
    assert [v & ~0x20 for v in root] == [symbols["pdpt"] | 7] + [0] * 511
    assert [v & ~0x20 for v in pdpt] == [symbols["pd"] | 3, symbols["anon_pd"] | 7,
                                        symbols["anon_code_pd"] | 7] + [0] * 509
    assert [v & ~0x60 for v in pd] == [(i * 0x200000) | 0x83 for i in range(512)]


def validate_pt(raw, owner):
    parsed = decode_book(owner)
    assert parsed is not None and len(raw) == PAGE
    actual = struct.unpack("<512Q", raw)
    expected = [p | (PTE_FLAGS & ~3) if p else 0 for p in parsed[1]] + [0] * 448
    assert [p & ~0x63 for p in actual] == expected
    assert all(entry & 3 != 2 for entry in actual)


def check_output(name, raw, symbols):
    frames, terminal, failure = parse(raw)
    assert [kind for kind, _ in frames[:9]] == list("WVKCEIMJS")
    initial = dict(frames[:9])
    wire = initial["W"]
    measure = wire_model(wire, 24, b"")
    assert measure[0] == 0 and initial["V"] == initial["K"] == measure[1]
    needed = struct.unpack_from("<Q", measure[1], 8)[0]
    canonical = wire_model(setword(wire, 8, 1), 24, b"\xbd" * needed)
    assert canonical[0] == 0 and initial["C"] == canonical[2]
    request = initial["I"]
    assert request[64:64 + needed] == canonical[2]
    measurement = init_model(request, 32, b"")
    assert measurement[0] == 0 and initial["M"] == measurement[1]
    needed = struct.unpack_from("<Q", measurement[1], 8)[0]
    initialized = init_model(setword(request, 8, 1), 32, b"\xbd" * needed)
    assert initialized[0] == 0 and initial["J"] == initialized[1] and initial["S"] == initialized[2]
    status, arenas = discover(request)
    assert status == 0
    pmm, owner = initial["S"], book()
    all_pages = sum(n for _, n in arenas)
    held, cursor = 0, 9
    if name == "pmm-exhaustion":
        kind, payload = frames[cursor]
        assert kind == "H" and len(payload) == (all_pages - 2) * 8
        for address in struct.unpack("<" + "Q" * (len(payload) // 8), payload):
            code, reply, pmm = pmm_model(pmm_request(), 24, pmm)
            assert code == 0 and struct.unpack_from("<Q", reply, 8)[0] == address
            held += 1
        cursor += 1
    baseline = pmm
    assert frames[cursor][0] == "G"
    validate_roots(frames[cursor][1], symbols)
    roots_before = frames[cursor][1]
    cursor += 1
    calls, faults, history = [], [], []
    live_table = bytes(PAGE)
    while cursor < len(frames) and frames[cursor][0] in ("q", "f"):
        kind, payload = frames[cursor]
        if kind == "f":
            address, index, error, rip, cs, flags, rsp, ss = struct.unpack("<8Q", payload)
            fault_specs = [
                (VBASE + PAGE, "anon_fault_load1", 4, "hole"),
                (VBASE, "anon_fault_load2", 4, "hole"),
                (VBASE + PAGE, "anon_fault_store3", 7, "read-only"),
                (VBASE, "anon_fault_store4", 7, "read-only"),
                (VBASE + 2 * PAGE, "anon_fault_prefix_ro", 7, "read-only"),
                (VBASE + PAGE, "anon_fault_none_read5", 4, "none"),
                (VBASE + PAGE, "anon_fault_none_write6", 6, "none"),
                (VBASE + PAGE, "anon_fault_restored_ro7", 7, "read-only"),
            ]
            if name not in PREFIX_REFUSALS:
                fault_specs += [(VBASE, "anon_fault_prefix_none_read", 4, "none"),
                                (VBASE, "anon_fault_prefix_none_write", 6, "none")]
            fault_specs += [(VBASE + 63 * PAGE, "anon_fault_window_boundary", 4, "none")]
            assert index == len(faults) and index < len(fault_specs)
            expected_address, label, expected_error, protection = fault_specs[index]
            assert address == expected_address and error == expected_error
            expected_rip = USER_BASE + symbols[label] - symbols["anon_user_page"]
            assert rip == expected_rip and (cs, rsp, ss) == (0x43, USER_TOP, 0x3B)
            assert flags & 0x202 == 0x202 and flags & 0x74000 == 0x10000, (
                "architectural page-fault RFLAGS", hex(flags), index)
            slot = (address - VBASE) // PAGE
            if protection == "hole":
                assert decode_book(owner)[1][slot] == 0
            else:
                assert decode_book(owner)[1][slot] != 0
                entry = struct.unpack_from("<Q", live_table, slot * 8)[0]
                assert entry & 7 == (4 if protection == "none" else 5) and entry & (1 << 63)
                assert entry & 0x000FFFFFFFFFF000 == decode_book(owner)[1][slot]
            faults.append(dict(address=address, error_code=error, rip=rip, cs=cs, ss=ss,
                               user_rsp=rsp, flags=flags, resumed_by_iret=True))
            cursor += 1
            continue
        group = frames[cursor:cursor + 7]
        assert [k for k, _ in group] == list("qblsmut")
        values = dict(group)
        trace = struct.unpack("<14Q", values["q"])
        seq, nr, address, length, prot, flags, fd, offset, result, publication, before_pde, after_pde, before_cr3, after_cr3 = trace
        assert seq == len(calls) and values["b"] == owner and values["s"] == pmm
        assert before_cr3 == after_cr3 == symbols["pml4"]
        validate_pt(values["u"], owner)
        assert [entry & ~0x60 for entry in struct.unpack("<512Q", values["u"])] == [
            entry & ~0x60 for entry in struct.unpack("<512Q", live_table)]
        admission = struct.pack("<8Q", 0, nr, address, length, prot, flags, fd, offset)
        accepted = map_model(admission, 32, owner)
        assert accepted[0] == 0 and accepted[2] == owner
        _, expected, first, count = struct.unpack("<4Q", accepted[1])
        after_owner, after_pmm, published = owner, pmm, False
        if name == "omitted-protection-prefix" and seq == 26:
            assert expected == (-12 & U64) and (first, count) == (2, 1)
            count = 0  # The specifically compiled defect discards this prefix.
        if count:
            generation, owned_frames = decode_book(owner)
            stage, new_frames, exhausted = pmm, [], False
            if nr == 9:
                for _ in range(count):
                    code, reply, next_stage = pmm_model(pmm_request(), 24, stage)
                    if code:
                        assert code == 5
                        exhausted = True
                        break
                    stage = next_stage
                    new_frames.append(struct.unpack_from("<Q", reply, 8)[0])
            elif nr == 11:
                for physical in owned_frames[first:first + count]:
                    if physical:
                        code, _, stage = pmm_model(pmm_request(1, physical), 24, stage)
                        assert code == 0
            if exhausted:
                assert name == "pmm-exhaustion" and len(new_frames) == 2 and publication == 5
                expected = -12 & U64
            else:
                op = 1 if nr == 9 else {0: 5, 1: 3, 3: 4}[prot] if nr == 10 else 2
                transitioned = map_model(transition(op, first, count, generation, new_frames), 32, owner)
                assert transitioned[0] == 0
                shadow = shadow_model(shadow_request(op, first, count, owner, transitioned[2], values["u"]), 16, b"\xbd" * PAGE)
                assert shadow[0] == 0
                if name in REFUSALS and seq == 5:
                    assert publication == REFUSALS[name][1]
                    expected = -5 & U64
                elif name in PREFIX_REFUSALS and seq == 43:
                    assert publication == PREFIX_REFUSALS[name][1]
                    expected = -5 & U64
                elif name == "missing-nx" and seq == 3:
                    assert publication == 10
                    expected = -5 & U64
                else:
                    expected_table = shadow[2]
                    if name == "missing-write-revoke" and seq == 17:
                        # The single compiled defect leaves the selected PTE RW.
                        entry = struct.unpack_from("<Q", expected_table, first * 8)[0]
                        expected_table = setword(expected_table, first * 8, entry | 2)
                    if name == "missing-none-revoke" and seq == 31:
                        entry = struct.unpack_from("<Q", expected_table, first * 8)[0]
                        expected_table = setword(expected_table, first * 8, entry | 3)
                    assert publication == 0 and values["t"] == expected_table
                    after_owner, after_pmm, published = transitioned[2], stage, True
        else:
            assert publication == U64
        assert result == expected, (name, seq, result, expected)
        assert values["l"] == after_owner and values["m"] == after_pmm
        validate_pt(values["t"], after_owner)
        if published:
            assert before_pde & ~0x20 != after_pde & ~0x20
            assert {before_pde & ~0x27, after_pde & ~7} == {symbols["anon_pt_a"], symbols["anon_pt_b"]}
            assert after_pde & 0xFFF == 7
        else:
            assert before_pde == after_pde and values["u"] == values["t"]
        if name == "parent-flags" and seq == 5:
            assert before_pde & 0xFFF in (15, 47)
        else:
            assert before_pde & 0xFFF in (7, 39)
        owner, pmm = after_owner, after_pmm
        live_table = values["t"]
        history.append(owner)
        calls.append(dict(index=seq, number=nr, arguments=[address, length, prot, flags, fd, offset],
                          result=result if result < (1 << 63) else result - (1 << 64),
                          native_publication=publication, changed_mapping=published,
                          linux_partial_effect=nr == 10 and result == (-12 & U64) and published,
                          internal_refusal=nr == 10 and result == (-5 & U64),
                          live_pages=sum(bool(p) for p in decode_book(owner)[1]),
                          generation=decode_book(owner)[0], pmm_sha256=sha(pmm),
                          ledger_sha256=sha(owner), parent_before=before_pde,
                          parent_after=after_pde, cr3=before_cr3,
                          unchanged_on_refusal=not published))
        cursor += 7
    if name in ("missing-flush", "missing-zero", "missing-nx", "missing-write-revoke", "missing-none-revoke", "omitted-protection-prefix"):
        assert terminal == "F" and failure is not None
        assert frames[cursor][0] == "v" and cursor + 1 == len(frames)
        value, address, remaining, user_stage = struct.unpack("<4Q", frames[cursor][1])
        if name == "missing-flush":
            assert len(calls) == 6 and not faults and user_stage == 4 and value == PATTERN
            assert failure == (16, 4)
            witness = "A warmed CPL3 translation returned the old word after munmap removed its active PTE."
        elif name == "missing-zero":
            assert len(calls) == 7 and len(faults) == 1 and user_stage == 5 and value == PATTERN
            assert failure == (16, 5)
            witness = "The reused physical frame exposed its previous nonzero word to CPL3."
        elif name == "omitted-protection-prefix":
            assert len(calls) == 27 and len(faults) == 4 and user_stage == 16
            assert value == 0x13579BDF and address == VBASE + 2 * PAGE
            assert failure == (16, 16)
            witness = "A CPL3 write succeeded because the native admission omitted the live prefix before ENOMEM."
        elif name == "missing-none-revoke":
            assert len(calls) == 32 and len(faults) == 5 and user_stage == 13
            assert value == PATTERN and address == VBASE + PAGE
            assert failure == (16, 13)
            witness = "A CPL3 load exposed the retained frame after HIA omitted PROT_NONE revocation."
        elif name == "missing-write-revoke":
            assert len(calls) == 18 and len(faults) == 2 and user_stage == 10
            assert value == 0x13579BDF and address == VBASE + PAGE
            assert failure == (16, 10)
            witness = "A CPL3 store changed the supposedly read-only page after HIA omitted write revocation."
        else:
            assert len(calls) == 4 and not faults and user_stage == 2 and value == (-5 & U64)
            assert failure == (16, 2)
            witness = "Native publisher refused missing NX before modifying PDE, ledger or PMM."
        terminal_evidence = dict(negative_control="DETECTED", witness=witness,
                                 observed_user_word=value, user_address=address,
                                 remaining_words=remaining, kernel_stage=failure[0], user_stage=user_stage)
    else:
        assert terminal == "P" and failure is None
        assert [k for k, _ in frames[cursor:]] == ["g", "z"]
        validate_roots(frames[cursor][1], symbols)
        assert [v & ~0x60 for v in struct.unpack("<1536Q", roots_before)] == [
            v & ~0x60 for v in struct.unpack("<1536Q", frames[cursor][1])]
        n_faults, n_calls, _ = struct.unpack("<3Q", frames[cursor + 1][1])
        assert (n_faults, n_calls) == (len(faults), len(calls))
        expected_calls = 6 if name in REFUSALS else (1 if name == "pmm-exhaustion" else 54)
        expected_faults = 11 if name == "native" else 9 if name in PREFIX_REFUSALS else 0
        assert len(calls) == expected_calls and len(faults) == expected_faults
        if name not in REFUSALS:
            assert pmm == baseline and not any(decode_book(owner)[1])
        if name == "native":
            assert decode_book(history[3])[1][1] == decode_book(history[6])[1][1] != 0
            for index in (17, 18, 19, 22, 23, 31, 33, 34, 35, 36):
                assert decode_book(history[index])[1] == decode_book(history[index - 1])[1]
                assert calls[index]["pmm_sha256"] == calls[index - 1]["pmm_sha256"]
            assert [fault["error_code"] for fault in faults] == [4, 4, 7, 7, 7, 4, 6, 7, 4, 6, 4]
            assert [c["index"] for c in calls if c["linux_partial_effect"]] == [26, 43, 44, 51, 52]
            for index in (26, 43, 44, 51, 52):
                assert decode_book(history[index])[1] == decode_book(history[index - 1])[1]
                assert calls[index]["pmm_sha256"] == calls[index - 1]["pmm_sha256"]
            assert all(not calls[index]["changed_mapping"] for index in (45, 46, 47, 48))
            assert decode_book(history[30])[1][:2] == decode_book(history[31])[1][:2]
            assert decode_book(history[32])[1][2] not in decode_book(history[31])[1][:2]
            assert calls[32]["result"] == VBASE + 2 * PAGE
            assert decode_book(history[37])[1][:2] == [0, 0]
            assert decode_book(history[38])[1][:2] == decode_book(history[30])[1][:2]
        if name in PREFIX_REFUSALS:
            assert calls[43]["result"] == -5 and calls[43]["internal_refusal"]
            assert history[43] == history[42] and calls[43]["pmm_sha256"] == calls[42]["pmm_sha256"]
            assert [c["index"] for c in calls if c["linux_partial_effect"]] == [26, 44, 51, 52]
        terminal_evidence = dict(reserved_physical_pages_preserved=7,
                                 supervisor_root_and_mapping_preserved=True,
                                 restored_initial_pmm=name not in REFUSALS,
                                 held_physical_pages_preserved=held,
                                 every_user_page_word_checked=True,
                                 freed_middle_physical_frame_reused=name == "native",
                                 write_revocation_and_restoration=name == "native",
                                 permissions_retained_across_unrelated_map_unmap=name == "native",
                                 protnone_retains_ownership=name == "native",
                                 protnone_read_write_faults_and_restoration=name == "native",
                                 protnone_release_reuse_and_zero=name == "native",
                                 linux_partial_prefix_effects=name == "native",
                                 internal_refusal_preserves_state=name in PREFIX_REFUSALS,
                                 refusal_stage="generation" if name == "prefix-stale-generation" else "publication" if name in PREFIX_REFUSALS else None)
    return dict(runtime_firmware_rows=len(initial["C"]) // 24, discovered_arenas=arenas,
                discovered_physical_pages=all_pages, pmm_bytes=len(pmm),
                raw_firmware_sha256=sha(wire), canonical_sha256=sha(initial["C"]),
                calls=calls, faults=faults, terminal=terminal, **terminal_evidence)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    core = args.compiler.resolve()
    compiler_dir = args.compiler_dir.resolve()
    kernel = compiler_dir / "compiler-rebuilt-2"
    assert sha(core.read_bytes()) == COMPILER_SHA and sha(kernel.read_bytes()) == KERNEL_SHA
    qualification = validate_compiler(compiler_dir)
    input_paths = [ROOT / "src" / (name + ".hepta") for name, _, _ in COMPONENTS]
    input_paths += [FIXTURE, ROOT / "tests/fixtures/pmm_multi_init.S",
                    ROOT / "arch/x86_64/linker.ld", Path(__file__),
                    ROOT / "tests/guest_anon_linux.py", ROOT / "tests/test_guest_anon_native.py",
                    ROOT / "tests/test_pmm_multi_arena.py", ROOT / "tests/test_pmm_multi_arena_qemu.py",
                    ROOT / "tests/test_pmm_multi_init.py", ROOT / "tests/test_multiboot_mmap.py",
                    ROOT / "tools/guest_anon.mk", ROOT / "tools/bootstrap_hia_kernel.py",
                    ROOT / "compatibility/hia-kernel-toolchain-lock.json"]
    frozen = {path: path.read_bytes() for path in input_paths}
    report = dict(schema="heptakernel.guest-anon-qemu.v1", status="FAIL", full_linux_acceptance="HOLD",
                  exclusive_owner_only=True, cpu_count=1, virtual_slots=64,
                  core_compiler_sha256=COMPILER_SHA, kernel_compiler_sha256=KERNEL_SHA,
                  qemu_version=run([args.qemu, "--version"]).decode().splitlines()[0],
                  kernel_qualification=qualification, fixture_sha256=sha(FIXTURE.read_bytes()),
                  firmware_fixture_sha256=sha((ROOT / "tests/fixtures/pmm_multi_init.S").read_bytes()),
                  frozen_inputs={str(path.relative_to(ROOT)): sha(data) for path, data in frozen.items()},
                  cases=[])
    try:
        objects, controls, report["sources"] = build_objects(out, core, kernel)
        cases = [("native", None, None, 33)]
        cases += [(name, define, None, 33) for name, (define, _) in REFUSALS.items()]
        cases += [(name, define, None, 33) for name, (define, _) in PREFIX_REFUSALS.items()]
        cases += [("pmm-exhaustion", "PMM_EXHAUST", None, 33)]
        cases += [(name, None, controls[name], 35) for name in controls]
        for name, define, replacement, expected_exit in cases:
            selected = dict(objects)
            if replacement:
                selected[replacement[0]] = replacement[1]
            image, symbols, bindings = link_case(out, name, selected, define)
            for machine, memory in (("pc", "8M"), ("q35", "12M")):
                command = [args.qemu, "-machine", machine, "-cpu", "qemu64", "-smp", "1",
                           "-m", memory, "-accel", "tcg", "-display", "none", "-serial", "none",
                           "-monitor", "none", "-no-reboot", "-device",
                           "isa-debug-exit,iobase=0xf4,iosize=0x04", "-debugcon", "stdio",
                           "-global", "isa-debugcon.iobase=0xe9", "-kernel", str(image)]
                row = dict(case=name, machine=machine, memory=memory, status="FAIL", command=command, **bindings)
                report["cases"].append(row)
                before = time.monotonic()
                result = subprocess.run(command, capture_output=True, timeout=45)
                (out / name / (machine + ".stdout.bin")).write_bytes(result.stdout)
                row.update(returncode=result.returncode, seconds=round(time.monotonic() - before, 3),
                           output_bytes=len(result.stdout), output_sha256=sha(result.stdout),
                           stderr=result.stderr.decode(errors="replace"))
                assert result.returncode == expected_exit, (name, machine, result.returncode, result.stdout[-40:].hex())
                row["evidence"] = check_output(name, result.stdout, symbols)
                row["status"] = "PASS"
                print(json.dumps(dict(case=name, machine=machine, status="PASS", seconds=row["seconds"])), flush=True)
        report["linux_oracle"] = linux_oracle(out)
        assert report["linux_oracle"]["comparison_count"] == 50
        for guest in (row for row in report["cases"] if row["case"] == "native"):
            for observed in report["linux_oracle"]["comparisons"]:
                call = guest["evidence"]["calls"][observed["guest_index"]]
                expected = observed["expected_guest_result"]
                assert call["number"] == observed["number"]
                if isinstance(expected, str):
                    assert call["number"] == 9 and call["result"] >= VBASE
                else:
                    assert call["result"] == expected
        assert all(path.read_bytes() == data for path, data in frozen.items())
        assert sha(core.read_bytes()) == COMPILER_SHA and sha(kernel.read_bytes()) == KERNEL_SHA
        report["frozen_inputs_unchanged"] = True
        report["linux_results_compared_to_both_native_guests"] = True
        report["status"] = "PASS"
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(dict(status=report["status"], cases=len(report["cases"]),
                          linux_comparisons=report["linux_oracle"]["comparison_count"], report=str(out / "report.json"))))


if __name__ == "__main__":
    main()
