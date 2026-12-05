#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute native-backed CPL3 mmap/munmap and independently reconstruct state."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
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
    VBASE, PTE_FLAGS, NX, MAP_PHASES, PROTECT_PHASES, book, decode_book, map_model, transition,
    shadow_request, shadow_model,
)
from guest_anon_linux import linux_oracle, PATTERN
from test_x86_user_return_frame import model as user_frame_model
from native_guest_entry import FLAGS as NATIVE_ENTRY_FLAGS, SUBJECTS as ENTRY_SUBJECTS

sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_kernel import validate_compiler

FIXTURE = ROOT / "tests/fixtures/guest_anon_map.S"
KERNEL_SHA = "b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78"
USER_BASE, USER_TOP = 0x80000000, 0x80003000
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
RETURN_COMPONENTS = [("x86_user_return_frame", "return_frame_f0", "f0"),
                     ("x86_user_iret_frame", "native_restore_user_frame", "f0")]
ENTRY_COMPONENTS = [(Path(path).stem, alias, "f0") for _, path, alias in ENTRY_SUBJECTS]
PRIVILEGED_COMPONENTS = {"x86_guest_anon_publish", "x86_iret_user", "x86_syscall_setup"}
MSR_DELETIONS = {"native-msr-delete-" + name: index for index, name in enumerate(("star", "fmask", "lstar", "efer"))}
ENTRY_TRAPS = {"native-iret-missing-bit", "native-iret-deleted-terminal"}


def components(native_entry, native_return=False):
    return COMPONENTS + (ENTRY_COMPONENTS if native_entry else []) + (RETURN_COMPONENTS if native_return else [])


def build_objects(out, core, kernel, native_entry=False, return_compiler=None):
    objects, evidence = {}, {}
    for name, _, _ in components(native_entry, return_compiler is not None):
        source = (ROOT / "src" / (name + ".hepta")).read_bytes()
        compiler = return_compiler if name == "x86_user_iret_frame" else kernel if name in PRIVILEGED_COMPONENTS else core
        first, second = (compile_hia(compiler, source) for _ in range(2))
        assert first == second
        obj = out / (name + ".o")
        obj.write_bytes(first)
        assert not run(["nm", "-u", obj]).strip()
        objects[name] = obj
        evidence[name] = dict(source_sha256=sha(source), object_sha256=sha(first),
                              text_sha256=sha(text_bytes(obj)), empty_path_rebuilds=2,
                              compiler_sha256=sha(compiler.read_bytes()))
        if name == "x86_user_iret_frame":
            refusals = []
            for old in (core, kernel):
                refused = subprocess.run([str(old)], input=source, capture_output=True, env={"PATH": ""}, timeout=30)
                assert refused.returncode == 2 and not refused.stdout
                refusals.append(dict(compiler_sha256=sha(old.read_bytes()), status=refused.returncode))
            evidence[name]["unchanged_prior_compilers_refuse_exact_subject"] = refusals
    controls = {}
    for label, name, old, new in (
        ("missing-execute-revoke", "guest_anon_shadow",
         b"bit.or(f0__write_permission__base,f0__write_permission__nx)",
         b"bit.or(f0__write_permission__base,f0__write_permission__base)"),
        ("initial-read-writable", "guest_anon_shadow",
         b"select(f0__write_changed__read_only,f0__write_changed__read_flags,f0__write_changed__flags)",
         b"select(f0__write_changed__read_only,f0__write_changed__flags,f0__write_changed__flags)"),
        ("initial-none-accessible", "guest_anon_shadow",
         b"select(f0__write_changed__inaccessible,f0__write_changed__none_flags,f0__write_changed__accessible)",
         b"select(f0__write_changed__inaccessible,f0__write_changed__accessible,f0__write_changed__accessible)"),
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


def entry_controls(out, objects, compiler_dir, evidence):
    """Corrupt copies of genuine native objects; never replace their producer."""
    qualification = json.loads((compiler_dir / "report.json").read_text())["iretq"]
    # The qualification fixture uses v0..v4/b0 names; this repository uses
    # rip/cs/flags/rsp/ss/start. Bind both source identities independently and
    # require exactly identical compiled text, not identical local names.
    qualification["repository_source_sha256"] = evidence["x86_iret_user"]["source_sha256"]
    original = text_bytes(objects["x86_iret_user"])
    assert sha(original) == qualification["text_sha256"]
    terminal = bytes.fromhex(qualification["return_hex"])
    guard = bytes.fromhex(qualification["flags_guard_hex"])
    assert original.count(terminal) == original.count(guard) == 1
    definitions = [
        ("native-iret-deleted-terminal", "x86_iret_user", original.index(terminal), terminal, b"\x90\x90\x0f\x0b"),
        ("native-iret-deleted-guard", "x86_iret_user", original.index(guard) + len(guard) - 6, guard[-6:], b"\x90" * 6),
    ]
    setup = text_bytes(objects["x86_syscall_setup"])
    asm = run(["objdump", "-d", objects["x86_syscall_setup"]]).decode()
    sites = [int(match[1], 16) for match in re.finditer(r"^\s*([0-9a-f]+):\s+0f 30\s+wrmsr\s*$", asm, re.M)]
    assert sites == [m.start() for m in re.finditer(b"\x0f\x30", setup)] and len(sites) == 4
    definitions += [(name, "x86_syscall_setup", sites[index], b"\x0f\x30", b"\x90\x90")
                    for name, index in MSR_DELETIONS.items()]
    controls = {}
    for name, label, at, before, after in definitions:
        machine = text_bytes(objects[label])
        assert len(before) == len(after) and machine[at:at + len(before)] == before
        changed = machine[:at] + after + machine[at + len(before):]
        text, obj = out / (name + ".text"), out / (name + ".o")
        text.write_bytes(changed)
        run(["objcopy", "--update-section", ".text=" + str(text), objects[label], obj])
        assert text_bytes(obj) == changed and not run(["nm", "-u", obj]).strip()
        controls[name] = (label, obj)
        evidence[name] = dict(replaced_component=label, object_sha256=sha(obj.read_bytes()),
                              text_sha256=sha(changed), artifact_producer="controlled-machine-code-mutation",
                              original_object_sha256=sha(objects[label].read_bytes()),
                              mutation=dict(offset=at, before=before.hex(), after=after.hex()))
    return controls, qualification


def return_controls(out, objects, core, evidence):
    original = text_bytes(objects["x86_user_iret_frame"])
    restore = bytes.fromhex("415f415e415d415c415b415a415941585d5f5e5a595b5848cf0f0b")
    assert original.count(restore) == 1
    at = original.index(restore)
    terminal = at + len(restore) - 4
    definitions = [
        ("native-return-deleted-terminal", terminal, b"\x48\xcf", b"\x90\x90"),
        ("native-return-missing-r12", at + 6, b"\x41\x5c", b"\x58\x90"),
    ]
    controls = {}
    for name, offset, before, after in definitions:
        assert original[offset:offset + len(before)] == before
        changed = original[:offset] + after + original[offset + len(before):]
        raw, obj = out / (name + ".text"), out / (name + ".o")
        raw.write_bytes(changed)
        run(["objcopy", "--update-section", ".text=" + str(raw), objects["x86_user_iret_frame"], obj])
        assert text_bytes(obj) == changed and not run(["nm", "-u", obj]).strip()
        controls[name] = ("x86_user_iret_frame", obj)
        evidence[name] = dict(replaced_component="x86_user_iret_frame", object_sha256=sha(obj.read_bytes()),
                              text_sha256=sha(changed), artifact_producer="controlled-machine-code-mutation",
                              original_object_sha256=sha(objects["x86_user_iret_frame"].read_bytes()),
                              mutation=dict(offset=offset, before=before.hex(), after=after.hex()))
    source = (ROOT / "src/x86_user_return_frame.hepta").read_bytes()
    old, new = b'source_3:usize = const() {"value":144}', b'source_3:usize = const() {"value":152}'
    assert source.count(old) == 1
    mutated = source.replace(old, new)
    first, second = (compile_hia(core, mutated) for _ in range(2))
    assert first == second
    name = "native-return-wrong-r12"
    obj = out / (name + ".o")
    obj.write_bytes(first)
    assert text_bytes(obj) != text_bytes(objects["x86_user_return_frame"])
    controls[name] = ("x86_user_return_frame", obj)
    evidence[name] = dict(source_sha256=sha(mutated), object_sha256=sha(first), text_sha256=sha(text_bytes(obj)),
                          empty_path_rebuilds=2, compiler_sha256=sha(core.read_bytes()), replaced_component="x86_user_return_frame")
    return controls, dict(deleted_terminal_offset=terminal + 2 - symbol(objects["x86_user_iret_frame"], "f0"),
                          restore_bytes=restore.hex(), integration_source_sha256=sha((ROOT / "src/x86_user_iret_frame.hepta").read_bytes()))


def link_case(out, name, objects, define=None, native_entry=False, native_return=False):
    directory = out / name
    directory.mkdir()
    renamed = []
    for label, entry, original_entry in components(native_entry, native_return):
        obj = directory / (label + ".o")
        run(["objcopy", "--redefine-sym", original_entry + "=" + entry, objects[label], obj])
        assert text_bytes(obj) == text_bytes(objects[label])
        renamed.append(obj)
    observer = directory / "observer.o"
    command = ["cc", "-m64", "-c", "-nostdlib", "-fno-pie"]
    if define:
        command.append("-D" + define)
    if native_entry:
        command += ["-D" + flag for flag in NATIVE_ENTRY_FLAGS]
    if native_return:
        command.append("-DHEPTAKERNEL_NATIVE_USER_RETURN")
    run([*command, FIXTURE, "-o", observer])
    assembly = run(["objdump", "-d", observer]).decode()
    sites = {op: len(re.findall(r"\b" + op + r"\s*$", assembly, re.M)) for op in ("iretq", "sysretq", "wrmsr")}
    expected_sites = {"iretq": 0, "sysretq": 0, "wrmsr": 1} if native_return else {"iretq": 1, "sysretq": 1 if native_entry else 2, "wrmsr": 1 if native_entry else 5}
    assert sites == expected_sites, sites
    if native_entry:
        initial_entry = assembly.split("<anon_start>:", 1)[1].split("<anon_syscall_gateway>:", 1)[0]
        assert not re.search(r"\b(?:iretq|sysretq|wrmsr)\s*$", initial_entry, re.M)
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
    for label, entry, original_entry in components(native_entry, native_return):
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
             "anon_fault_prefix_none_write", "anon_fault_window_boundary", "anon_fault_initial_ro",
             "anon_fault_initial_none_read", "anon_fault_initial_none_write", "anon_fault_initial_rx_write",
             "anon_exec_template", "anon_exec_template_end", "anon_user_done"]
    symbols = {label: symbol(guest, label) for label in names}
    if native_entry:
        for label in ("anon_syscall_gateway", "anon_user_start", "native_iret_user",
                      "anon_native_gdtr", "anon_native_gdt_before", "anon_native_msrs",
                      "anon_native_lstar", "anon_entry_record"):
            symbols[label] = symbol(guest, label)
    if native_return:
        for label in ("anon_return_request", "anon_return_reply", "anon_return_frame", "anon_return_context", "native_restore_user_frame", "anon_returns", "anon_returns_end"):
            symbols[label] = symbol(guest, label)
        resumes = ["fault1", "fault2", "fault3", "fault4", "prefix_ro", "fault5", "fault6", "fault7",
                   "prefix_none_read", "prefix_none_write", "window_boundary", "initial_ro", "initial_none_read", "initial_none_write",
                   "nx_initial", "nx_revoke", "initial_rx_write"]
        for label in resumes:
            symbols["anon_after_" + label] = symbol(guest, "anon_after_" + label)
        section = directory / "rodata.bin"
        run(["objcopy", "--only-section=.rodata", "-O", "binary", guest, section])
        data_header = [r.split() for r in run(["objdump", "-h", guest]).decode().splitlines()
                       if len(r.split()) >= 6 and r.split()[1] == ".rodata"]
        assert len(data_header) == 1
        offset = symbols["anon_returns"] - int(data_header[0][3], 16)
        size = symbols["anon_returns_end"] - symbols["anon_returns"]
        assert offset >= 0 and size % 8 == 0
        symbols["return_sites"] = list(struct.unpack("<" + "Q" * (size // 8), section.read_bytes()[offset:offset + size]))
        assert symbols["anon_return_frame"] % 16 == 0
    assert symbols["__kernel_start"] == 0x100000 and symbols["__kernel_end"] <= 0x400000
    assert symbols["anon_user_page"] % PAGE == 0
    assert 0 < symbols["anon_user_end"] - symbols["anon_user_page"] <= 2 * PAGE
    extents = [(symbols[n], symbols[n] + (2 * PAGE if n == "anon_user_page" else PAGE), n) for n in names[:9]]
    assert symbols["anon_user_page"] <= symbols["anon_exec_template"] < symbols["anon_exec_template_end"] <= symbols["anon_user_end"]
    extents += [(symbols[n], symbols[n] + length, n) for n, length in
                (("anon_user_stack", PAGE), ("anon_book", 544), ("anon_before_book", 544),
                 ("anon_stage_book", 544), ("state", 264480), ("original_state", 264480),
                 ("anon_before_pmm", 4120), ("anon_stage_pmm", 4120),
                 ("anon_before_pt", PAGE), ("anon_shadow_request", 5216),
                 ("anon_transition", 544), ("anon_request", 64), ("anon_reply", 32),
                 ("anon_trace", 112), ("anon_tss", 104), ("anon_ist", 16384),
                 ("stack", 131072))]
    if native_entry:
        extents += [(symbols[n], symbols[n] + size, n) for n, size in
                    (("anon_native_gdtr", 16), ("anon_native_gdt_before", 72),
                     ("anon_native_msrs", 80), ("anon_native_lstar", 8), ("anon_entry_record", 48))]
    if native_return:
        extents += [(symbols[n], symbols[n] + size, n) for n, size in
                    (("anon_return_request", 176), ("anon_return_reply", 16), ("anon_return_frame", 160), ("anon_return_context", 32))]
    extents.sort()
    assert all(a[1] <= b[0] for a, b in zip(extents, extents[1:])), extents
    assert all(0x100000 <= a < b <= 0x400000 for a, b, _ in extents)
    assert all(symbols[n] % PAGE == 0 for n in names[:8])
    assert symbols["pdpt"] == symbols["pml4"] + PAGE
    assert symbols["pd"] == symbols["pdpt"] + PAGE
    return image, symbols, dict(guest_sha256=sha(guest.read_bytes()),
                                image_sha256=sha(image.read_bytes()),
                                exact_native_text=hashes, owned_disjoint_extents=extents,
                                assembly_sites=sites, observer_sha256=sha(observer.read_bytes()))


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
        assert kind in "WVKCIMJSHGgqblsmutfzvnedcrh", (kind, at)
        assert at + 8 <= len(raw)
        size = struct.unpack_from("<Q", raw, at)[0]
        at += 8
        assert size <= 1048576 and at + size <= len(raw)
        frames.append((kind, raw[at:at + size]))
        at += size
    assert terminal is not None
    return frames, terminal, failure


def validate_roots(raw, symbols, native_entry=False):
    assert len(raw) == 3 * PAGE
    root, pdpt, pd = (list(struct.unpack_from("<512Q", raw, i * PAGE)) for i in range(3))
    expected_root = [symbols["pdpt"] | 7] + [0] * 511
    if native_entry:
        expected_root[256] = symbols["pdpt"] | 3
    assert [v & ~0x20 for v in root] == expected_root
    assert [v & ~0x20 for v in pdpt] == [symbols["pd"] | 3, symbols["anon_pd"] | 7,
                                        symbols["anon_code_pd"] | 7] + [0] * 509
    assert [v & ~0x60 for v in pd] == [(i * 0x200000) | 0x83 for i in range(512)]


def validate_pt(raw, owner):
    parsed = decode_book(owner)
    assert parsed is not None and len(raw) == PAGE
    actual = struct.unpack("<512Q", raw)
    expected = [p | 4 if p else 0 for p in parsed[1]] + [0] * 448
    assert [p & ~(0x63 | NX) for p in actual] == expected
    assert all(entry & 3 != 2 for entry in actual)


def check_output(name, raw, symbols, native_entry=False, qualification=None, native_return=False, return_qualification=None):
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
    entry_evidence = {}
    if native_entry:
        assert frames[cursor][0] == "n"
        msrs = struct.unpack("<10Q", frames[cursor][1])
        old, new, status, flags = msrs[:4], msrs[4:8], msrs[8], msrs[9]
        assert old == (0, 0, 0, 0xD00) and not flags & 0x200
        expected_new = [0x0030000800000000, 0x47700,
                        0xFFFF800000000000 + symbols["anon_syscall_gateway"], old[3] | 1]
        if name in MSR_DELETIONS:
            expected_new[MSR_DELETIONS[name]] = old[MSR_DELETIONS[name]]
        if name == "native-msr-stale":
            assert status == 9 and new == old
        else:
            assert status == 0 and new == tuple(expected_new)
        cursor += 1
        entry_evidence = dict(native_msr_snapshot=dict(before=old, after=new, status=status, flags=flags))
        if name == "native-msr-stale" or name in MSR_DELETIONS:
            assert cursor == len(frames) and terminal == "F" and failure == (205, 0)
            return dict(calls=[], faults=[], terminal=terminal, negative_control="DETECTED",
                        no_user_entry=True, witness="Original refusal or exact missing MSR write observed before user entry.",
                        **entry_evidence)
    assert frames[cursor][0] == "G"
    validate_roots(frames[cursor][1], symbols, native_entry)
    roots_before = frames[cursor][1]
    cursor += 1
    if native_entry:
        assert frames[cursor][0] == "e"
        entry = struct.unpack("<6Q", frames[cursor][1])
        desired_flags = 0x200 if name in ("native-iret-missing-bit", "native-iret-deleted-guard") else 0x202
        assert entry == (symbols["stack_top"], USER_BASE + symbols["anon_user_start"] - symbols["anon_user_page"],
                         0x43, desired_flags, USER_TOP, 0x3B)
        entry_evidence["initial_entry_frame"] = entry
        entry_evidence["kernel_stack_retained_before_terminal"] = True
        cursor += 1
        if name in ENTRY_TRAPS:
            assert qualification is not None and frames[cursor][0] == "d" and cursor + 1 == len(frames)
            rip, cs, rflags, rsp, ss = struct.unpack("<5Q", frames[cursor][1])
            expected_rip = symbols["native_iret_user"] + qualification[name + "_offset"]
            assert rip == expected_rip and cs == 0x18 and ss == 0x10
            assert symbols["stack"] <= rsp < symbols["stack_top"] and not rflags & 0x200
            assert terminal == "F" and failure == (207, 0)
            return dict(calls=[], faults=[], terminal=terminal, negative_control="DETECTED", no_user_entry=True,
                        native_trap=dict(rip=rip, cs=cs, flags=rflags, rsp=rsp, ss=ss),
                        witness="Exact CPL0 native guard or deleted-terminal UD2 before any user syscall.", **entry_evidence)
        if name == "native-iret-deleted-guard":
            entry_evidence.update(negative_control="DETECTED", invalid_entry_reached_full_program=True,
                                  witness="Deleting the mandatory-bit guard admits an invalid entry frame into all 73 user syscalls.")
            name = "native"
    calls, faults, history, user_returns = [], [], [], []
    pending_return = None
    live_table = bytes(PAGE)
    while cursor < len(frames) and frames[cursor][0] in ("q", "f", "c"):
        kind, payload = frames[cursor]
        if kind == "c":
            assert native_return and pending_return is not None and len(payload) == 176
            assert frames[cursor + 1][0] == "r" and frames[cursor + 2][0] == "h"
            actual_frame = frames[cursor + 1][1]
            kernel_cs, kernel_ss, kernel_flags, kernel_rsp = struct.unpack("<4Q", frames[cursor + 2][1])
            code, receipt, expected_frame = user_frame_model(payload, 16, b"\xa9" * 160)
            assert code == 0 and receipt == struct.pack("<2Q", 0, 20)
            if name == "native-return-wrong-r12":
                expected_frame = setword(expected_frame, 24, struct.unpack_from("<Q", expected_frame, 16)[0])
            assert actual_frame == expected_frame
            operation, result, target, cs, flags, rsp, ss, *captured = struct.unpack("<22Q", payload)
            assert (operation, cs, rsp, ss) == (pending_return, 0x43, USER_TOP, 0x3B)
            assert (kernel_cs, kernel_ss) == ((0x08, 0x10) if operation == 1 else (0x18, 0))
            assert not kernel_flags & 0x200
            assert kernel_rsp == symbols["stack_top"] - (144 if operation == 1 else 192)
            if operation == 1:
                assert result == calls[-1]["result"] & U64
                assert target == symbols["return_sites"][len(calls) - 1]
                assert captured[1] == target and captured[8] == flags
            else:
                resume_labels = ["fault1", "fault2", "fault3", "fault4", "prefix_ro", "fault5", "fault6", "fault7"]
                if name not in PREFIX_REFUSALS:
                    resume_labels += ["prefix_none_read", "prefix_none_write"]
                resume_labels += ["window_boundary", "initial_ro", "initial_none_read", "initial_none_write", "nx_initial", "nx_revoke", "initial_rx_write"]
                expected_target = USER_BASE + symbols["anon_after_" + resume_labels[len(faults) - 1]] - symbols["anon_user_page"]
                assert target == expected_target and flags == faults[-1]["flags"] and result == 0
                assert flags & 0x10000
            user_returns.append(dict(kind="syscall" if operation == 1 else "page-fault", sequence=len(calls) - 1 if operation == 1 else len(faults) - 1,
                                     rip=target, flags=flags, user_rsp=rsp, frame_sha256=sha(actual_frame), capture_sha256=sha(payload),
                                     kernel_cs=kernel_cs, kernel_ss=kernel_ss, kernel_flags=kernel_flags, kernel_rsp=kernel_rsp))
            pending_return = None
            cursor += 3
            continue
        assert pending_return is None
        pending_return = 2 if kind == "f" else 1 if native_return else None
        if not native_return:
            pending_return = None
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
            fault_specs += [(VBASE + 63 * PAGE, "anon_fault_window_boundary", 4, "none"),
                            (VBASE, "anon_fault_initial_ro", 7, "read-only"),
                            (VBASE, "anon_fault_initial_none_read", 4, "none"),
                            (VBASE + PAGE, "anon_fault_initial_none_write", 6, "none"),
                            (VBASE, None, 21, "non-executable"),
                            (VBASE, None, 21, "non-executable"),
                            (VBASE, "anon_fault_initial_rx_write", 7, "read-execute")]
            assert index == len(faults) and index < len(fault_specs)
            expected_address, label, expected_error, protection = fault_specs[index]
            assert address == expected_address and error == expected_error
            expected_rip = address if label is None else USER_BASE + symbols[label] - symbols["anon_user_page"]
            assert rip == expected_rip and (cs, rsp, ss) == (0x43, USER_TOP, 0x3B)
            assert flags & 0x202 == 0x202 and flags & 0x74000 == 0x10000, (
                "architectural page-fault RFLAGS", hex(flags), index)
            slot = (address - VBASE) // PAGE
            if protection == "hole":
                assert decode_book(owner)[1][slot] == 0
            else:
                assert decode_book(owner)[1][slot] != 0
                entry = struct.unpack_from("<Q", live_table, slot * 8)[0]
                if protection == "non-executable":
                    assert entry & 7 in (5, 7) and entry & NX
                else:
                    assert entry & 7 == (4 if protection == "none" else 5)
                if protection == "read-execute":
                    assert not entry & NX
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
                op = MAP_PHASES[prot] if nr == 9 else PROTECT_PHASES[prot] if nr == 10 else 2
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
                else:
                    expected_table = shadow[2]
                    if name == "missing-write-revoke" and seq == 17:
                        # The single compiled defect leaves the selected PTE RW.
                        entry = struct.unpack_from("<Q", expected_table, first * 8)[0]
                        expected_table = setword(expected_table, first * 8, entry | 2)
                    if name == "missing-none-revoke" and seq == 31:
                        entry = struct.unpack_from("<Q", expected_table, first * 8)[0]
                        expected_table = setword(expected_table, first * 8, entry | 3)
                    if (name == "initial-read-writable" and seq == 54) or (name == "initial-none-accessible" and seq == 57):
                        for slot in range(first, first + count):
                            entry = struct.unpack_from("<Q", expected_table, slot * 8)[0]
                            expected_table = setword(expected_table, slot * 8, entry | 3)
                    if (name == "missing-nx" and nr == 9) or (name == "missing-execute-revoke" and nr == 10 and prot in (0, 1, 2, 3)):
                        for slot in range(first, first + count):
                            entry = struct.unpack_from("<Q", expected_table, slot * 8)[0]
                            expected_table = setword(expected_table, slot * 8, entry & ~NX)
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
    assert pending_return is None
    if native_return:
        assert len(user_returns) == len(calls) + len(faults)
    if name == "native-return-deleted-terminal":
        assert native_return and terminal == "F" and failure == (16, 0)
        assert len(calls) == len(user_returns) == 1 and not faults
        assert frames[cursor][0] == "d" and cursor + 1 == len(frames)
        rip, cs, flags, rsp, ss = struct.unpack("<5Q", frames[cursor][1])
        assert rip == symbols["native_restore_user_frame"] + return_qualification["deleted_terminal_offset"]
        assert cs == 0x08 and ss == 0x10 and not flags & 0x200
        assert rsp == symbols["anon_return_frame"] + 120
        terminal_evidence = dict(negative_control="DETECTED", witness="Deleting the actual full-frame IRET reaches its exact native CPL0 UD2 after all register pops.",
                                 native_fault_rip=rip, native_fault_rsp=rsp)
    elif name in ("native-return-missing-r12", "native-return-wrong-r12"):
        assert native_return and terminal == "F" and failure == (16, 1)
        assert len(calls) == len(user_returns) == 1 and not faults
        assert frames[cursor][0] == "v" and cursor + 1 == len(frames)
        value, index, _, stage = struct.unpack("<4Q", frames[cursor][1])
        assert index == 8 and stage == 1
        assert value == (0xDECAFBAD12345678 if name == "native-return-missing-r12" else 0x44556677)
        terminal_evidence = dict(negative_control="DETECTED", witness="Actual CPL3 register comparison exposes the exact incorrect R12 after native full-frame return.",
                                 observed_user_register="r12", observed_user_word=value, user_stage=stage)
    elif name in ("missing-flush", "missing-zero", "missing-nx", "missing-write-revoke", "missing-none-revoke", "omitted-protection-prefix", "initial-read-writable", "initial-none-accessible", "missing-execute-revoke"):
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
        elif name == "initial-read-writable":
            assert len(calls) == 55 and len(faults) == 11 and user_stage == 21
            assert value == 0x13579BDF and address == VBASE and failure == (16, 21)
            witness = "A CPL3 store changed an initially read-only mapping after HIA published writable permissions."
        elif name == "initial-none-accessible":
            assert len(calls) == 58 and len(faults) == 12 and user_stage == 22
            assert value == 0 and address == VBASE and failure == (16, 22)
            witness = "A CPL3 load exposed a newly allocated frame after HIA published initial PROT_NONE as accessible."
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
        elif name == "missing-execute-revoke":
            assert len(calls) == 67 and len(faults) == 15 and user_stage == 25
            assert value == 0x13579BDF and address == VBASE and failure == (16, 25)
            witness = "CPL3 executed the actual mapping after native mprotect omitted NX restoration."
        else:
            assert name == "missing-nx" and len(calls) == 65 and len(faults) == 14 and user_stage == 24
            assert value == 0x13579BDF and address == VBASE and failure == (16, 24)
            witness = "CPL3 executed a compiled function in a mapping requested without execute permission after HIA omitted NX."
        terminal_evidence = dict(negative_control="DETECTED", witness=witness,
                                 observed_user_word=value, user_address=address,
                                 remaining_words=remaining, kernel_stage=failure[0], user_stage=user_stage)
    else:
        assert terminal == "P" and failure is None
        assert [k for k, _ in frames[cursor:]] == ["g", "z"]
        validate_roots(frames[cursor][1], symbols, native_entry)
        assert [v & ~0x60 for v in struct.unpack("<1536Q", roots_before)] == [
            v & ~0x60 for v in struct.unpack("<1536Q", frames[cursor][1])]
        n_faults, n_calls, _ = struct.unpack("<3Q", frames[cursor + 1][1])
        assert (n_faults, n_calls) == (len(faults), len(calls))
        expected_calls = 6 if name in REFUSALS else (1 if name == "pmm-exhaustion" else 73)
        expected_faults = 17 if name == "native" else 15 if name in PREFIX_REFUSALS else 0
        assert len(calls) == expected_calls and len(faults) == expected_faults
        if name not in REFUSALS:
            assert pmm == baseline and not any(decode_book(owner)[1])
        if name == "native":
            assert decode_book(history[3])[1][1] == decode_book(history[6])[1][1] != 0
            for index in (17, 18, 19, 22, 23, 31, 33, 34, 35, 36):
                assert decode_book(history[index])[1] == decode_book(history[index - 1])[1]
                assert calls[index]["pmm_sha256"] == calls[index - 1]["pmm_sha256"]
            assert [fault["error_code"] for fault in faults] == [4, 4, 7, 7, 7, 4, 6, 7, 4, 6, 4, 7, 4, 6, 21, 21, 7]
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
        if name == "native" or name in PREFIX_REFUSALS:
            assert calls[54]["result"] == calls[57]["result"] == VBASE
            assert calls[58]["result"] == VBASE + 2 * PAGE and calls[62]["result"] == VBASE + PAGE
            assert decode_book(history[61])[1][1] == 0
            assert decode_book(history[62])[1][1] == decode_book(history[57])[1][1]
            assert decode_book(history[55])[1] == decode_book(history[54])[1]
            assert decode_book(history[59])[1] == decode_book(history[58])[1]
            assert decode_book(history[60])[1] == decode_book(history[59])[1]
            for index in (65, 66, 69):
                assert decode_book(history[index])[1] == decode_book(history[index - 1])[1]
                assert calls[index]["pmm_sha256"] == calls[index - 1]["pmm_sha256"]
            assert calls[64]["arguments"][2] == 2 and calls[68]["arguments"][2] == 7 and calls[71]["arguments"][2] == 5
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
                                 initial_read_none_permissions_and_zero=name == "native",
                                 initial_none_owned_release_and_reuse=name == "native",
                                 nx_fetch_faults_and_rx_rwx_execution=name == "native",
                                 initial_rx_readonly_and_write_implies_read=name == "native",
                                 internal_refusal_preserves_state=name in PREFIX_REFUSALS,
                                 refusal_stage="generation" if name == "prefix-stale-generation" else "publication" if name in PREFIX_REFUSALS else None)
    return dict(runtime_firmware_rows=len(initial["C"]) // 24, discovered_arenas=arenas,
                discovered_physical_pages=all_pages, pmm_bytes=len(pmm),
                raw_firmware_sha256=sha(wire), canonical_sha256=sha(initial["C"]),
                calls=calls, faults=faults, terminal=terminal, native_full_user_return=native_return, user_return_frames=user_returns,
                **terminal_evidence, **entry_evidence)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--native-entry", action="store_true", help="Use pinned typed MSR setup and initial IRET; retain all memory cases.")
    parser.add_argument("--native-return", action="store_true", help="Use separately qualified native full user IRET for syscall and page-fault return.")
    parser.add_argument("--return-compiler-dir", type=Path)
    args = parser.parse_args()
    if args.native_return:
        args.native_entry = True
        if args.return_compiler_dir is None:
            parser.error("--native-return requires --return-compiler-dir")
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    core = args.compiler.resolve()
    compiler_dir = args.compiler_dir.resolve()
    kernel = compiler_dir / "compiler-rebuilt-2"
    assert sha(core.read_bytes()) == COMPILER_SHA and sha(kernel.read_bytes()) == KERNEL_SHA
    qualification = validate_compiler(compiler_dir)
    return_compiler = return_identity = None
    if args.native_return:
        from tools.bootstrap_hia_user_frame import validate_compiler as validate_return_compiler
        return_directory = args.return_compiler_dir.resolve()
        return_identity = validate_return_compiler(return_directory)
        return_compiler = return_directory / "compiler-rebuilt-2"
    input_paths = [ROOT / "src" / (name + ".hepta") for name, _, _ in components(args.native_entry, args.native_return)]
    input_paths += [FIXTURE, ROOT / "tests/fixtures/pmm_multi_init.S",
                    ROOT / "arch/x86_64/linker.ld", Path(__file__),
                    ROOT / "tests/guest_anon_linux.py", ROOT / "tests/test_guest_anon_native.py",
                    ROOT / "tests/test_pmm_multi_arena.py", ROOT / "tests/test_pmm_multi_arena_qemu.py",
                    ROOT / "tests/test_pmm_multi_init.py", ROOT / "tests/test_multiboot_mmap.py",
                    ROOT / "tools/guest_anon.mk", ROOT / "tools/bootstrap_hia_kernel.py",
                    ROOT / "compatibility/hia-kernel-toolchain-lock.json", ROOT / "tests/native_guest_entry.py",
                    ROOT / "tests/test_x86_user_return_frame.py"]
    if args.native_return:
        input_paths += [ROOT / "tools/bootstrap_hia_user_frame.py", ROOT / "tools/hia_user_frame_overlay.py", ROOT / "compatibility/hia-user-frame-toolchain-lock.json"]
    frozen = {path: path.read_bytes() for path in input_paths}
    report = dict(schema="heptakernel.guest-anon-qemu.v1", status="FAIL", full_linux_acceptance="HOLD",
                  exclusive_owner_only=True, cpu_count=1, virtual_slots=64,
                  source_commit=run(["git", "-C", ROOT, "rev-parse", "HEAD"]).decode().strip(),
                  native_initial_entry=args.native_entry, native_full_user_return=args.native_return,
                  user_return_compiler_identity=return_identity,
                  remaining_assembly=(["32-bit mode/NX bootstrap", "syscall and exception capture/coordination", "independent observer"] if args.native_return else
                                      ["32-bit mode/NX bootstrap", "syscall register transport and SYSRET return", "page-fault IRET return", "independent observer"]),
                  core_compiler_sha256=COMPILER_SHA, kernel_compiler_sha256=KERNEL_SHA,
                  qemu_version=run([args.qemu, "--version"]).decode().splitlines()[0],
                  kernel_qualification=qualification, fixture_sha256=sha(FIXTURE.read_bytes()),
                  firmware_fixture_sha256=sha((ROOT / "tests/fixtures/pmm_multi_init.S").read_bytes()),
                  frozen_inputs={str(path.relative_to(ROOT)): sha(data) for path, data in frozen.items()},
                  cases=[])
    try:
        objects, controls, report["sources"] = build_objects(out, core, kernel, args.native_entry, return_compiler)
        cases = [("native", None, None, 33)]
        cases += [(name, define, None, 33) for name, (define, _) in REFUSALS.items()]
        cases += [(name, define, None, 33) for name, (define, _) in PREFIX_REFUSALS.items()]
        cases += [("pmm-exhaustion", "PMM_EXHAUST", None, 33)]
        cases += [(name, None, controls[name], 35) for name in controls]
        entry_qualification = None
        if args.native_entry:
            controlled, entry_qualification = entry_controls(out, objects, compiler_dir, report["sources"])
            machine = text_bytes(objects["x86_iret_user"])
            guard = bytes.fromhex(entry_qualification["flags_guard_hex"])
            terminal = bytes.fromhex(entry_qualification["return_hex"])
            entry_offset = symbol(objects["x86_iret_user"], "f0")
            entry_qualification["native-iret-missing-bit_offset"] = machine.index(guard) + len(guard) - 2 - entry_offset
            entry_qualification["native-iret-deleted-terminal_offset"] = machine.index(terminal) + 2 - entry_offset
            report["entry_qualification"] = entry_qualification
            cases += [("native-iret-missing-bit", "ANON_NATIVE_IRET_MISSING_BIT", None, 35),
                      ("native-iret-deleted-terminal", None, controlled["native-iret-deleted-terminal"], 35),
                      ("native-iret-deleted-guard", "ANON_NATIVE_IRET_MISSING_BIT", controlled["native-iret-deleted-guard"], 33),
                      ("native-msr-stale", "ANON_NATIVE_MSR_STALE", None, 35)]
            cases += [(name, None, controlled[name], 35) for name in MSR_DELETIONS]
        user_return_qualification = None
        if args.native_return:
            user_return_qualification = json.loads((return_directory / "report.json").read_text())["user_frame"]
            assert sha(text_bytes(objects["x86_user_iret_frame"])) == user_return_qualification["text_sha256"]
            controlled, controls_qualification = return_controls(out, objects, core, report["sources"])
            user_return_qualification = {**user_return_qualification, **controls_qualification}
            report["user_return_qualification"] = user_return_qualification
            cases += [(name, None, controlled[name], 35) for name in controlled]
        for name, define, replacement, expected_exit in cases:
            selected = dict(objects)
            if replacement:
                selected[replacement[0]] = replacement[1]
            image, symbols, bindings = link_case(out, name, selected, define, args.native_entry, args.native_return)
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
                row["evidence"] = check_output(name, result.stdout, symbols, args.native_entry, entry_qualification, args.native_return, user_return_qualification)
                row["status"] = "PASS"
                print(json.dumps(dict(case=name, machine=machine, status="PASS", seconds=row["seconds"])), flush=True)
        report["linux_oracle"] = linux_oracle(out)
        assert report["linux_oracle"]["comparison_count"] == 69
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
        assert validate_compiler(compiler_dir) == qualification
        if args.native_return:
            assert validate_return_compiler(return_directory) == return_identity
        for name, source in report["sources"].items():
            obj = out / (name + ".o")
            assert sha(obj.read_bytes()) == source["object_sha256"] and sha(text_bytes(obj)) == source["text_sha256"]
        for row in report["cases"]:
            directory = out / row["case"]
            for filename, key in (("guest.elf", "guest_sha256"), ("guest32.elf", "image_sha256"), ("observer.o", "observer_sha256")):
                assert sha((directory / filename).read_bytes()) == row[key]
            assert sha((directory / (row["machine"] + ".stdout.bin")).read_bytes()) == row["output_sha256"]
        report["frozen_inputs_unchanged"] = True
        report["source_compiler_object_image_and_output_revalidated"] = True
        report["linux_results_compared_to_both_native_guests"] = True
        report["status"] = "PASS"
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(dict(status=report["status"], cases=len(report["cases"]),
                          linux_comparisons=report["linux_oracle"]["comparison_count"], report=str(out / "report.json"))))


if __name__ == "__main__":
    main()
