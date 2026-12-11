#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual post-exec shared-OFD status flags through the native unified router."""
from __future__ import annotations

import argparse
import ctypes as C
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools"), str(ROOT)]
import test_guest_native_linux_vfs_combo as combo
import test_guest_native_vfs_unified_router as transport
import test_guest_open_native as opening
import build_hia_linux_vfs_dispatch as build
from test_x86_vfs_status_flags_syscalls import model_flags
from build_guest_open import run, sha, symbols, text_section

pio, raw, common, scenario = combo.pio, combo.raw, combo.common, combo.scenario
U64 = (1 << 64) - 1
PACKET = "src/x86_vfs_open_packet.hepta"
STAGING = "src/x86_vfs_user_staging.hepta"
OBSERVER = "tests/fixtures/vfs_unified_router_observer.S"
CASES = ("ok", "router-truncate-u64", "stage-out-half", "skip-flag-publication", "private-reply-probe")
LARGEFILE = 32768
APPEND = 1024
FLAG_SET = 62
FLAG_ALIAS_GET = FLAG_SET + 1
APPEND_WRITE = FLAG_SET + 2
FLAG_RESTORE = FLAG_SET + 3
RESTORED_ALIAS_GET = FLAG_SET + 4
RESTORED_PWRITE = FLAG_SET + 5
INDEPENDENT_GET = FLAG_SET + 6
TOTAL_CALLS = 77
CALL_GUARDS = (0x554e494649454451, 0x5041434b4554454e)
ARENA_GUARDS = (0x4152454e414c4546, 0x4152454e41524947)
STATE_GUARDS = (0x71b4938adc512ef0,) * 2
LARGE_RESULT = 4294967309
PREFIX_CALLS = 38
FIRST_READ = 46
SIZES = {"P": 1008, "I": 16880, "R": 27056, "O": 16880, "F": 376}


compile_base = transport.compile_base
capture_records = transport.capture_records
parse = transport.parse
guarded = transport.guarded
stage_areas = transport.stage_areas
route_areas = transport.route_areas
check_private_fault = transport.check_private_fault
identities = transport.identities


def link(out, prepared, base, config, production, control):
    if prepared["case"] == "skip-flag-publication":
        prepared = dict(prepared, additional_boot_flags=["HEPTAKERNEL_UNIFIED_RESULT_CONTROL"])
    return transport.link(out, prepared, base, config, production, control)


def frozen():
    names = set(transport.frozen())
    names.add("tools/vfs_status_flags_guest.mk")
    names.update(str(module.SOURCE.relative_to(ROOT)) for module, _ in build.PROVIDERS.values())
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def derive(out):
    """Keep exact transport/capture and derive only this isolated ELF workload."""
    records = transport.derive(out)
    name = "tests/guest_file_exec_program.S"

    def change(old, new, reason):
        path = ROOT / name
        before = path.read_bytes()
        assert before.count(old) == 1, old
        after = before.replace(old, new)
        path.write_bytes(after)
        directory = out / "status-flags-derivations" / str(len(records))
        directory.mkdir(parents=True)
        original, derived = directory / Path(name).name, directory / ("derived-" + Path(name).name)
        original.write_bytes(before)
        derived.write_bytes(after)
        records.append(dict(path=name, before_sha256=sha(before), after_sha256=sha(after),
                            original=str(original), derived=str(derived), reason=reason))

    for argument, register in (("a", "edi"), ("b", "esi"), ("c", "edx")):
        old = ("    movl $\\" + argument + ", %" + register + "\n").encode()
        new = ("    .if \\" + argument + " == 0\n    xorl %" + register + ", %" + register +
               "\n    .else\n" + old.decode() + "    .endif\n").encode()
        change(old, new, "Short equal-value zero argument load; original exec_flags restores exact syscall flags.")
    change(b"""    exec_call 2, 72, 1, 1, 0, -9, 0
    exec_call 3, 72, 3, 1, 0, -9, 0
    exec_call 4, 72, 5, 1, 0, -9, 0
    exec_call 5, 72, 2, 1, 0, 0, 0
    exec_call 6, 72, 4, 1, 0, 0, 0
    exec_call 7, 72, 6, 1, 0, 0, 0
""", b"""    exec_call 2, 72, 2, 3, 0, 32770, 0
    exec_call 3, 72, 4, 3, 0, 32768, 0
    exec_call 4, 72, 6, 3, 0, 32768, 0
""", "Observe real read/write and read-only status flags; original guest retains every earlier GETFD probe.")
    change(b"    exec_call 23, 257, -100, 6295312, 1026, 0, 0\n",
           b"    exec_call 23, 257, -100, 6295312, 2, 0, 0\n",
           "Create an independent description with append initially clear.")
    change(b"    exec_call 24, 18, 0, 6293504, 1, 1, 1\n",
           b"    exec_call 24, 18, 0, 6293504, 1, 1, 7\n",
           "Explicit offset seven preserves the preceding ! byte while the new OFD still has cursor zero.")
    change(b"    exec_call 25, 8, 0, 0, 1, 0, 0\n",
           b"    exec_call 25, 72, 0, 3, 0, 32770, 0\n",
           "Confirm the independent newly opened OFD has append clear before creating its alias.")
    change(b"    exec_call 26, 32, 0, 0, 0, 1, 0\n", b"""    exec_call 26, 32, 0, 0, 0, 1, 0
    /* FD0 and FD1 share one OFD. FD2 independently opens the same inode. */
    exec_call status_set, 72, 1, 4, 1024, 0, 0
    exec_call status_alias_get, 72, 0, 3, 0, 33794, 0
    movb $0x53, 0x600800
    exec_call status_append_write, 1, 0, 6293504, 1, 1, 0
    exec_call status_restore, 72, 0, 4, 0, 0, 0
    exec_call status_restored_alias_get, 72, 1, 3, 0, 32770, 0
    movb $0x55, 0x600800
    exec_call status_restored_pwrite, 18, 1, 6293504, 1, 1, 0
    exec_call status_independent_get, 72, 2, 3, 0, 32770, 0
""", "Set append through an alias, append despite cursor zero, restore through its peer, and prove restored positional writes plus independent status flags.")
    change(b"    cmpl $0x78000021, 0x600800\n", b"    cmpl $0x78005321, 0x600800\n",
           "The actual ELF checks !S followed by one zero and xy after the append/write history.")
    source = (ROOT / name).read_bytes()
    # Conditional first-read branches deliberately share one syscall index.
    labels = list(dict.fromkeys(re.findall(rb"(?m)^    exec_call ([A-Za-z_0-9]+),", source)))
    mapping = {label: str(index).encode() for index, label in enumerate(labels)}
    assert len(labels) == TOTAL_CALLS - PREFIX_CALLS
    changed = re.sub(rb"(?m)^(    exec_call )([A-Za-z_0-9]+)(,)",
                     lambda match: match[1] + mapping[match[2]] + match[3], source)
    change(source, changed, "Number the independently derived static ELF syscall sites in execution order.")
    return records


def program(private_address=None):
    stem = Path("build/status-flags-program")
    flags = [] if private_address is None else [
        "-DHEPTAKERNEL_UNIFIED_PRIVATE_PROBE=1",
        "-DHEPTAKERNEL_UNIFIED_PRIVATE_ADDRESS=" + str(private_address)]
    run("cc", *flags, "-c", "-m64", "-nostdlib", "-fno-pie",
        "tests/guest_file_exec_program.S", "-o", stem.with_suffix(".o"))
    linker = stem.with_suffix(".ld")
    linker.write_text("SECTIONS { . = 0x4000b0; .text : { *(.text) } /DISCARD/ : { *(.note*) *(.eh_frame*) } }\n")
    run("ld", "-T", linker, "-o", stem.with_suffix(".elf"), stem.with_suffix(".o"))
    image = raw.initial.elf_image(text_section(stem.with_suffix(".elf"))[1])
    stem.with_suffix(".bin").write_bytes(image)
    table = symbols(stem.with_suffix(".elf"))
    sites = sorted((int(name.removeprefix("exec_site_")), address)
                   for name, address in table.items() if name.startswith("exec_site_"))
    assert len(sites) == TOTAL_CALLS - PREFIX_CALLS and len(image) <= 3840
    for index, address in sites:
        assert image[address - 0x400000:address - 0x400000 + 2] == b"\x0f\x05"
        assert table["exec_return_" + str(index)] == address + 2
    return image, table, sites


def sequence(image):
    rows = transport.sequence(image)
    assert len(rows) == 73 and rows[-1][1] == 60
    rows[40:46] = [("getfl", 72, fd, 3, 0, 0, result, b"")
                   for fd, result in ((2, LARGEFILE | 2), (4, LARGEFILE), (6, LARGEFILE))]
    assert rows[58] == ("open", 257, -100, raw.initial.BETA, 1026, 0, 0, b"")
    rows[58] = ("open", 257, -100, raw.initial.BETA, 2, 0, 0, b"")
    assert rows[59] == ("pwrite", 18, 0, 0x600800, 1, 1, 1, b"!")
    rows[59] = ("pwrite", 18, 0, 0x600800, 1, 7, 1, b"!")
    assert rows[60] == ("seek", 8, 0, 0, 1, 0, 0, b"")
    rows[60] = ("getfl", 72, 0, 3, 0, 0, LARGEFILE | 2, b"")
    assert rows[61] == ("dup", 32, 0, 0, 0, 0, 1, b"")
    rows[FLAG_SET:FLAG_SET] = [
        ("setfl", 72, 1, 4, APPEND, 0, 0, b""),
        ("getfl", 72, 0, 3, 0, 0, LARGEFILE | APPEND | 2, b""),
        ("write", 1, 0, 0x600800, 1, 0, 1, b"S"),
        ("setfl", 72, 0, 4, 0, 0, 0, b""),
        ("getfl", 72, 1, 3, 0, 0, LARGEFILE | 2, b""),
        ("pwrite", 18, 1, 0x600800, 1, 0, 1, b"U"),
        ("getfl", 72, 2, 3, 0, 0, LARGEFILE | 2, b"")]
    assert rows[72] == ("pread", 17, 2, 0x600800, 5, 7, 5, b"!\0\0xy")
    rows[72] = ("pread", 17, 2, 0x600800, 5, 7, 5, b"!S\0xy")
    assert len(rows) == TOTAL_CALLS
    return rows


def history(image, control=False):
    """Compute the entire original graph model plus object-level flag changes."""
    model = raw.initial.Model()
    generation, active = 1, 0
    result = []
    for phase, row in enumerate(sequence(image)):
        if control and phase > FLAG_ALIAS_GET:
            break
        before = raw.initial.encode(model, generation, active)
        nr, wanted, read_bytes = row[1], row[6], b""
        if nr == 59 and wanted == 0:
            raw.initial.close_exec(model)
            generation, active, actual = 2, 1, 0
        elif nr in (17, 18):
            actual, read_bytes = scenario.positional.positional(model, row)
        elif nr in (0, 1):
            actual, user = scenario.sequential.io_result(model, row)
            read_bytes = user[:actual] if nr == 0 and actual > 0 else b""
        elif nr == 8:
            actual, _ = model.operate(7, row[2], row[3], row[4])
        elif nr == 72 and row[3] in (3, 4):
            description = model.ofds[model.fds[row[2]][1]]
            old_flags = description[4]
            actual = model_flags(model, row[2], row[3], row[4])
            if control and row[3] == 4:
                # The deliberate native mutant publishes the new generation
                # but omits precisely the status-flags store. Model that fault
                # before the next independent getter executes in real CPL3.
                description[4] = old_flags
        else:
            scenario.positional.setter.advance(model, row)
            actual = wanted
        if not control or phase != FLAG_ALIAS_GET:
            assert actual == wanted, (phase, row, actual)
        if nr in (0, 17) and actual > 0:
            assert read_bytes == row[7], (phase, read_bytes, row[7])
        modified = row[:6] + (actual,) + row[7:]
        result.append(dict(phase=phase, case=modified, before=before,
                           after=raw.initial.encode(model, generation, active), read_bytes=read_bytes))
    if control:
        assert len(result) == FLAG_ALIAS_GET + 1
        assert result[-1]["case"][6] == LARGEFILE | 2
    else:
        assert len(result) == TOTAL_CALLS
        # All epochs, file bytes, alias references, and cursor transitions
        # came from this history. Never patch a baseline final byte string.
        assert result[-1]["after"] == result[-2]["after"]
        assert bytes(model.inodes[1][2][:model.inodes[1][1]]) == b"UVWXYGO!S\0xy"
        assert model.fds[1][1] is None
        assert model.ofds[model.fds[0][1]][2:5] == [9, 3, 0]
        assert model.ofds[model.fds[2][1]][2:5] == [5, 3, 0]
    return result


def prepare(case, private_address=None):
    payload, table, sites = program(private_address)
    original = raw.single_build.prefix
    try:
        raw.single_build.prefix = scenario.positional.prefix
        old, total = raw.single_build.make_calls(payload, table, sites)
    finally:
        raw.single_build.prefix = original
    assert len(old) == PREFIX_CALLS and total == TOTAL_CALLS
    normal = history(payload)
    selected = [dict(row) for row in normal]
    if case == "router-truncate-u64":
        selected = selected[:PREFIX_CALLS + 1]
        selected[-1]["case"] = selected[-1]["case"][:6] + (13,) + selected[-1]["case"][7:]
    elif case == "stage-out-half":
        selected = selected[:FIRST_READ + 1]
    elif case == "skip-flag-publication":
        selected = history(payload, control=True)
        assert selected[:FLAG_SET] == normal[:FLAG_SET]
    elif case == "private-reply-probe":
        assert private_address is not None
        selected = selected[:PREFIX_CALLS]
    Path("build/guest-file-exec-program.bin").write_bytes(payload)
    Path("build/guest-file-exec-initial-state.bin").write_bytes(raw.initial.encode(raw.initial.Model()))
    Path("build/guest-file-exec-expected-state.bin").write_bytes(normal[-1]["after"])
    return dict(case=case, profile="single", fault=case if case == "private-reply-probe" else None,
                mutant=case if case not in ("ok", "private-reply-probe") else None,
                payloads={"parent": payload}, tables={"parent": table}, sites=sites,
                old_calls=len(old), calls=total, rows=[row["case"] for row in selected],
                expected_state=normal[-1]["after"], history=selected, normal_history=normal,
                private_address=private_address, refusal_generation=0)


def graph(state, fd):
    generation, obj = struct.unpack_from("<2Q", state, fd * 32)
    flag_generation, clo = struct.unpack_from("<2Q", state, 256 + fd * 16)
    assert generation == flag_generation
    ofd = list(struct.unpack_from("<6Q", state, 384 + 48 * (obj - 1))) if obj else None
    return dict(fd=fd, generation=generation, ofd_number=obj, cloexec=bool(clo), ofd=ofd)


def beta_bytes(state):
    size = struct.unpack_from("<Q", state, 4888)[0]
    assert size <= 4096
    return state[4896:4896 + size]


def independent_model_receipt(out, prepared):
    """Model-only receipts cover every full before/after state before execution."""
    normal = prepared["normal_history"]
    assert len(normal) == TOTAL_CALLS
    assert all(a["after"] == b["before"] for a, b in zip(normal, normal[1:]))
    status_rows = [row for row in normal if row["case"][1] == 72 and row["case"][3] in (3, 4)]
    for row in status_rows:
        before, after = row["before"], row["after"]
        fd, command = row["case"][2:4]
        if command == 3:
            assert before == after
        else:
            previous, current = graph(before, fd), graph(after, fd)
            assert previous["ofd_number"] == current["ofd_number"]
            assert current["ofd"][0] == previous["ofd"][0] + 1
            assert current["ofd"][1:4] == previous["ofd"][1:4]
            assert current["ofd"][5] == previous["ofd"][5]
            assert current["ofd"][4] == row["case"][4] & APPEND
            base = 384 + 48 * (current["ofd_number"] - 1)
            allowed = set(range(base, base + 8)) | set(range(base + 32, base + 40))
            assert all(a == b for at, (a, b) in enumerate(zip(before, after)) if at not in allowed)
            assert graph(before, 2) == graph(after, 2), "independent OFD must remain byte-exact"
            assert graph(after, 0)["ofd_number"] == graph(after, 1)["ofd_number"]
    setting, writing, restoring = normal[FLAG_SET], normal[APPEND_WRITE], normal[FLAG_RESTORE]
    assert graph(setting["before"], 0)["ofd"][4] == 0
    assert graph(setting["after"], 1)["ofd"][4] == APPEND
    assert graph(setting["after"], 0)["ofd_number"] != graph(setting["after"], 2)["ofd_number"]
    assert graph(writing["before"], 0)["ofd"][2] == 0
    assert len(beta_bytes(writing["before"])) == 8
    assert beta_bytes(writing["after"]) == beta_bytes(writing["before"]) + b"S"
    assert graph(writing["after"], 0)["ofd"][2] == len(beta_bytes(writing["after"])) == 9
    assert graph(writing["before"], 2) == graph(writing["after"], 2)
    assert graph(restoring["before"], 1)["ofd"][4] == APPEND
    assert graph(restoring["after"], 1)["ofd"][4] == 0
    positional = normal[RESTORED_PWRITE]
    assert positional["case"][2:6] == (1, 0x600800, 1, 0)
    assert beta_bytes(positional["before"]) == beta_bytes(positional["after"])
    assert graph(positional["before"], 0) == graph(positional["after"], 0)
    assert struct.unpack_from("<Q", positional["after"], 4880)[0] == struct.unpack_from("<Q", positional["before"], 4880)[0] + 1
    assert normal[INDEPENDENT_GET]["case"][6] == LARGEFILE | 2
    blocks, operations = [], []
    histories = [("production-model", normal)]
    if prepared["case"] == "skip-flag-publication":
        histories.append(("deliberate-skipped-store-model", prepared["history"]))
    for name, history_rows in histories:
        for row in history_rows:
            before, after = row["before"], row["after"]
            assert len(before) == len(after) == 9024
            operations.append(dict(model=name, phase=row["phase"], syscall=row["case"][1],
                                   arguments=list(row["case"][2:6]), result=row["case"][6],
                                   before_offset=len(blocks) * 9024, after_offset=(len(blocks) + 1) * 9024,
                                   complete_state_bytes=9024, before_sha256=sha(before), after_sha256=sha(after),
                                   changed_offsets=[at for at, (a, b) in enumerate(zip(before, after)) if a != b]))
            blocks.extend((before, after))
    path = out / (prepared["case"] + "-independent-model.bin")
    path.write_bytes(b"".join(blocks))
    return dict(path=str(path), sha256=sha(path.read_bytes()), bytes=len(path.read_bytes()),
                generated_before_guest_execution=True,
                source="independent original Model.operate and object-level model_flags history",
                operations=operations, status_flag_phases=[row["phase"] for row in status_rows],
                set_append_via_fd=1, append_observed_via_fd=0, append_write_cursor_before=0,
                append_write_at_independent_eof=8, append_write_cursor_after=9,
                clear_append_via_fd=0, cleared_append_observed_via_fd=1,
                restored_pwrite_offset=0, independent_ofd_fd=2, independent_ofd_preserved=True,
                complete_9024_byte_histories=True, no_constant_final_state_adjustment=True,
                final_beta_hex=beta_bytes(normal[-1]["after"]).hex(),
                final_state_sha256=sha(normal[-1]["after"]))


def compile_control(args, out, case, production):
    if case != "skip-flag-publication":
        return transport.compile_control(args, out, case, production)
    directory = out / (case + "-bundle")
    directory.mkdir()
    module, symbol = build.PROVIDERS["status_flags"]
    provider = module.SOURCE.read_bytes()
    old = b'publish_flags:u32 = call(ps,publish_flags_at,pflags) {"function":"sf_put"}'
    assert provider.count(old) == 1
    provider = provider.replace(old, b'publish_flags:u32 = const() {"value":0}')
    provider = provider.replace(symbol.encode(), (symbol + "_control").encode())
    provider = build.strict.provider_source(provider, symbol + "_control")
    changed = build.strict.compile_twice(args.link_views_compiler_dir / "compiler-rebuilt-2", directory,
                                         "status-flags-control", provider)
    assert changed["object_sha256"] != production["unified_build"]["objects"]["status_flags"]["object_sha256"]
    source = (ROOT / "src/x86_linux_vfs_dispatch.hepta").read_bytes()
    assert source.count(symbol.encode()) == 2, "one import and one call must name the status owner"
    source = source.replace(symbol.encode(), (symbol + "_control").encode())
    source = source.replace(build.EXPORT.encode(), (build.EXPORT + "_control").encode())
    router = build.strict.compile_twice(args.link_subviews_compiler_dir / "compiler-rebuilt-2", directory,
                                        "router-control", source)
    assert router["object_sha256"] != production["unified_build"]["objects"]["router"]["object_sha256"]
    controls = [changed, router]
    paths = [*production["object_paths"], *(row["path"] for row in controls)]
    expected = [*production["expected_object_sha256"], *(row["object_sha256"] for row in controls)]
    receipt = build.admit_and_link(args.compiler, directory, list(map(Path, paths)), expected_object_sha256=expected)
    return dict(object_paths=paths, expected_object_sha256=expected,
                control_objects=dict(status_flags=changed, router=router),
                deliberate_mutation="omit the single OFD flags store; retain epoch publication and normal return",
                production_objects_retained_exactly=True, tools=production["tools"], **receipt)


def check_unified(data, captured, record, prepared):
    records = parse(data)
    fault = records.pop()[1] if records and records[-1][0] == "F" else None
    indices = [index for index, row in enumerate(prepared["rows"]) if row[1] not in (59, 60)]
    assert len(records) == 4 * len(indices)
    table = symbols(record["elf"])
    previous_call, previous_arena = b"\xa5" * 224, b"\xa6" * 4192
    joined, differences = [], []
    for counter, phase in enumerate(indices, 1):
        quartet = records[(counter - 1) * 4:counter * 4]
        assert [row[0] for row in quartet] == ["P", "I", "R", "O"]
        row, normal = prepared["history"][phase], prepared["normal_history"][phase]
        _, nr, fd, address, count, offset, wanted, payload = row["case"]
        saved = bytes.fromhex(captured["calls"][phase]["saved"])
        after_exec = phase >= PREFIX_CALLS
        args = [(table["gopen_saved"], 128, table["gopen_namespace"], 96, table["unified_call"], 224),
                (0x600000, 4096, table["unified_arena"], 4192, 0, 0),
                (table["unified_call"], 224, table["unified_arena"], 4192, table["gopen_state"], 9024),
                (table["unified_arena"], 4192, 0x600000, 4096, 0, 0)]
        for stage, ((tag, data), arguments) in enumerate(zip(quartet, args)):
            header = struct.unpack_from("<10Q", data)
            assert header[:2] == (counter, phase) and header[2:8] == arguments
            assert header[8] == (wanted & U64 if tag == "R" else 0)
            assert header[9] == int(after_exec)
        packet = quartet[0][1]
        before, after = packet[80:544], packet[544:]
        assert before[:128] == after[:128] == saved
        assert before[128:224] == after[128:224] == opening.namespace()
        assert guarded(before[224:], CALL_GUARDS) == previous_call
        call = saved + opening.namespace()
        assert guarded(after[224:], CALL_GUARDS) == call
        incoming = quartet[1][1]
        user_before, neighbour_before, arena_before = stage_areas(incoming[80:8480])
        user_in_after, neighbour_in_after, arena_in_after = stage_areas(incoming[8480:])
        assert arena_before == previous_arena
        assert user_in_after == user_before and neighbour_in_after == neighbour_before
        assert arena_in_after == user_before + previous_arena[4096:]
        routing = quartet[2][1]
        call_before, router_arena_before, state_before = route_areas(routing[80:13568])
        call_after, router_arena_after, state_after = route_areas(routing[13568:])
        assert call_before == call_after == call
        assert router_arena_before == arena_in_after
        assert (state_before, state_after) == (row["before"], row["after"]), (prepared["case"], phase, "state9024")
        assert state_before[8992:] == state_after[8992:]
        expected_user = bytearray(user_before)
        if nr in (0, 17) and normal["read_bytes"]:
            start = address - 0x600000
            expected_user[start:start + len(normal["read_bytes"])] = normal["read_bytes"]
        if nr in (1, 18) and normal["case"][6] > 0:
            assert expected_user[address - 0x600000:address - 0x600000 + count] == payload
        normal_tail = (struct.pack("<Q", normal["case"][6] & U64) + bytes(88)
                       if nr in (3, 32, 8, 72, 77, 33, 292) else previous_arena[4096:])
        expected_tail = (struct.pack("<Q", wanted & U64) + bytes(88)
                         if prepared["case"] == "skip-flag-publication" and nr == 72 and address in (3, 4)
                         else normal_tail)
        expected_arena = bytes(expected_user) + expected_tail
        assert router_arena_after == expected_arena, (prepared["case"], phase, "arena4192")
        outgoing = quartet[3][1]
        out_before, neighbour_out_before, arena_out_before = stage_areas(outgoing[80:8480])
        out_after, neighbour_out_after, arena_out_after = stage_areas(outgoing[8480:])
        assert out_before == user_before and neighbour_out_before == neighbour_before
        assert arena_out_before == arena_out_after == expected_arena
        expected_out = (expected_arena[:2048] + user_before[2048:]
                        if prepared["case"] == "stage-out-half" and after_exec else expected_arena[:4096])
        assert out_after == expected_out and neighbour_out_after == neighbour_before
        changed = [index for index, (actual, expected) in enumerate(zip(out_after, expected_user)) if actual != expected]
        state_changed = [index for index, (a, b) in enumerate(zip(state_after, normal["after"])) if a != b]
        reply_changed = [index for index, (a, b) in enumerate(zip(expected_tail, normal_tail)) if a != b]
        equal = wanted == normal["case"][6] and not changed and not state_changed and not reply_changed
        if not equal:
            differences.append(phase)
        joined.append(dict(counter=counter, phase=phase, syscall=nr, result=wanted, model_result=normal["case"][6],
                           raw_nr=combo.raw_number(phase, nr), after_actual_exec=after_exec,
                           four_native_calls_returned=True, immediate_guards_in_all_four_records=True,
                           call_sha256=sha(call), canonical_saved_source_unchanged=True,
                           all9024_state_bytes_match=True, private_pin32_preserved=True,
                           all4192_arena_bytes_match=True, private_reply_sha256=sha(expected_tail),
                           adjacent_user_stack96_unchanged=True, user_view_length_is_4096=True,
                           state_before_sha256=sha(state_before), state_after_sha256=sha(state_after),
                           user_before_sha256=sha(user_before), user_after_sha256=sha(out_after),
                           user_model_differing_offsets=changed, original_model_equal=equal,
                           state_model_differing_offsets=state_changed, reply_model_differing_offsets=reply_changed,
                           result_bits=64, returned_result_xor=(wanted ^ normal["case"][6]) & U64))
        previous_call, previous_arena = call, expected_arena
    return joined, differences, fault, previous_arena[4096:]


def observe(args, out, record, prepared, board):
    case = prepared["case"]
    stem = case + "-" + board
    table = symbols(record["elf"])
    trace, frames, stages = (out / (stem + suffix) for suffix in (".trace", ".frames", ".stages"))
    command = [args.qemu, "-accel", "tcg", "-machine", board, "-cpu", "max", "-m", "128M",
               "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot",
               "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", record["image"],
               "-d", "int", "-D", str(trace),
               "-chardev", "file,id=capture,path=" + str(frames),
               "-device", "isa-debugcon,iobase=0xe9,chardev=capture",
               "-chardev", "file,id=stages,path=" + str(stages),
               "-device", "isa-debugcon,iobase=0xe5,chardev=stages"]
    process = subprocess.run(command, capture_output=True, timeout=45)
    (out / (stem + ".log")).write_bytes(process.stdout)
    (out / (stem + ".stderr")).write_bytes(process.stderr)
    (out / (stem + ".process.json")).write_text(json.dumps(
        dict(command=command, returncode=process.returncode), indent=2) + "\n")
    assert not process.stderr
    captured = capture_records(frames.read_bytes(), record, prepared)
    joined, differences, fault, last_tail = check_unified(stages.read_bytes(), captured, record, prepared)
    lines, events = process.stdout.splitlines(), raw.trace_events(trace)
    assert lines.count(b"HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY") == 1
    assert lines.count(b"HIA GUEST OPEN FRAME ADMITTED") == captured["raw_captures"]
    assert lines.count(raw.old_single.PUBLISH) == 1
    assert lines.count(b"HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED") == 5
    private = None
    if case == "ok":
        assert process.returncode == 45 and not events and not differences and fault is None
        assert captured["raw_captures"] == TOTAL_CALLS
        assert len(joined) == sum(row[1] not in (59, 60) for row in prepared["rows"])
        assert lines.count(raw.old_single.SUCCESS) == 1
        large = next(row for row in joined if row["phase"] == PREFIX_CALLS)
        assert large["result"] == LARGE_RESULT and large["original_model_equal"]
        assert captured["calls"][PREFIX_CALLS]["selected_frame"][14] == LARGE_RESULT
        assert {row["syscall"] for row in joined if row["after_actual_exec"]} == {0, 1, 3, 8, 17, 18, 32, 72, 257}
        flag_operations = [row for row in joined if FLAG_SET <= row["phase"] <= INDEPENDENT_GET]
        assert [(row["syscall"], row["result"]) for row in flag_operations] == [
            (72, 0), (72, LARGEFILE | APPEND | 2), (1, 1), (72, 0), (72, LARGEFILE | 2),
            (18, 1), (72, LARGEFILE | 2)]
        assert all(row["after_actual_exec"] and row["four_native_calls_returned"] for row in flag_operations)
        status = "PASS"
    elif case == "private-reply-probe":
        assert process.returncode == 35 and len(events) == 1 and captured["raw_captures"] == PREFIX_CALLS
        assert not differences and lines.count(b"HIA GUEST OPEN STATE MISMATCH") == 1
        private = check_private_fault(fault, events[0], captured, record, prepared, last_tail)
        status = "REFUSED"
    else:
        count = (PREFIX_CALLS + 1 if case == "router-truncate-u64"
                 else FLAG_ALIAS_GET + 1 if case == "skip-flag-publication" else FIRST_READ + 1)
        assert process.returncode == 35 and len(events) == 1 and fault is None and captured["raw_captures"] == count
        event = events[0]
        assert (event["vector"], event["error"], event["cpl"], event["cs"], event["rip"], event["rsp"], event["ss"]) == (
            6, 0, 3, 0x43, prepared["tables"]["parent"]["exec_bad"], 0x602000, 0x3b)
        assert lines.count(b"HIA GUEST OPEN USER MISMATCH") == 1
        assert differences == ([FLAG_SET, FLAG_ALIAS_GET] if case == "skip-flag-publication" else [count - 1])
        final = joined[-1]
        if case == "router-truncate-u64":
            assert final["result"] == 13 and final["model_result"] == LARGE_RESULT
            assert final["returned_result_xor"] == 1 << 32 and not final["user_model_differing_offsets"]
            selected = dict(zip(raw.RAW, captured["calls"][-1]["selected_frame"]))
            selected["rcx"] = LARGE_RESULT  # The ELF's independent full-width expected-value load.
            assert {name: event["registers"][name] for name in raw.RAW[:15]} == {name: selected[name] for name in raw.RAW[:15]}
        elif case == "stage-out-half":
            assert final["result"] == final["model_result"] == 4 and final["returned_result_xor"] == 0
            assert final["user_model_differing_offsets"] == [2048, 2049, 2050, 2051]
        else:
            assert case == "skip-flag-publication" and final["syscall"] == 72
            assert final["result"] == LARGEFILE | 2 and final["model_result"] == LARGEFILE | APPEND | 2
            assert final["returned_result_xor"] == APPEND
            selected_ofd = graph(prepared["history"][-1]["after"], 0)["ofd_number"]
            assert final["state_model_differing_offsets"] == [384 + 48 * (selected_ofd - 1) + 33]
            assert final["reply_model_differing_offsets"] == [1] and not final["user_model_differing_offsets"]
            setter = next(row for row in joined if row["phase"] == FLAG_SET)
            assert setter["result"] == setter["model_result"] == 0
            assert setter["four_native_calls_returned"] and setter["state_model_differing_offsets"]
            assert not setter["reply_model_differing_offsets"]
            selected = dict(zip(raw.RAW, captured["calls"][-1]["selected_frame"]))
            assert {name: event["registers"][name] for name in raw.RAW[:15]} == {name: selected[name] for name in raw.RAW[:15]}
        status = "DETECTED"
    msrs = raw.raw_capture.msr_snapshot(
        {"expected_lstar": table["native_vfs_syscall_dispatch"] + raw.raw_capture.HIGH},
        process.stdout.decode())
    assert combo.verify_linked(record, prepared) == record["binding"]
    return dict(case=case, board=board, status=status, exit_code=process.returncode,
                raw_captures=captured["raw_captures"], selected_returns=captured["selected_returns"],
                unified_routes=len(joined), native_packet_calls=len(joined), native_staging_calls=2 * len(joined),
                immediate_stage_records=4 * len(joined), raw_high32_calls=captured["raw_captures"],
                raw_evidence=captured, unified_records=joined, events=events, msrs=msrs,
                private_reply_probe=private, first_production_model_disagreement=differences[0] if differences else None,
                frames_sha256=sha(frames.read_bytes()), stages_sha256=sha(stages.read_bytes()),
                trace_sha256=sha(trace.read_bytes()), log_sha256=sha(process.stdout), stderr_sha256=sha(process.stderr))


def pinned_linux_reference(image, expected_beta, path):
    """Keep this workload's full per-FD status-flag oracle in both reference VMs."""
    rows = raw.setter_scenario.prefix(image)
    report = pio.linux_vfs_exec_reference.linux_reference(
        image, path, prefix_rows=rows, model_factory=raw.initial.Model,
        advance=raw.setter_scenario.advance, final_beta=expected_beta, syscall_high32=combo.PREFIX_HIGH)
    try:
        for board in report["board_observations"]:
            observation_bytes = Path(board["report"]).read_bytes()
            assert sha(observation_bytes) == board["report_sha256"]
            observed = json.loads(observation_bytes)
            model = raw.initial.Model()
            for phase, (case, actual) in enumerate(zip(rows, observed["prefix"])):
                raw.setter_scenario.advance(model, case)
                for fd, (_, obj, _clo) in enumerate(model.fds):
                    status = actual["all_descriptor_observations"][fd]["status_flags"]
                    expected = -9 if obj is None else LARGEFILE | (model.ofds[obj][3] - 1) | model.ofds[obj][4]
                    assert status == expected, (board["board"], phase, fd, status, expected)
                    if obj is not None and board["board"] == "pc":
                        report["prefix"][phase]["descriptors"][str(fd)]["status_flags"] = status
        report.update(prefix_high32=combo.PREFIX_HIGH >> 32, identical_elf_high32=combo.SUFFIX_HIGH >> 32,
                      matching_raw_prefix_calls_use_nonzero_high32=True,
                      final_beta_expected_from_complete_independent_history=True,
                      status_flags_checked_inside_identical_elf=True,
                      prefix_status_flags_checked_on_both_boards=True)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        Path(path).write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return report


def linux_reference(prepared, path):
    """Execute the same complete static ELF after real Linux file-backed exec."""
    image = prepared["payloads"]["parent"]
    expected_beta = beta_bytes(prepared["normal_history"][-1]["after"])
    if pio.linux_vfs_exec_reference.configured():
        return pinned_linux_reference(image, expected_beta, path)
    assert sys.platform == "linux" and os.uname().machine == "x86_64"
    syscall = raw.setter_exec.raw_syscall()

    def system_call(number, *arguments):
        return syscall(combo.PREFIX_HIGH | number, *arguments)

    with tempfile.TemporaryDirectory(prefix="hepta-status-flags-exec-") as directory:
        root = Path(directory)
        (root / "alpha").write_bytes(image)
        (root / "alpha").chmod(0o700)
        (root / "beta").write_bytes(b"UVWXYZ")
        read, write = os.pipe()
        report_fd = system_call(72, write, 1030, 64)
        assert report_fd >= 64
        os.close(write)
        names = {raw.initial.PATH: C.create_string_buffer(b"alpha"),
                 raw.initial.BETA: C.create_string_buffer(b"beta"),
                 raw.initial.MISSING: C.create_string_buffer(b"alphb")}
        argument = C.create_string_buffer(b"alpha")
        argv = (C.c_void_p * 2)(C.addressof(argument), 0)
        pid = os.fork()
        if pid == 0:
            try:
                os.chdir(directory)
                for fd in range(64):
                    system_call(3, fd)
                model, prefix = raw.initial.Model(), []
                for phase, case in enumerate(raw.setter_scenario.prefix(image)):
                    kind, nr, a, b, c, d, wanted, payload = case
                    if kind == "open":
                        value = system_call(nr, a, C.addressof(names[b]), c, d)
                    elif kind == "pwrite":
                        data = C.create_string_buffer(payload)
                        value = system_call(nr, a, C.addressof(data), c, d)
                    elif kind == "exec":
                        value = system_call(nr, C.addressof(names[a]), -1 if b == -1 else C.addressof(argv), c)
                    elif kind in ("dup", "close"):
                        value = system_call(nr, a)
                    elif kind == "truncate":
                        value = system_call(nr, a, b)
                    elif kind in ("seek", "setfd", "fcntl"):
                        value = system_call(nr, a, b, c)
                    else:
                        raise AssertionError(kind)
                    assert value == wanted, (phase, case, value)
                    raw.setter_scenario.advance(model, case)
                    descriptors = {}
                    for fd, (_, obj, clo) in enumerate(model.fds):
                        flag = system_call(72, fd, 1, 0)
                        status = system_call(72, fd, 3, 0)
                        if obj is None:
                            assert flag == status == -9
                            continue
                        cursor = system_call(8, fd, 0, 1)
                        expected_flags = LARGEFILE | (model.ofds[obj][3] - 1) | model.ofds[obj][4]
                        assert flag == int(clo) and cursor == model.ofds[obj][2] and status == expected_flags
                        descriptors[str(fd)] = dict(cloexec=flag, cursor=cursor, status_flags=status)
                    prefix.append(dict(phase=phase, kind=kind, syscall=nr, result=value, descriptors=descriptors))
                assert os.pread(6, 4096, 0) == image and os.pread(2, 4096, 0) == b"UVWXYZ"
                os.write(report_fd, json.dumps(dict(status="READY_FOR_EXEC", prefix=prefix)).encode())
                value = system_call(59, C.addressof(names[raw.initial.PATH]), C.addressof(argv), 0)
                raise AssertionError(("successful exec unexpectedly returned", value))
            except BaseException as error:
                os.write(report_fd, ("\nERROR " + repr(error)).encode())
                os._exit(111)
        os.close(report_fd)
        chunks = []
        while True:
            chunk = os.read(read, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        os.close(read)
        _, status = os.waitpid(pid, 0)
        observed_bytes = b"".join(chunks)
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, (status, observed_bytes)
        observed = json.loads(observed_bytes)
        assert observed["status"] == "READY_FOR_EXEC"
        assert (root / "alpha").read_bytes() == image
        actual_beta = (root / "beta").read_bytes()
        assert actual_beta == expected_beta, (actual_beta, expected_beta)
        report = dict(status="PASS", linux_release=os.uname().release, file_sha256=sha(image), file_bytes=len(image),
                      matching_raw_prefix_calls=len(observed["prefix"]), prefix=observed["prefix"],
                      actual_execve_entered_identical_elf=True, program_exit_status=0,
                      prefix_high32=combo.PREFIX_HIGH >> 32, identical_elf_high32=combo.SUFFIX_HIGH >> 32,
                      matching_raw_prefix_calls_use_nonzero_high32=True,
                      final_beta_hex=actual_beta.hex(), final_beta_expected_from_complete_independent_history=True,
                      status_flags_checked_inside_identical_elf=True, full_linux_acceptance="HOLD")
    path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return report


def worker(args):
    os.chdir(ROOT)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    Path("build").mkdir(exist_ok=True)
    inputs = frozen()
    report = dict(schema="heptakernel.native-vfs-status-flags-guest.v1", status="FAIL", inputs=inputs,
                  builds=[], observations=[], independent_model_receipts=[],
                  full_linux_acceptance="HOLD", all_target_code_hia=False, general_faultable_user_copy=False,
                  kernel_staging_only=True, original_raw_capture_preserved=True,
                  actual_root_sizes=[224, 4192, 9024], actual_user_window=[0x600000, 4096],
                  prefix_high32=combo.PREFIX_HIGH >> 32, suffix_high32=combo.SUFFIX_HIGH >> 32,
                  common_snapshot_normalization_means_router_normalization_is_idempotent=True)
    try:
        identity = identities(args)
        execution = raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        report.update(toolchains=identity, execution_tools=execution)
        report["original_raw_guard_refusal"] = raw.guard_refusal(out)
        derivations = derive(out)
        report["fixture_derivations"] = derivations
        run(sys.executable, "tools/pack_boot_cases.py", "tests/boot-cases.json", "build/boot-cases.bin")
        base, config, production = compile_base(args, out)
        report["native_entry"], report["production_bundle"] = config, production
        for case in CASES:
            control = compile_control(args, out, case, production)
            if case == "private-reply-probe":
                discovery = out / "private-address-discovery"
                discovery.mkdir()
                first = prepare(case, 0x200000)
                first_record = link(discovery, first, base, config, production, None)
                address = symbols(first_record["elf"])["unified_arena"] + 4096
                prepared = prepare(case, address)
                report["private_address_discovery"] = dict(
                    build=first_record, placeholder_address=0x200000, resolved_private_address=address,
                    discovery_elf_bytes=len(first["payloads"]["parent"]), actual_elf_bytes=len(prepared["payloads"]["parent"]))
            else:
                prepared = prepare(case)
            report["independent_model_receipts"].append(independent_model_receipt(out, prepared))
            record = link(out, prepared, base, config, production, control)
            if case == "private-reply-probe":
                assert symbols(record["elf"])["unified_arena"] + 4096 == prepared["private_address"]
                assert len(first["payloads"]["parent"]) == len(prepared["payloads"]["parent"])
                report["private_address_discovery"]["same_size_relink_address_stable"] = True
            report["builds"].append(record)
            if case == "ok":
                report["linux_reference"] = linux_reference(prepared, out / "linux-reference.json")
                report["linux_reference"].update(post_exec_large_lseek=LARGE_RESULT, post_exec_cursor_restored_to=2,
                                                 full64_result_comparison_inside_identical_elf=True,
                                                 actual_elf_status_flag_results=[row["case"][6] for row in prepared["normal_history"]
                                                                                if row["case"][1] == 72 and row["case"][3] in (3, 4)],
                                                 actual_elf_checks_shared_append_and_restoration=True)
                (out / "linux-reference.json").write_text(json.dumps(report["linux_reference"], sort_keys=True, indent=2) + "\n")
            for board in ("pc", "q35"):
                observed = observe(args, out, record, prepared, board)
                report["observations"].append(observed)
                print(case + "/" + board + ": native shared-OFD status flags after actual exec " + observed["status"], flush=True)
            (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        altered = {row["path"]: row["after_sha256"] for row in derivations}
        for name, digest in inputs.items():
            assert sha((ROOT / name).read_bytes()) == altered.get(name, digest), name
        assert identity == identities(args)
        assert execution == raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        positives = [row for row in report["observations"] if row["case"] == "ok"]
        report.update(status="PASS", all_inputs_reread=True, guest_runs=len(report["observations"]),
                      actual_exec_publications=len(report["observations"]),
                      positive_raw_captures=sum(row["raw_captures"] for row in positives),
                      positive_unified_routes=sum(row["unified_routes"] for row in positives),
                      positive_native_staging_calls=sum(row["native_staging_calls"] for row in positives),
                      positive_immediate_stage_records=sum(row["immediate_stage_records"] for row in positives),
                      positive_raw_high32_calls=sum(row["raw_high32_calls"] for row in positives),
                      guest_large_full64_result=LARGE_RESULT)
    except BaseException as error:
        report["failure"] = dict(type=type(error).__name__, detail=str(error))
        raise
    finally:
        (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    names = ("compiler", "kernel-compiler-dir", "capture-compiler-dir",
             "link-views-compiler-dir", "link-subviews-compiler-dir")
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
        command = [sys.executable, "-I", "-S", "-B", str(workspace / "tests/test_guest_native_vfs_status_flags.py"),
                   "--workspace-worker"]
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
    keys = ("status", "guest_runs", "positive_raw_captures", "positive_unified_routes",
            "positive_native_staging_calls", "positive_raw_high32_calls", "guest_large_full64_result")
    print(json.dumps({key: report[key] for key in keys}), flush=True)


if __name__ == "__main__":
    main()
