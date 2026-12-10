#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual post-exec dup2/dup3 through the retained-owner unified VFS router."""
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
import test_guest_native_linux_vfs_combo as combo
import test_guest_native_vfs_unified_router as transport
import test_guest_open_native as opening
import build_hia_linux_vfs_dispatch as build
from build_guest_open import run, sha, symbols, text_section

pio, raw, common, scenario = combo.pio, combo.raw, combo.common, combo.scenario
U64 = (1 << 64) - 1
PACKET = "src/x86_vfs_open_packet.hepta"
STAGING = "src/x86_vfs_user_staging.hepta"
OBSERVER = "tests/fixtures/vfs_unified_router_observer.S"
CASES = ("ok", "router-truncate-u64", "stage-out-half", "omit-dup2", "private-reply-probe")
FIRST_REPLACE = 72
CLOEXEC = 524288
CALL_GUARDS = (0x554e494649454451, 0x5041434b4554454e)
ARENA_GUARDS = (0x4152454e414c4546, 0x4152454e41524947)
STATE_GUARDS = (0x71b4938adc512ef0,) * 2
LARGE_RESULT = 4294967309
PREFIX_CALLS = 38
FIRST_READ = 49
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
    if prepared["case"] == "omit-dup2":
        prepared = dict(prepared, additional_boot_flags=["HEPTAKERNEL_UNIFIED_RESULT_CONTROL"])
    return transport.link(out, prepared, base, config, production, control)


def frozen():
    names = set(transport.frozen())
    names.add("tools/vfs_unified_replace_guest.mk")
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def derive(out):
    """Reuse the qualified transport; derive a separate five-call workload."""
    records = transport.derive(out)
    name = "tests/guest_file_exec_program.S"

    def change(old, new, reason):
        path = ROOT / name
        before = path.read_bytes()
        assert before.count(old) == 1, old
        after = before.replace(old, new)
        path.write_bytes(after)
        directory = out / "replace-derivations" / str(len(records))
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
    change(b"    exec_call 34, 60, 0, 0, 0, 0, 0\n", b"""    /* All earlier alpha preads on FD6 have completed. Replace its actual
     * last alias, observe CLOEXEC, replace the same OFD, observe its clearing,
     * then close the new alias. Every operation executes a real SYSCALL. */
    exec_call 34, 292, 2, 6, 524288, 6, 0
    exec_call 35, 72, 6, 1, 0, 1, 0
    exec_call 36, 33, 2, 6, 0, 6, 0
    exec_call 37, 72, 6, 1, 0, 0, 0
    exec_call 38, 3, 6, 0, 0, 0, 0
    exec_call 39, 60, 0, 0, 0, 0, 0
""", "Post-exec dup3/GETFD/dup2/GETFD/close verify replacement flags and graph lifetime in actual CPL3.")
    return records


def program(private_address=None):
    stem = Path("build/unified-replace-program")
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
    assert len(sites) == 40 and len(image) <= 3840
    for index, address in sites:
        assert image[address - 0x400000:address - 0x400000 + 2] == b"\x0f\x05"
        assert table["exec_return_" + str(index)] == address + 2
    return image, table, sites


def sequence(image):
    rows = transport.sequence(image)
    assert len(rows) == 73 and rows[-1][1] == 60
    rows[-1:-1] = [
        ("dup3", 292, 2, 6, CLOEXEC, 0, 6, b""),
        ("fcntl", 72, 6, 1, 0, 0, 1, b""),
        ("dup2", 33, 2, 6, 0, 0, 6, b""),
        ("fcntl", 72, 6, 1, 0, 0, 0, b""),
        ("close", 3, 6, 0, 0, 0, 0, b"")]
    assert len(rows) == 78
    return rows


def history(image):
    """Original independent graph model, including its existing replace ops."""
    model = raw.initial.Model()
    generation, active = 1, 0
    result = []
    for phase, row in enumerate(sequence(image)):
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
        elif nr in (33, 292):
            actual, _ = model.operate(9 if nr == 33 else 10, row[2], row[3], row[4])
        else:
            scenario.positional.setter.advance(model, row)
            actual = wanted
        assert actual == wanted, (phase, row, actual)
        result.append(dict(phase=phase, case=row, before=before,
                           after=raw.initial.encode(model, generation, active), read_bytes=read_bytes))
    original = transport.history(image)
    assert len(result) == 78 and result[:FIRST_REPLACE] == original[:FIRST_REPLACE]
    assert result[FIRST_REPLACE]["before"] == original[-1]["after"]
    # The original graph owner determines every replacement/close byte; no
    # baseline final-state delta is added to manufacture a new expectation.
    assert result[-1]["after"] == result[-2]["after"]
    assert bytes(model.inodes[1][2][:model.inodes[1][1]]) == scenario.BETA_FINAL
    assert model.fds[6][1] is None and not model.fds[6][2]
    assert model.ofds[model.fds[2][1]][2] == 5
    return result


def prepare(case, private_address=None):
    payload, table, sites = program(private_address)
    original = raw.single_build.prefix
    try:
        raw.single_build.prefix = scenario.positional.prefix
        old, total = raw.single_build.make_calls(payload, table, sites)
    finally:
        raw.single_build.prefix = original
    assert len(old) == PREFIX_CALLS and total == 78
    normal = history(payload)
    selected = [dict(row) for row in normal]
    if case == "router-truncate-u64":
        selected = selected[:PREFIX_CALLS + 1]
        selected[-1]["case"] = selected[-1]["case"][:6] + (13,) + selected[-1]["case"][7:]
    elif case == "stage-out-half":
        selected = selected[:FIRST_READ + 1]
    elif case == "omit-dup2":
        selected = selected[:FIRST_REPLACE + 3]
        row = selected[-1]
        assert row["case"][1] == 33 and row["case"][6] == 6
        row["case"] = row["case"][:6] + (-38,) + row["case"][7:]
        row["after"] = row["before"]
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


def independent_model_receipt(out, prepared):
    """Full model-only before/after receipts exist before any guest execution."""
    phases = (PREFIX_CALLS, PREFIX_CALLS + 1, *range(FIRST_REPLACE, FIRST_REPLACE + 5))
    blocks, operations = [], []
    def graph(state, fd):
        generation, obj = struct.unpack_from("<2Q", state, fd * 32)
        flag_generation, clo = struct.unpack_from("<2Q", state, 256 + fd * 16)
        assert generation == flag_generation
        ofd = list(struct.unpack_from("<6Q", state, 384 + 48 * (obj - 1))) if obj else None
        return dict(fd=fd, generation=generation, ofd_number=obj, cloexec=bool(clo), ofd=ofd)
    for phase in phases:
        row = prepared["normal_history"][phase]
        before, after = row["before"], row["after"]
        nr = row["case"][1]
        if phase >= FIRST_REPLACE:
            assert before[768:] == after[768:], "replacement must preserve all inode and pin bytes"
        if nr == 72:
            assert before == after
        operations.append(dict(phase=phase, syscall=nr, arguments=list(row["case"][2:6]),
                               independent_model_operation=7 if nr == 8 else 9 if nr == 33 else 10 if nr == 292 else 2 if nr == 3 else "GETFD",
                               result=row["case"][6], before_offset=len(blocks) * 9024,
                               after_offset=(len(blocks) + 1) * 9024, complete_state_bytes=9024,
                               before_sha256=sha(before), after_sha256=sha(after),
                               source_fd_before=graph(before, 2), source_fd_after=graph(after, 2),
                               target_fd_before=graph(before, 6), target_fd_after=graph(after, 6),
                               changed_offsets=[at for at, (a, b) in enumerate(zip(before, after)) if a != b]))
        blocks.extend((before, after))
    replace = prepared["normal_history"][FIRST_REPLACE:FIRST_REPLACE + 5]
    assert all(a["after"] == b["before"] for a, b in zip(replace, replace[1:]))
    first, same, closed = replace[0], replace[2], replace[4]
    assert graph(first["before"], 6)["ofd_number"] != graph(first["before"], 2)["ofd_number"]
    assert graph(first["after"], 6)["ofd_number"] == graph(first["after"], 2)["ofd_number"]
    assert graph(first["after"], 6)["cloexec"] and not graph(same["after"], 6)["cloexec"]
    assert graph(same["before"], 2) == graph(same["after"], 2), "same-OFD replacement retains source refs/epoch/cursor"
    assert graph(closed["after"], 6)["ofd_number"] == 0 and not graph(closed["after"], 6)["cloexec"]
    old_target = graph(first["before"], 6)
    released = struct.unpack_from("<6Q", first["after"], 384 + 48 * (old_target["ofd_number"] - 1))
    assert old_target["ofd"][-1] == 1 and released == (old_target["ofd"][0] + 1, 0, 0, 0, 0, 0)
    shared_before, shared_after = graph(first["before"], 2)["ofd"], graph(first["after"], 2)["ofd"]
    assert shared_after == [shared_before[0] + 1, *shared_before[1:5], shared_before[5] + 1]
    close_before, close_after = graph(closed["before"], 2)["ofd"], graph(closed["after"], 2)["ofd"]
    assert close_after == [close_before[0] + 1, *close_before[1:5], close_before[5] - 1]
    path = out / (prepared["case"] + "-independent-model.bin")
    path.write_bytes(b"".join(blocks))
    return dict(path=str(path), sha256=sha(path.read_bytes()), bytes=len(path.read_bytes()),
                generated_before_guest_execution=True, source="original independent Model.operate history",
                operations=operations, replacement_flags=[True, False, False],
                old_target_description_released=True, source_ofd_shared_and_released=True,
                whole_inode_and_pin_bytes_unchanged_by_replacement=True,
                final_state_sha256=sha(prepared["normal_history"][-1]["after"]),
                no_constant_final_state_adjustment=True)


def compile_control(args, out, case, production):
    if case != "omit-dup2":
        return transport.compile_control(args, out, case, production)
    directory = out / (case + "-bundle")
    directory.mkdir()
    source = (ROOT / "src/x86_linux_vfs_dispatch.hepta").read_bytes()
    old = b'  dup2:u64 = const() {"value":33}'
    assert source.count(old) == 1
    source = source.replace(old, b'  dup2:u64 = const() {"value":34}')
    source = source.replace(build.EXPORT.encode(), (build.EXPORT + "_control").encode())
    row = build.strict.compile_twice(args.link_subviews_compiler_dir / "compiler-rebuilt-2", directory, "control", source)
    assert row["object_sha256"] != production["unified_build"]["objects"]["router"]["object_sha256"]
    paths = [*production["object_paths"], row["path"]]
    expected = [*production["expected_object_sha256"], row["object_sha256"]]
    receipt = build.admit_and_link(args.compiler, directory, list(map(Path, paths)), expected_object_sha256=expected)
    return dict(object_paths=paths, expected_object_sha256=expected, control_object=row,
                tools=production["tools"], **receipt)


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
        omitted = prepared["case"] == "omit-dup2" and phase == FIRST_REPLACE + 2
        expected_tail = previous_arena[4096:] if omitted else normal_tail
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
        assert captured["raw_captures"] == 78 and len(joined) == 71
        assert lines.count(raw.old_single.SUCCESS) == 1
        large = next(row for row in joined if row["phase"] == PREFIX_CALLS)
        assert large["result"] == LARGE_RESULT and large["original_model_equal"]
        assert captured["calls"][PREFIX_CALLS]["selected_frame"][14] == LARGE_RESULT
        assert {row["syscall"] for row in joined if row["after_actual_exec"]} == {0, 1, 3, 8, 17, 18, 32, 33, 72, 257, 292}
        replacing = [row for row in joined if row["phase"] >= FIRST_REPLACE]
        assert [(row["syscall"], row["result"]) for row in replacing] == [(292, 6), (72, 1), (33, 6), (72, 0), (3, 0)]
        status = "PASS"
    elif case == "private-reply-probe":
        assert process.returncode == 35 and len(events) == 1 and captured["raw_captures"] == PREFIX_CALLS
        assert not differences and lines.count(b"HIA GUEST OPEN STATE MISMATCH") == 1
        private = check_private_fault(fault, events[0], captured, record, prepared, last_tail)
        status = "REFUSED"
    else:
        count = (PREFIX_CALLS + 1 if case == "router-truncate-u64"
                 else FIRST_REPLACE + 3 if case == "omit-dup2" else FIRST_READ + 1)
        assert process.returncode == 35 and len(events) == 1 and fault is None and captured["raw_captures"] == count
        event = events[0]
        assert (event["vector"], event["error"], event["cpl"], event["cs"], event["rip"], event["rsp"], event["ss"]) == (
            6, 0, 3, 0x43, prepared["tables"]["parent"]["exec_bad"], 0x602000, 0x3b)
        assert lines.count(b"HIA GUEST OPEN USER MISMATCH") == 1
        assert differences == [count - 1]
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
            assert case == "omit-dup2" and final["syscall"] == 33
            assert final["result"] == -38 and final["model_result"] == 6
            assert final["state_model_differing_offsets"] == [192, 352, 360]
            assert final["reply_model_differing_offsets"] == [0] and not final["user_model_differing_offsets"]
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


def worker(args):
    os.chdir(ROOT)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    Path("build").mkdir(exist_ok=True)
    inputs = frozen()
    report = dict(schema="heptakernel.native-vfs-unified-replace-guest.v1", status="FAIL", inputs=inputs,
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
                report["linux_reference"] = combo.linux_reference(prepared["payloads"]["parent"], out / "linux-reference.json")
                report["linux_reference"].update(post_exec_large_lseek=LARGE_RESULT, post_exec_cursor_restored_to=2,
                                                 full64_result_comparison_inside_identical_elf=True,
                                                 actual_elf_replacement_results=[6, 1, 6, 0, 0],
                                                 actual_elf_checks_set_and_cleared_cloexec=True)
                (out / "linux-reference.json").write_text(json.dumps(report["linux_reference"], sort_keys=True, indent=2) + "\n")
            for board in ("pc", "q35"):
                observed = observe(args, out, record, prepared, board)
                report["observations"].append(observed)
                print(case + "/" + board + ": native unified descriptor replacement after actual exec " + observed["status"], flush=True)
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
        command = [sys.executable, "-I", "-S", "-B", str(workspace / "tests/test_guest_native_vfs_unified_replace.py"),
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
