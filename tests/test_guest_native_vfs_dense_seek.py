#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual post-exec dense-file seeks through the native unified VFS router."""
from __future__ import annotations

import argparse
import difflib
import json
import os
from pathlib import Path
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
SOURCE = "src/x86_vfs_dense_seek_syscalls.hepta"
PROVIDER = "vfs_dense_seek_syscalls"
CASES = ("ok", "wrong-dense-hole")
FIRST_DENSE, FIRST_HOLE, LAST_DENSE = 40, 41, 71
CALLS = {
    40: ("seek", 8, 2, 0, 3, 0, 0, b""),
    41: ("seek", 8, 2, 0, 4, 0, 6, b""),
    42: ("seek", 8, 2, 6, 3, 0, -6, b""),
    43: ("seek", 8, 2, 6, 4, 0, -6, b""),
    44: ("seek", 8, 2, 2, 3, 0, 2, b""),
    45: ("seek", 8, 4, 0, 1, 0, 3, b""),
    71: ("seek", 8, 2, 8, 3, 0, 8, b""),
}
compile_base = transport.compile_base
capture_records = transport.capture_records
program = transport.program


def frozen():
    names = set(transport.frozen())
    names.update((SOURCE, "tests/test_guest_native_vfs_dense_seek.py",
                  "tools/vfs_dense_seek_guest.mk"))
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def derive(out):
    """Specialize copied fixtures; all original guest profiles stay unchanged."""
    records = transport.derive(out)
    name = "tests/guest_file_exec_program.S"
    path = ROOT / name
    before = path.read_bytes()
    after = before
    baseline = transport.sequence(b"\x7fELF\x02" + bytes(2000))
    for phase, row in CALLS.items():
        number = phase - PREFIX_CALLS
        old_row = baseline[phase]
        old = (f"    exec_call {number}, {old_row[1]}, {old_row[2]}, {old_row[3]}, "
               f"{old_row[4]}, {old_row[6]}, {old_row[5]}\n").encode()
        # The original fixture writes its signed-maximum offset in decimal.
        assert after.count(old) == 1, (phase, old)
        new = (f"    exec_call {number}, {row[1]}, {row[2]}, {row[3]}, "
               f"{row[4]}, {row[6]}, {row[5]}\n").encode()
        after = after.replace(old, new)
    path.write_bytes(after)
    directory = out / "dense-seek-derivation"
    directory.mkdir()
    original, derived = directory / "original.S", directory / "derived.S"
    original.write_bytes(before)
    derived.write_bytes(after)
    records.append(dict(path=name, before_sha256=sha(before), after_sha256=sha(after),
                        original=str(original), derived=str(derived),
                        reason="Replace seven state-neutral calls with real dense seeks; retain the original 35 syscall sites and complete I/O workload."))
    return records


def sequence(image):
    rows = transport.sequence(image)
    assert len(rows) == 73 and rows[-1][1] == 60
    for phase, row in CALLS.items():
        rows[phase] = row
    return rows


def dense_operation(model, row):
    """Independent dense-file semantics over the original object model."""
    fd, offset, whence = row[2] & 0xffffffff, row[3] & U64, row[4] & 0xffffffff
    if whence not in (3, 4):
        return model.operate(7, fd, offset, whence)[0]
    if fd >= 8 or model.fds[fd][1] is None:
        return -9
    description = model.ofds[model.fds[fd][1]]
    length = model.inodes[description[1]][1]
    if offset >= length:
        return -6
    position = offset if whence == 3 else length
    # The original separately tested cursor operation supplies generation
    # publication. Data/hole selection is computed here without native output.
    return model.operate(7, fd, position, 0)[0]


def history(image):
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
            actual = dense_operation(model, row)
        else:
            scenario.positional.setter.advance(model, row)
            actual = wanted
        assert actual == wanted, (phase, row, actual)
        result.append(dict(phase=phase, case=row, before=before,
                           after=raw.initial.encode(model, generation, active), read_bytes=read_bytes))
    original = transport.history(image)
    assert result[:FIRST_DENSE] == original[:FIRST_DENSE]
    assert len(result) == 73 and result[-1]["after"] == result[-2]["after"]
    assert model.ofds[model.fds[2][1]][2] == 8
    assert bytes(model.inodes[1][2][:model.inodes[1][1]]) == scenario.BETA_FINAL
    return result


def prepare(case):
    payload, table, sites = program()
    original = raw.single_build.prefix
    try:
        raw.single_build.prefix = scenario.positional.prefix
        old, total = raw.single_build.make_calls(payload, table, sites)
    finally:
        raw.single_build.prefix = original
    assert len(old) == PREFIX_CALLS and total == 73
    normal = history(payload)
    selected = [dict(row) for row in normal]
    if case == "wrong-dense-hole":
        selected = selected[:FIRST_HOLE + 1]
        row = selected[-1]
        assert row["case"][3:5] == (0, 4) and row["case"][6] == 6
        row["case"] = row["case"][:6] + (0,) + row["case"][7:]
        row["after"] = row["before"]  # Offset0 equals the current cursor0.
    Path("build/guest-file-exec-program.bin").write_bytes(payload)
    Path("build/guest-file-exec-initial-state.bin").write_bytes(raw.initial.encode(raw.initial.Model()))
    Path("build/guest-file-exec-expected-state.bin").write_bytes(normal[-1]["after"])
    return dict(case=case, profile="single", fault=None, mutant=None if case == "ok" else case,
                payloads={"parent": payload}, tables={"parent": table}, sites=sites,
                old_calls=len(old), calls=total, rows=[row["case"] for row in selected],
                expected_state=normal[-1]["after"], history=selected, normal_history=normal,
                private_address=None, refusal_generation=0)


def independent_model_receipt(out, prepared):
    """Record the complete model states before inspecting any guest output."""
    operations, blocks = [], []
    for phase in CALLS:
        row = prepared["normal_history"][phase]
        before, after = row["before"], row["after"]
        nr, fd, offset, whence, result = (row["case"][i] for i in (1, 2, 3, 4, 6))
        object_number = struct.unpack_from("<Q", before, fd * 32 + 8)[0]
        at = 384 + 48 * (object_number - 1)
        generation, inode, cursor, access, flags, refs = struct.unpack_from("<6Q", before, at)
        expected = bytearray(before)
        if result >= 0 and result != cursor:
            struct.pack_into("<Q", expected, at, generation + 1)
            struct.pack_into("<Q", expected, at + 16, result)
        assert after == expected
        assert before[:384] == after[:384] and before[768:] == after[768:]
        if phase in (42, 43, 45):
            assert before == after
        if phase == 45:
            assert object_number != struct.unpack_from("<Q", before, 72)[0]
        if phase == LAST_DENSE:
            inode_at = 768 if inode == 1 else 4880
            assert struct.unpack_from("<Q", before, inode_at + 8)[0] == 12
            assert before[inode_at + 16 + 8:inode_at + 16 + 10] == b"\0\0"
            assert result == offset == 8
        operations.append(dict(phase=phase, syscall=nr, fd=fd, offset=offset, whence=whence,
                               result=result, ofd_number=object_number, cursor_before=cursor,
                               cursor_after=struct.unpack_from("<Q", after, at + 16)[0],
                               generation_before=generation,
                               generation_after=struct.unpack_from("<Q", after, at)[0],
                               before_offset=len(blocks) * 9024,
                               after_offset=(len(blocks) + 1) * 9024,
                               before_sha256=sha(before), after_sha256=sha(after),
                               changed_offsets=[i for i, (a, b) in enumerate(zip(before, after)) if a != b]))
        blocks.extend((before, after))
    path = out / (prepared["case"] + "-independent-model.bin")
    path.write_bytes(b"".join(blocks))
    return dict(path=str(path), sha256=sha(path.read_bytes()), bytes=len(path.read_bytes()),
                generated_before_guest_execution=True, operations=operations,
                eof_data_and_hole_refused_without_mutation=True,
                other_open_description_cursor_unchanged=True,
                zero_filled_bytes_are_dense_data=True,
                final_state_sha256=sha(prepared["normal_history"][-1]["after"]))


def compile_control(args, out, case, production):
    if case == "ok":
        return None
    assert case == "wrong-dense-hole"
    directory = out / (case + "-bundle")
    directory.mkdir()
    original = (ROOT / SOURCE).read_bytes()
    old = b"  dense_position_value:u64 = select(dense_position_is_data,dense_position_offset,dense_position_size)"
    new = b"  dense_position_value:u64 = select(dense_position_is_data,dense_position_offset,dense_position_offset)"
    assert original.count(old) == 1
    changed = original.replace(old, new)
    (directory / "original-provider.hepta").write_bytes(original)
    (directory / "changed-provider.hepta").write_bytes(changed)
    (directory / "provider.diff").write_text("".join(difflib.unified_diff(
        original.decode().splitlines(True), changed.decode().splitlines(True),
        fromfile=SOURCE, tofile="wrong-dense-hole.hepta")))
    provider = build.strict.compile_twice(
        args.link_views_compiler_dir / "compiler-rebuilt-2", directory,
        "wrong-provider", build.strict.provider_source(changed, PROVIDER, "_control"))
    source = (ROOT / "src/x86_linux_vfs_dispatch.hepta").read_bytes()
    assert source.count(PROVIDER.encode()) >= 2
    source = source.replace(PROVIDER.encode(), (PROVIDER + "_control").encode())
    source = source.replace(build.EXPORT.encode(), (build.EXPORT + "_control").encode())
    router = build.strict.compile_twice(args.link_subviews_compiler_dir / "compiler-rebuilt-2",
                                       directory, "control-router", source)
    assert provider["object_sha256"] != production["unified_build"]["objects"]["seeking"]["object_sha256"]
    paths = [*production["object_paths"], provider["path"], router["path"]]
    expected = [*production["expected_object_sha256"], provider["object_sha256"], router["object_sha256"]]
    receipt = build.admit_and_link(args.compiler, directory, list(map(Path, paths)), expected_object_sha256=expected)
    return dict(object_paths=paths, expected_object_sha256=expected, control_object=router,
                control_provider_object=provider, original_provider_source_sha256=sha(original),
                changed_provider_source_sha256=sha(changed), tools=production["tools"], **receipt)


def link(out, prepared, base, config, production, control):
    if prepared["case"] == "wrong-dense-hole":
        prepared = dict(prepared, additional_boot_flags=["HEPTAKERNEL_UNIFIED_RESULT_CONTROL"])
    record = transport.link(out, prepared, base, config, production, control)
    record["dense_seek_uses_native_unified_router"] = True
    record["dense_control_preserves_original_provider_and_selects_separate_export"] = control is not None
    return record


parse, guarded = transport.parse, transport.guarded
stage_areas, route_areas = transport.stage_areas, transport.route_areas
CALL_GUARDS, ARENA_GUARDS = transport.CALL_GUARDS, transport.ARENA_GUARDS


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
                       if nr in (3, 32, 8, 72, 77, 33, 292, 436) else previous_arena[4096:])
        expected_tail = (struct.pack("<Q", wanted & U64) + bytes(88)
                         if nr in (3, 32, 8, 72, 77, 33, 292, 436) else previous_arena[4096:])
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
    joined, differences, fault, _ = check_unified(stages.read_bytes(), captured, record, prepared)
    lines, events = process.stdout.splitlines(), raw.trace_events(trace)
    assert lines.count(b"HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY") == 1
    assert lines.count(b"HIA GUEST OPEN FRAME ADMITTED") == captured["raw_captures"]
    assert lines.count(raw.old_single.PUBLISH) == 1
    assert lines.count(b"HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED") == 5
    assert fault is None
    if case == "ok":
        assert process.returncode == 45 and not events and not differences
        assert captured["raw_captures"] == 73 and len(joined) == 66
        assert lines.count(raw.old_single.SUCCESS) == 1
        large = next(row for row in joined if row["phase"] == PREFIX_CALLS)
        assert large["result"] == transport.LARGE_RESULT and large["original_model_equal"]
        assert captured["calls"][PREFIX_CALLS]["selected_frame"][14] == transport.LARGE_RESULT
        dense = [row for row in joined if row["phase"] in CALLS]
        assert [(row["phase"], row["result"]) for row in dense] == [
            (phase, call[6]) for phase, call in CALLS.items()]
        assert all(row["after_actual_exec"] for row in dense)
        assert captured["final_state_sha256"] == sha(prepared["normal_history"][-1]["after"])
        status = "PASS"
    else:
        assert case == "wrong-dense-hole"
        assert process.returncode == 35 and len(events) == 1
        assert captured["raw_captures"] == FIRST_HOLE + 1 and differences == [FIRST_HOLE]
        assert lines.count(b"HIA GUEST OPEN USER MISMATCH") == 1
        event = events[0]
        assert (event["vector"], event["error"], event["cpl"], event["cs"], event["rip"], event["rsp"], event["ss"]) == (
            6, 0, 3, 0x43, prepared["tables"]["parent"]["exec_bad"], 0x602000, 0x3b)
        final = joined[-1]
        assert final["syscall"] == 8 and final["result"] == 0 and final["model_result"] == 6
        assert final["returned_result_xor"] == 6 and final["state_model_differing_offsets"] == [432, 448]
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
                first_production_model_disagreement=differences[0] if differences else None,
                frames_sha256=sha(frames.read_bytes()), stages_sha256=sha(stages.read_bytes()),
                trace_sha256=sha(trace.read_bytes()), log_sha256=sha(process.stdout), stderr_sha256=sha(process.stderr))


def worker(args):
    os.chdir(ROOT)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    Path("build").mkdir(exist_ok=True)
    inputs = frozen()
    report = dict(schema="heptakernel.native-vfs-dense-seek-guest.v1", status="FAIL", inputs=inputs,
                  builds=[], observations=[], independent_model_receipts=[],
                  full_linux_acceptance="HOLD", all_target_code_hia=False, general_faultable_user_copy=False,
                  kernel_staging_only=True, original_raw_capture_preserved=True,
                  actual_root_sizes=[224, 4192, 9024], actual_user_window=[0x600000, 4096],
                  prefix_high32=combo.PREFIX_HIGH >> 32, suffix_high32=combo.SUFFIX_HIGH >> 32,
                  dense_whole_file_storage=True, sparse_extent_map_implemented=False,
                  unchanged_original_unified_guest_profiles=True)
    try:
        identity = transport.identities(args)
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
            prepared = prepare(case)
            report["independent_model_receipts"].append(independent_model_receipt(out, prepared))
            record = link(out, prepared, base, config, production, control)
            report["builds"].append(record)
            if case == "ok":
                report["linux_reference"] = combo.linux_reference(prepared["payloads"]["parent"], out / "linux-reference.json")
                report["linux_reference"].update(post_exec_dense_seek_results=[row[6] for row in CALLS.values()],
                                                 eof_data_and_hole_errno=6, zero_fill_is_data=True,
                                                 final_fd2_cursor=8, identical_elf_result_comparisons=True)
                (out / "linux-reference.json").write_text(json.dumps(report["linux_reference"], sort_keys=True, indent=2) + "\n")
            for board in ("pc", "q35"):
                observed = observe(args, out, record, prepared, board)
                report["observations"].append(observed)
                print(case + "/" + board + ": native dense seeks after actual exec " + observed["status"], flush=True)
            (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        altered = {row["path"]: row["after_sha256"] for row in derivations}
        for name, digest in inputs.items():
            assert sha((ROOT / name).read_bytes()) == altered.get(name, digest), name
        assert identity == transport.identities(args)
        assert execution == raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        positives = [row for row in report["observations"] if row["case"] == "ok"]
        report.update(status="PASS", all_inputs_reread=True, guest_runs=len(report["observations"]),
                      actual_exec_publications=len(report["observations"]),
                      positive_raw_captures=sum(row["raw_captures"] for row in positives),
                      positive_unified_routes=sum(row["unified_routes"] for row in positives),
                      positive_native_staging_calls=sum(row["native_staging_calls"] for row in positives),
                      positive_immediate_stage_records=sum(row["immediate_stage_records"] for row in positives),
                      positive_raw_high32_calls=sum(row["raw_high32_calls"] for row in positives),
                      positive_dense_seek_calls=12, positive_independent_ofd_checks=2,
                      normally_returning_wrong_provider_detected=2)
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
        command = [sys.executable, "-I", "-S", "-B", str(workspace / "tests/test_guest_native_vfs_dense_seek.py"),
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
            "positive_dense_seek_calls", "normally_returning_wrong_provider_detected")
    print(json.dumps({key: report[key] for key in keys}), flush=True)


if __name__ == "__main__":
    main()
