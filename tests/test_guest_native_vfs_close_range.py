#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual post-exec range close and CLOEXEC through the native VFS router."""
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
import test_guest_native_vfs_dense_seek as observations
import build_hia_linux_vfs_dispatch as build
from build_guest_open import run, sha, symbols
from vfs_close_range_support import model_range

combo, raw, scenario = transport.combo, transport.raw, transport.scenario
PREFIX_CALLS, U64 = transport.PREFIX_CALLS, transport.U64
SOURCE = "src/x86_vfs_close_range_syscalls.hepta"
PROVIDER = "vfs_close_range_syscalls"
CASES = ("ok", "wrong-range-result")
FIRST_RANGE = 40
HIGH_ARG = 0x1234567800000000
CALLS = {
    40: ("range", 436, 8, 0xffffffff, 0, 0, 0, b""),
    41: ("range", 436, 7, 6, 0, 0, -22, b""),
    42: ("range", 436, 7, 7, 8, 0, -22, b""),
    51: ("range", 436, HIGH_ARG | 2, HIGH_ARG | 6, HIGH_ARG | 4, 0, 0, b""),
    66: ("range", 436, HIGH_ARG | 1, HIGH_ARG | 1, 0, 0, 0, b""),
    71: ("range", 436, 0, 0xffffffff, 0, 0, 0, b""),
}


def frozen():
    names = set(transport.frozen())
    names.update((SOURCE, "tests/test_guest_native_vfs_close_range.py",
                  "tools/vfs_close_range_guest.mk"))
    names.update(str(module.SOURCE.relative_to(ROOT)) for module, _ in build.PROVIDERS.values())
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def derive(out):
    """Derive only copied fixtures; preserve every original guest profile."""
    records = transport.derive(out)
    name = "tests/guest_file_exec_program.S"
    path = ROOT / name
    before = path.read_bytes()
    after = before
    baseline = transport.sequence(b"\x7fELF\x02" + bytes(2000))
    for phase, row in CALLS.items():
        old = baseline[phase]
        prior = (f"    exec_call {phase - PREFIX_CALLS}, {old[1]}, {old[2]}, {old[3]}, "
                 f"{old[4]}, {old[6]}, {old[5]}\n").encode()
        replacement = (f"    exec_call {phase - PREFIX_CALLS}, {row[1]}, {row[2]}, {row[3]}, "
                       f"{row[4]}, {row[6]}, {row[5]}\n").encode()
        assert after.count(prior) == 1, (phase, prior)
        after = after.replace(prior, replacement)
    # Keep full register arguments in the actual instruction stream. Zero-load
    # shortening preserves their values; exec_flags restores exact call flags.
    for argument, wide, narrow in (("a", "rdi", "edi"), ("c", "rdx", "edx")):
        old = ("    movl $\\" + argument + ", %" + narrow + "\n").encode()
        new = ("    .if \\" + argument + " > 0xffffffff\n"
               "    movabsq $\\" + argument + ", %" + wide + "\n"
               "    .elseif \\" + argument + " == 0\n"
               "    xorl %" + narrow + ", %" + narrow + "\n"
               "    .else\n" + old.decode() + "    .endif\n").encode()
        assert after.count(old) == 1
        after = after.replace(old, new)
    path.write_bytes(after)
    directory = out / "close-range-derivation"
    directory.mkdir()
    original, derived = directory / "original.S", directory / "derived.S"
    original.write_bytes(before)
    derived.write_bytes(after)
    records.append(dict(path=name, before_sha256=sha(before), after_sha256=sha(after),
                        original=str(original), derived=str(derived),
                        reason="Execute six actual close_range calls, including multi-FD CLOEXEC, inclusive close, holes, argument errors, full UINT_MAX and low32 registers; retain 35 syscall sites."))
    return records


def sequence(image):
    rows = transport.sequence(image)
    assert len(rows) == 73 and rows[-1][1] == 60
    for phase, row in CALLS.items():
        rows[phase] = row
    return rows


def history(image):
    """Evolve all descriptors and OFDs independently of target observations."""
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
        elif nr == 436:
            actual, model = model_range(model, *row[2:5])
        else:
            scenario.positional.setter.advance(model, row)
            actual = wanted
        assert actual == wanted, (phase, row, actual)
        after = raw.initial.encode(model, generation, active)
        if nr in (0, 17) and actual > 0:
            assert read_bytes == row[7], (phase, read_bytes, row[7])
        result.append(dict(phase=phase, case=row, before=before, after=after, read_bytes=read_bytes))
    assert len(result) == 73 and result[-1]["after"] == result[-2]["after"]
    assert all(fd[1] is None and not fd[2] for fd in model.fds)
    assert all(ofd[1] is None and ofd[5] == 0 for ofd in model.ofds)
    assert bytes(model.inodes[1][2][:model.inodes[1][1]]) == scenario.BETA_FINAL
    assert result[-1]["after"][8992:] == transport.history(image)[-1]["after"][8992:]
    return result


def prepare(case):
    payload, table, sites = transport.program()
    original = raw.single_build.prefix
    try:
        raw.single_build.prefix = scenario.positional.prefix
        old, total = raw.single_build.make_calls(payload, table, sites)
    finally:
        raw.single_build.prefix = original
    assert len(old) == PREFIX_CALLS and total == 73
    normal = history(payload)
    selected = [dict(row) for row in normal]
    if case == "wrong-range-result":
        selected = selected[:FIRST_RANGE + 1]
        last = selected[-1]
        assert last["case"][6] == 0 and last["before"] == last["after"]
        last["case"] = last["case"][:6] + (1,) + last["case"][7:]
    Path("build/guest-file-exec-program.bin").write_bytes(payload)
    Path("build/guest-file-exec-initial-state.bin").write_bytes(raw.initial.encode(raw.initial.Model()))
    Path("build/guest-file-exec-expected-state.bin").write_bytes(normal[-1]["after"])
    return dict(case=case, profile="single", fault=None, mutant=None if case == "ok" else case,
                payloads={"parent": payload}, tables={"parent": table}, sites=sites,
                old_calls=len(old), calls=total, rows=[row["case"] for row in selected],
                expected_state=normal[-1]["after"], history=selected, normal_history=normal,
                private_address=None, refusal_generation=0)


def independent_model_receipt(out, prepared):
    blocks, operations = [], []
    for phase, case in CALLS.items():
        row = prepared["normal_history"][phase]
        before, after = row["before"], row["after"]
        assert before[768:] == after[768:], "range operation changed file bytes or exec pin"
        selected = [fd for fd in range(8) if (case[2] & 0xffffffff) <= fd <= (case[3] & 0xffffffff)
                    and struct.unpack_from("<Q", before, fd * 32 + 8)[0]]
        if phase == 51:
            assert selected == [2, 4, 6]
            expected = bytearray(before)
            for fd in selected:
                struct.pack_into("<Q", expected, 264 + 16 * fd, 1)
            assert after == expected
        elif phase == 66:
            assert selected == [1] and struct.unpack_from("<Q", after, 40)[0] == 0
            assert struct.unpack_from("<Q", after, 8)[0] != 0, "shared OFD lost its surviving FD"
        elif phase == 71:
            assert selected == [0, 2, 4, 6]
            assert all(struct.unpack_from("<Q", after, fd * 32 + 8)[0] == 0 for fd in range(8))
            assert all(after[384 + 48 * obj + 8:384 + 48 * (obj + 1)] == bytes(40) for obj in range(8))
        else:
            assert before == after
        operations.append(dict(phase=phase, raw_arguments=list(case[2:5]), result=case[6],
            selected_live_fds=selected, before_offset=len(blocks) * 9024,
            after_offset=(len(blocks) + 1) * 9024, complete_state_bytes=9024,
            before_sha256=sha(before), after_sha256=sha(after),
            changed_offsets=[i for i, (a, b) in enumerate(zip(before, after)) if a != b]))
        blocks.extend((before, after))
    path = out / (prepared["case"] + "-independent-ranges.bin")
    path.write_bytes(b"".join(blocks))
    return dict(path=str(path), sha256=sha(path.read_bytes()), bytes=len(path.read_bytes()),
                generated_before_guest_execution=True, operations=operations,
                file_contents_and_exec_pin_preserved=True,
                final_state_sha256=sha(prepared["normal_history"][-1]["after"]))


def compile_control(args, out, case, production):
    if case == "ok":
        return None
    assert case == "wrong-range-result"
    directory = out / (case + "-bundle")
    directory.mkdir()
    original = build.SOURCE.read_bytes()
    old = b'  branch closing_okay result(close_route_a) malformed()'
    assert original.count(old) == 1
    replacement = b'''  branch closing_okay wrong_range_reply(close_route_a) malformed()
block wrong_range_reply(control_arena:mutbuf)
  control_offset:usize = const() {"value":4096}
  control_one:u8 = const() {"value":1}
  _ = buffer.store(control_arena,control_offset,control_one)
  jump result(control_arena)'''
    changed = original.replace(old, replacement)
    changed = changed.replace(build.EXPORT.encode(), (build.EXPORT + "_control").encode())
    (directory / "original-router.hepta").write_bytes(original)
    (directory / "changed-router.hepta").write_bytes(changed)
    (directory / "router.diff").write_text("".join(difflib.unified_diff(
        original.decode().splitlines(True), changed.decode().splitlines(True),
        fromfile="src/x86_linux_vfs_dispatch.hepta", tofile="wrong-range-result.hepta")))
    router = build.strict.compile_twice(args.link_subviews_compiler_dir / "compiler-rebuilt-2",
                                       directory, "control-router", changed)
    assert router["object_sha256"] != production["unified_build"]["objects"]["router"]["object_sha256"]
    paths = [*production["object_paths"], router["path"]]
    expected = [*production["expected_object_sha256"], router["object_sha256"]]
    receipt = build.admit_and_link(args.compiler, directory, list(map(Path, paths)), expected_object_sha256=expected)
    return dict(object_paths=paths, expected_object_sha256=expected, control_object=router,
                original_router_source_sha256=sha(original), changed_router_source_sha256=sha(changed),
                tools=production["tools"], **receipt)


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
    captured = transport.capture_records(frames.read_bytes(), record, prepared)
    joined, differences, fault, _ = observations.check_unified(stages.read_bytes(), captured, record, prepared)
    lines, events = process.stdout.splitlines(), raw.trace_events(trace)
    assert lines.count(b"HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY") == 1
    assert lines.count(b"HIA GUEST OPEN FRAME ADMITTED") == captured["raw_captures"]
    assert lines.count(raw.old_single.PUBLISH) == 1
    assert lines.count(b"HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED") == 5
    assert fault is None
    ranges = [row for row in joined if row["phase"] in CALLS]
    assert all(row["after_actual_exec"] and row["four_native_calls_returned"]
               and row["user_before_sha256"] == row["user_after_sha256"] for row in ranges)
    if case == "ok":
        assert process.returncode == 45 and not events and not differences
        assert captured["raw_captures"] == 73 and len(joined) == 66 and len(ranges) == len(CALLS)
        assert lines.count(raw.old_single.SUCCESS) == 1
        assert [(row["phase"], row["result"]) for row in ranges] == [(phase, row[6]) for phase, row in CALLS.items()]
        assert captured["final_state_sha256"] == sha(prepared["normal_history"][-1]["after"])
        status = "PASS"
    else:
        assert case == "wrong-range-result"
        assert process.returncode == 35 and len(events) == 1
        assert captured["raw_captures"] == FIRST_RANGE + 1 and differences == [FIRST_RANGE]
        assert lines.count(b"HIA GUEST OPEN USER MISMATCH") == 1
        event = events[0]
        assert (event["vector"], event["error"], event["cpl"], event["cs"], event["rip"], event["rsp"], event["ss"]) == (
            6, 0, 3, 0x43, prepared["tables"]["parent"]["exec_bad"], 0x602000, 0x3b)
        final = joined[-1]
        assert final["syscall"] == 436 and final["result"] == 1 and final["model_result"] == 0
        assert final["reply_model_differing_offsets"] == [0]
        assert not final["state_model_differing_offsets"] and not final["user_model_differing_offsets"]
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
                actual_range_calls=len(ranges), range_phases=[row["phase"] for row in ranges],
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
    report = dict(schema="heptakernel.native-vfs-close-range-guest.v1", status="FAIL", inputs=inputs,
                  builds=[], observations=[], independent_model_receipts=[],
                  full_linux_acceptance="HOLD", all_target_code_hia=False, general_faultable_user_copy=False,
                  kernel_staging_only=True, original_raw_capture_preserved=True,
                  actual_root_sizes=[224, 4192, 9024], actual_user_window=[0x600000, 4096],
                  prefix_high32=combo.PREFIX_HIGH >> 32, suffix_high32=combo.SUFFIX_HIGH >> 32,
                  unchanged_original_unified_guest_profiles=True)
    try:
        identity = transport.identities(args)
        execution = raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        report.update(toolchains=identity, execution_tools=execution)
        report["original_raw_guard_refusal"] = raw.guard_refusal(out)
        derivations = derive(out)
        report["fixture_derivations"] = derivations
        run(sys.executable, "tools/pack_boot_cases.py", "tests/boot-cases.json", "build/boot-cases.bin")
        base, config, production = transport.compile_base(args, out)
        report["native_entry"], report["production_bundle"] = config, production
        for case in CASES:
            control = compile_control(args, out, case, production)
            prepared = prepare(case)
            report["independent_model_receipts"].append(independent_model_receipt(out, prepared))
            selected = (dict(prepared, additional_boot_flags=["HEPTAKERNEL_UNIFIED_RESULT_CONTROL"])
                        if control is not None else prepared)
            record = transport.link(out, selected, base, config, production, control)
            report["builds"].append(record)
            if case == "ok":
                report["linux_reference"] = combo.linux_reference(prepared["payloads"]["parent"], out / "linux-reference.json")
                report["linux_reference"].update(post_exec_range_results=[row[6] for row in CALLS.values()],
                                                 post_exec_range_calls=len(CALLS),
                                                 identical_elf_close_range_result_comparisons=True,
                                                 high_first_fd_ignored=True, high_last_fd_ignored=True,
                                                 high_flags_ignored=True, multi_fd_cloexec_and_close=True)
                (out / "linux-reference.json").write_text(json.dumps(report["linux_reference"], sort_keys=True, indent=2) + "\n")
            for board in ("pc", "q35"):
                observed = observe(args, out, record, prepared, board)
                report["observations"].append(observed)
                print(case + "/" + board + ": native close_range after actual exec " + observed["status"], flush=True)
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
                      positive_range_calls=sum(row["actual_range_calls"] for row in positives),
                      normally_returning_wrong_result_detected=2)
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
        command = [sys.executable, "-I", "-S", "-B", str(workspace / "tests/test_guest_native_vfs_close_range.py"),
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
            "positive_range_calls", "normally_returning_wrong_result_detected")
    print(json.dumps({key: report[key] for key in keys}), flush=True)


if __name__ == "__main__":
    main()
