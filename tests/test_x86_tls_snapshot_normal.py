#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe the unchanged read-only TLS snapshot in normal PC/Q35 CPL0 boots.

This driver never loads the subject into its host process. It links the original
qualified object, checks the complete loaded images and synchronous call stack,
and compares an independent assembly observation stream with an ordinary Python
oracle. There are no mutated instructions or deliberate exception probes.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("TLS snapshot normal qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import x86_tls_snapshot_build_support as native
from virtio_blk_legacy_support import elf, section_bytes_at

BOOT = ROOT / "tests/fixtures/x86_tls_snapshot_normal.S"
LINKER = ROOT / "tests/fixtures/x86_tls_snapshot_normal.ld"
DOC = ROOT / "docs/native-x86-tls-snapshot-normal.md"
SCHEMA = "heptakernel.x86-tls-snapshot-normal.v1"
QEMU_SHA256 = "d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"
LENGTHS = (0, 32, 1, 32, 16, 31, 33, 64)
MACHINES = ("pc", "q35")
MASK = (1 << 64) - 1
R12_SENTINEL = 0x12579bdf2468ace0
HEADER_BYTES, ROW_BYTES, ALLOCATION_BYTES = 80, 560, 128
SCOPE = dict(
    host_subject_calls=0, host_privileged_calls=0,
    deliberate_fault_probes=0, invalid_memory_probes=0,
    protected_page_probes=0, instruction_bytes_rewritten=False,
    subject_loaded_in_host=False, native_prelink_gate=False,
    mixed_profile_composition_qualified=False,
    interrupt_delivery_qualified=False, nested_entry_qualified=False,
    arbitrary_current_task_authority_proved=False,
    migration_or_asynchronous_interference_proved_absent=False,
    atomic_four_register_snapshot_proved=False,
    intermediate_publication_order_observed=False,
    production_hardware_qualified=False, default_syscall_158_integrated=False,
    runtime_qualified=False, full_hia_rewrite_complete=False,
    full_linux_acceptance="HOLD")
sha, identity, checked_bytes = native.sha, native.identity, native.checked_bytes


def source_paths():
    return native.source_paths() | {
        Path(__file__).resolve(), BOOT, LINKER, DOC,
        ROOT / "tests/virtio_blk_legacy_support.py",
    }


def executable(value):
    path = Path(shutil.which(str(value)) or str(value)).resolve()
    assert path.is_file(), path
    return path


def configurations(symbols):
    fs, user, kernel = (symbols[n] for n in ("fs_arena", "user_gs_arena", "kernel_gs_arena"))
    return (
        (0, 0, kernel, 0, 0),
        (fs, user, kernel + 64, 16, 0),
        (fs + 1, user + 31, kernel + 128, 0, 16),
        (fs + 63, user + 127, kernel + 192, 16, 16),
        (fs + 4095, user + 4095, kernel + 256, 0, 0),
        (fs + 1024, 0, kernel + 320, 16, 0),
        (0, user + 2048, kernel + 384, 0, 16),
        (fs + 3072, user + 3073, kernel + 448, 16, 16),
    )


def load_inventory(raw, image):
    result = []
    for row in image["segments"]:
        if row["type"] != 1:
            continue
        assert row["address"] == row["physical"]
        assert row["flags"] in (5, 6)
        assert 0x100000 <= row["address"] < row["address"] + row["memory_bytes"] < 0x400000
        data = raw[row["offset"]:row["offset"] + row["file_bytes"]]
        assert len(data) == row["file_bytes"]
        result.append(dict(address=row["address"], physical=row["physical"],
            memory_bytes=row["memory_bytes"], file_bytes=len(data),
            flags=row["flags"], alignment=row["alignment"], sha256=sha(data)))
    result.sort(key=lambda r: r["address"])
    assert result
    assert all(a["address"] + a["memory_bytes"] <= b["address"]
               for a, b in zip(result, result[1:]))
    for section in image["sections"].values():
        if not section["flags"] & 2 or not section["size"]:
            continue
        owners = [r for r in image["segments"] if r["type"] == 1
                  and r["address"] <= section["address"]
                  and section["address"] + section["size"] <= r["address"] + r["memory_bytes"]]
        assert len(owners) == 1
        owner = owners[0]
        assert bool(section["flags"] & 1) == bool(owner["flags"] & 2)
        assert not section["flags"] & 4 or owner["flags"] & 1
        assert section["type"] in (1, 8)
        if section["type"] == 1:
            at = owner["offset"] + section["address"] - owner["address"]
            assert section["address"] + section["size"] <= owner["address"] + owner["file_bytes"]
            assert raw[at:at + section["size"]] == section["data"]
    return result


def image_binding(caller, linked_raw, boot_raw):
    original = checked_bytes(caller["object"])
    bound = native.text_binding(caller, linked_raw)
    images = (elf(linked_raw), elf(boot_raw))
    assert [p["bits"] for p in images] == [64, 32]
    left = load_inventory(linked_raw, images[0])
    assert left == load_inventory(boot_raw, images[1])
    allocated = []
    symbol_maps = []
    for parsed in images:
        assert parsed["kind"] == 2
        symbols = {name: row["value"] for name, row in parsed["symbols"].items()}
        assert parsed["entry"] == symbols["_start"]
        symbol_maps.append(symbols)
        allocated.append({n: (s["address"], s["size"], s["type"], s["flags"], s["data"])
                          for n, s in parsed["sections"].items() if s["flags"] & 2})
        assert parsed["sections"][".hia.kbuf"]["data"] == images[0]["sections"][".hia.kbuf"]["data"]
        assert not any(s["size"] for s in parsed["sections"].values() if s["type"] in (4, 9))
        assert symbols["subject_text_begin"] == bound["base"]
        assert symbols["subject_text_end"] - symbols["subject_text_begin"] == native.TEXT_BYTES
        assert section_bytes_at(parsed, bound["base"], native.TEXT_BYTES) == \
            native.elf(original)["sections"][".text"]["data"]
        call, returned = symbols["tls_snapshot_call_site"], symbols["tls_snapshot_call_return"]
        expected = b"\xe8" + struct.pack("<i", symbols[native.EXPORT] - call - 5)
        assert returned == call + 5 and section_bytes_at(parsed, call, 5) == expected
        args_at = symbols["tls_snapshot_arguments"]
        args = b"\x48\x8d\x3d" + struct.pack("<i", symbols["snapshot_buffer"] - args_at - 7)
        args += bytes.fromhex("49 8b 76 18")
        assert args_at + len(args) == call
        assert section_bytes_at(parsed, args_at, len(args)) == args
        main_call, main_return = symbols["fixture_main_call"], symbols["fixture_main_return"]
        assert main_return == main_call + 5
        assert section_bytes_at(parsed, main_call, 5) == \
            b"\xe8" + struct.pack("<i", symbols["run_cases"] - main_call - 5)
        reset = symbols["fixture_stack_reset"]
        prefix = b"\x48\x8d\x25" + struct.pack("<i", symbols["fixture_stack_top"] - reset - 7)
        prefix += bytes.fromhex("31 ed 49 bc") + struct.pack("<Q", R12_SENTINEL)
        assert reset + len(prefix) == main_call
        assert section_bytes_at(parsed, reset, len(prefix)) == prefix
        assert section_bytes_at(parsed, symbols["lengths"], len(LENGTHS) * 8) == \
            struct.pack("<8Q", *LENGTHS)
        expected_configs = b"".join(struct.pack("<5Q", *row) for row in configurations(symbols))
        assert section_bytes_at(parsed, symbols["configurations"], len(expected_configs)) == expected_configs
        assert section_bytes_at(parsed, symbols["gdt"], 32) == struct.pack("<4Q",
            0, 0x00cf9a000000ffff, 0x00cf92000000ffff, 0x00af9a000000ffff)
    assert allocated[0] == allocated[1] and symbol_maps[0] == symbol_maps[1]
    symbols = symbol_maps[0]
    extents = {
        "pml4": (symbols["pml4"], 4096), "pdpt": (symbols["pdpt"], 4096),
        "pd": (symbols["pd"], 4096),
        "fs_arena": (symbols["fs_arena"], 4096),
        "user_gs_arena": (symbols["user_gs_arena"], 4096),
        "kernel_gs_arena": (symbols["kernel_gs_arena"], 4096),
        "guarded_allocation": (symbols["guarded_allocation"], ALLOCATION_BYTES),
        "records": (symbols["records"], 64 * ROW_BYTES),
        "subject_before": (symbols["subject_before"], native.TEXT_BYTES),
        "subject_after": (symbols["subject_after"], native.TEXT_BYTES),
        "fixture_stack": (symbols["fixture_stack"], 65536),
    }
    assert symbols["snapshot_buffer"] == symbols["guarded_allocation"] + 32
    assert symbols["guarded_end"] == symbols["guarded_allocation"] + ALLOCATION_BYTES
    assert symbols["records_end"] == symbols["records"] + 64 * ROW_BYTES
    assert symbols["subject_observations_end"] == symbols["subject_after"] + native.TEXT_BYTES
    assert symbols["fixture_stack_top"] - symbols["fixture_stack"] == 65536
    assert symbols["fixture_stack"] % 16 == symbols["fixture_stack_top"] % 16 == 0
    for name, (start, length) in extents.items():
        assert len([r for r in left if r["flags"] == 6 and r["address"] <= start
                    and start + length <= r["address"] + r["memory_bytes"]]) == 1, name
    ordered = sorted(extents.items(), key=lambda p: p[1][0])
    assert all(a + n <= b for (_, (a, n)), (_, (b, m)) in zip(ordered, ordered[1:]))
    return dict(schema="heptakernel.x86-tls-snapshot-normal-images.v1",
        original_object_sha256=sha(original), whole_native_text=bound,
        linked_sha256=sha(linked_raw), boot_sha256=sha(boot_raw),
        complete_load_bytes_equal=True, complete_allocated_sections_equal=True,
        complete_metadata_equal=True, symbols_equal=True, load_segments=left,
        fixed_roots={n: dict(address=a, bytes=l) for n, (a, l) in extents.items()},
        symbols=symbols, native_call_site=symbols["tls_snapshot_call_site"],
        native_call_return=symbols["tls_snapshot_call_return"],
        subject_instruction_bytes_rewritten=False)


def measure_guest_stack(caller, linked_raw, decoder):
    bound = native.text_binding(caller, linked_raw)
    parsed = elf(linked_raw)
    symbols = {n: r["value"] for n, r in parsed["symbols"].items()}
    lo, hi = symbols["fixture_functions_start"], symbols["fixture_functions_end"]
    assert lo == symbols["run_cases"] < hi <= bound["base"]
    regions = ((lo, hi), (bound["base"], bound["base"] + native.TEXT_BYTES))
    instructions = {}
    for start, stop in regions:
        decoded = native.stack.decode(section_bytes_at(parsed, start, stop - start), start, decoder)
        assert not set(instructions).intersection(decoded)
        instructions.update(decoded)
    analyzer = native.stack.Analyzer(instructions, regions, symbols, -1, 65536)
    subject = analyzer.function(symbols[native.EXPORT])
    observed = analyzer.function(symbols["run_cases"])
    assert subject["bytes"] == 2040
    assert observed["bytes"] == 40 + 8 + subject["bytes"]
    assert observed["return_sites"] == 1 and not analyzer.handoff_sites
    calls = [r for r in observed["calls"] if r["target"] == symbols[native.EXPORT]]
    assert len(calls) == 1
    assert calls[0]["address"] == symbols["tls_snapshot_call_site"]
    assert calls[0]["caller_debt"] == 40
    maximum = 8 + observed["bytes"]
    policy = native.stack.load_policy()
    assert (policy["minimum_capacity_multiple"], policy["additional_reserve_bytes"]) == (3, 4096)
    required = maximum * 3 + 4096
    assert required <= 65536
    return dict(schema="heptakernel.x86-tls-snapshot-normal-stack.v1",
        status="PASS", original_export_stack_bytes=subject["bytes"],
        fixture_frame_at_subject_call_bytes=40,
        subject_return_bytes=8, run_cases_transitive_bound_bytes=observed["bytes"],
        main_return_bytes=8, maximum_with_main_return_bytes=maximum,
        minimum_capacity_multiple=3, additional_reserve_bytes=4096,
        required_stack_bytes=required, fixed_stack_bytes=65536,
        stack_address=symbols["fixture_stack"], stack_top=symbols["fixture_stack_top"],
        functions=[dict(row) for _, row in sorted(analyzer.functions.items())],
        synchronous_trap_sites=sorted(analyzer.trap_sites),
        reachable_instructions=len(analyzer.decoded_reachable),
        indirect_calls=0, recursive_calls=0, unknown_stack_mutations=0,
        all_reachable_synchronous_direct_calls_analyzed=True,
        hardware_exception_or_nesting_qualified=False,
        checker=identity(native.stack.__file__), policy=identity(native.stack.POLICY),
        decoder=identity(decoder))


def compare_capture(raw, binding, original_text):
    symbols = binding["symbols"]
    expected_configs = configurations(symbols)
    count = len(expected_configs) * len(LENGTHS)
    expected_size = HEADER_BYTES + count * ROW_BYTES + 2 * len(original_text)
    assert len(raw) == expected_size, ("complete observation stream", len(raw), expected_size)
    assert raw[:8] == b"HTLSSNP1"
    assert struct.unpack_from("<9Q", raw, 8) == (
        1, count, ROW_BYTES, len(expected_configs), len(LENGTHS),
        ALLOCATION_BYTES, 64, 32, len(original_text))
    text_at = HEADER_BYTES + count * ROW_BYTES
    assert raw[text_at:text_at + len(original_text)] == original_text
    assert raw[text_at + len(original_text):] == original_text
    rows = []
    admitted = refused = repeats = 0
    for config_index, config in enumerate(expected_configs):
        expected_allocation = bytes((0x31 + config_index + 37 * i) & 255
                                    for i in range(ALLOCATION_BYTES))
        previous_success = None
        for sequence, length in enumerate(LENGTHS):
            ordinal = config_index * len(LENGTHS) + sequence
            at = HEADER_BYTES + ordinal * ROW_BYTES
            words = struct.unpack_from("<38Q", raw, at)
            index, cfg, seq, requested = words[:4]
            assert (index, cfg, seq, requested) == (ordinal, config_index, sequence, length)
            assert tuple(words[4:9]) == config
            result = words[9]
            before, after = words[10:18], words[18:26]
            preserved_before, preserved_after = words[26:32], words[32:38]
            expected_saved = (
                sequence, symbols["fixture_stack_top"] - 16, R12_SENTINEL,
                config_index, symbols["records"] + ordinal * ROW_BYTES,
                symbols["configurations"] + config_index * 40)
            assert tuple(preserved_before) == tuple(preserved_after) == expected_saved
            expected_hardware = (config[0], config[1], config[2], config[3], config[4])
            for state in (before, after):
                assert tuple(state[:5]) == expected_hardware
                assert state[5] & 0x600 == 0, ("IF/DF", ordinal, state[5])
                assert state[5] & 2 == 2
                assert state[6] == 0x18 and state[6] & 3 == 0
                assert state[7] == symbols["fixture_stack_top"] - 48
            assert config[1] != config[2], "inactive-user and active-kernel GS must differ"
            old = raw[at + 304:at + 432]
            new = raw[at + 432:at + ROW_BYTES]
            assert old == expected_allocation, ("independent complete pre-state", ordinal)
            if length == 32:
                assert result == 0
                wanted = struct.pack("<4Q", config[0], config[1], config[3], config[4])
                expected_allocation = expected_allocation[:32] + wanted + expected_allocation[64:]
                admitted += 1
                if previous_success is not None:
                    assert wanted == previous_success
                    repeats += 1
                previous_success = wanted
            else:
                assert result == ((-22) & MASK)
                refused += 1
            assert new == expected_allocation, ("independent complete post-state", ordinal)
            rows.append(dict(ordinal=ordinal, configuration=config_index, sequence=sequence,
                declared_length=length, result=result,
                hardware_before=list(before), hardware_after=list(after),
                callee_saved_before=list(preserved_before), callee_saved_after=list(preserved_after),
                complete_allocation_before_sha256=sha(old), complete_allocation_after_sha256=sha(new),
                complete_root_and_guards_match=True))
    assert admitted + refused == len(rows) == count
    return dict(schema="heptakernel.x86-tls-snapshot-normal-observations.v1",
        entries=len(rows), successful_snapshots=admitted, shape_refusals=refused,
        repeated_successes_same_allocation=repeats,
        complete_root_bytes_compared=2 * 64 * len(rows),
        complete_guard_bytes_compared=2 * 64 * len(rows),
        observed_hardware_states=2 * len(rows), rows=rows,
        loaded_subject_text_before_sha256=sha(raw[text_at:text_at + len(original_text)]),
        loaded_subject_text_after_sha256=sha(raw[text_at + len(original_text):]),
        complete_loaded_subject_text_unchanged=True,
        if_df_refusal_executed=False, additional_subject_calls_during_comparison=0)


def snapshot_sources(output):
    result = {}
    for path in sorted(source_paths()):
        relative = str(path.relative_to(ROOT))
        before = identity(path)
        saved = output / "inputs" / relative
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_bytes(path.read_bytes())
        assert sha(saved.read_bytes()) == before["sha256"]
        result[relative] = dict(original=before, saved=identity(saved))
    return result


def reread_sources(rows):
    assert set(rows) == {str(p.relative_to(ROOT)) for p in source_paths()}
    for relative, row in rows.items():
        assert identity(ROOT / relative) == row["original"]
        assert checked_bytes(row["saved"]) == checked_bytes(row["original"])


def totals(cases):
    keys = ("entries", "successful_snapshots", "shape_refusals",
            "repeated_successes_same_allocation", "complete_root_bytes_compared",
            "complete_guard_bytes_compared", "observed_hardware_states")
    return {key: sum(row["observations"][key] for row in cases) for key in keys}


def qemu_command(qemu, machine, image):
    assert machine in MACHINES
    return list(map(str, [
        qemu, "-machine", machine, "-cpu", "qemu64", "-smp", "1", "-m", "64M",
        "-accel", "tcg", "-display", "none", "-serial", "none", "-monitor", "none",
        "-no-reboot", "-nic", "none",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-debugcon", "stdio", "-global", "isa-debugcon.iobase=0xe9", "-kernel", image,
    ]))


def build(output, *, native_report, qemu, qemu_binary=None):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    native_path = Path(native_report).resolve()
    assert output not in native_path.parents
    report = dict(schema=SCHEMA, status="FAIL", **SCOPE, commands=[], cases=[])
    def run(label, argv, *, expected=0, timeout=60):
        argv = list(map(str, argv))
        stem = output / "commands" / label
        stem.parent.mkdir(parents=True, exist_ok=True)
        row = dict(label=label, argv=argv, expected_returncode=expected)
        report["commands"].append(row)
        result = subprocess.run(argv, cwd=ROOT, env=dict(os.environ, LC_ALL="C"),
                                capture_output=True, timeout=timeout)
        stem.with_suffix(".stdout").write_bytes(result.stdout)
        stem.with_suffix(".stderr").write_bytes(result.stderr)
        row.update(returncode=result.returncode, stdout=identity(stem.with_suffix(".stdout")),
                   stderr=identity(stem.with_suffix(".stderr")))
        native.write_json(stem.with_suffix(".json"), row)
        assert result.returncode == expected, (row, result.stderr[-2000:])
        return row
    try:
        frozen = identity(native_path)
        component = native.verify(native_path)
        report["native_report"] = frozen
        retained_report = output / "native-report.json"
        retained_report.write_bytes(native_path.read_bytes())
        report["saved_native_report"] = identity(retained_report)
        report["standalone_stack"] = component["standalone_stack"]
        report["source_inputs"] = snapshot_sources(output)
        tools = {n: executable(n) for n in ("as", "ld", "objcopy", "objdump")}
        report["tools"] = {n: identity(p) for n, p in tools.items()}
        qemu = executable(qemu)
        actual_qemu = executable(qemu_binary) if qemu_binary else qemu
        assert actual_qemu.read_bytes().startswith(b"\x7fELF")
        assert identity(actual_qemu)["sha256"] == QEMU_SHA256
        version = run("qemu-version", [qemu, "--version"])
        version_text = checked_bytes(version["stdout"]).decode("utf-8")
        assert "10.0.13" in version_text
        report["qemu"] = dict(invoker=identity(qemu), binary=identity(actual_qemu),
                              version=version_text)
        subject_raw = checked_bytes(component["caller"]["object"])
        subject = output / "subject.o"
        subject.write_bytes(subject_raw)
        report["subject_object"] = identity(subject)
        observer, linked, boot = (output / n for n in ("observer.o", "guest64.elf", "guest32.elf"))
        run("assemble", [tools["as"], "--64", "-o", observer, BOOT])
        observed = elf(observer.read_bytes())
        undefined = {name for name, row in observed["symbols"].items() if row["section"] == 0}
        assert undefined == {native.EXPORT, "subject_text_begin"}
        run("link", [tools["ld"], "-nostdlib", "-z", "noexecstack",
                    "-z", "max-page-size=0x1000", "-T", LINKER,
                    "-o", linked, observer, subject])
        run("convert", [tools["objcopy"], "-O", "elf32-i386", linked, boot])
        report["observer_object"] = identity(observer)
        report["linked_image"] = identity(linked)
        report["boot_image"] = identity(boot)
        binding = image_binding(component["caller"], linked.read_bytes(), boot.read_bytes())
        measured = measure_guest_stack(component["caller"], linked.read_bytes(), tools["objdump"])
        report["image_binding"] = binding
        report["guest_stack"] = measured
        original_text = native.elf(subject_raw)["sections"][".text"]["data"]
        for machine in MACHINES:
            command = run(machine, qemu_command(qemu, machine, boot), expected=33)
            assert checked_bytes(command["stderr"]) == b""
            capture = checked_bytes(command["stdout"])
            observed = compare_capture(capture, binding, original_text)
            report["cases"].append(dict(machine=machine, status="PASS",
                command_label=machine, capture=command["stdout"], observations=observed))
            assert identity(linked) == report["linked_image"]
            assert identity(boot) == report["boot_image"]
            assert subject.read_bytes() == subject_raw
        report["totals"] = totals(report["cases"])
        report["guest_executions"] = len(report["cases"])
        report["privileged_guest_subject_entries"] = report["totals"]["entries"]
        report["normal_component_qualified"] = True
        report["current_task_identity_qualified"] = False
        report["hardware_snapshot_scope"] = "normal-cpl0-single-bsp-caller-established-kernel-gs"
        report["if_df_refusal_qualified"] = False
        report["additional_subject_calls_during_replay"] = 0
        reread_sources(report["source_inputs"])
        assert native.verify(native_path) == component
        assert identity(native_path) == frozen
        assert report["tools"] == {n: identity(p) for n, p in tools.items()}
        assert identity(qemu) == report["qemu"]["invoker"]
        assert identity(actual_qemu) == report["qemu"]["binary"]
        assert subject.read_bytes() == subject_raw
        report["status"] = "PASS"
        inventory = {str(p.relative_to(output)): identity(p)
                     for p in sorted(output.rglob("*")) if p.is_file()}
        for relative, meta in inventory.items():
            assert identity(output / relative) == meta
        native.write_json(output / "artifacts.json", inventory)
        report["artifacts"] = identity(output / "artifacts.json")
        report["artifact_files_reread"] = len(inventory)
        native.write_json(output / "report.json", report)
        return report
    except BaseException as exc:
        report["status"] = "FAIL"
        report["error"] = type(exc).__name__ + ": " + str(exc)
        native.write_json(output / "report.json", report)
        raise


def verify(path):
    """Recompute all file, graph and observation checks without another boot."""
    path = Path(path).resolve()
    original_report = path.read_bytes()
    report = json.loads(original_report)
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    for key, expected in SCOPE.items():
        assert report[key] == expected
    component = native.verify(report["native_report"]["path"])
    assert checked_bytes(report["native_report"]) == checked_bytes(report["saved_native_report"])
    assert report["standalone_stack"] == component["standalone_stack"]
    reread_sources(report["source_inputs"])
    assert set(report["tools"]) == {"as", "ld", "objcopy", "objdump"}
    for row in report["tools"].values():
        checked_bytes(row)
    checked_bytes(report["qemu"]["invoker"])
    binary = checked_bytes(report["qemu"]["binary"])
    assert binary.startswith(b"\x7fELF") and sha(binary) == QEMU_SHA256
    assert "10.0.13" in report["qemu"]["version"]
    original = checked_bytes(component["caller"]["object"])
    assert checked_bytes(report["subject_object"]) == original
    checked_bytes(report["observer_object"])
    linked, boot = checked_bytes(report["linked_image"]), checked_bytes(report["boot_image"])
    binding = image_binding(component["caller"], linked, boot)
    assert binding == report["image_binding"]
    assert measure_guest_stack(component["caller"], linked, report["tools"]["objdump"]["path"]) == report["guest_stack"]
    assert [r["label"] for r in report["commands"]] == [
        "qemu-version", "assemble", "link", "convert", *MACHINES]
    commands = {}
    for row in report["commands"]:
        assert row["returncode"] == row["expected_returncode"]
        checked_bytes(row["stdout"]); checked_bytes(row["stderr"])
        commands[row["label"]] = row
    assert commands["qemu-version"]["argv"] == [report["qemu"]["invoker"]["path"], "--version"]
    assert checked_bytes(commands["qemu-version"]["stdout"]).decode("utf-8") == report["qemu"]["version"]
    assert [r["machine"] for r in report["cases"]] == list(MACHINES)
    original_text = native.elf(original)["sections"][".text"]["data"]
    for case in report["cases"]:
        assert case["status"] == "PASS" and case["command_label"] == case["machine"]
        command = commands[case["command_label"]]
        assert command["expected_returncode"] == 33
        assert command["argv"] == qemu_command(
            report["qemu"]["invoker"]["path"], case["machine"], report["boot_image"]["path"])
        assert case["capture"] == command["stdout"] and checked_bytes(command["stderr"]) == b""
        assert compare_capture(checked_bytes(case["capture"]), binding, original_text) == case["observations"]
    assert report["totals"] == totals(report["cases"])
    assert report["guest_executions"] == len(report["cases"]) == 2
    assert report["privileged_guest_subject_entries"] == report["totals"]["entries"]
    assert report["normal_component_qualified"] is True
    assert report["current_task_identity_qualified"] is False
    assert report["hardware_snapshot_scope"] == "normal-cpl0-single-bsp-caller-established-kernel-gs"
    assert report["if_df_refusal_qualified"] is False
    assert report["additional_subject_calls_during_replay"] == 0
    assert Path(report["artifacts"]["path"]).resolve() == path.parent / "artifacts.json"
    inventory = json.loads(checked_bytes(report["artifacts"]))
    current = {str(p.relative_to(path.parent)) for p in path.parent.rglob("*")
               if p.is_file() and p not in (path, path.parent / "artifacts.json")}
    assert set(inventory) == current and len(inventory) == report["artifact_files_reread"]
    for relative, row in inventory.items():
        assert Path(row["path"]).resolve() == (path.parent / relative).resolve()
        checked_bytes(row)
    assert path.read_bytes() == original_report
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-report", type=Path, required=True)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--qemu-binary", "--qemu-elf", dest="qemu_binary", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = build(args.output, native_report=args.native_report,
                   qemu=args.qemu, qemu_binary=args.qemu_binary)
    result = verify(args.output.resolve() / "report.json")
    print(json.dumps(dict(status=result["status"], guest_executions=result["guest_executions"],
        totals=result["totals"], original_object_sha256=native.OBJECT_SHA256,
        standalone_stack=result["standalone_stack"]["required_stack_bytes"],
        guest_stack=result["guest_stack"]["required_stack_bytes"],
        default_syscall_158_integrated=False, runtime_qualified=False), sort_keys=True))
