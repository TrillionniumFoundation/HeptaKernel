#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and statically bind the isolated read-only TLS snapshot.

No snapshot subject is loaded or called. The shared library is a static
artifact for whole-object and stack inspection only.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("TLS snapshot binding requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import kernel_buffer_contract as contract
import check_hia_kernel_buffer_stack as stack
from hia_link_scalar_support import elf

SOURCE = ROOT / "src/x86_tls_snapshot.hepta"
ABI = ROOT / "compatibility/x86-tls-snapshot-abi.json"
EXPERIMENT = ROOT / "compatibility/hia-kernel-buffer-experiment.json"
EXPORT = "native_x86_tls_snapshot"
EXPORTS = {EXPORT: ([7], 1, 28, 0)}
SOURCE_SHA256 = "ddc13750cf337643baec9f07e05a1cd02df2124bf6c5e092ca43368ff86c4366"
COMPILER_SHA256 = "b61044437f5c7f7f23c3d94e597f30ec4ad276e1ba0fe1e0d150de253184135a"
COMPILER_BYTES = 912902
OBJECT_SHA256 = "5f64b0c3d229a35bcdf570f6c0234451af0b9ebea0cf318dea1819b35acb1eb1"
TEXT_SHA256 = "12cfab69f69bf21b21af4f664ddb21709af6cfb5933ca74a14de4cd928e5079a"
TEXT_BYTES = 1836
SCHEMA = "heptakernel.x86-tls-snapshot-native.v1"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def source_paths():
    return {
        Path(__file__).resolve(), SOURCE, ABI, EXPERIMENT,
        ROOT / "tools/kernel_buffer_contract.py",
        ROOT / "tests/hia_link_scalar_support.py",
        ROOT / "tools/hia_kernel_buffer_overlay.py",
        ROOT / "tools/hia_kernel_segments_overlay.py",
        ROOT / "tools/hia_link_views_overlay.py",
        ROOT / "tools/hia_link_scalar_overlay.py",
        ROOT / "src/hia_kernel_buffer_compiler.hepta",
        ROOT / "compatibility/hia-kernel-buffer-profile.json",
        ROOT / "docs/native-x86-tls-snapshot.md",
        *stack.source_paths(),
    }


def checked_bytes(row):
    path = Path(row["path"])
    assert identity(path) == row
    return path.read_bytes()


def check_source():
    checker = ROOT / "tools/check_hia_kernel_buffer_stack.py"
    assert Path(stack.__file__).resolve() == checker
    assert sha(checker.read_bytes()) == "9d81104685c9f4e2b95bd7b0274f88244bbae1f1aa91cb7add4101aed30bab49"
    raw = SOURCE.read_bytes()
    spec = json.loads(ABI.read_bytes())
    assert sha(raw) == SOURCE_SHA256
    assert spec["source"] == dict(path="src/x86_tls_snapshot.hepta",
                                 bytes=len(raw), sha256=SOURCE_SHA256)
    expected = spec["expected_object_contract"]
    assert expected["exports"] == [EXPORT]
    assert (expected["parameter_type_codes"], expected["result_type_code"],
            expected["effect_bits"], expected["contract"]) == ([7], 1, 28, 7)
    assert expected["imports"] == [] and expected["external_relocations"] == 0
    assert spec["snapshot"]["exact_bytes"] == 32
    return raw


def inspect_caller(row):
    raw = checked_bytes(row["object"])
    assert sha(raw) == OBJECT_SHA256
    observed = contract.inspect_object(raw, exports=EXPORTS)
    assert observed["text_sha256"] == TEXT_SHA256 and observed["text_bytes"] == TEXT_BYTES
    return observed


def text_binding(caller, image):
    inspect_caller(caller)
    raw = checked_bytes(caller["object"])
    final = image if isinstance(image, bytes) else Path(image).read_bytes()
    return contract.linked_binding(raw, final, exports=EXPORTS)


def measure_stack(caller, library, decoder):
    raw = Path(library).read_bytes()
    parsed = elf(raw)
    linked = text_binding(caller, raw)
    section = parsed["sections"][".text"]
    symbols = {name: row["value"] for name, row in parsed["symbols"].items()}
    instructions = stack.decode(section["data"], section["address"], decoder)
    analyzer = stack.Analyzer(
        instructions,
        [(linked["base"], linked["base"] + linked["text_bytes"])],
        symbols, -1, 65536)
    measured = analyzer.function(symbols[EXPORT])
    policy = stack.load_policy()
    assert policy["minimum_capacity_multiple"] == 3
    assert policy["additional_reserve_bytes"] == 4096
    assert measured["return_sites"] > 0 and not analyzer.handoff_sites
    assert measured["bytes"] == 2040
    required = (8 + measured["bytes"]) * 3 + 4096
    assert required <= 65536
    assert Path(library).read_bytes() == raw
    return dict(
        schema="heptakernel.x86-tls-snapshot-standalone-stack.v1",
        status="PASS", export=EXPORT,
        export_stack_bytes=measured["bytes"], caller_return_bytes=8,
        maximum_with_caller_return_bytes=measured["bytes"] + 8,
        minimum_capacity_multiple=3, additional_reserve_bytes=4096,
        required_stack_bytes=required, fixed_stack_bytes=65536,
        reachable_functions=len(analyzer.functions),
        reachable_instructions=len(analyzer.decoded_reachable),
        direct_call_sites=sum(len(r["calls"]) for r in analyzer.functions.values()),
        functions=[dict(row) for _, row in sorted(analyzer.functions.items())],
        synchronous_trap_sites=len(analyzer.trap_sites),
        all_reachable_direct_calls_analyzed=True,
        indirect_calls=0, recursive_calls=0, unknown_stack_mutations=0,
        rflags_transient_stack_use_included=True,
        policy=identity(stack.POLICY), checker=identity(stack.__file__),
        decoder=identity(decoder), linked_text_binding=linked,
        hardware_exception_recovery_qualified=False,
        cpl0_or_active_gs_authority_proved=False,
        full_guest_call_path_qualified=False)


def build(output, *, compiler):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    source = check_source()
    producer = identity(compiler)
    experiment = json.loads(EXPERIMENT.read_bytes())
    assert producer["sha256"] == COMPILER_SHA256 == experiment["compiler_sha256"]
    assert producer["bytes"] == COMPILER_BYTES == experiment["compiler_bytes"]
    compiler_source = ROOT / experiment["compiler_source"]
    assert sha(compiler_source.read_bytes()) == experiment["compiler_source_sha256"]
    tools = {name: Path(shutil.which(name) or "").resolve()
             for name in ("ld", "objdump")}
    assert all(path.is_file() for path in tools.values())
    tool_ids = {name: identity(path) for name, path in tools.items()}
    inputs = {}
    for path in sorted(source_paths()):
        relative = str(path.relative_to(ROOT))
        before = identity(path)
        target = output / "inputs" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
        assert identity(target)["sha256"] == before["sha256"]
        inputs[relative] = dict(original=before, saved=identity(target))
    copies, commands = [], []
    for index in range(2):
        stem = output / ("snapshot-compile-" + str(index))
        input_path = stem.with_suffix(".input")
        stdout_path, stderr_path = stem.with_suffix(".stdout"), stem.with_suffix(".stderr")
        input_path.write_bytes(source)
        argv = [producer["path"]]
        result = subprocess.run(argv, input=source, capture_output=True,
                                env={"PATH": "", "LC_ALL": "C"}, timeout=120)
        stdout_path.write_bytes(result.stdout); stderr_path.write_bytes(result.stderr)
        record = dict(argv=argv, env=dict(PATH="", LC_ALL="C"),
                      returncode=result.returncode, input=identity(input_path),
                      stdout=identity(stdout_path), stderr=identity(stderr_path))
        write_json(stem.with_suffix(".command.json"), record)
        commands.append(record)
        assert result.returncode == 0 and not result.stderr, record
        assert identity(compiler) == producer
        copies.append(result.stdout)
    assert copies[0] == copies[1]
    object_path, library = output / "snapshot.o", output / "snapshot.so"
    object_path.write_bytes(copies[0])
    caller = dict(source=identity(SOURCE), abi=identity(ABI),
                  object=identity(object_path), native_compiles=commands)
    inspected = inspect_caller(caller)
    argv = [str(tools["ld"]), "-shared", "--no-undefined", "-Bsymbolic",
            "-z", "noexecstack", "-o", str(library), str(object_path)]
    result = subprocess.run(argv, capture_output=True, timeout=30)
    (output / "link.stdout").write_bytes(result.stdout)
    (output / "link.stderr").write_bytes(result.stderr)
    write_json(output / "link.command.json", dict(argv=argv, returncode=result.returncode))
    assert result.returncode == 0 and not result.stdout and not result.stderr
    binding = text_binding(caller, library)
    measured = measure_stack(caller, library, tools["objdump"])
    for relative, row in inputs.items():
        assert identity(ROOT / relative) == row["original"]
        assert identity(row["saved"]["path"]) == row["saved"]
    assert identity(compiler) == producer
    assert tool_ids == {name: identity(path) for name, path in tools.items()}
    assert object_path.read_bytes() == copies[0]
    report = dict(
        schema=SCHEMA, status="COMPILED", source=identity(SOURCE), abi=identity(ABI),
        compiler=producer, compiler_qualification_source_commit="423908bbcdbf1c3eed1b7ebe2a53a19d571b9c65",
        compiler_qualification_run=49340737632, caller=caller,
        shared_library=identity(library), structural_contract=inspected,
        native_text_binding=binding, standalone_stack=measured,
        source_inputs=inputs, tools=tool_ids,
        native_compiler_invocations=2, byte_identical_native_compiles=True,
        subject_objects=1, abi_records=1, imports=0, external_relocations=0,
        native_prelink_gate=False, mixed_profile_composition_qualified=False,
        host_subject_calls=0, privileged_subject_calls=0, guest_executions=0,
        instruction_bytes_rewritten=False, memory_fault_probes=0,
        subject_loaded_in_host=False, component_qualified=False,
        consistent_hardware_snapshot_qualified=False,
        cpl0_or_active_gs_authority_proved=False, task_identity_proved=False,
        full_guest_call_path_qualified=False, runtime_qualified=False,
        full_hia_rewrite_complete=False, full_linux_acceptance="HOLD")
    artifacts = {str(p.relative_to(output)): identity(p)
                 for p in sorted(output.rglob("*")) if p.is_file()}
    for relative, meta in artifacts.items():
        assert identity(output / relative) == meta
    write_json(output / "artifacts.json", artifacts)
    report["artifacts"] = identity(output / "artifacts.json")
    report["artifact_files_reread"] = len(artifacts)
    write_json(output / "report.json", report)
    return report


def verify(path):
    path = Path(path).resolve()
    original_report = path.read_bytes()
    report = json.loads(original_report)
    assert report["schema"] == SCHEMA and report["status"] == "COMPILED"
    source = check_source()
    assert checked_bytes(report["source"]) == source
    assert checked_bytes(report["abi"]) == ABI.read_bytes()
    assert report["compiler"]["sha256"] == COMPILER_SHA256
    assert report["compiler"]["bytes"] == COMPILER_BYTES
    checked_bytes(report["compiler"])
    assert report["caller"]["source"] == report["source"]
    assert report["caller"]["abi"] == report["abi"]
    commands = report["caller"]["native_compiles"]
    assert len(commands) == report["native_compiler_invocations"] == 2
    object_raw = checked_bytes(report["caller"]["object"])
    for row in commands:
        assert row["argv"] == [report["compiler"]["path"]]
        assert row["env"] == dict(PATH="", LC_ALL="C") and row["returncode"] == 0
        assert checked_bytes(row["input"]) == source
        assert checked_bytes(row["stdout"]) == object_raw and checked_bytes(row["stderr"]) == b""
    assert set(report["source_inputs"]) == {str(p.relative_to(ROOT)) for p in source_paths()}
    for relative, row in report["source_inputs"].items():
        assert identity(ROOT / relative) == row["original"]
        assert checked_bytes(row["original"]) == checked_bytes(row["saved"])
    for row in report["tools"].values():
        checked_bytes(row)
    assert inspect_caller(report["caller"]) == report["structural_contract"]
    library = checked_bytes(report["shared_library"])
    assert text_binding(report["caller"], library) == report["native_text_binding"]
    assert measure_stack(report["caller"], report["shared_library"]["path"],
                         report["tools"]["objdump"]["path"]) == report["standalone_stack"]
    assert (report["subject_objects"], report["abi_records"], report["imports"],
            report["external_relocations"]) == (1, 1, 0, 0)
    for name in ("host_subject_calls", "privileged_subject_calls", "guest_executions",
                 "memory_fault_probes"):
        assert report[name] == 0
    for name in ("native_prelink_gate", "subject_loaded_in_host", "component_qualified",
                 "consistent_hardware_snapshot_qualified", "runtime_qualified",
                 "instruction_bytes_rewritten", "mixed_profile_composition_qualified",
                 "cpl0_or_active_gs_authority_proved", "task_identity_proved",
                 "full_guest_call_path_qualified", "full_hia_rewrite_complete"):
        assert report[name] is False
    assert report["full_linux_acceptance"] == "HOLD"
    assert report["byte_identical_native_compiles"] is True
    assert Path(report["artifacts"]["path"]).resolve() == path.parent / "artifacts.json"
    inventory = json.loads(checked_bytes(report["artifacts"]))
    current_files = {str(p.relative_to(path.parent)) for p in path.parent.rglob("*")
                     if p.is_file() and p not in (path, path.parent / "artifacts.json")}
    assert set(inventory) == current_files, "complete retained artifact inventory"
    assert len(inventory) == report["artifact_files_reread"]
    for relative, row in inventory.items():
        assert Path(row["path"]).resolve() == (path.parent / relative).resolve()
        checked_bytes(row)
    assert path.read_bytes() == original_report
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = build(args.output, compiler=args.compiler.resolve())
    verify(args.output / "report.json")
    print(json.dumps(dict(status=result["status"], source_sha256=SOURCE_SHA256,
        compiler_sha256=COMPILER_SHA256, object=result["caller"]["object"],
        export_stack_bytes=result["standalone_stack"]["export_stack_bytes"],
        required_stack_bytes=result["standalone_stack"]["required_stack_bytes"],
        native_compiler_invocations=2, host_subject_calls=0,
        privileged_subject_calls=0, guest_executions=0), sort_keys=True))
