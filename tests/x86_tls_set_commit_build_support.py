#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and statically bind a restricted TLS selector-clear SET terminal.

The qualified compiler, linker and decoder produce and inspect original
objects. This builder never loads or calls the privileged subject. A
COMPILED receipt is not hardware, task or runtime qualification.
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
    raise SystemExit("TLS selector-clear SET binding requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import kernel_tls_contract as contract
import check_hia_kernel_tls_stack as stack
import bootstrap_hia_kernel_tls as producer_support
import kernel_tls_released_compiler_support as released_producer
from hia_link_scalar_support import elf

SOURCE = ROOT / "src/x86_tls_set_commit.hepta"
ABI = ROOT / "compatibility/x86-tls-set-commit-abi.json"
PROFILE = ROOT / "compatibility/hia-kernel-tls-profile.json"
EXPORT = "native_x86_tls_set_commit"
EXPORTS = {EXPORT: ([6, 7, 3, 1], 1, 62, 0)}
SOURCE_SHA256 = "1b66ca0049bdf8339c60597eab20ed3a2c3f662acf0dedd2cb088d78f8607c14"
SCHEMA = "heptakernel.x86-tls-set-commit-native.v1"
SCOPE = dict(
    native_prelink_gate=False, mixed_profile_composition_qualified=False,
    host_subject_calls=0, privileged_subject_calls=0, guest_executions=0,
    hardware_writes_executed=0, instruction_bytes_rewritten=False,
    memory_fault_probes=0, protected_memory_probes=0,
    subject_loaded_in_host=False, component_qualified=False,
    hardware_commit_qualified=False, task_commit_qualified=False,
    selected_nonzero_selector_set_qualified=False,
    cpl0_or_active_gs_authority_proved=False, task_identity_proved=False,
    full_guest_call_path_qualified=False, runtime_qualified=False,
    default_syscall_158_connected=False, full_hia_rewrite_complete=False,
    full_linux_acceptance="HOLD")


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
        Path(__file__).resolve(), SOURCE, ABI, PROFILE,
        ROOT / "tools/kernel_tls_contract.py",
        ROOT / "tools/bootstrap_hia_kernel_tls.py",
        ROOT / "tools/hia_kernel_tls_overlay.py",
        ROOT / "tools/kernel_buffer_contract.py",
        ROOT / "tests/hia_link_scalar_support.py",
        ROOT / "tools/hia_kernel_buffer_overlay.py",
        ROOT / "tools/hia_kernel_segments_overlay.py",
        ROOT / "tools/hia_link_views_overlay.py",
        ROOT / "tools/hia_link_scalar_overlay.py",
        ROOT / "src/hia_kernel_buffer_compiler.hepta",
        ROOT / "compatibility/hia-kernel-buffer-profile.json",
        ROOT / "docs/native-x86-tls-set-commit.md",
        ROOT / "src/disk_init_arch_prctl_plan.hepta",
        ROOT / "compatibility/disk-init-arch-prctl-plan-abi.json",
        *(ROOT / row["path"] for row in json.loads(ABI.read_bytes())["linux_reference"]["files"]),
        *stack.source_paths(), *released_producer.source_paths(),
    }


def checked_bytes(row):
    path = Path(row["path"])
    assert identity(path) == row
    return path.read_bytes()


def function_bytes(raw, name):
    marker = b"fn " + name.encode() + b"("
    assert raw.count(marker) == 1
    start = raw.index(marker)
    end = raw.index(b"\nend\n", start) + len(b"\nend\n")
    return raw[start:end]


def check_source():
    checker = ROOT / "tools/check_hia_kernel_tls_stack.py"
    assert Path(stack.__file__).resolve() == checker
    assert sha(checker.read_bytes()) == "5ca7c09a8a166efbf10928fa3de535ea7379de6705738e9b48a2070ecedcd895"
    raw = SOURCE.read_bytes()
    spec = json.loads(ABI.read_bytes())
    assert sha(raw) == SOURCE_SHA256
    assert spec["source"] == dict(path="src/x86_tls_set_commit.hepta",
                                 bytes=len(raw), sha256=SOURCE_SHA256)
    expected = spec["expected_object_contract"]
    assert expected["exports"] == [EXPORT]
    assert (expected["parameter_type_codes"], expected["result_type_code"],
            expected["effect_bits"], expected["contract"],
            expected["register_words"]) == ([6, 7, 3, 1], 1, 62, 8, 6)
    assert expected["imports"] == [] and expected["external_relocations"] == 0
    assert spec["roots"]["expected"]["exact_bytes"] == 32
    assert spec["roots"]["receipt"]["exact_bytes"] == 128
    assert spec["base_limit"]["exclusive_upper_u64"] == "140737488351232"
    assert spec["selected_selector_rule"]["constant_selector_written"] == 0
    assert spec["selected_selector_rule"]["preexisting_nonzero_visible_selector_not_refused"] is True
    assert spec["selected_selector_rule"]["chosen_selector_cleared_before_base_write"] is True
    assert spec["receipt"]["attempt_write_word_offsets"] == [
        8, 0, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120]
    assert spec["receipt"]["completion_write_word_offsets"] == [
        80, 88, 96, 104, 112, 120, 8]
    assert spec["receipt"]["any_nonzero_return_must_not_authorize_an_old_receipt"] is True
    assert raw.count(b" = x86.msr.write(") == 1
    assert raw.count(b" = x86.msr.read(") == 6
    assert raw.count(b" = x86.rflags.read(") == 1
    assert raw.count(b" = x86.fs.selector.clear_zero(") == 1
    assert raw.count(b" = x86.gs.inactive.clear_zero(") == 1
    assert b"\nend\n\nfn " not in raw
    retained = spec["retained_helpers"]
    original = (ROOT / retained["source"]["path"]).read_bytes()
    assert len(original) == retained["source"]["bytes"]
    assert sha(original) == retained["source"]["sha256"]
    for key in ("read", "write"):
        row = retained[key]
        before = function_bytes(original, row["original"])
        after = function_bytes(raw, row["new"])
        assert dict(bytes=len(before), sha256=sha(before)) == row["original_identity"]
        assert dict(bytes=len(after), sha256=sha(after)) == row["identity"]
        assert after == before.replace(
            ("fn " + row["original"] + "(").encode(),
            ("fn " + row["new"] + "(").encode(), 1)
    for row in spec["linux_reference"]["files"]:
        original = (ROOT / row["path"]).read_bytes()
        assert len(original) == row["bytes"] and sha(original) == row["sha256"]
        blob = b"blob " + str(len(original)).encode() + b"\0" + original
        assert hashlib.sha1(blob).hexdigest() == row["git_blob"]
    return raw


def inspect_caller(row):
    raw = checked_bytes(row["object"])
    observed = contract.inspect_object(raw, exports=EXPORTS)
    assert observed["text_bytes"] > 0
    return observed


def text_binding(caller, image):
    inspect_caller(caller)
    raw = checked_bytes(caller["object"])
    final = image if isinstance(image, bytes) else Path(image).read_bytes()
    return contract.linked_binding(raw, final, exports=EXPORTS)


def hardware_instruction_sites(instructions, reachable, linked):
    lower, upper = linked["base"], linked["base"] + linked["text_bytes"]
    selected = [instruction for address, instruction in sorted(instructions.items())
                if lower <= address < upper]
    assert all(i.following <= upper for i in selected)
    sites = {
        "rdmsr": [i for i in selected if i.operation == "rdmsr"],
        "wrmsr": [i for i in selected if i.operation == "wrmsr"],
        "fs_selector_read": [i for i in selected if i.raw == bytes.fromhex("668ce0")],
        "gs_selector_read": [i for i in selected if i.raw == bytes.fromhex("668ce8")],
        "rflags_read_push": [i for i in selected if i.operation == "pushf"],
    }
    assert {name: len(rows) for name, rows in sites.items()} == dict(
        rdmsr=6, wrmsr=1, fs_selector_read=2, gs_selector_read=2,
        rflags_read_push=1)
    assert all(i.raw == bytes.fromhex("0f32") for i in sites["rdmsr"])
    assert all(i.raw == bytes.fromhex("0f30") for i in sites["wrmsr"])
    assert all(i.raw == bytes.fromhex("9c") for i in sites["rflags_read_push"])
    assert all(i.operation == "mov" and i.operands.replace(" ", "") == "ax,fs"
               for i in sites["fs_selector_read"])
    assert all(i.operation == "mov" and i.operands.replace(" ", "") == "ax,gs"
               for i in sites["gs_selector_read"])
    assert all(i.address in reachable for rows in sites.values() for i in rows)
    assert not any(i.operation in ("wrfsbase", "wrgsbase", "popf", "popfq")
                   for i in selected)
    lowerings = producer_support.lowering_sites(instructions, lower, upper,
                                               fs_count=1, gs_count=1)
    for windows in lowerings["exact_sequences"].values():
        assert all(part["address"] in reachable for window in windows
                   for part in window["instructions"])
    result = {name: [dict(address=i.address, bytes=i.raw.hex(),
                         operation=i.operation, operands=i.operands) for i in rows]
              for name, rows in sites.items()}
    result["selector_clear_lowerings"] = lowerings
    return result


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
    sites = hardware_instruction_sites(instructions, analyzer.decoded_reachable, linked)
    policy = stack.load_policy()
    assert policy["minimum_capacity_multiple"] == 3
    assert policy["additional_reserve_bytes"] == 4096
    assert measured["return_sites"] > 0 and not analyzer.handoff_sites
    required = (8 + measured["bytes"]) * 3 + 4096
    assert required <= 65536
    assert Path(library).read_bytes() == raw
    return dict(
        schema="heptakernel.x86-tls-set-commit-standalone-stack.v1",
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
        static_hardware_instruction_sites=sites,
        hardware_instruction_sites_are_execution_counts=False,
        policy=identity(stack.POLICY), checker=identity(stack.__file__),
        decoder=identity(decoder), linked_text_binding=linked,
        hardware_exception_recovery_qualified=False,
        cpl0_or_active_gs_authority_proved=False,
        full_guest_call_path_qualified=False)


def build(output, *, compiler_report):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    source = check_source()
    compiler_report = Path(compiler_report).resolve()
    released = released_producer.verify_report(compiler_report)
    qualification = released["qualification"]
    qualification_identity = identity(compiler_report)
    compiler = Path(qualification["compiler"]["path"])
    producer = identity(compiler)
    assert producer == qualification["compiler"]
    assert qualification["profile"] == contract.PROFILE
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
        stem = output / ("set-commit-compile-" + str(index))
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
    object_path, library = output / "set-commit.o", output / "set-commit.so"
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
    assert identity(compiler_report) == qualification_identity
    assert tool_ids == {name: identity(path) for name, path in tools.items()}
    assert object_path.read_bytes() == copies[0]
    report = dict(
        schema=SCHEMA, status="COMPILED", source=identity(SOURCE), abi=identity(ABI),
        compiler=producer, compiler_qualification=qualification_identity,
        compiler_qualification_profile=contract.PROFILE,
        compiler_release_context=released["source_context"],
        compiler_qualification_is_new_tls_producer=True,
        caller=caller,
        shared_library=identity(library), structural_contract=inspected,
        native_text_binding=binding, standalone_stack=measured,
        source_inputs=inputs, tools=tool_ids,
        native_compiler_invocations=2, byte_identical_native_compiles=True,
        subject_objects=1, abi_records=1, imports=0, external_relocations=0,
        **SCOPE)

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
    checked_bytes(report["compiler_qualification"])
    released = released_producer.verify_report(report["compiler_qualification"]["path"])
    qualification = released["qualification"]
    assert report["compiler_release_context"] == released["source_context"]
    assert report["compiler"] == qualification["compiler"]
    assert report["compiler_qualification_profile"] == qualification["profile"] == contract.PROFILE
    assert report["compiler_qualification_is_new_tls_producer"] is True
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
    assert {name: report[name] for name in SCOPE} == SCOPE
    assert all(type(report[name]) is type(value) for name, value in SCOPE.items())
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
    parser.add_argument("--compiler-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = build(args.output, compiler_report=args.compiler_report.resolve())
    verify(args.output / "report.json")
    print(json.dumps(dict(status=result["status"], source_sha256=SOURCE_SHA256,
        compiler_sha256=result["compiler"]["sha256"], object=result["caller"]["object"],
        export_stack_bytes=result["standalone_stack"]["export_stack_bytes"],
        required_stack_bytes=result["standalone_stack"]["required_stack_bytes"],
        native_compiler_invocations=2, host_subject_calls=0,
        privileged_subject_calls=0, guest_executions=0), sort_keys=True))
