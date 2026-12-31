#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Data-only controls for the complete 24-object proof; ELF copies are never executed."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import time
ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "tools/check_disk_init_exec_joint_path_admit_stack_v1.py"

def require(value, message):
    if not value:
        raise AssertionError(message)

def identity(path):
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                mode=stat.S_IMODE(path.stat().st_mode))

def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")

def snapshot(root):
    result = {}
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "Symlink evidence refused")
        if path.is_file():
            result[str(path.relative_to(root))] = identity(path)
        else:
            require(path.is_dir(), "Special evidence refused")
    return result

def sections(raw):
    require(raw[:7] == b"\x7fELF\x02\x01\x01", "Little-endian ELF64 required")
    require(struct.unpack_from("<H", raw, 18)[0] == 62, "Only x86-64 data")
    offset = struct.unpack_from("<Q", raw, 40)[0]
    size, count, names = struct.unpack_from("<HHH", raw, 58)
    require(size == 64 and 0 < names < count, "ELF section table differs")
    rows = [struct.unpack_from("<IIQQQQIIQQ", raw, offset + size*i) for i in range(count)]
    strings = raw[rows[names][4]:rows[names][4]+rows[names][5]]
    result = {}
    for row in rows:
        name = strings[row[0]:strings.index(b"\0", row[0])].decode("ascii")
        require(name not in result, "Repeated section")
        result[name] = dict(offset=row[4], bytes=row[5], address=row[3])
    return result

def mutate(evidence, case):
    original = json.loads((evidence / "report.json").read_bytes())
    changes = []
    def replace_fields(row, after):
        for field in ("bytes", "sha256"):
            row[field] = after[field]
    def save(name, raw):
        path = evidence / name
        before = identity(path)
        path.write_bytes(bytes(raw))
        after = identity(path)
        replace_fields(original["artifacts"][name], after)
        changes.append(dict(member=name, before=before, after=after))
        return after
    if case in ("unknown_builder", "modified_success_path"):
        name = "inputs/tools/build_disk_init_exec_joint_path_admit_static_v1.py"
        raw = (evidence / name).read_bytes()
        if case == "unknown_builder":
            raw += b"\n"
        else:
            marker = b"subject_calls=0, generated_library_loads=0"
            require(raw.count(marker) == 1, "Unambiguous success-path control")
            raw = raw.replace(marker, b"subject_calls=1, generated_library_loads=0")
        after = save(name, raw)
        replace_fields(original["source_inputs"][name[len("inputs/"):]], after)
    elif case == "context_binding_read_only":
        row = original["graph"]["context_abi_binding"]
        require(row["read_only_effects"] == 10, "Original read-only context contract")
        row["read_only_effects"] = 14
        changes.append(dict(report_field="graph.context_abi_binding.read_only_effects",
                            before_value=10, after_value=14))
    elif case == "context_import_missing":
        row = original["graph"]["ordinary_import_binding"]
        before = row["joining_owner_imports"]
        after = [value for value in before
                 if value["name"] != "native_disk_init_exec_joint_bound_context_v1"]
        require(len(before) == len(after) + 1, "Exactly one complete joining context edge")
        row["joining_owner_imports"] = after
        changes.append(dict(report_field="graph.ordinary_import_binding.joining_owner_imports",
                            before_value=before, after_value=after))
    elif case in ("compiler_stdout", "compiler_stdin"):
        row = original["objects"]["frame_owner"]
        name = ("objects/frame_owner/frame-owner.compile-0.stdout" if case == "compiler_stdout"
                else "objects/frame_owner/frame-owner.hepta")
        raw = bytearray((evidence / name).read_bytes())
        if case == "compiler_stdout":
            raw[-1] ^= 1
        else:
            raw += b" "
        after = save(name, raw)
        if case == "compiler_stdout":
            replace_fields(row["compile_outputs"][0], after)
        else:
            replace_fields(row["source"], after)
            if "source_sha256" in row:
                row["source_sha256"] = after["sha256"]
    elif case in ("process_nonzero_exit", "process_stdout", "process_stdin", "process_json_mismatch"):
        row = original["process_results"][0]
        record_name = "processes/command-0001.json"
        if case == "process_nonzero_exit":
            row["returncode"] = 2
        elif case == "process_json_mismatch":
            changed = dict(row, returncode=1)
            save(record_name, (json.dumps(changed, indent=2, sort_keys=True) + "\n").encode())
        else:
            stream = "stdout" if case == "process_stdout" else "stdin"
            name = "processes/command-0001." + stream
            raw = bytearray((evidence / name).read_bytes())
            raw[-1] ^= 1
            after = save(name, raw)
            replace_fields(row[stream], after)
        if case != "process_json_mismatch":
            save(record_name, (json.dumps(row, indent=2, sort_keys=True) + "\n").encode())
    else:
        name = str(Path(original["graph"]["shared_library"]["path"]).relative_to(original["output"]))
        raw = bytearray((evidence / name).read_bytes())
        table = sections(raw)
        if case == "linked_native_text":
            raw[table[".text"]["offset"]] ^= 1
        elif case == "linked_ordinary_abi":
            raw[table[".hia.abi"]["offset"]] ^= 1
        elif case == "linked_user_abi":
            raw[table[".hia.uabi"]["offset"]] ^= 1
        elif case in ("missing_user_abi", "missing_ordinary_abi"):
            before, after = ((b".hia.uabi\0", b".hia.uabx\0") if case == "missing_user_abi"
                             else (b".hia.abi\0", b".hia.abx\0"))
            require(raw.count(before) == 1 and len(before) == len(after), "Exact metadata-name mutation")
            raw = raw.replace(before, after)
            changed = sections(raw)
            require(before[:-1].decode() not in changed and after[:-1].decode() in changed,
                    "Required complete metadata section must be absent")
        elif case in ("real_instruction_in_padding", "instruction_crosses_object_boundary"):
            objects = original["graph"]["linked_text_and_metadata"]["objects"]
            position = original["graph"]["object_order"].index("frame_bind")
            require(original["graph"]["object_order"][position:position+2] == ["frame_bind", "shadow_tables"],
                    "Exact joint-provider object order required")
            left, right = objects[position:position+2]
            start, end = left["base"] + left["bytes"], right["base"]
            offset = table[".text"]["offset"] + start - table[".text"]["address"]
            require(end-start == 7 and raw[offset:offset+7] == bytes.fromhex("0f1f8000000000"),
                    "Control must target the actual newly admitted seven-byte NOP gap")
            raw[offset:offset+end-start] = b"\x90" * (end-start)
            if case == "real_instruction_in_padding":
                raw[offset:offset+2] = b"\x31\xc0"
            else:
                # E9 starts in padding and necessarily consumes four native bytes.
                raw[offset+end-start-1] = 0xe9
        else:
            raise AssertionError("Unknown control")
        after = save(name, raw)
        replace_fields(original["graph"]["shared_library"], after)
    write_json(evidence / "report.json", original)
    return changes

def run_checker(evidence, output, candidate):
    argv = [sys.executable, "-I", "-S", "-B", str(CHECKER),
            "--evidence-root", str(evidence), "--output", str(output / "proof"),
            "--candidate-bytes", str(candidate)]
    command = dict(argv=argv, started_unix_seconds=time.time(), candidate_bytes=candidate)
    write_json(output / "command.json", command)
    try:
        with (output / "stdout.bin").open("xb") as stdout, (output / "stderr.bin").open("xb") as stderr:
            process = subprocess.run(argv, stdout=stdout, stderr=stderr, timeout=180)
    except BaseException as error:
        command.update(exit_code=None, finished_unix_seconds=time.time(), error=repr(error),
                       stdout=identity(output / "stdout.bin"), stderr=identity(output / "stderr.bin"))
        write_json(output / "command.json", command)
        raise
    command.update(exit_code=process.returncode, finished_unix_seconds=time.time(),
                   stdout=identity(output / "stdout.bin"), stderr=identity(output / "stderr.bin"))
    write_json(output / "command.json", command)
    report = json.loads((output / "proof/report.json").read_bytes())
    require(report["schema"] == "heptakernel.disk-init-exec-joint-path-admit-stack-proof.v1", "Actual checker schema")
    require(report["candidate_bytes"] == candidate and report["runtime_qualified"] is False and
            report["default_runtime_adopted"] is False, "No qualification escalation")
    for field in ("compiler_invocations", "generated_library_loads", "subject_calls",
                  "physical_copy_executions", "guest_executions"):
        require(type(report[field]) is int and report[field] == 0, "Data-only execution scope")
    require(not report["blocked_operations"], "Unexpected attempted operation")
    return command, report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    evidence, output = args.evidence_root.absolute(), args.output.absolute()
    require(evidence == evidence.resolve(strict=True), "Canonical evidence root required")
    require(output == output.resolve() and not output.exists() and not output.is_relative_to(evidence)
            and not output.is_relative_to(ROOT), "Fresh output outside evidence and checkout required")
    before = snapshot(evidence)
    output.mkdir(parents=True)
    report = dict(schema="heptakernel.disk-init-exec-joint-path-admit-stack-controls.v1",
        status="FAIL", original_evidence=str(evidence), checker=identity(CHECKER),
        test_source=identity(Path(__file__).resolve()), cases=[], subject_executions=0,
        generated_library_loads=0, guest_executions=0, runtime_qualified=False, default_runtime_adopted=False)
    cases = (
        ("relocated_positive", None, 262144, "STATIC_STACK_PASS", None),
        ("insufficient_margin", None, 16, "MARGIN_INSUFFICIENT", None),
        ("unknown_builder", "unknown_builder", 262144, "FAIL", "Unreviewed complete static builder identity"),
        ("modified_success_path", "modified_success_path", 262144, "FAIL", "Unreviewed complete static builder identity"),
        ("compiler_stdout", "compiler_stdout", 262144, "FAIL", "Compiler streams differ: frame_owner"),
        ("compiler_stdin", "compiler_stdin", 262144, "FAIL", "Compile stdin differs: frame_owner"),
        ("process_nonzero_exit", "process_nonzero_exit", 262144, "FAIL", "Original process did not complete with exit zero"),
        ("process_stdout", "process_stdout", 262144, "FAIL", "Recorded compiler process streams differ"),
        ("process_stdin", "process_stdin", 262144, "FAIL", "Recorded compiler process streams differ"),
        ("process_json_mismatch", "process_json_mismatch", 262144, "FAIL", "Original per-process JSON differs"),
        ("context_binding_read_only", "context_binding_read_only", 262144, "FAIL", "Complete ordinary context ABI differs"),
        ("context_import_missing", "context_import_missing", 262144, "FAIL", "Ordinary ABI links differ"),
        ("linked_native_text", "linked_native_text", 262144, "FAIL", "AssertionError"),
        ("linked_ordinary_abi", "linked_ordinary_abi", 262144, "FAIL", "AssertionError"),
        ("linked_user_abi", "linked_user_abi", 262144, "FAIL", "AssertionError"),
        ("missing_user_abi", "missing_user_abi", 262144, "FAIL", "KeyError"),
        ("missing_ordinary_abi", "missing_ordinary_abi", 262144, "FAIL", "KeyError"),
        ("real_instruction_in_padding", "real_instruction_in_padding", 262144, "FAIL",
         "Non-padding instruction outside objects"),
        ("instruction_crosses_object_boundary", "instruction_crosses_object_boundary", 262144, "FAIL",
         "Padding instruction crosses an object boundary"))
    baseline = None
    try:
        for name, mutation, candidate, expected, error in cases:
            directory = output / name
            directory.mkdir()
            copied = directory / "evidence"
            shutil.copytree(evidence, copied)
            change = mutate(copied, mutation) if mutation else None
            write_json(directory / "mutation.json", change)
            command, observed = run_checker(copied, directory, candidate)
            require(observed["status"] == expected, (name, observed.get("error"), observed["status"]))
            require(command["exit_code"] == (0 if expected == "STATIC_STACK_PASS" else 1), "Exact process result")
            if expected != "FAIL":
                require(observed["complete_input_readback"] is True and
                        observed["complete_native_instruction_coverage"] is True and
                        observed["all_public_exports_analyzed"] is True and
                        len(observed["decoder_invocations"]) == 1 and observed["independent_export_analyses"] == 32 and
                        observed["complete_original_process_results"]["completed_compilers"] == 48 and
                        observed["complete_original_process_results"]["completed_processes"] == 51, "Complete positive analysis")
                if baseline is None:
                    baseline = observed
                else:
                    for key in ("maximum_invocation_bytes", "required_stack_bytes"):
                        require(observed[key] == baseline[key], "Candidate changed the measured bound")
                    for entry in baseline["entry_bounds"]:
                        for key in ("entry_bound_bytes", "maximum_invocation_bytes", "required_stack_bytes",
                                    "longest_path", "reachable_functions", "reachable_instructions"):
                            require(observed["entry_bounds"][entry][key] == baseline["entry_bounds"][entry][key],
                                    "Candidate changed an entry proof")
                if expected == "MARGIN_INSUFFICIENT":
                    require(observed["required_stack_bytes"] > candidate and
                            observed["candidate_margin_deficit_bytes"] == observed["required_stack_bytes"] - candidate,
                            "Margin failure must be calculated")
            else:
                require(error in observed["error"] and "maximum_invocation_bytes" not in observed and
                        "complete_input_readback" not in observed, "Rejected input acquired qualification")
                require(len(observed["decoder_invocations"]) == (1 if name in ("real_instruction_in_padding", "instruction_crosses_object_boundary") else 0),
                        "Wrong refusal stage")
                if name in ("linked_native_text", "linked_ordinary_abi", "linked_user_abi", "missing_user_abi", "missing_ordinary_abi"):
                    require("complete_compile_inputs" in observed and "complete_native_text_binding" not in observed,
                            "Wrong linked-binding refusal stage")
            report["cases"].append(dict(name=name, status="PASS", actual_checker_status=observed["status"],
                exit_code=command["exit_code"], candidate_bytes=candidate, actual_error=observed.get("error"),
                decoder_invocations=len(observed["decoder_invocations"]),
                input_report=identity(copied / "report.json"), output_report=identity(directory / "proof/report.json"),
                mutation=change))
        require(snapshot(evidence) == before, "Original actual build changed")
        require(identity(CHECKER) == report["checker"], "Checker changed")
        report.update(status="PASS", cases_count=len(cases), original_build_complete_readback=True,
                      maximum_invocation_bytes=baseline["maximum_invocation_bytes"],
                      required_stack_bytes=baseline["required_stack_bytes"])
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        write_json(output / "report.json", report)
    print(json.dumps({key: report[key] for key in
        ("schema", "status", "cases_count", "maximum_invocation_bytes", "required_stack_bytes",
         "original_build_complete_readback", "subject_executions")}, sort_keys=True))

if __name__ == "__main__":
    main()
