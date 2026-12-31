#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded input and ordinary-ELF refusal controls; generated code is inert data."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import time
from types import SimpleNamespace

if sys.flags.optimize or not __debug__:
    raise SystemExit("Controls require assertions")
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "tools/check_disk_init_exec_bound_context_static_v1.py"
SCHEMA = "heptakernel.disk-init-exec-bound-context-static-proof.v1"

def require(value, message):
    if not value:
        raise AssertionError(message)

def identity(path):
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                mode=stat.S_IMODE(path.stat().st_mode))

def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n")

def snapshot(root):
    result = {}
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "Symlink input refused")
        if path.is_file():
            result[str(path.relative_to(root))] = identity(path)
        else:
            require(path.is_dir(), "Special input refused")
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

def change_input(evidence, name):
    targets = {
        "compiler_stdin": "bound/compile-0/stdin.hepta",
        "compiler_stdout": "canonical/compile-1/stdout.bin",
        "nonzero_original_exit": "bound/compile-0/exit.txt",
        "missing_stream": "canonical/compile-0/stderr.bin",
        "compiler_snapshot": "compiler.bin",
        "command_environment": "canonical/compile-1/command.json",
        "compiler_stderr": "bound/compile-1/stderr.bin",
        "object_bytes": "bound/bound.o"}
    path = evidence / targets[name]
    before = identity(path)
    raw = path.read_bytes()
    if name == "missing_stream":
        path.unlink()
    elif name == "compiler_stdin":
        path.write_bytes(raw + b" ")
    elif name == "compiler_stderr":
        path.write_bytes(b"\x00\xffunexpected diagnostic")
    elif name == "nonzero_original_exit":
        path.write_bytes(b"2\n")
        summary_path = evidence / "summary.json"
        summary = json.loads(summary_path.read_bytes())
        summary["objects"][0]["rows"][0]["exit_code"] = 2
        write_json(summary_path, summary)
    elif name == "command_environment":
        command = json.loads(raw)
        command["env"] = {"PATH": "/unexpected"}
        write_json(path, command)
    else:
        data = bytearray(raw)
        data[-1] ^= 1
        path.write_bytes(data)
    return dict(member=targets[name], before=before,
                after=identity(path) if path.exists() else None)

def run_checker(checker, evidence, directory, candidate, state):
    argv = [sys.executable, "-I", "-S", "-B", str(checker),
            "--compile-evidence", str(evidence), "--output", str(directory / "proof"),
            "--candidate-bytes", str(candidate)]
    command = dict(argv=argv, candidate_bytes=candidate, started_unix_seconds=time.time())
    write_json(directory / "command.json", command)
    state["allowed"] = argv
    try:
        process = subprocess.run(argv, capture_output=True, timeout=120)
    finally:
        state["allowed"] = None
    (directory / "stdout.bin").write_bytes(process.stdout)
    (directory / "stderr.bin").write_bytes(process.stderr)
    command.update(exit_code=process.returncode, finished_unix_seconds=time.time(),
                   stdout=identity(directory / "stdout.bin"), stderr=identity(directory / "stderr.bin"))
    write_json(directory / "command.json", command)
    observed = json.loads((directory / "proof/report.json").read_bytes())
    require(observed["schema"] == SCHEMA and observed["candidate_bytes"] == candidate,
            "Exact checker contract required")
    require(observed["runtime_qualified"] is False and observed["default_runtime_adopted"] is False and
            observed["original_compiles_repeated"] is False, "No runtime or compiler escalation")
    for field in ("compiler_invocations", "generated_library_loads", "subject_calls",
                  "physical_copy_executions", "guest_executions", "native_admission_gate_executions"):
        require(type(observed[field]) is int and observed[field] == 0, "Static-only execution scope")
    require(observed["blocked_operations"] == [], "Unexpected operation attempted")
    return command, observed

def pure_reader_controls(evidence, linked_input, original_proof, output):
    spec = importlib.util.spec_from_file_location("context_static_control_checker", CHECKER)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    closure = []
    scalar = module.nodes(ROOT / "tests/hia_link_scalar_support.py", ("elf",),
                          dict(struct=struct), closure)
    reader = module.nodes(ROOT / "tools/build_disk_init_exec_frame_reserve_static_v1.py",
        ("linked_bindings",),
        dict(Path=Path, struct=struct, sha=module.sha, original=SimpleNamespace(production=
            SimpleNamespace(retained=SimpleNamespace(object_elf=scalar.elf)))), closure)
    objects = [evidence / role / (role + ".o") for role in ("bound", "canonical")]
    for role, path in zip(("bound", "canonical"), objects, strict=True):
        module.checked(path, module.OBJECT_PINS[role])
    raw = linked_input.read_bytes()
    table = sections(raw)
    require(table[".eh_frame"]["bytes"] == 0 and ".hia.uabi" not in table,
            "Actual ordinary-only empty-section control prerequisite")
    rows = []
    for name in ("unchanged_reader", "linked_native_text", "linked_external_rel32",
                 "linked_ordinary_abi", "missing_ordinary_abi", "unexpected_empty_uabi"):
        directory = output / name
        directory.mkdir()
        changed = bytearray(raw)
        offset = None
        if name == "linked_native_text":
            offset = table[".text"]["offset"]
            changed[offset] ^= 1
        elif name == "linked_external_rel32":
            obj = original_proof["complete_linked_binding"]["objects"][0]
            call = obj["rel32"][0]
            offset = table[".text"]["offset"] + obj["base"] - table[".text"]["address"] + call["offset"]
            require(changed[offset-1] == 0xe8, "Actual external CALL displacement required")
            changed[offset] ^= 1
        elif name == "linked_ordinary_abi":
            offset = table[".hia.abi"]["offset"]
            changed[offset] ^= 1
        elif name in ("missing_ordinary_abi", "unexpected_empty_uabi"):
            before, after = ((b".hia.abi\0", b".hia.abx\0") if name == "missing_ordinary_abi"
                             else (b".eh_frame\0", b".hia.uabi\0"))
            require(raw.count(before) == 1 and len(before) == len(after), "Exact section-name mutation")
            changed = changed.replace(before, after)
            mutated = sections(changed)
            if name == "unexpected_empty_uabi":
                require(mutated[".hia.uabi"]["bytes"] == 0 and ".hia.abi" in mutated,
                        "Control must add present empty user-view metadata")
            else:
                require(".hia.abi" not in mutated and ".hia.abx" in mutated, "Required ordinary section absent")
        path = directory / "linked.data"
        path.write_bytes(changed)
        result, error = None, None
        try:
            result = reader.linked_bindings(objects, path)
        except (AssertionError, KeyError, ValueError) as failure:
            error = repr(failure)
        if name == "unchanged_reader":
            require(error is None and result == original_proof["complete_linked_binding"],
                    "Pure reader baseline differs from actual complete graph")
        else:
            require(error is not None and result is None, "Changed linked ELF accepted by original reader")
        row = dict(name=name, status="PASS", scope="pure original ordinary ELF binding, no stack rerun",
                   accepted=name == "unchanged_reader", actual_error=error,
                   changed_offset=offset, input=identity(path), external_processes=0,
                   generated_library_loads=0, subject_executions=0)
        write_json(directory / "result.json", row)
        rows.append(row)
    write_json(output / "reader-original-definitions.json", closure)
    return rows

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compile-evidence", type=Path, required=True)
    parser.add_argument("--proof-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    evidence, proof, output = (p.absolute() for p in
                               (args.compile_evidence, args.proof_root, args.output))
    require(all(p == p.resolve(strict=True) and p.is_dir() for p in (evidence, proof)),
            "Canonical original input roots required")
    require(output == output.resolve() and not output.exists() and
            not any(output.is_relative_to(p) for p in (evidence, proof, ROOT)),
            "Fresh output outside all input roots required")
    original_inputs, original_proof_files = snapshot(evidence), snapshot(proof)
    proof_report = json.loads((proof / "report.json").read_bytes())
    require(proof_report["schema"] == SCHEMA and proof_report["status"] == "STATIC_STACK_PASS" and
            proof_report["complete_input_readback"] is True, "Actual complete positive proof required")
    linked = proof / "linked/exec-bound-context.so"
    require(identity(linked)["sha256"] == proof_report["graph"]["shared_library"]["sha256"],
            "Original linked graph changed")
    output.mkdir(parents=True)
    report = dict(schema="heptakernel.disk-init-exec-bound-context-static-controls.v1", status="FAIL",
        checker=identity(CHECKER), test_source=identity(Path(__file__).resolve()),
        original_compilation=str(evidence), original_proof=str(proof),
        cli_cases=[], reader_cases=[], subject_executions=0, generated_library_loads=0,
        compiler_invocations=0, guest_executions=0, runtime_qualified=False, default_runtime_adopted=False)
    state = dict(allowed=None)
    calls, blocked, spawn_events = [], [], []
    python_identity = identity(Path(sys.executable).resolve(strict=True))
    def audit(event, values):
        if event == "os.posix_spawn":
            executable, argv, env = values
            if (not calls or list(map(str,argv)) != state["allowed"] or
                    calls[-1] != state["allowed"] or len(calls) in spawn_events or
                    Path(executable).resolve(strict=True) != Path(python_identity["path"]) or
                    identity(Path(executable).resolve(strict=True)) != python_identity or
                    dict(os.environ if env is None else env) != dict(os.environ)):
                blocked.append(dict(event=event, executable=str(executable)))
                raise RuntimeError("Spawn differs from admitted control Python process")
            spawn_events.append(len(calls))
            return
        if event == "subprocess.Popen":
            executable, argv, cwd, env = values
            if list(map(str,argv)) != state["allowed"] or str(executable) != state["allowed"][0] or cwd is not None or env is not None:
                blocked.append(dict(event=event, executable=str(executable)))
                raise RuntimeError("Unadmitted control process")
            calls.append(list(map(str, argv)))
        elif event in ("ctypes.dlopen", "ctypes.dlsym", "mmap.__new__", "os.system",
                       "os.exec", "os.posix_spawnp") or event.startswith("socket."):
            blocked.append(dict(event=event))
            raise RuntimeError("Unadmitted control operation")
    sys.addaudithook(audit)
    cases = (
        ("relocated_positive", 262144, "STATIC_STACK_PASS", None),
        ("insufficient_margin", 16, "MARGIN_INSUFFICIENT", None),
        ("compiler_stdin", 262144, "FAIL", "Complete original stdin differs"),
        ("compiler_stdout", 262144, "FAIL", "Complete original compiler streams differ"),
        ("nonzero_original_exit", 262144, "FAIL", "Original compiler did not complete with exit zero"),
        ("missing_stream", 262144, "FAIL", "Complete original compilation inventory differs"),
        ("compiler_snapshot", 262144, "FAIL", "Pinned file differs:"),
        ("command_environment", 262144, "FAIL", "Original compile command differs"),
        ("compiler_stderr", 262144, "FAIL", "Complete original compiler streams differ"),
        ("object_bytes", 262144, "FAIL", "Pinned file differs:"),
        ("source_pin", 262144, "FAIL", "Pinned file differs:"))
    try:
        for name, candidate, expected, error in cases:
            directory = output / name
            directory.mkdir()
            copied = directory / "compile-input"
            shutil.copytree(evidence, copied)
            checker, mutation = CHECKER, None
            if name == "source_pin":
                checkout = directory / "source"
                shutil.copytree(proof / "inputs/source", checkout)
                target = checkout / "src/disk_init_exec_bound_context_v1.hepta"
                before = identity(target)
                target.write_bytes(target.read_bytes() + b"\n")
                mutation = dict(member=str(target.relative_to(checkout)), before=before, after=identity(target))
                checker = checkout / "tools/check_disk_init_exec_bound_context_static_v1.py"
            elif expected == "FAIL":
                mutation = change_input(copied, name)
            write_json(directory / "mutation.json", mutation)
            command, observed = run_checker(checker, copied, directory, candidate, state)
            require(observed["status"] == expected, (name, observed.get("error"), observed["status"]))
            require(command["exit_code"] == (0 if expected == "STATIC_STACK_PASS" else 1),
                    "Exact exit result required")
            if expected == "FAIL":
                require(error in observed.get("error","") and
                        "maximum_invocation_bytes" not in observed and
                        "complete_input_readback" not in observed and
                        observed["static_tool_invocations"] == [] and
                        observed["completed_static_processes"] == [],
                        "Invalid input reached linkage or acquired qualification")
            else:
                require(observed["complete_input_readback"] is True and
                        observed["complete_native_instruction_coverage"] is True and
                        observed["all_public_exports_analyzed"] is True and
                        [r["role"] for r in observed["static_tool_invocations"]] == ["ld","objdump"],
                        "Complete static graph required")
                for key in ("maximum_invocation_bytes", "required_stack_bytes", "linked_text_sha256",
                            "all_export_reachable_functions", "all_export_reachable_instructions"):
                    require(observed[key] == proof_report[key], "Relocation or candidate changed the measured graph")
                for entry in proof_report["entry_bounds"]:
                    for key in ("entry_bound_bytes", "maximum_invocation_bytes", "required_stack_bytes",
                                "longest_path", "reachable_functions", "reachable_instructions"):
                        require(observed["entry_bounds"][entry][key] == proof_report["entry_bounds"][entry][key],
                                "Candidate changed an independent entry proof")
                if expected == "MARGIN_INSUFFICIENT":
                    require(observed["candidate_margin_deficit_bytes"] ==
                            observed["required_stack_bytes"] - candidate > 0, "Calculated margin deficit required")
            report["cli_cases"].append(dict(name=name, status="PASS",
                actual_checker_status=observed["status"], actual_error=observed.get("error"),
                exit_code=command["exit_code"], candidate_bytes=candidate,
                static_processes=len(observed["static_tool_invocations"]), mutation=mutation,
                output_report=identity(directory / "proof/report.json")))
        report["reader_cases"] = pure_reader_controls(evidence, linked, proof_report, output)
        require(snapshot(evidence) == original_inputs and snapshot(proof) == original_proof_files,
                "Original complete input/output evidence changed")
        require(identity(CHECKER) == report["checker"] and not blocked and len(calls) == len(cases),
                "Checker or execution scope changed")
        report.update(status="PASS", cases_count=len(cases)+len(report["reader_cases"]),
            original_inputs_complete_readback=True, original_proof_complete_readback=True,
            maximum_invocation_bytes=proof_report["maximum_invocation_bytes"],
            required_stack_bytes=proof_report["required_stack_bytes"])
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        report["control_python_invocations"], report["blocked_operations"] = calls, blocked
        report["control_python_posix_spawn_events"] = spawn_events
        write_json(output / "report.json", report)
    print(json.dumps({key:report[key] for key in
        ("schema","status","cases_count","maximum_invocation_bytes","required_stack_bytes",
         "subject_executions","compiler_invocations")},sort_keys=True))

if __name__ == "__main__":
    main()
