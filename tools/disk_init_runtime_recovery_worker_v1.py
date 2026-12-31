#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Isolated execution of the pinned original runtime101 tail expressions."""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Runtime recovery requires assertions")
BUILDER = "tools/build_disk_init_runtime.py"
BUILDER_SHA256 = "18ea8b8e8d25dc1995c7384ca0905bd8a5bc93b3a0f819f02e80a4409bc483e4"
STACK_FIELDS = ("boot_stack_proof", "fault_stack_proof", "syscall_exit_stack_proof", "callback_finish_stack_proof")
STAGES = ("native", "assemble", "link", "bindings", *STACK_FIELDS, "finish", "verify-one", "manifest", "verify-two")
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve(); raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def checked(row):
    path = Path(row["path"])
    assert identity(path) == row, ("changed file", str(path))
    return path


def load(path): return json.loads(Path(path).read_bytes())
def save(path, value): Path(path).write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n")
def digest(node): return sha(ast.dump(node, include_attributes=False).encode())


def recipe(source):
    """Bind the complete original post-compilation tail, including both verifies."""
    assert sha(source) == BUILDER_SHA256
    functions = [n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == "build"]
    assert len(functions) == 1
    guards = [n for n in functions[0].body if isinstance(n, ast.Try)]; assert len(guards) == 1
    rows = guards[0].body
    def assignment(name):
        matches = [i for i, n in enumerate(rows) if isinstance(n, ast.Assign) and len(n.targets) == 1
                   and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name]
        assert len(matches) == 1, name
        return matches[0]
    native_at, link_at = assignment("built"), assignment("linked")
    assert ast.unparse(rows[native_at].value) == "native.build(output / 'native', args)"
    assert ast.unparse(rows[link_at].value) == "native.link_native(output, observer, LINKER, built)"
    updates = [i for i, n in enumerate(rows) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
               and ast.unparse(n.value.func) == "report.update" and any(k.arg == "native" for k in n.value.keywords)]
    verifies = [i for i, n in enumerate(rows) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
                and ast.unparse(n.value.func) == "verify_runtime"]
    assert len(updates) == 1 and len(verifies) == 2
    update_at = updates[0]
    assert native_at < link_at < update_at < verifies[0] < verifies[1] == len(rows) - 1
    assert all(ast.unparse(rows[i].value) == "verify_runtime(report)" for i in verifies)
    fields = rows[update_at].value.keywords
    assert not rows[update_at].value.args and all(k.arg is not None for k in fields)
    names = [k.arg for k in fields]; assert len(names) == len(set(names))
    first = names.index(STACK_FIELDS[0])
    assert names[first:first+4] == list(STACK_FIELDS) and names[first+4:] == ["assembly_commands", "image_frozen_monotonic_ns"]
    assert names[:5] == ["native", "closed_ordinary_graphs", "executable", "physical_binding", "native_call_binding"]
    for field in fields:
        assert not any(isinstance(n, ast.Name) and n.id == "report" for n in ast.walk(field.value))
    original_assembly = rows[native_at+1:link_at]
    assembly = copy.deepcopy(original_assembly); changed = 0
    for statement in assembly:
        for node in ast.walk(statement):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "command":
                assert node.args and isinstance(node.args[0], ast.Name) and node.args[0].id == "output"
                node.args[0] = ast.copy_location(ast.Name(id="assembly_output", ctx=ast.Load()), node.args[0]); changed += 1
    assert changed == 3
    inverse = copy.deepcopy(assembly)
    for statement in inverse:
        for node in ast.walk(statement):
            if isinstance(node, ast.Name) and node.id == "assembly_output": node.id = "output"
    assert [digest(n) for n in inverse] == [digest(n) for n in original_assembly]
    link = copy.deepcopy(rows[link_at]); link.value.args[0].id = "link_output"
    link_inverse = copy.deepcopy(link); link_inverse.value.args[0].id = "output"
    assert digest(link_inverse) == digest(rows[link_at])
    final = rows[verifies[0]+1:verifies[1]]
    assert len(final) == 1 and isinstance(final[0], ast.Expr)
    assert ast.unparse(final[0].value) == "report.update(status='BUILT', all_sources_and_tools_reread=True, artifact_manifest=artifact_manifest(output))"
    tail = rows[update_at+1:verifies[0]]
    assert [ast.unparse(n) for n in tail] == [
        "proof_file = output / 'callback_finish_stack_proof.json'",
        "write_json(proof_file, report['callback_finish_stack_proof'])",
        "report['callback_finish_stack_proof_file'] = identity(proof_file)"]
    return dict(assembly=assembly, link=[link], prefix=rows[link_at+1:update_at],
                fields=fields[:first], stacks={k.arg:k.value for k in fields[first:first+4]},
                finish_fields=fields[first+4:], finish=tail, manifest=final,
                receipt=dict(builder_sha256=BUILDER_SHA256, complete_original_tail_covered=True,
                    original_field_names=names, original_tail_ast_sha256=sha("".join(digest(n) for n in rows[native_at+1:]).encode()),
                    original_native_build_replaced_by_verified_compiled_input=True,
                    original_native_verifier_required=True, original_linker_reexecuted=True,
                    log_directory_substitutions=dict(command=3, link_native=1),
                    assembly_and_link_inverse=True, stack_fields=list(STACK_FIELDS), original_verification_calls=2))


def validate_inputs(control):
    root = Path(control["repository"])
    assert Path(__file__).resolve() == checked(control["worker_copy"])
    checked(control["worker_source"])
    assert control["worker_copy"]["sha256"] == control["worker_source"]["sha256"]
    for row in control["recovery_sources"].values(): checked(row)
    partial = load(checked(control["interrupted_report"]))
    for name, row in partial["source_inputs"].items():
        assert not Path(name).is_absolute() and ".." not in Path(name).parts
        assert checked(row) == root / name
        assert (Path(partial["output"]) / "inputs" / name).read_bytes() == (root / name).read_bytes()
        assert (Path(control["runtime_output"]) / "inputs" / name).read_bytes() == (root / name).read_bytes()
    for row in control["tools"].values(): checked(row)
    assert control["tools"] == partial["tools"] and identity(sys.executable) == control["tools"]["python"]
    checked(control["native_report"])
    assert control["recipe"] == recipe((root / BUILDER).read_bytes())["receipt"]
    return partial


def execute_nodes(nodes, runtime, values):
    module = ast.fix_missing_locations(ast.Module(body=copy.deepcopy(nodes), type_ignores=[]))
    exec(compile(module, str(Path(runtime.__file__).resolve()), "exec"), runtime.__dict__, values)


def evaluate(node, runtime, values):
    expression = ast.fix_missing_locations(ast.Expression(body=copy.deepcopy(node)))
    return eval(compile(expression, str(Path(runtime.__file__).resolve()), "eval"), runtime.__dict__, values)


def run_stage(args, control, result):
    root, output = Path(control["repository"]), Path(control["runtime_output"])
    validate_inputs(control)
    report_path = output / "report.json"
    assert identity(report_path)["sha256"] == args.input_report_sha256
    report = load(report_path); assert report["status"] == "BUILDING"
    plan = recipe((root / BUILDER).read_bytes())
    activities = []
    allowed = {Path(control["tools"][name]["path"]).resolve() for name in ("cc", "ld", "nm", "objcopy", "objdump")}
    def audit(event, values):
        if event in ("subprocess.Popen", "os.posix_spawn", "os.posix_spawnp"):
            executable = os.fsdecode(values[0])
            selected = Path(shutil.which(executable) or executable).resolve()
            assert selected in allowed, ("recovery refuses unrecorded executable or HIA compiler", str(selected))
            activities.append(dict(event=event, executable=str(selected), argv=[os.fsdecode(v) for v in values[1]]))
        elif event == "os.system" or event.startswith(("os.exec", "os.spawn")):
            raise AssertionError("recovery refuses alternate process execution: " + event)
    sys.addaudithook(audit)
    sys.path[:0] = [str(root / "tools"), str(root / "tests")]
    import build_disk_init_runtime as runtime
    original_verifier, original_native_verifier = runtime.verify_runtime, runtime.native.verify_build
    built = report.get("native") or load(checked(control["native_report"]))
    assert built["status"] == "COMPILED" and built["linked_object_count"] == 101
    values = dict(output=output, built=built, report=report, observer=output / "runtime.o",
                  assembly_output=output / "assembly", link_output=output / "linked")
    if args.stage == "native":
        runtime.native.verify_build(built)
        result["original_native_verifier_passed"] = True
    elif args.stage == "assemble":
        values["assembly_output"].mkdir()
        execute_nodes(plan["assembly"], runtime, values)
        result.update(observer=identity(values["observer"]), original_assembly_checks_passed=True,
                      assembly_commands=identity(values["assembly_output"] / "commands.json"))
    elif args.stage == "link":
        execute_nodes(plan["link"], runtime, values)
        result.update(executable=values["linked"], original_native_linker_passed=True)
    else:
        linked = load(Path(control["recovery_output"]) / "stages/link.result.json")["executable"]
        commands = load(output / "assembly/commands.json")
        values.update(linked=linked, commands=commands, dis=(output / "assembly/disassembly.stdout").read_text())
        if args.stage == "bindings":
            execute_nodes(plan["prefix"], runtime, values)
            for field in plan["fields"]: report[field.arg] = evaluate(field.value, runtime, values)
            result["original_binding_field_names"] = [field.arg for field in plan["fields"]]
        elif args.stage in STACK_FIELDS:
            values.update(physical=report["physical_binding"], calls=report["native_call_binding"])
            report[args.stage] = evaluate(plan["stacks"][args.stage], runtime, values)
            assert report[args.stage]["status"] == "PASS" and report[args.stage]["native_regions"] == 101
            result["original_stack_expression_sha256"] = digest(plan["stacks"][args.stage])
            result["stack_summary"] = {key: report[args.stage][key] for key in
                ("status", "native_regions", "configured_stack_bytes", "required_stack_bytes")}
        elif args.stage == "finish":
            assert all(report[name]["status"] == "PASS" for name in STACK_FIELDS)
            for field in plan["finish_fields"]: report[field.arg] = evaluate(field.value, runtime, values)
            execute_nodes(plan["finish"], runtime, values)
        elif args.stage == "manifest":
            execute_nodes(plan["manifest"], runtime, values)
        else: raise AssertionError(args.stage)
        if args.stage == "manifest":
            target = output / "candidate-report.json"
            assert not target.exists(); save(target, report)
            result["unpublished_candidate"] = identity(target)
        else: save(report_path, report)
    assert runtime.verify_runtime is original_verifier and runtime.native.verify_build is original_native_verifier
    validate_inputs(control)
    result.update(status="PASS", tool_launches=activities, new_hia_compiler_invocations=0,
                  new_guest_executions=0, original_validators_replaced=False)


def run_verifier(args, control, result):
    """Run the unchanged original CLI without importing its graph into this worker."""
    validate_inputs(control)
    root, output = Path(control["repository"]), Path(control["runtime_output"])
    target = output / ("report.json" if args.stage == "verify-one" else "candidate-report.json")
    before = identity(target); assert before["sha256"] == args.input_report_sha256
    selected = load(target)
    assert selected["status"] == ("BUILDING" if args.stage == "verify-one" else "BUILT")
    expected_image = selected["executable"]["image"]; del selected
    argv = [control["tools"]["python"]["path"], "-I", "-S", "-B", str(root / BUILDER), "--verify-only", str(target)]
    streams = {name: Path(control["recovery_output"]) / "stages" / (args.stage + ".original." + name)
               for name in ("stdout", "stderr")}
    assert all(not path.exists() for path in streams.values())
    started = time.monotonic_ns()
    with streams["stdout"].open("xb") as out, streams["stderr"].open("xb") as err:
        process = subprocess.run(argv, cwd=root, stdout=out, stderr=err, timeout=7200)
    result["original_cli"] = dict(argv=argv, cwd=str(root), exit=process.returncode,
        input_report=before, started_monotonic_ns=started, finished_monotonic_ns=time.monotonic_ns(),
        stdout=identity(streams["stdout"]), stderr=identity(streams["stderr"]))
    assert process.returncode == 0 and not streams["stderr"].read_bytes().strip()
    assert load(streams["stdout"]) == dict(status="VERIFIED", runtime_qualified=False, image=expected_image)
    assert identity(target) == before
    validate_inputs(control)
    result.update(status="PASS", original_verify_runtime_passes=1, original_validators_replaced=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--control", type=Path, required=True)
    parser.add_argument("--control-sha256", required=True)
    parser.add_argument("--stage", choices=STAGES, required=True)
    parser.add_argument("--input-report-sha256", required=True)
    parser.add_argument("--result", type=Path, required=True)
    args = parser.parse_args(); control_before = identity(args.control)
    assert control_before["sha256"] == args.control_sha256
    control = load(args.control); started = time.monotonic_ns()
    result = dict(status="FAIL", stage=args.stage, control=control_before, started_monotonic_ns=started,
                  pid=os.getpid(), new_hia_compiler_invocations=0, new_guest_executions=0)
    try:
        if args.stage in ("verify-one", "verify-two"): run_verifier(args, control, result)
        else: run_stage(args, control, result)
        assert identity(args.control) == control_before
    except BaseException as error:
        result.update(status="FAIL", error=repr(error)); raise
    finally:
        result.update(finished_monotonic_ns=time.monotonic_ns(),
            peak_self_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            peak_child_rss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
        assert not args.result.exists(); save(args.result, result)
    print(json.dumps({key: result[key] for key in ("status", "stage", "peak_self_rss_kib", "peak_child_rss_kib")}, sort_keys=True))


if __name__ == "__main__": main()
