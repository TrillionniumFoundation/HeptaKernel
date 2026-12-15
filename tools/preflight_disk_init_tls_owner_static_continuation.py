#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Parse continuation sources and twelve shell bodies without running them.

Only standard-library modules are imported. ast.parse returns syntax trees;
bash --noprofile --norc -n parses saved complete shell bodies. No original
verifier is imported or called, and no subject or guest qualification results.
"""
from __future__ import annotations
import ast
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit("Source preflight requires assertions")
if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise SystemExit("Use -I -S -B for source-only preflight")

ROOT = Path("/__w/HeptaKernel/HeptaKernel")
AUTHOR = ROOT / "build/tls-owner-continuation-author"
OUTPUT = ROOT / "build/tls-owner-static-continuation-preflight"
RUNNER = "tools/continue_disk_init_tls_owner_static.py"
PROGRAM = "tools/preflight_disk_init_tls_owner_static_continuation.py"
WORKFLOW = ".github/workflows/native-hia-tls-owner-static-continuation.yml"
INVENTORY = "validation/tls-owner-static-c36d164c-continuation-followup/import-source-inventory.json"
RUNNER_PIN = (78626, "0fc5ca1434a995e9427c38e2aa1e2d6e9c80fe3df8396820e635718cdf7001d9")
INVENTORY_PIN = (52876, "ef349cb203972ae054c86e83f30deb3085eab3c359e245af28e2c65f572a3daa")
PYTHON_PIN = (6832784, "889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9")
ORIGINAL_HEAD = "c36d164c28c5a20becf5682b4963ba997ad7384a"
PHASES = ("bindings", "verify-building", "verify-manifest", "final-readback")


def identity_bytes(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())


def identity(path):
    path = Path(path).resolve()
    return dict(path=str(path), **identity_bytes(path.read_bytes()))


def write_json(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    path.write_bytes(raw)
    assert path.read_bytes() == raw


def save_input(path, relative, sources):
    path = Path(path).resolve()
    raw = path.read_bytes()
    record = identity(path)
    assert identity_bytes(raw) == {key: record[key] for key in ("bytes", "sha256", "git_blob")}
    target = OUTPUT / "inputs" / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("xb") as stream:
        stream.write(raw)
    assert target.read_bytes() == raw
    sources[str(path)] = dict(identity=record, saved=str(target))
    return raw


def parse_source(path, raw):
    result = dict(source=identity(path), operation="ast.parse(mode=exec)",
                  imported=False, bytecode_evaluated=False, status="FAIL")
    try:
        tree = ast.parse(raw, filename=str(path), mode="exec")
        result.update(status="PARSED", ast_nodes=sum(1 for _ in ast.walk(tree)),
                      top_level_statements=len(tree.body))
    except (SyntaxError, ValueError, TypeError) as error:
        result.update(error=repr(error), exception_type=type(error).__name__,
                      lineno=getattr(error, "lineno", None), offset=getattr(error, "offset", None))
    return result


def shell_blocks(raw):
    """Extract this reviewed literal run: | subset, without evaluating YAML.

    Complete original shell bodies and GitHub expressions are retained. This
    strict extractor is not a general YAML or GitHub-expression validator.
    """
    text = raw.decode("utf-8")
    assert "\r" not in text and "\t" not in text
    lines = text.splitlines(keepends=True)
    found, job, step, in_jobs, index = [], None, None, False, 0
    while index < len(lines):
        line = lines[index]
        if line == "jobs:\n":
            assert not in_jobs
            in_jobs = True
        if in_jobs:
            match = re.fullmatch(r"  ([a-z][a-z0-9-]*):\n", line)
            if match:
                job, step = match.group(1), None
                assert job in PHASES
            if line.startswith("      - name: "):
                step = line[len("      - name: "):].rstrip("\n")
            if re.match(r"        run:", line):
                assert line == "        run: |\n"
                assert job is not None and step is not None
                start = index + 1
                index = start
                body = []
                while index < len(lines):
                    selected = lines[index]
                    if selected.startswith("          "):
                        body.append(selected[10:])
                    elif selected.strip() == "":
                        body.append("\n")
                    else:
                        break
                    index += 1
                complete = "".join(body).rstrip("\n") + "\n"
                assert complete.strip()
                found.append(dict(index=len(found), job=job, step=step,
                                  source_line=start + 1, body=complete))
                continue
        index += 1
    assert in_jobs and len(found) == 12
    assert tuple(row["job"] for row in found) == tuple(job for job in PHASES for _ in range(3))
    for job in PHASES:
        rows = [row for row in found if row["job"] == job]
        assert rows[0]["step"] == "Install the original static observer environment"
        assert rows[1]["step"] == "Admit the exact original and continuation Git checkouts"
        assert rows[2]["step"] == f"Run the complete {job} checks without any new subject call"
    return found

def check_shells(blocks, report):
    parser = Path("/bin/bash").resolve()
    assert parser.is_file()
    report["bash_parser"] = identity(parser)
    results = []
    directory = OUTPUT / "shell"
    directory.mkdir()
    for row in blocks:
        label = f"{row['index']:02d}-{row['job']}"
        source = directory / (label + ".sh")
        raw = row["body"].encode()
        with source.open("xb") as stream:
            stream.write(raw)
        assert source.read_bytes() == raw
        stdout, stderr = directory / (label + ".stdout"), directory / (label + ".stderr")
        command = [str(parser), "--noprofile", "--norc", "-n", str(source)]
        result = dict(index=row["index"], job=row["job"], step=row["step"],
                      source_line=row["source_line"], source=identity(source),
                      command=command, status="FAIL", script_executed=False,
                      source_expressions_evaluated=False)
        record = directory / (label + ".command.json")
        write_json(record, result)
        report["shell_parser_launch_attempts"] += 1
        write_json(OUTPUT / "report.json", report)
        try:
            with stdout.open("xb") as out, stderr.open("xb") as err:
                completed = subprocess.run(command, stdin=subprocess.DEVNULL,
                    stdout=out, stderr=err, timeout=30, check=False,
                    env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"})
            report["completed_shell_parser_processes"] += 1
            result.update(returncode=completed.returncode,
                          status="PARSED" if completed.returncode == 0 else "FAIL")
        except BaseException as error:
            result.update(error=repr(error), exception_type=type(error).__name__)
        finally:
            for name, path in (("stdout", stdout), ("stderr", stderr)):
                if path.is_file():
                    result[name] = identity(path)
            assert identity(source) == result["source"]
            assert identity(parser) == report["bash_parser"]
            write_json(record, result)
            results.append(result)
            report["shell_results"] = results
            write_json(OUTPUT / "report.json", report)
    return results


def main():
    assert sys.version_info[:2] == (3, 13)
    assert Path(sys.executable).resolve() == Path("/usr/bin/python3.13")
    assert Path.cwd() == ROOT and Path(__file__).resolve() == AUTHOR / PROGRAM
    assert os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("GITHUB_JOB") == "bindings"
    assert os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/HeptaKernel"
    assert os.environ.get("GITHUB_WORKSPACE") == str(ROOT)
    assert re.fullmatch("[0-9a-f]{40}", os.environ["GITHUB_SHA"])
    OUTPUT.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.tls-static-continuation-source-preflight.v1",
        status="RUNNING", author_commit=os.environ["GITHUB_SHA"],
        original_source_commit=ORIGINAL_HEAD, ast_parsed_files=0,
        shell_parser_launch_attempts=0, completed_shell_parser_processes=0,
        original_verifier_imports=0, original_verifier_calls=0,
        new_compiler_executions=0, new_linker_executions=0,
        new_subject_calls=0, new_mixed_gate_calls=0, new_guest_boots=0,
        shell_script_executions=0, complete_static_passes=0,
        runtime_qualified=False, full_linux_acceptance="HOLD",
        source_parsing_is_not_runtime_import_or_verification=True,
        shell_parser_is_not_a_full_yaml_or_GitHub_expression_validator=True,
        ast_results=[], shell_results=[])
    write_json(OUTPUT / "report.json", report)
    inputs, exit_code = {}, 1
    try:
        report["python"] = identity(Path(sys.executable))
        assert (report["python"]["bytes"], report["python"]["sha256"]) == PYTHON_PIN
        manifest_raw = save_input(AUTHOR / INVENTORY, "author/" + INVENTORY, inputs)
        manifest_id = identity_bytes(manifest_raw)
        assert (manifest_id["bytes"], manifest_id["sha256"]) == INVENTORY_PIN
        inventory = json.loads(manifest_raw)
        assert inventory["schema"] == "heptakernel.tls-c36-original-python-import-sources.v1"
        assert inventory["original_source_commit"] == ORIGINAL_HEAD
        assert inventory["project_module_count"] == len(inventory["modules"]) == 229
        assert inventory["status"] == "SOURCE_IDENTITIES_ONLY_NOT_IMPORTED"
        provenance = inventory["source_provenance"]
        assert provenance["original_runtime_source_input_count"] == 574
        assert provenance["original_native_source_input_count"] == 574
        assert provenance["combined_project_source_files"] == 229
        assert provenance["runtime_project_source_files"] == 228
        assert provenance["producer_only_project_source_files"] == 1
        extra = "tools/prepare_x86_tls_snapshot_compiler.py"
        assert set(provenance["producer_only_modules"]) == {extra}
        producer_source = provenance["producer_only_modules"][extra]
        assert producer_source["source"] == inventory["modules"][extra]
        assert producer_source["commit"] == ORIGINAL_HEAD
        assert producer_source["original_runtime_source_input"] is False
        assert producer_source["original_native_source_input"] is False
        assert len(set(inventory["modules"]) - {extra}) == 228
        report["original_source_provenance"] = provenance
        for name in (PROGRAM, RUNNER):
            path = AUTHOR / name
            raw = save_input(path, "author/" + name, inputs)
            if name == RUNNER:
                assert (len(raw), hashlib.sha256(raw).hexdigest()) == RUNNER_PIN
            row = parse_source(path, raw)
            report["ast_results"].append(row)
            report["ast_parsed_files"] += int(row["status"] == "PARSED")
        for name, expected in sorted(inventory["modules"].items()):
            relative = PurePosixPath(name)
            assert not relative.is_absolute() and ".." not in relative.parts
            assert relative.parts[0] in ("tools", "tests") and name.endswith(".py")
            path = ROOT / name
            raw = save_input(path, "original/" + name, inputs)
            assert identity_bytes(raw) == expected
            row = parse_source(path, raw)
            report["ast_results"].append(row)
            report["ast_parsed_files"] += int(row["status"] == "PARSED")
        workflow_raw = save_input(AUTHOR / WORKFLOW, "author/" + WORKFLOW, inputs)
        blocks = shell_blocks(workflow_raw)
        report["workflow"] = identity(AUTHOR / WORKFLOW)
        report["complete_shell_blocks"] = len(blocks)
        report["shell_results"] = check_shells(blocks, report)
        for row in inputs.values():
            assert identity(row["identity"]["path"]) == row["identity"]
            assert Path(row["saved"]).read_bytes() == Path(row["identity"]["path"]).read_bytes()
        report["complete_source_readback"] = inputs
        assert len(report["ast_results"]) == report["ast_parsed_files"] == 231
        assert all(row["status"] == "PARSED" for row in report["ast_results"])
        assert report["shell_parser_launch_attempts"] == report["completed_shell_parser_processes"] == 12
        assert len(report["shell_results"]) == 12
        assert all(row["status"] == "PARSED" and row["returncode"] == 0 for row in report["shell_results"])
        assert identity(Path(sys.executable)) == report["python"]
        report.update(status="SOURCE_PREFLIGHT_PASS", complete_source_byte_readback=True)
        exit_code = 0
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), exception_type=type(error).__name__,
                      traceback=traceback.format_exc())
        print(traceback.format_exc(), file=sys.stderr, flush=True)
    finally:
        report["saved_input_count"] = len(inputs)
        try:
            write_json(OUTPUT / "report.json", report)
            files = {str(path.relative_to(OUTPUT)): identity(path)
                     for path in sorted(OUTPUT.rglob("*"))
                     if path.is_file() and path.name != "all-output-files.json"}
            for row in files.values():
                assert identity(row["path"]) == row
            write_json(OUTPUT / "all-output-files.json", files)
            assert json.loads((OUTPUT / "report.json").read_bytes()) == report
            assert json.loads((OUTPUT / "all-output-files.json").read_bytes()) == files
        except BaseException as error:
            exit_code = 1
            report.update(status="FAIL", finalization_error=repr(error),
                          complete_source_byte_readback=False)
            write_json(OUTPUT / "report.json", report)
            write_json(OUTPUT / "finalization-failure.json",
                       dict(error=repr(error), traceback=traceback.format_exc()))
            print(traceback.format_exc(), file=sys.stderr, flush=True)
        print(json.dumps(dict(status=report["status"], ast_parsed_files=report["ast_parsed_files"],
            completed_shell_parser_processes=report["completed_shell_parser_processes"],
            original_verifier_imports=0, new_subject_calls=0, new_guest_boots=0), sort_keys=True), flush=True)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
