#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the first generator invocation only; never import or rerun the producer."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

ROOT = Path(__file__).absolute().parent
CONTRACT = {"bytes":8607,"sha256":"22b0eee0a20e60353a5762b677e9b62457315180155d28ef9f68a9138defcef3","git_blob":"c5bdd2268f2bf1fd8617497b50fee1b853e32e01"}
def require(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def read(path, cap=4 << 20):
    require(path.is_absolute(), "absolute data path")
    for parent in (path, *path.parents):
        require(not parent.is_symlink(), "symlink component")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        a = os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and 0 <= a.st_size <= cap,
                "bounded unique regular file")
        chunks = []
        left = a.st_size + 1
        while left:
            part = os.read(fd, min(left, 65536))
            if not part:
                break
            chunks.append(part)
            left -= len(part)
        raw = b"".join(chunks)
        b = os.fstat(fd)
        require((a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns, a.st_ctime_ns) ==
                (b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns, b.st_ctime_ns),
                "stable whole read")
        require(len(raw) == a.st_size, "complete bytes")
        return raw
    finally:
        os.close(fd)

def save(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        v = memoryview(raw)
        while v:
            n = os.write(fd, v)
            require(n > 0, "nonzero write")
            v = v[n:]
    finally:
        os.close(fd)
    require(read(path) == raw, "complete saved readback")

def main():
    require(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
            and not sys.flags.optimize and __debug__, "Python -I -S -B")
    own = read(Path(__file__).absolute())
    contract_raw = read(ROOT / "whole-inputs.json")
    require(identity(contract_raw) == CONTRACT, "whole fixed contract")
    contract = json.loads(contract_raw)
    original_bytes = {}
    for row in contract["files"]:
        raw = read(ROOT / row["local_path"])
        require(identity(raw) == {k: row[k] for k in ("bytes", "sha256", "git_blob")},
                "full original postread")
        original_bytes[row["local_path"]] = raw
    terminal_raw = read(ROOT / "generation-terminal.json")
    terminal = json.loads(terminal_raw)
    require(terminal["terminal"]["exit_code"] == 0
            and terminal["terminal"].get("session_id") is None
            and terminal["planned_generator_invocations"] == 1
            and terminal["retries"] == 0, "original complete first terminal")
    stdout_raw = read(ROOT / "generation.stdout")
    stderr_raw = read(ROOT / "generation.stderr")
    require(stderr_raw == b"" and stdout_raw.endswith(b"\n")
            and len(stdout_raw.splitlines()) == 1, "complete original streams")
    stdout = json.loads(stdout_raw)
    out = ROOT / "generated-01"
    expected_manifest = json.loads(original_bytes["expected/candidate-manifest.json"])
    expected_names = {r["path"] for r in expected_manifest["modules"]}
    expected_names |= {"candidate-manifest.json", "source-relations.json", "generation-result.json"}
    actual_names = set()
    for base, dirs, names in os.walk(out, followlinks=False):
        require(all(not (Path(base) / d).is_symlink() for d in dirs), "no output symlink directories")
        for name in names:
            actual_names.add((Path(base) / name).relative_to(out).as_posix())
    require(actual_names == expected_names and len(actual_names) == 12,
            "complete fresh twelve-output inventory")
    outputs = {name: read(out / name) for name in sorted(actual_names)}
    require(all(stat.S_IMODE((out / name).stat().st_mode) == 0o600 for name in actual_names),
            "all twelve outputs remain data mode 0600")
    generated_manifest = json.loads(outputs["candidate-manifest.json"])
    relations = json.loads(outputs["source-relations.json"])
    result = json.loads(outputs["generation-result.json"])
    require(generated_manifest["schema"] == "heptakernel.ready-selector-next-nine-candidate-manifest.v1"
            and generated_manifest["module_count"] == 9, "generated manifest contract")
    require(result["status"] == "PURE_DATA_SOURCE_GENERATION_PASS_RUNTIME_UNOBSERVED"
            and stdout["status"] == result["status"], "completed data-generation status")
    require(result["manifest"] == identity(outputs["candidate-manifest.json"])
            and result["source_relations"] == identity(outputs["source-relations.json"])
            and stdout["result"] == identity(outputs["generation-result.json"])
            and stdout["manifest"] == result["manifest"]
            and stdout["relations"] == result["source_relations"], "full receipt linkage")
    method_id = identity(original_bytes["method/remap_x86_ready_remaining_callers.py"])
    require(generated_manifest["method"] == relations["method"] == result["method"] == method_id,
            "all original receipts bind unchanged generator")
    require(len(relations["relations"]["before"]) == 35
            and len(relations["relations"]["after"]) == 51
            and result["before_whole_function_relations"] == 35
            and result["after_whole_function_relations"] == 51
            and result["single_target_changes"] == 23
            and result["whole_source_inverse_checks"] == 9, "recorded relation extents")
    require(result["compiler_invocations"] == result["old_project_method_invocations"] ==
            result["native_or_guest_executions"] == result["existing_helper_calls"] == 0,
            "data-only producer contract")
    require(result["runtime_qualified"] is False and result["new_stack_budget_qualified"] is False
            and result["all_input_and_output_postreads_equal"] is True
            and result["method_postread_equal"] is True, "qualified scope and postread declarations")
    generated_rows = {r["path"]: r for r in generated_manifest["modules"]}
    relation_rows = {r["path"]: r for r in relations["modules"]}
    require(set(generated_rows) == set(relation_rows) == {r["path"] for r in expected_manifest["modules"]},
            "all nine roles preserved")
    equalities = []
    for expected in expected_manifest["modules"]:
        name = expected["path"]
        value = outputs[name]
        expected_raw = original_bytes["expected/" + name]
        require(value == expected_raw, "whole candidate bytes equal staged publication")
        actual_id = identity(value)
        require(actual_id == {k: expected[k] for k in ("bytes", "sha256", "git_blob")},
                "authored source manifest whole identity")
        require(actual_id == {k: generated_rows[name][k] for k in actual_id}
                == {k: relation_rows[name][k] for k in actual_id},
                "generated reports bind complete source")
        require(stat.S_IMODE((out / name).stat().st_mode) == 0o600, "data-only output mode")
        equalities.append({"path": name, **actual_id, "whole_bytes_equal": True,
                           "staged_repository_path": "validation/ready-selector-next-nine-source-8180/candidates/" + name})
    require(sum(r["bytes"] for r in equalities) == 554172, "full nine output bytes")
    for name, raw in original_bytes.items():
        require(read(ROOT / name) == raw, "all original input final read")
    for name, raw in outputs.items():
        require(read(out / name) == raw, "all output final read")
    require(read(ROOT / "generation.stdout") == stdout_raw
            and read(ROOT / "generation.stderr") == stderr_raw
            and read(ROOT / "generation-terminal.json") == terminal_raw
            and read(ROOT / "whole-inputs.json") == contract_raw
            and read(Path(__file__).absolute()) == own, "all custody final reads")
    record = {"schema": "heptakernel.ready-next-nine-generator-first-data-postcheck.v1",
              "status": "PASS_ORIGINAL_FIRST_GENERATION_COMPLETE_BYTES_EQUAL_STAGED_CANDIDATES",
              "source_commit": contract["source_commit"], "method": identity(own),
              "generator": method_id, "fixed_contract": CONTRACT,
              "original_terminal": identity(terminal_raw), "original_terminal_chunk": terminal["terminal"]["chunk_id"],
              "original_generator_exit_code": 0, "generator_invocations_observed": 1,
              "AST_parses_before_generation": 1, "generator_replays": 0,
              "original_stdout": identity(stdout_raw), "original_stderr": identity(stderr_raw),
              "all_23_fixed_inputs_postread": True, "all_12_outputs_postread": True,
              "whole_source_equalities": equalities,
              "outputs": [{"path": n, **identity(raw), "mode": "0600"} for n, raw in outputs.items()],
              "generated_manifest_has_distinct_runtime_observation_schema": True,
              "authored_source_manifest_not_rewritten": True,
              "HIA_compiler_invocations": 0, "native_or_guest_executions": 0,
              "runtime_qualified": False, "new_stack_budget_qualified": False}
    encoded = (json.dumps(record, sort_keys=True, indent=2) + "\n").encode()
    save(ROOT / "postcheck-result.json", encoded)
    print(json.dumps({"status": record["status"], "result": identity(encoded),
                      "nine_source_bytes": 554172, "compiler_invocations": 0}, sort_keys=True))

if __name__ == "__main__":
    main()
