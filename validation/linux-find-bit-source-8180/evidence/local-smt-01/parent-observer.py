#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""One bounded local C-API proof-query observation, with all original streams."""
from pathlib import Path
import hashlib
import json
import os
import re
import resource
import signal
import subprocess
import sys
import time
import traceback

ROOT = Path("/tmp/heptakernel-8180-find-bit-source-01/validation")
EXPECTED_SOURCE = "01ea7c45e6c57e82e45579996564f6e96e6bd121"
EXPECTED_ENGINE = "e016581f81f1826540e8836c9e24017f66ec9e31"
EXPECTED_PLAN = "fad33e01021de48e33d79e10cbd42bf994c3c9fe"


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def verify_stdout(raw, stderr, queries):
    if stderr:
        raise ValueError("nonempty solver stderr")
    text = raw.decode("ascii")
    cursor = 0
    decisions = []
    for row in queries:
        status = row["expected"]
        pattern = re.escape(row["name"]) + r"\s+" + status
        if status == "sat":
            vals = row["values"]
            fields = [r"\(" + key + r"\s+#x" + format(int(vals[key]), "016x") + r"\)"
                      for key in ("w", "n", "s")]
            pattern += r"\s+\(" + r"\s*".join(fields) + r"\)"
        match = re.match(r"\s*" + pattern + r"(?=\s|$)", text[cursor:])
        if match is None:
            raise ValueError("unexpected result/witness at " + row["name"])
        cursor += match.end()
        decisions.append({"query": row["name"], "status": status,
                          "fixed_witness_checked": status == "sat"})
    if text[cursor:].strip():
        raise ValueError("trailing solver text")
    return {"status": "ALL_FIXED_QUERIES_AND_WITNESSES_PASS",
            "unsat": sum(x["status"] == "unsat" for x in decisions),
            "sat": sum(x["status"] == "sat" for x in decisions), "decisions": decisions}


def limits():
    resource.setrlimit(resource.RLIMIT_AS, (2147483648, 2147483648))
    resource.setrlimit(resource.RLIMIT_CPU, (601, 601))
    resource.setrlimit(resource.RLIMIT_FSIZE, (67108864, 67108864))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def main():
    os.umask(0o077)
    target = ROOT / "smt-run-01"
    target.mkdir(mode=0o700)
    source, engine, plan_path = (ROOT / "counterexamples.smt2",
                                 ROOT / "capi_eval_once.py", ROOT / "smt-plan.json")
    source_raw, engine_raw, plan_raw = source.read_bytes(), engine.read_bytes(), plan_path.read_bytes()
    assert identity(source_raw)["git_blob"] == EXPECTED_SOURCE
    assert identity(engine_raw)["git_blob"] == EXPECTED_ENGINE
    assert identity(plan_raw)["git_blob"] == EXPECTED_PLAN
    plan = json.loads(plan_raw)

    def save(name, raw):
        with (target / name).open("xb") as stream:
            stream.write(raw)
        assert (target / name).read_bytes() == raw
        return identity(raw)

    def record(name, value):
        return save(name, json.dumps(value, sort_keys=True, indent=2).encode() + b"\n")

    save("original.smt2", source_raw)
    save("engine.py", engine_raw)
    save("plan.json", plan_raw)
    save("parent-observer.py", Path(__file__).read_bytes())
    python = Path(sys.executable).resolve()
    python_id = identity(python.read_bytes())
    argv = [str(python), "-I", "-S", "-B", str(target / "engine.py"),
            str(target / "original.smt2"), str(target / "engine-metadata.json")]
    environment = {"PATH": "", "LC_ALL": "C", "LANG": "C", "TZ": "UTC"}
    started = {"schema": "heptakernel.linux-find-bit-local-SMT-invocation.v1",
               "argv": argv, "cwd": str(ROOT), "environment": environment,
               "python": python_id, "source": identity(source_raw), "engine": identity(engine_raw),
               "plan": identity(plan_raw), "timeout_seconds": 600,
               "address_space_bytes": 2147483648, "per_file_bytes": 67108864,
               "retry": False, "HIA_candidate_execution": False, "CLI_used": False}
    record("start.json", started)
    process, problem, numeric, timed_out = None, None, None, False
    began = time.monotonic()
    try:
        with (target / "stdout").open("xb") as out, (target / "stderr").open("xb") as err:
            process = subprocess.Popen(argv, cwd=ROOT, env=environment, stdin=subprocess.DEVNULL,
                                       stdout=out, stderr=err, close_fds=True,
                                       start_new_session=True, preexec_fn=limits)
            try:
                process.wait(timeout=600)
            except subprocess.TimeoutExpired:
                timed_out = True
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=10)
        assert process.returncode == 0 and not timed_out
        numeric = verify_stdout((target / "stdout").read_bytes(),
                                (target / "stderr").read_bytes(), plan["queries"])
        record("numeric-results.json", numeric)
        assert source.read_bytes() == source_raw and engine.read_bytes() == engine_raw
        assert plan_path.read_bytes() == plan_raw and identity(python.read_bytes()) == python_id
    except BaseException as exc:
        problem = {"type": type(exc).__name__, "message": str(exc),
                   "traceback": traceback.format_exc()}
    finally:
        if process is not None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=10)
        outputs = {path.name: {**identity(path.read_bytes()), "mode": path.stat().st_mode & 0o777}
                   for path in sorted(target.iterdir()) if path.is_file()}
        result = {**started, "status": "LOCAL_SMT_QUERIES_PASS" if problem is None else "LOCAL_SMT_NOT_PASSED",
                  "process_starts": int(process is not None),
                  "exit_code": process.returncode if process is not None else None,
                  "timed_out": timed_out, "problem": problem, "numeric_results": numeric,
                  "elapsed_seconds": time.monotonic() - began, "outputs": outputs,
                  "all_original_partial_outputs_preserved": True,
                  "native_HIA_or_compiler_or_guest_execution": False,
                  "formal_compiler_proof": False, "official_CI_result": None}
        result_id = record("result.json", result)
        print(json.dumps({"status": result["status"], "result": result_id, "problem": problem,
                          "exit_code": result["exit_code"], "elapsed_seconds": result["elapsed_seconds"],
                          "numeric_results": numeric}, sort_keys=True))
    return 0 if problem is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
