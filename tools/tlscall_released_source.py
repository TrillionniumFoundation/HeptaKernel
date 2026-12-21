#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the unchanged TLS-call release validator from its exact frozen sources."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("TLS-call released-source validation requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import materialize_released_source as materializer
COMMIT = "3674c212e06ffd0466b3c8803ec6c21f128fe2be"
MANIFEST = ROOT / "validation/hia-tlscall-released-20261214/source-inputs.json"
MAP_SHA256 = "450a2ad6c48435898468d6b1aa76ad72c1f1ce3359ca7c8f78da76c81cdba360"
LOCK_NAME = "compatibility/hia-tlscall/toolchain-lock.json"
LOCK_SHA256 = "569522343333a3d6be0ddc5a150d4baaa59eeb21307415342e6689326a897c8f"
identity = materializer.identity


def source_paths():
    return {Path(__file__).resolve(), Path(materializer.__file__).resolve(),
            MANIFEST, ROOT / LOCK_NAME}


def bound_source(report_path):
    report_path = Path(report_path).resolve()
    before = report_path.read_bytes()
    saved = materializer.read_json(before)
    manifest = Path(saved["source_manifest"]["path"])
    assert manifest.read_bytes() == MANIFEST.read_bytes()
    mapping = materializer.read_json(MANIFEST.read_bytes())
    assert len(mapping) == 59 and materializer.canonical_map_digest(mapping) == MAP_SHA256
    assert materializer.sha((ROOT / LOCK_NAME).read_bytes()) == LOCK_SHA256
    arguments = dict(release_checkout=Path(saved["release_checkout"]), release_commit=COMMIT,
        source_inputs=manifest, source_inputs_sha256=MAP_SHA256,
        release_lock=LOCK_NAME, release_lock_sha256=LOCK_SHA256)
    checked = materializer.verify(report_path, **arguments)
    assert report_path.read_bytes() == before
    return checked, arguments


def validation(directory, source_report):
    directory, source_report = Path(directory).resolve(), Path(source_report).resolve()
    inputs = {str(p.relative_to(ROOT)):identity(p) for p in sorted(source_paths())}
    source, arguments = bound_source(source_report)
    source_identity = identity(source_report)
    frozen = Path(source["source_root"])
    validator = frozen / "tools/bootstrap_hia_tlscall.py"
    assert identity(validator)["sha256"] == source["source_inputs"][
        "tools/bootstrap_hia_tlscall.py"]["sha256"]
    python = Path(sys.executable).resolve()
    python_id = identity(python)
    code = ("import sys,json;sys.path[:0]="
        + repr([str(frozen/"tools"),str(frozen/"tests")])
        + ";import bootstrap_hia_tlscall as p;print(json.dumps(p.validate_compiler("
        + repr(str(directory)) + "),sort_keys=True))")
    argv = [str(python), "-I", "-S", "-B", "-c", code]
    result = subprocess.run(argv, cwd=frozen, capture_output=True, timeout=180)
    assert result.returncode == 0 and not result.stderr, result.stderr.decode(errors="replace")
    qualified = materializer.read_json(result.stdout)
    assert qualified["released"] is True and qualified["runtime_qualified"] is False
    assert qualified["lock_sha256"] == LOCK_SHA256
    assert qualified["source_inputs_sha256"] == MAP_SHA256
    assert qualified["guest_executions"] == qualified["actual_privileged_terminal_calls"] == 0
    assert materializer.verify(source_report, **arguments) == source
    assert identity(source_report) == source_identity and identity(python) == python_id
    assert all(identity(ROOT/name)==row for name,row in inputs.items())
    receipt = dict(schema="heptakernel.tlscall-released-source-validation.v1",status="VALIDATED",
        release_commit=COMMIT, source_materialization=source_identity,
        compiler_report=identity(directory/"report.json"), validator=identity(validator),
        source_inputs=inputs, qualification=qualified,
        command=dict(argv=argv,python=python_id,returncode=0,
                     stdout_bytes=len(result.stdout),stdout_sha256=materializer.sha(result.stdout)),
        additional_compiler_invocations=0,additional_subject_calls=0,additional_guest_executions=0,
        runtime_qualified=False,full_linux_acceptance="HOLD")
    return qualified, receipt


def validate_compiler(directory, source_report):
    return validation(directory, source_report)[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--source-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    _, receipt = validation(args.compiler_dir, args.source_report)
    output = args.output.resolve()
    assert not output.exists()
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"status":receipt["status"],"release_commit":COMMIT,
        "compiler_sha256":receipt["qualification"]["compiler_sha256"],
        "additional_compiler_invocations":0,"additional_subject_calls":0,
        "additional_guest_executions":0},sort_keys=True))


if __name__ == "__main__":
    main()
