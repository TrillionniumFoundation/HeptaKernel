#!/usr/bin/env python3
"""Check exact qualified source imports; execute no native subject or compiler."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def verify():
    if not __debug__ or sys.flags.optimize:
        raise SystemExit("Source import verification requires assertions enabled")
    manifest = json.loads((HERE / "qualified-source-union.json").read_bytes())
    assert manifest["status"] == "PASS" and manifest["source_count"] == 206
    assert manifest["groups"] == {"wait4": 194, "getrusage": 88}
    assert manifest["overlap"] == 76 and len(manifest["files"]) == 206
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    groups = {"wait4": set(), "getrusage": set()}
    for name, expected in manifest["files"].items():
        path = ROOT / name
        assert path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(ROOT)
        raw = path.read_bytes()
        assert len(raw) == expected["bytes"]
        assert hashlib.sha256(raw).hexdigest() == expected["sha256"]
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        assert blob == expected["git_blob"]
        tree_row = subprocess.check_output(["git", "ls-tree", head, "--", name], cwd=ROOT, text=True)
        mode, kind, recorded = tree_row.split()[:3]
        assert kind == "blob" and recorded == blob and mode == expected["mode"]
        assert bool(path.stat().st_mode & 0o111) == (mode == "100755")
        for group in expected["groups"]:
            groups[group].add(name)
    assert {k: len(v) for k, v in groups.items()} == manifest["groups"]
    assert len(groups["wait4"] & groups["getrusage"]) == 76
    process = subprocess.run([sys.executable, "-I", "-S", "-B",
        "tools/check_task_accounting_main_integration.py"], cwd=ROOT,
        env=dict(os.environ, GITHUB_SHA=head), capture_output=True, timeout=60)
    assert process.returncode == 0, (process.returncode, process.stdout, process.stderr)
    assert process.stderr == b""
    gate = json.loads(process.stdout)
    assert gate["status"] == "PASS" and gate["exact_checkout_bound"] is True
    assert gate["observed_head"] == head and gate["complete_source_closure"] == 97
    assert gate["additional_subject_entries"] == gate["additional_compiler_executions"] == 0
    models = json.loads((HERE / "prepared-model-equivalence.json").read_bytes())
    assert models["wait4"]["entries"] == 1958 and models["getrusage"]["entries"] == 223
    assert all(x["additional_subject_entries"] == 0 for x in models.values())
    return dict(status="PASS", scope="exact qualified source imports and original accounting gate",
        observed_head=head, source_files=206, wait4_source_files=194,
        getrusage_source_files=88, shared_source_files=76, accounting_source_files=97,
        exact_checkout_inputs=True, additional_subject_entries=0,
        additional_compiler_executions=0, additional_guest_executions=0,
        default_syscalls_qualified=False, full_linux_acceptance="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    result = verify()
    if args.report:
        with args.report.open("x") as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write("\n")
    print(json.dumps(result, sort_keys=True))
