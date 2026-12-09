#!/usr/bin/env python3
"""Retain a completed host campaign and a separately unqualified failed attempt."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parents[2]
DEST = Path(__file__).resolve().parent


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--success", type=Path, required=True)
    parser.add_argument("--failed", type=Path, required=True)
    args = parser.parse_args()
    raw_report = (args.success / "report.json").read_bytes()
    report = json.loads(raw_report)
    assert report["status"] == "PASS"
    assert report["host_supervisor_controls"]["all_children_reaped"]
    assert report["host_supervisor_controls"]["native_hia_control_credit"] == 0
    bindings = {}
    for row in (report, report["build"], report["build"]["io_provider_build"]):
        for name, expected in row["source_inputs"].items():
            assert name not in bindings or bindings[name] == expected
            bindings[name] = expected
    for name, expected in bindings.items():
        assert digest((ROOT / name).read_bytes()) == expected, name
    failed = json.loads((args.failed / "report.json").read_bytes())
    assert failed["status"] == "FAIL" and "directed" not in failed
    files = []
    for label, folder in (("successful-host", args.success), ("failed-storage-attempt", args.failed)):
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                assert not path.is_symlink(), path
                files.append((label + "/" + path.relative_to(folder).as_posix(), path))
    for revision in ("r1", "r2"):
        for suffix in ("stdout", "stderr"):
            path = ROOT / "build" / ("host-supervisor-fix-" + revision + "." + suffix)
            files.append(("logs/" + path.name, path))
    archive = DEST / "full-campaign-originals.tar.xz"
    index = []
    with tarfile.open(archive, "w:xz", preset=6) as output:
        for name, path in files:
            data = path.read_bytes()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = path.stat().st_mode & 0o777
            output.addfile(info, io.BytesIO(data))
            index.append(dict(path=name, bytes=len(data), sha256=digest(data)))
    expected = {row["path"]: row for row in index}
    seen = set()
    with tarfile.open(archive, "r:xz") as retained:
        for member in retained:
            assert member.isfile() and member.name not in seen
            data = retained.extractfile(member).read()
            row = expected[member.name]
            assert len(data) == row["bytes"] and digest(data) == row["sha256"]
            seen.add(member.name)
    assert seen == set(expected)
    (DEST / "full-campaign-artifact-index.json.gz").write_bytes(
        gzip.compress(json.dumps(index, sort_keys=True, indent=2).encode() + b"\n", mtime=0))
    (DEST / "full-campaign-report.json.gz").write_bytes(gzip.compress(raw_report, mtime=0))
    summary = dict(
        schema="heptakernel.native-linux-vfs-supervisor-complete.v1",
        status="PASS", command_exit_code=0,
        report_sha256=digest(raw_report), source_inputs=bindings,
        all_current_frozen_source_inputs_match=True,
        archive=dict(path=archive.name, bytes=archive.stat().st_size,
                     sha256=digest(archive.read_bytes()), files=len(index),
                     all_members_read_back_and_rehashed=True),
        directed=report["directed"], interleaved=report["interleaved"],
        guards=report["guards"], linux=report["linux"],
        host_supervisor_controls=report["host_supervisor_controls"],
        controls={key: report["controls"][key] for key in (
            "compiled_normal_return_controls", "compile_error_controls",
            "all_runtime_controls_detected", "all_invalid_loan_controls_rejected")},
        failed_attempt=dict(process_exit_code=120, report_status="FAIL",
                            directed_campaign_reached=False, qualification_credit=0,
                            observation="The workspace volume was full during this attempt; original output and report are retained. The completed rerun used a separate temporary filesystem."),
        guest_executions=0, native_hia_control_credit_for_supervisor_cases=0,
        all_target_code_hia=False, full_linux_acceptance="HOLD")
    (DEST / "full-campaign-summary.json").write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: summary[key] for key in ("status", "archive", "report_sha256")}, indent=2))


if __name__ == "__main__":
    main()
