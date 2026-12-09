#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain completed common-router host campaigns and verify every archive member."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import platform
import stat
import tarfile

ROOT = Path(__file__).resolve().parents[2]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign", type=Path, required=True)
    parser.add_argument("--logs-prefix", type=Path, required=True)
    parser.add_argument("--prior-campaign", type=Path, required=True)
    parser.add_argument("--prior-logs-prefix", type=Path, required=True)
    parser.add_argument("--make-exit-code", type=int, required=True)
    args = parser.parse_args()
    assert args.make_exit_code == 0
    output = Path(__file__).resolve().parent
    archive = output / "execution-artifacts.tar.xz"
    assert not archive.exists()
    reports, files, frozen = {}, {}, {}
    for name in ("legacy", "extended"):
        directory = args.campaign / name
        report = json.loads((directory / "report.json").read_bytes())
        assert report["status"] == "PASS", name
        assert report["full_linux_acceptance"] == "HOLD" and report["guest_executions"] == 0
        assert tuple(report["build"]["prelink"][key]
                     for key in ("objects", "records", "relocations")) == (18, 37, 21)
        for path, digest in report["source_inputs"].items():
            assert sha((ROOT / path).read_bytes()) == digest, (name, path)
            assert path not in frozen or frozen[path] == digest
            frozen[path] = digest
        for path in sorted(directory.rglob("*")):
            assert not path.is_symlink(), path
            if path.is_file():
                files["campaign/" + name + "/" + str(path.relative_to(directory))] = path
        reports[name] = report
    for kind in ("stdout", "stderr"):
        files[kind + ".log"] = Path(str(args.logs_prefix) + "." + kind + ".log")
    for name in ("legacy", "extended"):
        files["prior-attempt/" + name + "-report.json"] = args.prior_campaign / name / "report.json"
    files["prior-attempt/host-driver.py"] = args.prior_campaign / "legacy/inputs/tests/test_hia_linux_vfs_dispatch.py"
    for kind in ("stdout", "stderr"):
        files["prior-attempt/" + kind + ".log"] = Path(str(args.prior_logs_prefix) + "." + kind + ".log")
    for name in ("core", "views", "subviews", "disjoint"):
        tool = reports["extended"]["build"]["tools"][name]
        path = Path(tool["path"])
        assert sha(path.read_bytes()) == tool["sha256"]
        files["retained-toolchains/" + name + "-compiler"] = path
        if (path.parent / "report.json").is_file():
            files["retained-toolchains/" + name + "-bootstrap-report.json"] = path.parent / "report.json"
    execution = dict(schema="heptakernel.native-linux-vfs-iovec-host-execution.v1",
                     make_exit_code=args.make_exit_code,
                     targets=["test-linux-vfs-dispatch", "test-linux-vfs-iovec-dispatch"],
                     host=platform.platform(),
                     archive_created_utc=datetime.now(timezone.utc).isoformat(),
                     commands_retained_in="stdout.log", guest_executions=0,
                     prior_attempt_scope="Diagnostic reports, input driver and logs only; no qualification credit.",
                     prior_attempt_failure="The old control harness retained its previous object-count assertion; four new provider objects needed explicit path/hash binding.")
    files["execution.json"] = encoded(execution)
    manifest = {}
    with tarfile.open(archive, "w:xz", preset=6) as target:
        for name, source in sorted(files.items()):
            data = source if isinstance(source, bytes) else source.read_bytes()
            mode = 0o644 if isinstance(source, bytes) else stat.S_IMODE(source.stat().st_mode)
            manifest[name] = dict(bytes=len(data), sha256=sha(data), mode=oct(mode))
            item = tarfile.TarInfo(name)
            item.size, item.mode, item.mtime = len(data), mode, 0
            target.addfile(item, io.BytesIO(data))
    seen = set()
    with tarfile.open(archive) as retained:
        for item in retained:
            assert item.isfile() and item.name in manifest and item.name not in seen
            data = retained.extractfile(item).read()
            row = manifest[item.name]
            assert len(data) == row["bytes"] and sha(data) == row["sha256"]
            assert item.mode == int(row["mode"], 8)
            seen.add(item.name)
    assert seen == set(manifest)
    assert all(sha((ROOT / path).read_bytes()) == digest for path, digest in frozen.items())
    (output / "artifact-index.json").write_bytes(encoded(manifest))
    legacy, extended = reports["legacy"], reports["extended"]
    summary = dict(schema="heptakernel.native-linux-vfs-iovec-host-evidence.v1", status="PASS",
                   full_linux_acceptance="HOLD", guest_executions=0, make_exit_code=0,
                   archive=dict(path=archive.name, bytes=archive.stat().st_size,
                                sha256=sha(archive.read_bytes()), files=len(manifest),
                                every_member_reread_and_hash_checked=True),
                   prelink={key: extended["build"]["prelink"][key]
                            for key in ("objects", "records", "relocations")},
                   legacy=dict(directed_calls=legacy["directed"]["calls"],
                               independent_model_calls=legacy["directed"]["independent_model_calls"],
                               persistent_calls=legacy["interleaved"]["calls"],
                               protected_calls=sum(legacy["guards"][key] for key in
                                                   ("exact_start_end_calls", "inaccessible_shape_calls", "unsupported_inaccessible_arena_state_calls")),
                               linux_calls=legacy["linux"]["calls"], linux_release=legacy["linux"]["linux_release"],
                               linux_verification_calls=legacy["linux"]["verification_syscalls"],
                               compiled_controls=legacy["controls"]["compiled_normal_return_controls"],
                               loan_rejections=legacy["controls"]["compile_error_controls"],
                               parent_supervisor_cases=legacy["host_supervisor_controls"]["real_fork_cases"]),
                   extended={key: extended[key] for key in
                             ("vectors", "existing_extended", "shapes", "mixed", "guards")},
                   compiled_new_controls=extended["controls"]["compiled_normal_return_controls"],
                   report_sha256={name: manifest["campaign/" + name + "/report.json"]["sha256"]
                                  for name in reports},
                   source_inputs=frozen, all_source_inputs_reread_unchanged=True,
                   prior_attempt_diagnostics_retained=True,
                   remote_ci_success_claimed=False)
    (output / "summary.json").write_bytes(encoded(summary))
    print(json.dumps({key: summary[key] for key in ("status", "archive", "prelink", "legacy")}, sort_keys=True))


if __name__ == "__main__":
    main()
