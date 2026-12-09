#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Archive the actual main Make positional-vector guest repeat and its exact frozen inputs."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import stat
import tarfile

ROOT = Path(__file__).resolve().parents[2]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def wire(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign", type=Path, required=True)
    parser.add_argument("--logs-prefix", type=Path, required=True)
    parser.add_argument("--reuse-archive", action="store_true")
    args = parser.parse_args()
    output = Path(__file__).resolve().parent
    report_path = args.campaign / "report.json"
    report = json.loads(report_path.read_bytes())
    assert report["status"] == "PASS" and report["worker_exit"] == 0
    assert report["guest_runs"] == 6 and report["positive_vector_calls"] == 50
    command = json.loads((output / "make-command.json").read_bytes())
    assert command["observed_exit_code"] == 0
    files = {"report.json": report_path, "make-command.json": output / "make-command.json"}
    for subtree in ("run", "workspace"):
        for path in sorted((args.campaign / subtree).rglob("*")):
            assert not path.is_symlink(), path
            if path.is_file():
                files[str(path.relative_to(args.campaign))] = path
    for name, digest in report["inputs"].items():
        path = ROOT / name
        assert sha(path.read_bytes()) == digest, name
        files["frozen-inputs/" + name] = path
    for kind in ("stdout", "stderr"):
        files[kind + ".log"] = Path(str(args.logs_prefix) + "." + kind + ".log")
    archive = output / "execution-artifacts.tar.xz"
    assert archive.exists() == args.reuse_archive
    manifest = {}
    if args.reuse_archive:
        manifest = json.loads((output / "artifact-index.json").read_bytes())
        assert set(manifest) == set(files)
        for name, path in files.items():
            data = path.read_bytes()
            assert manifest[name] == dict(bytes=len(data), sha256=sha(data),
                                          mode=oct(stat.S_IMODE(path.stat().st_mode)))
    else:
        with tarfile.open(archive, "w:xz", preset=6) as target:
            for name, path in sorted(files.items()):
                data = path.read_bytes()
                mode = stat.S_IMODE(path.stat().st_mode)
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
    assert all(sha((ROOT / name).read_bytes()) == digest for name, digest in report["inputs"].items())
    (output / "artifact-index.json").write_bytes(wire(manifest))
    keys = ("guest_runs", "positive_raw_captures", "positive_unified_routes", "positive_vector_calls",
            "actual_exec_publications",
            "normally_returning_wrong_result_detected", "normally_returning_wrong_scatter_detected",
            "actual_root_sizes", "actual_user_window", "stage_in_and_out_arena_bytes", "kernel_staging_only",
            "all_target_code_hia", "general_faultable_user_copy", "linux_reference", "toolchains", "execution_tools")
    summary = {key: report[key] for key in keys}
    for field, observed in (("total_raw_captures", "raw_captures"),
                            ("total_unified_routes", "unified_routes"),
                            ("total_vector_calls", "actual_vector_calls")):
        summary[field] = sum(row[observed] for row in report["observations"])
    summary.update(schema="heptakernel.native-vfs-preadv-main-make-evidence.v1", status="PASS",
                   full_linux_acceptance="HOLD", make_exit_code=0,
                   report_sha256=manifest["report.json"]["sha256"],
                   source_inputs=report["inputs"], all_source_inputs_reread_unchanged=True,
                   archive=dict(path=archive.name, bytes=archive.stat().st_size,
                                sha256=sha(archive.read_bytes()), files=len(manifest),
                                every_member_reread_and_hash_checked=True),
                   remote_ci_success_claimed=False)
    (output / "summary.json").write_bytes(wire(summary))
    print(json.dumps({key: summary[key] for key in ("status", "archive", "report_sha256", "guest_runs", "positive_vector_calls")}, sort_keys=True))


if __name__ == "__main__":
    main()
