#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain the full main Make positional-vector execution and verify every byte."""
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
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign", type=Path, required=True)
    parser.add_argument("--logs-prefix", type=Path, required=True)
    args = parser.parse_args()
    output = Path(__file__).resolve().parent
    report = json.loads((args.campaign / "report.json").read_bytes())
    command = json.loads((output / "make-command.json").read_bytes())
    assert command["observed_exit_code"] == 0
    assert report["status"] == "PASS" and report["source_inputs_reread_unchanged"]
    assert len(report["rows"]) == 711 and report["linux"]["calls"] == 134
    assert report["protected"]["calls"] == 17 and len(report["controls"]) == 9
    assert len(report["inputs"]) == 66
    files = {"make-command.json": output / "make-command.json"}
    for path in sorted(args.campaign.rglob("*")):
        assert not path.is_symlink(), path
        if path.is_file():
            files["campaign/" + str(path.relative_to(args.campaign))] = path
    for name, digest in report["inputs"].items():
        path = ROOT / name
        assert sha(path.read_bytes()) == digest, name
        files["frozen-inputs/" + name] = path
    for name in ("Makefile", "tools/vfs_native_preadv.mk"):
        files["invocation-inputs/" + name] = ROOT / name
    assignments = dict(arg.split("=", 1) for arg in command["command"] if "=" in arg)
    compilers = {
        "core": Path(assignments["HEPTA_COMPILER"]),
        "views": Path(assignments["HEPTA_LINK_VIEWS_COMPILER_DIR"]) / "compiler-rebuilt-2",
        "disjoint": Path(assignments["HEPTA_LINK_DISJOINT_COMPILER_DIR"]) / "compiler-rebuilt-2",
    }
    for name, path in compilers.items():
        files["toolchains/" + name] = path.resolve()
    for kind in ("stdout", "stderr"):
        files[kind + ".log"] = Path(str(args.logs_prefix) + "." + kind + ".log")
    manifest = {}
    archive = output / "execution-artifacts.tar.xz"
    assert not archive.exists()
    with tarfile.open(archive, "w:xz", preset=6) as target:
        for name, path in sorted(files.items()):
            data = path.read_bytes()
            mode = stat.S_IMODE(path.stat().st_mode)
            manifest[name] = dict(bytes=len(data), sha256=sha(data), mode=oct(mode))
            member = tarfile.TarInfo(name)
            member.size, member.mode, member.mtime = len(data), mode, 0
            target.addfile(member, io.BytesIO(data))
    seen = set()
    with tarfile.open(archive, "r:xz") as retained:
        for member in retained:
            assert member.isfile() and member.name in manifest and member.name not in seen
            data = retained.extractfile(member).read()
            row = manifest[member.name]
            assert len(data) == row["bytes"] and sha(data) == row["sha256"]
            assert member.mode == int(row["mode"], 8)
            seen.add(member.name)
    assert seen == set(manifest)
    for name, digest in report["inputs"].items():
        assert sha((ROOT / name).read_bytes()) == digest, name
    (output / "artifact-index.json").write_bytes(wire(manifest))
    summary = dict(
        schema="heptakernel.native-preadv-main-make-evidence.v1",
        status="PASS", full_linux_acceptance="HOLD", make_exit_code=0,
        primary_campaign_calls=len(report["rows"]),
        directed=report["directed"], random=report["random"], pin=report["pin"],
        malformed=report["malformed"], reused=report["reused"],
        protected_process_calls=report["protected"]["calls"],
        linux_raw_syscalls=report["linux"]["calls"], linux_kernel=report["linux"]["kernel"],
        wrong_implementation_controls=list(report["controls"]),
        staged_byte_damage=report["staged_byte_damage"],
        omitted_final_validation_control=report["omitted_final_validation_control"],
        prelink=report["build"]["prelink"],
        report_sha256=manifest["campaign/report.json"]["sha256"],
        source_inputs=report["inputs"], all_source_inputs_reread_unchanged=True,
        invocation_input_sha256={name: manifest["invocation-inputs/" + name]["sha256"]
                                 for name in ("Makefile", "tools/vfs_native_preadv.mk")},
        compiler_sha256={name: manifest["toolchains/" + name]["sha256"] for name in compilers},
        archive=dict(path=archive.name, bytes=archive.stat().st_size,
                     sha256=sha(archive.read_bytes()), files=len(manifest),
                     original_bytes=sum(row["bytes"] for row in manifest.values()),
                     every_member_reread_and_hash_checked=True),
        native_guest_executions=0, common_router_integration_credited=False,
        pinned_linux_execution_claimed=False, remote_ci_success_claimed=False,
    )
    (output / "summary.json").write_bytes(wire(summary))
    print(json.dumps({key: summary[key] for key in
                     ("status", "primary_campaign_calls", "linux_raw_syscalls", "archive", "report_sha256")},
                     sort_keys=True))


if __name__ == "__main__":
    main()
