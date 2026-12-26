#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate the portable retained-data package without executing a guest."""
from __future__ import annotations
import argparse
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import tarfile


def require(value, message):
    if not value:
        raise ValueError(message)


def json_bytes(raw):
    def pairs(rows):
        result = {}
        for key, value in rows:
            require(key not in result, "Duplicate JSON field")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("Nonfinite JSON")))


def check(raw, receipt):
    require(len(raw) == receipt["bytes"] and hashlib.sha256(raw).hexdigest() == receipt["sha256"],
            "Retained byte identity differs")


def verify(directory, extract=None):
    directory = Path(directory).resolve()
    manifest = json_bytes((directory / "archive-manifest.json").read_bytes())
    receipt = json_bytes((directory / "receipt.json").read_bytes())
    check((directory / "archive-manifest.json").read_bytes(), receipt["archive_manifest"])
    check((directory / "failed-attempts.json").read_bytes(), receipt["failed_attempts_metadata"])
    encoded = (directory / "retained-data.tar.gz.b64").read_bytes()
    check(encoded, manifest["base64_file"])
    compressed = base64.b64decode(b"".join(encoded.splitlines()), validate=True)
    require(len(compressed) == manifest["compressed_bytes"] and
            hashlib.sha256(compressed).hexdigest() == manifest["compressed_sha256"],
            "Compressed retained archive differs")
    archive = gzip.decompress(compressed)
    require(len(archive) < 64 * 1024 * 1024, "Unexpected archive extent")
    decoded = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as stream:
        for member in stream.getmembers():
            name = PurePosixPath(member.name)
            require(member.isfile() and not name.is_absolute() and ".." not in name.parts and
                    str(name) == member.name and member.name not in decoded and
                    member.name in manifest["members"], "Unexpected or unsafe archive member")
            require(member.uid == member.gid == member.mtime == 0 and member.mode == 0o644,
                    "Nondeterministic archive metadata")
            raw = stream.extractfile(member).read()
            check(raw, manifest["members"][member.name])
            decoded[member.name] = raw
    require(set(decoded) == set(manifest["members"]) and len(decoded) == manifest["member_count"],
            "Archive member inventory differs")
    raw_report = decoded["terminal-v5-qualified/report.json"]
    check(raw_report, receipt["report"])
    report = json_bytes(raw_report)
    require(report["status"] == receipt["status"] == "PASS" and
            report["virtual_clock"] == receipt["virtual_clock"], "Retained report scope differs")
    for name, field in (("qualified_native_route_detach_calls", "actual_native_route_detach_calls"),
                        ("qualified_native_idtr_guarded_export_calls", "actual_idtr_guarded_exports"),
                        ("qualified_native_idtr_admission_calls", "actual_native_idtr_admission_calls"),
                        ("qualified_native_sidt_stores", "actual_native_sidt_stores"),
                        ("qualified_terminal_native_restore_handoffs", "actual_terminal_native_restore_handoffs"),
                        ("qualified_native_restore_exports", "actual_native_restore_exports")):
        count = sum(row["execution"][field] for row in report["observations"])
        require(type(receipt[name]) is int and receipt[name] == count,
                "Native public/private call-count role differs: " + name)
    require(receipt["permanent_old_call_return_records"] == sum(
        row["execution"]["native_restore_handoff"]["retained_call_return_records"]
        for row in report["observations"]) and receipt["caller_stack_reclaimed"] is False,
        "Permanent old CALL records or storage scope differ")
    terminal = {name.removeprefix("terminal-v5-qualified/") for name in decoded if name.startswith("terminal-v5-qualified/")}
    require(terminal == set(report["artifact_files"]) | {"report.json"} and
            len(terminal) == manifest["terminal_v5_files"], "Complete terminal artifact census differs")
    for name, row in report["artifact_files"].items():
        require(manifest["members"]["terminal-v5-qualified/" + name] == row, "Artifact original role differs")
        check(decoded["terminal-v5-qualified/" + name], row)
    if extract is not None:
        output = Path(extract).resolve()
        output.mkdir(parents=True, exist_ok=False)
        for name, raw in decoded.items():
            target = output / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as stream:
                stream.write(raw)
    return dict(status="PASS", retained_members=len(decoded), complete_terminal_output_files=len(terminal),
                original_report_sha256=receipt["report"]["sha256"], guest_executions_added=0,
                this_check_is_archive_integrity_not_a_new_native_runtime_qualification=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--extract", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.directory, args.extract), sort_keys=True))


if __name__ == "__main__":
    main()
