#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read existing evidence bytes only: no compiler, guest or test execution."""
from __future__ import annotations
import gzip
import hashlib
import json
from pathlib import Path
import tarfile


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    directory = Path(__file__).resolve().parent
    summary = json.loads((directory / "summary.json").read_bytes())
    manifest = json.loads(gzip.decompress((directory / "manifest.json.gz").read_bytes()))
    versions = json.loads((directory / "source-versions.json").read_bytes())
    archive = directory / "originals.tar.xz"
    assert archive.stat().st_size == summary["archive_bytes"]
    assert sha(archive.read_bytes()) == summary["archive_sha256"]
    assert len(manifest) == summary["artifact_files"]
    assert len({row["path"] for row in manifest}) == len(manifest)
    payload_bytes = 0
    groups = {}
    with tarfile.open(archive, "r:xz") as retained:
        assert retained.getnames() == [row["path"] for row in manifest]
        for row in manifest:
            member = retained.getmember(row["path"])
            assert member.isfile() and member.size == row["bytes"]
            assert member.mode == row["mode"]
            raw = retained.extractfile(member).read()
            assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]
            payload_bytes += len(raw)
            prefix = row["path"].split("/", 1)[0]
            groups[prefix] = groups.get(prefix, 0) + 1

        def read(member):
            return retained.extractfile(member).read()

        report_members = {
            "dev1-report.json.gz": "failed-pfe01-dev1/report.json",
            "dev2-report.json.gz": "qualified-pfe01-dev2/report.json",
            "pfe02-single-pc-report.json.gz": "single-pc-pfe02-walk-dev1/report.json",
            "release-bootstrap-report.json.gz": "release-bootstrap/report.json",
            "release-bootstrap-receipt.json.gz": "release-bootstrap/pf-user-bootstrap-report.json",
        }
        for name, member in report_members.items():
            assert gzip.decompress((directory / name).read_bytes()) == read(member)
        old = json.loads(read("failed-pfe01-dev1/report.json"))
        full = json.loads(read("qualified-pfe01-dev2/report.json"))
        partial = json.loads(read("single-pc-pfe02-walk-dev1/report.json"))
        assert old["status"] == "FAIL" and len(old["cases"]) == 32
        assert sum(row["status"] == "FAIL" for row in old["cases"]) == 2
        assert full["status"] == "PASS" and len(full["cases"]) == 30
        assert all(row["status"] == "PASS" for row in full["cases"])
        assert len(full["controls"]) == 16
        assert all(row["status"] == "DETECTED" for row in full["controls"])
        assert len(full["exploratory_failures"]) == 2
        assert all(row["status"] == "FAIL" and row["actual_error"] == 12
                   and row["architectural_expected_error"] == 13
                   and row["qualified_credit"] is False
                   for row in full["exploratory_failures"])
        assert partial["status"] == "PASS" and len(partial["cases"]) == 1
        assert not partial["controls"] and not partial["exploratory_failures"]
        assert (partial["cases"][0]["name"], partial["cases"][0]["board"]) == ("read-write", "pc")
        prefixes = ("failed-pfe01-dev1", "qualified-pfe01-dev2", "single-pc-pfe02-walk-dev1")
        for prefix, report in zip(prefixes, (old, full, partial)):
            for name, expected in report["source_inputs"].items():
                assert sha(read(prefix + "/inputs/" + name)) == expected
        for name, identity in versions["production"].items():
            assert identity["unchanged"]
            expected = identity["sha256"]
            assert set(identity["recorded_sha256"].values()) == {expected}
            for prefix in prefixes:
                assert sha(read(prefix + "/inputs/" + name)) == expected
            assert sha(read("current-source-snapshot/" + name)) == expected
        for name, identities in versions["diagnostic"].items():
            for label in ("dev1_failed", "pfe01_dev2", "pfe02_single_pc"):
                identity = identities[label]
                raw = read(identity["archive_member"])
                assert len(raw) == identity["bytes"] and sha(raw) == identity["sha256"]
        assert read("custody/source-versions.json") == (directory / "source-versions.json").read_bytes()
    assert payload_bytes == summary["payload_bytes"]
    result = dict(schema="heptakernel.native-pf-user-archive-readback.v1", status="PASS",
                  archive_sha256=summary["archive_sha256"], payload_files=len(manifest),
                  payload_bytes=payload_bytes, group_files=groups,
                  every_manifest_member_size_mode_sha256_checked=True,
                  report_wrappers_equal_unaltered_archive_bytes=True,
                  production_identity_across_three_campaigns_and_current_snapshot=True,
                  pfe01_qualified_checks=46, pfe01_explicit_failures=2,
                  current_pfe02_executions=1, current_pfe02_reserved_walk_executions=0,
                  new_guest_executions=0, new_compiler_executions=0)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
