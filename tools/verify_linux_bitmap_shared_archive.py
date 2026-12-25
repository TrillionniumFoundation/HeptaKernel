#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Portable numerical replay of the complete shared29 native observation archives.

This verifies retained values, complete roots and guards, and start/return
journals. It does not repeat compilation, admission, loading or guest execution.
"""
from __future__ import annotations

import argparse
from collections import Counter
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_time64_native as native

COMPONENTS = ("bitmap_pos_to_ord", "bitmap_replace")
DEFAULT = ROOT / "validation/native-linux-bitmap-shared-integration-20261225"


def digest(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def strict_json(raw):
    """Do not silently discard duplicate keys or accept non-JSON numbers."""
    def pairs(rows):
        result = {}
        for key, value in rows:
            assert key not in result, "Duplicate JSON key: " + key
            result[key] = value
        return result

    def constant(value):
        raise AssertionError("Non-finite JSON number: " + value)

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def identity_shape(row):
    assert type(row) is dict and set(row) == {"bytes", "sha256"}
    assert type(row["bytes"]) is int and row["bytes"] >= 0
    assert type(row["sha256"]) is str and len(row["sha256"]) == 64
    assert all(char in "0123456789abcdef" for char in row["sha256"])


def local(root, name):
    assert type(name) is str
    relative = PurePosixPath(name)
    assert name and relative.parts and relative.as_posix() == name
    assert not relative.is_absolute() and ".." not in relative.parts
    path = root.joinpath(*relative.parts)
    assert path.resolve().is_relative_to(root.resolve()) and not path.is_symlink()
    return path


def check_sources(rows, subjects):
    expected = {path.relative_to(ROOT).as_posix()
                for subject in subjects.values() for path in native.source_paths(subject)}
    assert type(rows) is dict and set(rows) == expected, "Complete source inventory differs"
    for name in sorted(expected):
        identity_shape(rows[name])
        assert digest(local(ROOT, name).read_bytes()) == rows[name], name
    return len(expected)


def check_manifest(manifest):
    assert type(manifest) is dict and set(manifest) == {"schema", "components", "source_inputs", "verifier"}
    assert manifest["schema"] == "heptakernel.bitmap-shared29-raw-archive.v1"
    assert type(manifest["components"]) is dict and tuple(manifest["components"]) == COMPONENTS
    identity_shape(manifest["verifier"])
    assert manifest["verifier"] == digest(Path(__file__).read_bytes())
    subjects = {name: native.component(name) for name in COMPONENTS}
    source_count = check_sources(manifest["source_inputs"], subjects)
    paths = []
    for component in manifest["components"].values():
        assert type(component) is dict and set(component) == {"host_report", "observations", "journal"}
        report = component["host_report"]
        assert type(report) is dict and set(report) == {"path", "identity"}
        identity_shape(report["identity"])
        paths.append(report["path"])
        for kind in ("observations", "journal"):
            entry = component[kind]
            assert type(entry) is dict and set(entry) == {"path", "compressed", "raw", "lines"}
            identity_shape(entry["compressed"])
            identity_shape(entry["raw"])
            assert type(entry["lines"]) is int and entry["lines"] > 0
            paths.append(entry["path"])
    assert all(type(path) is str for path in paths) and len(set(paths)) == len(paths), "Archive paths alias"
    return subjects, source_count


def check_stream(compressed, entry):
    """Hash and replay the same immutable compressed bytes, including every member."""
    assert type(compressed) is bytes and digest(compressed) == entry["compressed"]
    size, lines, hashed = 0, 0, hashlib.sha256()
    with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            assert size <= entry["raw"]["bytes"]
            lines += chunk.count(b"\n")
            hashed.update(chunk)
    assert {"bytes": size, "sha256": hashed.hexdigest()} == entry["raw"]
    assert lines == entry["lines"]
    return {"bytes": size, "lines": lines}


def next_record(stream):
    line = stream.readline()
    assert line and line.endswith(b"\n"), "Missing or unterminated JSONL record"
    return strict_json(line)


def check_event(actual, expected):
    assert type(actual) is dict and actual == expected
    assert all(type(actual[key]) is type(value) for key, value in expected.items()), "Journal field type differs"


def verify(directory):
    assert not sys.flags.optimize and __debug__, "Verification requires assertions"
    directory = directory.resolve()
    with native.no_execution():
        manifest = strict_json((directory / "raw-manifest.json").read_bytes())
        subjects, source_count = check_manifest(manifest)
        results = {}
        for name in COMPONENTS:
            component = manifest["components"][name]
            report_path = local(directory, component["host_report"]["path"])
            report_raw = report_path.read_bytes()
            assert digest(report_raw) == component["host_report"]["identity"]
            report = strict_json(report_raw)
            assert report["schema"] == native.HOST_SCHEMA and report["status"] == "PASS"
            assert report["component"] == name
            assert type(report["native_library_loads"]) is int and report["native_library_loads"] == 1
            assert type(report["guest_executions"]) is int and report["guest_executions"] == 0
            assert report["syscall_complete"] is False
            assert report["default_runtime_integrated"] is False and report["full_linux_acceptance"] == "HOLD"
            assert set(report["artifact_files"]) == {"observations.jsonl", "journal.jsonl"}
            assert all(type(report[key]) is int and report[key] > 0 for key in
                       ("case_count", "completed_calls", "complete_root_and_guard_bytes_compared"))
            assert type(report["alignments"]) is list and all(type(value) is int for value in report["alignments"])
            assert type(report["calls_by_export"]) is dict and all(type(value) is int and value > 0
                                                                  for value in report["calls_by_export"].values())
            streams, compressed = {}, {}
            for kind in ("observations", "journal"):
                entry = component[kind]
                path = local(directory, entry["path"])
                compressed[kind] = path.read_bytes()
                streams[kind] = check_stream(compressed[kind], entry)
                original = report["artifact_files"][kind + ".jsonl"]
                assert type(original["bytes"]) is int
                assert all(original[k] == entry["raw"][k] for k in ("bytes", "sha256"))
            subject = subjects[name]
            cases = native.validate_cases(subject)
            alignments = native.campaign_alignments(subject)
            assert report["case_count"] == len(cases) and report["alignments"] == list(alignments)
            count, compared, exports = 0, 0, Counter()
            with gzip.GzipFile(fileobj=io.BytesIO(compressed["observations"]), mode="rb") as observations, \
                 gzip.GzipFile(fileobj=io.BytesIO(compressed["journal"]), mode="rb") as journal:
                for alignment in alignments:
                    for case in cases:
                        observed = next_record(observations)
                        compared += native.validate_observation(case, alignment, observed, subject)
                        event = {"id": case["id"], "entry": case["entry"], "alignment": alignment}
                        check_event(next_record(journal), dict(event, event="started"))
                        check_event(next_record(journal), dict(event, event="returned"))
                        count += 1
                        exports[case["entry"]] += 1
                assert observations.read() == b"" and journal.read() == b""
            assert count == report["completed_calls"] == streams["observations"]["lines"]
            assert streams["journal"]["lines"] == 2 * count
            assert compared == report["complete_root_and_guard_bytes_compared"]
            assert dict(exports) == report["calls_by_export"]
            results[name] = {"rechecked_calls": count, "complete_root_guard_bytes": compared,
                             "streams": streams, "calls_by_export": dict(exports)}
        assert check_sources(manifest["source_inputs"], subjects) == source_count
    return {"schema": "heptakernel.bitmap-shared29-portable-replay.v1", "status": "PASS",
            "complete_source_inventory": True, "source_files": source_count,
            "components": results, "new_compilers": 0, "new_decoders": 0,
            "new_library_loads": 0, "new_subject_calls": 0, "new_guests": 0,
            "scope": "complete retained observations and journals; original native build admission is separate"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=DEFAULT)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    result = verify(args.archive)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open("x") as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write("\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
