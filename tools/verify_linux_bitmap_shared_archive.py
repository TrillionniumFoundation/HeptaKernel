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


def local(root, name):
    relative = PurePosixPath(name)
    assert name and not relative.is_absolute() and ".." not in relative.parts
    path = root.joinpath(*relative.parts)
    assert path.resolve().is_relative_to(root.resolve()) and not path.is_symlink()
    return path


def check_stream(path, entry):
    assert digest(path.read_bytes()) == entry["compressed"]
    size, lines, hashed = 0, 0, hashlib.sha256()
    with gzip.open(path, "rb") as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            assert size <= entry["raw"]["bytes"]
            lines += chunk.count(b"\n")
            hashed.update(chunk)
    assert {"bytes": size, "sha256": hashed.hexdigest()} == entry["raw"]
    assert lines == entry["lines"]
    return {"bytes": size, "lines": lines}


def verify(directory):
    assert not sys.flags.optimize and __debug__, "Verification requires assertions"
    directory = directory.resolve()
    with native.no_execution():
        manifest = json.loads((directory / "raw-manifest.json").read_bytes())
        assert manifest["schema"] == "heptakernel.bitmap-shared29-raw-archive.v1"
        assert tuple(manifest["components"]) == COMPONENTS
        assert manifest["verifier"] == digest(Path(__file__).read_bytes())
        for name, identity in manifest["source_inputs"].items():
            assert digest(local(ROOT, name).read_bytes()) == identity, name
        results = {}
        for name in COMPONENTS:
            component = manifest["components"][name]
            report_path = local(directory, component["host_report"]["path"])
            assert digest(report_path.read_bytes()) == component["host_report"]["identity"]
            report = json.loads(report_path.read_bytes())
            assert report["schema"] == native.HOST_SCHEMA and report["status"] == "PASS"
            assert report["component"] == name and report["native_library_loads"] == 1
            assert report["guest_executions"] == 0 and report["syscall_complete"] is False
            assert report["default_runtime_integrated"] is False and report["full_linux_acceptance"] == "HOLD"
            streams = {}
            for kind in ("observations", "journal"):
                entry = component[kind]
                path = local(directory, entry["path"])
                streams[kind] = check_stream(path, entry)
                original = report["artifact_files"][kind + ".jsonl"]
                assert all(original[k] == entry["raw"][k] for k in ("bytes", "sha256"))
            subject = native.component(name)
            cases = native.validate_cases(subject)
            alignments = native.campaign_alignments(subject)
            assert report["case_count"] == len(cases) and report["alignments"] == list(alignments)
            count, compared, exports = 0, 0, Counter()
            with gzip.open(local(directory, component["observations"]["path"]), "rb") as observations, \
                 gzip.open(local(directory, component["journal"]["path"]), "rb") as journal:
                for alignment in alignments:
                    for case in cases:
                        observed = json.loads(next(observations))
                        compared += native.validate_observation(case, alignment, observed, subject)
                        event = {"id": case["id"], "entry": case["entry"], "alignment": alignment}
                        assert json.loads(next(journal)) == dict(event, event="started")
                        assert json.loads(next(journal)) == dict(event, event="returned")
                        count += 1
                        exports[case["entry"]] += 1
                assert observations.read() == b"" and journal.read() == b""
            assert count == report["completed_calls"] == streams["observations"]["lines"]
            assert streams["journal"]["lines"] == 2 * count
            assert compared == report["complete_root_and_guard_bytes_compared"]
            assert dict(exports) == report["calls_by_export"]
            results[name] = {"rechecked_calls": count, "complete_root_guard_bytes": compared,
                             "streams": streams, "calls_by_export": dict(exports)}
    return {"schema": "heptakernel.bitmap-shared29-portable-replay.v1", "status": "PASS",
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
