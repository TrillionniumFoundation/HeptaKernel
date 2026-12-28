#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Archive complete selected typed-FD observations without subject execution."""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import stat
import sys
import tarfile
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Evidence packaging requires assertions")
ROOT = Path(__file__).resolve().parents[1]


def identity(path):
    path = Path(path).resolve(strict=True)
    assert path.is_file() and not path.is_symlink()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
                mode=stat.S_IMODE(path.stat().st_mode))


def load(path, status):
    path = Path(path).resolve(strict=True)
    report = json.loads(path.read_bytes())
    assert report["status"] == status, (str(path), report.get("status"))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--family", choices=("flags", "lifecycle"), required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--contracts-output", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--extra", type=Path, action="append", default=[])
    args = parser.parse_args()
    work = args.work.resolve(strict=True)
    selected = work / args.family
    contracts = (args.contracts_output or selected / "contracts").resolve(strict=True)
    reports = dict(graph=selected / "graph/report.json", native=selected / "native/report.json",
                   saved=selected / "saved/report.json", independent=contracts / "report.json")
    if args.family == "flags":
        reports["independent_saved"] = selected / "contracts-saved/report.json"
    values = {name: load(path, "COMPILED" if name == "graph" else "PASS")
              for name, path in reports.items()}
    native, independent = values["native"], values["independent"]
    assert native["calls"] == native["subject_export_calls"] == native["native_call_attempts"]
    assert values["saved"]["replayed_calls"] == native["calls"]
    assert values["saved"]["new_subject_calls"] == 0
    assert native["default_runtime_integrated"] is False and native["full_linux_acceptance"] == "HOLD"
    assert native["actual_subject_library_loads"] == 1
    if args.family == "flags":
        independent_calls = independent["subject_calls"]
        assert independent_calls == independent["native_call_attempts"] == independent["completed_guarded_calls"]
        assert values["independent_saved"]["status"] == "PASS"
        assert values["independent_saved"]["new_subject_calls"] == 0
        assert values["independent_saved"]["new_subject_library_loads"] == 0
        assert values["independent_saved"]["records_replayed"] == independent_calls
    else:
        calls = independent["calls"]
        assert calls["attempted"] == calls["returned"] == calls["passed"]
        independent_calls = calls["passed"]
        assert independent_calls == independent["native_call_attempts"] == independent["native_call_returns"]
    roots = [selected / "graph", selected / "native", selected / "saved", contracts, work / "tools"]
    if args.family == "flags":
        roots += [selected / "contracts-saved", selected / "loader-controls"]
    roots += [selected / "runtime-controls"]
    paths = set()
    for root in roots:
        assert root.is_dir()
        for path in root.rglob("*"):
            assert not path.is_symlink(), str(path)
            if path.is_file():
                paths.add(path.resolve(strict=True))
    # Preserve the exact source identities required by each selected reader.
    for report in values.values():
        for name, expected in report.get("source_inputs", {}).items():
            path = Path(expected["path"]).resolve(strict=True)
            assert path.is_relative_to(ROOT), (name, str(path))
            actual = identity(path)
            for key in ("bytes", "sha256"):
                assert actual[key] == expected[key], (str(path), key)
            paths.add(path)
    for extra in args.extra:
        assert not extra.is_symlink()
        extra = extra.resolve(strict=True)
        if extra.is_file():
            paths.add(extra)
        else:
            for path in extra.rglob("*"):
                assert not path.is_symlink()
                if path.is_file():
                    paths.add(path.resolve(strict=True))
    paths.add(Path(__file__).resolve(strict=True))
    paths.add(Path("/usr/bin/objdump").resolve(strict=True))
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    records = {str(path).lstrip("/"): identity(path) for path in sorted(paths)}
    assert all(not path.is_relative_to(output) for path in paths)
    manifest = dict(schema="heptakernel.typed-fd-selected-native-evidence.v1", family=args.family,
                    reports={name: identity(path) for name, path in reports.items()},
                    members=records, file_count=len(records),
                    payload_bytes=sum(row["bytes"] for row in records.values()),
                    original_absolute_pathnames_retained=True,
                    relocated_replay_claimed=False, new_subject_calls=0,
                    selected_primary_calls=native["calls"], selected_independent_calls=independent_calls)
    archive_path = output / "selected-native-evidence.tar.xz"
    with tarfile.open(archive_path, "w:xz", preset=6) as archive:
        for path in sorted(paths):
            name = str(path).lstrip("/")
            raw, expected = path.read_bytes(), records[name]
            assert identity(path) == expected
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(raw), expected["mode"]
            archive.addfile(info, io.BytesIO(raw))
    seen = set()
    with tarfile.open(archive_path, "r:xz") as archive:
        for info in archive:
            assert info.isfile() and info.name not in seen and info.name in records
            raw = archive.extractfile(info).read()
            expected = records[info.name]
            assert info.mode == expected["mode"] and len(raw) == expected["bytes"]
            assert hashlib.sha256(raw).hexdigest() == expected["sha256"]
            seen.add(info.name)
    assert seen == set(records)
    for path in paths:
        assert identity(path) == records[str(path).lstrip("/")]
    manifest["archive"] = identity(archive_path)
    manifest["all_members_read_back"] = True
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: manifest[key] for key in ("family", "file_count", "payload_bytes",
          "selected_primary_calls", "selected_independent_calls", "archive", "all_members_read_back")}, sort_keys=True))


if __name__ == "__main__":
    main()
