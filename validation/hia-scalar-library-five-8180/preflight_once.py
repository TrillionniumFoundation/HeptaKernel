#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read frozen scalar-five inputs and current original49; never import candidate code."""
from pathlib import Path
import ast
import hashlib
import json
import os
import stat

ROOT = Path("/tmp/heptakernel-hia-scalar-five-8180-01")
EXTRA_PINS = {
  "source-inputs.json": {
    "planned_mode": 420,
    "bytes": 9298,
    "sha256": "9e4f0f0ba328f97b3f84948323e779783b0f2f123a0dbe9fbc19fa85c61c1b33",
    "git_blob": "2fc3ed8677ce92c229f27e14a5db95b0a09657bb"
  },
  "exact-request.json": {
    "planned_mode": 420,
    "bytes": 11086,
    "sha256": "cfbf2442eeea9b789d9430ccf9e5cc531ff31f3b9c6f6d6bfa08af9ebf5d2e6c",
    "git_blob": "54366a0342770a03502a17841dc364a29fa9b36c"
  },
  "manifest-relation.json": {
    "planned_mode": 420,
    "bytes": 5980,
    "sha256": "cb59910050a9e32fbeeb7e1f000ee5d867830b9d36f24329330a5d4b4b8e67f6",
    "git_blob": "66eda0a8d393a277b02e431ff7db9a95f4c8ce6c"
  },
  "fixture-relation.json": {
    "planned_mode": 420,
    "bytes": 21922,
    "sha256": "5435225486a2f47ff72d28b26b36bbeeb79634e0d8d30c3c1b17f2f38a02cbe4",
    "git_blob": "b8747c224b31a09939e2ceabed050eee82564f57"
  },
  "request-relation.json": {
    "planned_mode": 420,
    "bytes": 23262,
    "sha256": "2a14070faa6d31ac4d7ccea1fe081aefb4d288ab0b368cc487b1fb20ca057e49",
    "git_blob": "8434876fb0c2e7649a1c144ad5fb4d8efe2d9ce8"
  },
  "builder-relation.json": {
    "planned_mode": 420,
    "bytes": 1421,
    "sha256": "6e7d8d29e8925b8fced354421458e0f50004f03cbb35b604040ce696b17728a8",
    "git_blob": "fe110f63f1114b1df4030422a0bd478e7e6a0942"
  },
  "saved-byte-check.js": {
    "planned_mode": 420,
    "bytes": 12153,
    "sha256": "94ba4c8824ce87ce2a83be9a20fb6c353aff822db83da486fe129575b2cc7455",
    "git_blob": "4f163caa2528377ef4a3e1d872f3d3407abcd909"
  },
  "saved-byte-check.json": {
    "planned_mode": 420,
    "bytes": 4315,
    "sha256": "c2d57d64924c2d8bcd5905225b43506fd53b8697d0f219b983d96b6652d3280d",
    "git_blob": "7930484f73ff290d1208306931d0a265df747121"
  },
  "README.md": {
    "planned_mode": 420,
    "bytes": 3767,
    "sha256": "83afc9aaffbedfe83be9a2a6f8630bf4be6f11ecb51354c3c36dfa2a32971b66",
    "git_blob": "c04a505c0550bb6fe714531b3e7a576bc203e36c"
  }
}
RECOVERY_PIN = {
  "bytes": 34231,
  "sha256": "0e5a4deec7e3e3a306520f928b4ac7bfa925c2ed27eb5b7e773cea0cc141829b",
  "git_blob": "df3d58593a744f9540797ac64f995ad1ac1dd88c"
}
QUALIFICATION_ROOT = Path("/tmp/heptakernel-qualification-recovered-8180-01/original49")
REPORT = ROOT / "preflight.json"
LIMIT = 16 * 1024 ** 2


def check(value, message):
    if not value:
        raise AssertionError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def read_regular(path):
    before = path.lstat()
    check(stat.S_ISREG(before.st_mode) and not path.is_symlink(), "regular input: " + str(path))
    check(before.st_size <= LIMIT, "bounded input: " + str(path))
    shape = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode)
    with path.open("rb") as stream:
        check(shape(os.fstat(stream.fileno())) == shape(before), "open identity")
        raw = stream.read(LIMIT + 1)
        after_fd = os.fstat(stream.fileno())
    check(len(raw) <= LIMIT and shape(before) == shape(after_fd) == shape(path.lstat()), "stable input")
    return raw, {"path": str(path), "mode": stat.S_IMODE(before.st_mode),
                 "allocated_bytes": before.st_blocks * 512, "device": before.st_dev,
                 "inode": before.st_ino, **identity(raw)}


def pinned(path, expected):
    raw, row = read_regular(path)
    check(all(row[k] == expected[k] for k in ("bytes", "sha256", "git_blob")), "complete identity: " + str(path))
    if "planned_mode" in expected:
        check(row["mode"] == expected["planned_mode"], "staged mode: " + str(path))
    if "mode" in expected:
        check(row["mode"] == expected["mode"], "preserved mode: " + str(path))
    return raw, row


def main():
    check(ROOT.is_dir() and not ROOT.is_symlink(), "ordinary task directory")
    check(not REPORT.exists() and not REPORT.is_symlink(), "new preflight receipt")
    result = {"schema": "hia-scalar-five-current-data-preflight-v1", "status": "STARTED",
              "task_root": str(ROOT), "task_files": [], "qualification_files": [],
              "external_tools": [], "candidate_builder_calls": 0, "candidate_fixture_calls": 0,
              "HIA_compiler_calls": 0, "GCC_calls": 0, "native_entries": 0,
              "guest_entries": 0, "ref_updates": 0}
    try:
        material = {}
        for name, expected in EXTRA_PINS.items():
            raw, row = pinned(ROOT / name, expected)
            result["task_files"].append(row)
            material[name] = raw
        inputs = json.loads(material["source-inputs.json"])
        request = json.loads(material["exact-request.json"])
        check(inputs["task_root"] == str(ROOT) == request["task_root"], "same fixed task root")
        check(request["requested"] == request["resolved"] == ["swab", "int-pow"], "only requested pair")
        check(request["selected_request_bounds"]["HIA_compiler_calls"] == 4, "four-call maximum")
        expected_paths = set(EXTRA_PINS)
        candidate_sources = {}
        for entry in inputs["files"]:
            raw, row = pinned(ROOT / entry["path"], entry)
            expected_paths.add(entry["path"])
            result["task_files"].append(row)
            if entry["role"] in ("builder", "fixture"):
                candidate_sources[entry["role"]] = (raw, str(ROOT / entry["path"]))
        self_raw, self_record = read_regular(Path(__file__).resolve(strict=True))
        check(self_record["path"] == str(ROOT / "preflight_once.py"), "fixed checker path")
        check(self_record["mode"] == 0o644, "checker mode")
        result["task_files"].append(self_record)
        result["method"] = identity(self_raw)
        expected_paths.add("preflight_once.py")
        actual_paths = set()
        for parent, directories, files in os.walk(ROOT, followlinks=False):
            for name in directories:
                check(not (Path(parent) / name).is_symlink(), "no staged directory symlink")
            for name in files:
                path = Path(parent) / name
                check(not path.is_symlink(), "no staged file symlink")
                actual_paths.add(path.relative_to(ROOT).as_posix())
        check(actual_paths == expected_paths, "complete exact staged inventory")
        check(len(candidate_sources) == 2, "two candidate Python sources")
        for role, (raw, name) in candidate_sources.items():
            ast.parse(raw, filename=name)
        result["Python_AST_parse_only"] = ["builder", "fixture"]
        result["candidate_imports"] = 0
        outputs = [ROOT / "fixture-output-01", ROOT / "ordinary-output-01"]
        check(all(not path.exists() and not path.is_symlink() for path in outputs), "both outputs absent")
        result["fresh_outputs"] = [str(path) for path in outputs]
        recovery_path = QUALIFICATION_ROOT.parent / "recovery-report.json"
        recovery_raw, recovery_record = pinned(recovery_path, RECOVERY_PIN)
        recovery = json.loads(recovery_raw)
        check(recovery["new_root"] == str(QUALIFICATION_ROOT), "fixed recovered scene")
        check(len(recovery["selected49"]) == 49, "original49 manifest")
        for old in recovery["selected49"]:
            raw, row = pinned(QUALIFICATION_ROOT / old["path"], old)
            row["relative_path"] = old["path"]
            result["qualification_files"].append(row)
        check(sum(row["bytes"] for row in result["qualification_files"]) == 9995714, "qualification bytes")
        result["qualification_recovery_receipt"] = recovery_record
        for expected in inputs["required_external_tools"]:
            requested = Path(expected["requested_path"])
            resolved = requested.resolve(strict=True)
            check(str(resolved) == expected["path"], "fixed resolved tool path")
            raw, row = pinned(resolved, expected)
            row["role"], row["requested_path"] = expected["role"], str(requested)
            result["external_tools"].append(row)
        physical = {}
        for row in result["task_files"] + result["qualification_files"] + result["external_tools"] + [recovery_record]:
            physical[(row["device"], row["inode"])] = row["allocated_bytes"]
        current = sum(physical.values())
        output_allowance, archive_allowance, reserve = 20 * 1024 ** 2, 60 * 1024 ** 2, 10 * 1024 ** 2
        planned_total = current + output_allowance + archive_allowance + reserve
        quota = 128 * 1024 ** 2
        space = os.statvfs(ROOT)
        available = space.f_bavail * space.f_frsize
        check(planned_total <= quota, "whole input/output/archive/reserve budget <=128MiB")
        check(available >= quota + reserve, "available space floor plus reserve")
        result["physical_budget"] = {
            "distinct_current_regular_files": len(physical), "current_allocated_bytes": current,
            "future_output_and_temporary_allowance_bytes": output_allowance,
            "future_compressed_archive_and_Base64_allowance_bytes": archive_allowance,
            "reserve_bytes": reserve, "planned_total_bytes": planned_total,
            "inventory_budget_bytes": quota, "available_bytes_at_check": available,
            "scope": "Inventory admission, not a runtime quota. Output allowance covers bounded streams, objects, compiler/source copies and report temporaries. Archive allowance covers later compressed output/Base64 and receipts, without copying original49 or creating a separate raw tar file."}
        result["status"] = "PASS"
        result["task_file_count"] = len(result["task_files"])
        result["qualification_file_count"] = len(result["qualification_files"])
        result["external_tool_count"] = len(result["external_tools"])
        result["all_source_and_tool_pins_equal"] = True
        result["scope"] = "Data-only current observation; no candidate import/execution, compiler/native/guest. ROOT owns future candidate execution and unchanged-input/freshness admission."
    except BaseException as exc:
        result["status"] = "FAIL"
        result["first_error"] = {"type": type(exc).__name__, "message": str(exc)}
    raw = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    check(len(raw) < 1024 ** 2, "preflight report cap")
    with REPORT.open("xb") as stream:
        stream.write(raw)
    print(json.dumps({"status": result["status"], "report": str(REPORT),
                      "task_files": len(result["task_files"]),
                      "qualification_files": len(result["qualification_files"]),
                      "external_tools": len(result["external_tools"]),
                      "candidate_calls": 0}, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
