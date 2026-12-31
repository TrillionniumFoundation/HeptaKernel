# SPDX-License-Identifier: GPL-2.0-only
"""Pure-file provenance for exact Linux time64_to_tm; no compiler or target API."""
from __future__ import annotations
import argparse
import hashlib
import json
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = "compatibility/native-linux-timeconv-v1-linux-source-lock.json"
SOURCE = "tests/linux_timeconv_v1_reference.c"
LINUX_REPOSITORY = "gregkh/linux"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
LOCK_SHA256 = "c1199d90c70179027dc3f71e300d488b86c775dfa03d3d6c378ed512713b1247"
EXPORTS = ("oracle_time64_to_tm",)
REQUIRED_FLAGS = (
    "-std=gnu11", "-m64", "-O2", "-fPIC", "-shared", "-fvisibility=hidden",
    "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables",
    "-fno-asynchronous-unwind-tables", "-fno-strict-aliasing",
    "-fno-strict-overflow", "-nostdinc", "-nostdlib",
    "-Wl,--no-undefined", "-Wl,--build-id=none",
)


def _require(value, message):
    if not value:
        raise ValueError(message)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _git(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def _strict(data):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=pairs)


def c_signatures():
    return {EXPORTS[0]: {
        "parameters": ["signed-long-long64", "signed-int32", "mutable-void-pointer"],
        "result": "void",
    }}


def source_paths():
    lock = _strict((ROOT / LOCK).read_bytes())
    return sorted({
        ROOT / LOCK, ROOT / SOURCE, Path(__file__).resolve(),
        ROOT / "tests/test_linux_timeconv_v1_reference.py",
        ROOT / "src/linux_timeconv_v1.hepta.LICENSE",
        *(ROOT / item["local_path"] for item in lock["files"]),
    })


def _file(path, wanted):
    path = Path(path)
    mode = path.lstat().st_mode
    _require(stat.S_ISREG(mode), "Not a regular original source: " + str(path))
    data = path.read_bytes()
    _require(len(data) == wanted["bytes"] and _sha(data) == wanted["sha256"] and
             _git(data) == wanted["git_blob"] and stat.S_IMODE(mode) == wanted["mode"],
             "Complete source identity changed: " + str(path))
    return data


def check():
    locked = (ROOT / LOCK).read_bytes()
    _require(_sha(locked) == LOCK_SHA256, "Pinned original-C source lock changed")
    lock = _strict(locked)
    _require(lock["schema"] == "heptakernel.native-linux-timeconv-v1-linux-source-lock.v1" and
             lock["repository"] == LINUX_REPOSITORY and lock["commit"] == LINUX_COMMIT,
             "Original Linux baseline changed")
    _require(len(lock["files"]) == 18 and len(lock["regions"]) == 21 and
             lock["region_count"] == 21 and lock["region_bytes"] == 4365,
             "Original definition inventory changed")
    originals = {}
    paths = set()
    for item in lock["files"]:
        path = item["upstream_path"]
        _require(path not in originals and item["local_path"] not in paths,
                 "Duplicate complete original")
        paths.add(item["local_path"])
        originals[path] = _file(ROOT / item["local_path"], item)
    notice = lock["notice"]
    notice_bytes = originals[notice["source"]][:notice["bytes"]]
    _require(notice["start_byte"] == 0 and notice_bytes == notice["text"].encode() and
             _sha(notice_bytes) == notice["sha256"], "Original LGPL notice changed")
    spec = lock["translation_unit"]
    result = spec["preamble"].encode()
    _require(result.startswith(notice_bytes), "Reference omitted original notice")
    names = []
    total = 0
    for region in lock["regions"]:
        raw = originals[region["upstream_path"]]
        selected = raw[region["start_byte"]:region["end_byte"]]
        _require(selected == region["text"].encode() and len(selected) == region["bytes"] and
                 _sha(selected) == region["sha256"], "Exact region changed: " + region["name"])
        _require(raw[:region["start_byte"]].count(b"\n") + 1 == region["start_line"] and
                 raw[:region["end_byte"]].count(b"\n") == region["end_line"],
                 "Original line binding changed")
        _require(region["local_path"] in paths and region["name"] not in names,
                 "Region source/name binding changed")
        result += spec["region_separator"].replace("NAME", region["name"]).encode()
        _require(len(result) == region["tu_start"], "Original TU start changed")
        result += selected
        _require(len(result) == region["tu_end"], "Original TU end changed")
        names.append(region["name"])
        total += len(selected)
    result += spec["wrapper"].encode()
    _require(total == 4365 and names[-1] == "time64_to_tm", "Original region order changed")
    _require(_file(ROOT / SOURCE, spec) == result, "Translation unit is not exact assembly")
    _require(lock["profile"]["tm_size"] == 40 and lock["profile"]["tm_alignment"] == 8 and
             lock["profile"]["tm_padding"] == [[20, 24]] and
             lock["profile"]["bits_per_long"] == 64,
             "Original LP64 layout changed")
    _require(lock["bridge_scope"]["result"] == "void" and
             lock["bridge_scope"]["parameters"] == c_signatures()[EXPORTS[0]]["parameters"] and
             lock["bridge_scope"]["isolated_active_definition_closure_complete"] is True,
             "C bridge contract changed")
    return {
        "schema": "heptakernel.native-linux-timeconv-v1-reference-source.v1",
        "status": "SOURCE_PASS",
        "linux_repository": LINUX_REPOSITORY,
        "linux_commit": LINUX_COMMIT,
        "whole_files": 18,
        "whole_bytes": sum(len(value) for value in originals.values()),
        "exact_regions": 21, "exact_region_bytes": total,
        "original_notice_bytes": len(notice_bytes),
        "translation_unit_bytes": len(result),
        "translation_unit_sha256": _sha(result),
        "exports": list(EXPORTS), "signatures": c_signatures(),
        "required_future_flags": list(REQUIRED_FLAGS),
        "C_compilations": 0, "C_target_calls": 0,
        "HIA_compilations": 0, "HIA_target_calls": 0, "guest_executions": 0,
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    report = check()
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
