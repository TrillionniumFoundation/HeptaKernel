# SPDX-License-Identifier: GPL-2.0-only
"""Pure-file provenance for exact Linux itimerspec64_valid; no build or target API."""
from __future__ import annotations

import argparse
import hashlib
import json
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = "compatibility/native-linux-itimerspec64-valid-v1-linux-source-lock.json"
SOURCE = "tests/linux_itimerspec64_valid_v1_reference.c"
CHECKER = "tests/linux_itimerspec64_valid_v1_reference.py"
TESTS = "tests/test_linux_itimerspec64_valid_v1_reference.py"
PREFIX = "tests/linux_reference/itimerspec64_valid_v1_locked/"
LINUX_REPOSITORY = "gregkh/linux"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
LOCK_SCHEMA = "heptakernel.native-linux-itimerspec64-valid-v1-linux-source-lock.v1"
LOCK_SHA256 = "32e54b5db3bf8ba3938120b0c6a1a9c6d274f9ed49c51a96d278f13ecaa716d8"
EXPORTS = ("oracle_itimerspec64_valid",)
REQUIRED_FLAGS = (
    "-std=gnu11", "-m64", "-O2", "-fPIC", "-shared", "-fvisibility=hidden",
    "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables",
    "-fno-asynchronous-unwind-tables", "-fno-strict-aliasing",
    "-fno-strict-overflow", "-nostdinc", "-nostdlib",
    "-Wl,--no-undefined", "-Wl,--build-id=none",
)
FILE_PINS = (
    ("include/linux/stddef.h", 6009, "be64ec13fdb2d724c1830ebcd04854612ccab9593e2d829011c8352f73a378b2", "e1851c50c89b521437492c28b18c966e23fd08d6"),
    ("include/linux/time.h", 3216, "1632adf829e28c143aa9bd4cfd4a100d57c2b22b7f13e069f6dae545a2dc1c98", "16cf4522d6f338176f1fa753360e8bdec2c7bc8d"),
    ("include/linux/time64.h", 4793, "4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1", "9934331c7b86b7fb981c7aec0494ac2f5e72977e"),
    ("include/linux/types.h", 7039, "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6", "53e0adca4b9fb516e5b7bbcaadeced855fa567b2"),
    ("include/uapi/asm-generic/int-ll64.h", 879, "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc", "1ed06964257c384b9a8cb0df90a650d043f8f232"),
    ("include/vdso/time64.h", 426, "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834", "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb"),
)
REGION_PINS = (
    ("__s64", "include/uapi/asm-generic/int-ll64.h", 627, 677, 30, 30, "3c1ee01ae97aed660202832898833e95f1d6eebf626b0bd10481aee2a34c3f59", 645, 695),
    ("time64_t", "include/linux/time64.h", 140, 164, 8, 8, "b5d9e75397e16f29128f31d4bc55e8783ede59eeb2fd456e4a5b1f15845a3b7a", 734, 758),
    ("bool", "include/linux/types.h", 779, 801, 34, 34, "f971f1ab213782f2d089f1467d252815eb177f18ee54a24b87a8abf5b200cc74", 793, 815),
    ("false_true", "include/linux/stddef.h", 158, 190, 10, 13, "fc7564fdae63a2e870bd01a714d56f49d1a5cfe709931b648e1b93ff5f941f38", 856, 888),
    ("NSEC_PER_SEC", "include/vdso/time64.h", 286, 319, 11, 11, "97da7f3a68caaff880febf2af594709884bccdbc0d2ce0c0ebc1edad429b5885", 931, 964),
    ("struct_timespec64", "include/linux/time64.h", 220, 312, 13, 16, "245087ba9b503ac27d377861a5d760b984484b3f03fb408abfd5ae0bc38b9096", 1012, 1104),
    ("struct_itimerspec64", "include/linux/time64.h", 313, 399, 18, 21, "8285e4457a5b51a353357e9f97bbde69585276c3eb350b0f778d0863a7e7e546", 1154, 1240),
    ("timespec64_valid", "include/linux/time64.h", 2534, 2803, 97, 106, "1bc49c922a4435c794423626cc3263519674c8fc8ef58c1b7c239ef9554c83c3", 1287, 1556),
    ("itimerspec64_valid", "include/linux/time.h", 1854, 2045, 62, 69, "d94623c872c237e7ebcfb3d1e338c6c2fe2eaf72b637207d4dc5bf57f789b5c8", 1605, 1796),
)
EXPECTED_LAYOUT = {
    "architecture": "x86_64", "endianness": "little", "byte_bits": 8,
    "int_bits": 32, "long_bits": 64, "unsigned_long_bits": 64,
    "long_long_bits": 64, "pointer_bits": 64,
    "bool_bytes": 1, "bool_alignment": 1,
    "timespec64_size": 16, "timespec64_alignment": 8,
    "timespec64_offsets": {"tv_sec": 0, "tv_nsec": 8},
    "itimerspec64_size": 32, "itimerspec64_alignment": 8,
    "itimerspec64_offsets": {"it_interval": 0, "it_value": 16},
    "padding": [],
}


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
                raise ValueError("Duplicate JSON key: " + key)
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=pairs)


def _root(root):
    selected = ROOT if root is None else Path(root)
    _require(stat.S_ISDIR(selected.lstat().st_mode), "Source root is not a real directory")
    return selected


def _under(root, relative):
    _require(type(relative) is str and relative and "\\" not in relative,
             "Invalid source path")
    parts = relative.split("/")
    _require(all(part not in ("", ".", "..") for part in parts), "Escaping source path")
    path = root
    for part in parts[:-1]:
        path = path / part
        _require(stat.S_ISDIR(path.lstat().st_mode), "Source directory is not a real directory")
    return path / parts[-1]


def _read_regular(path):
    path = Path(path)
    mode = path.lstat().st_mode
    _require(stat.S_ISREG(mode), "Not a regular original source: " + str(path))
    return path.read_bytes(), stat.S_IMODE(mode)


def _file(path, wanted):
    data, mode = _read_regular(path)
    _require(len(data) == wanted["bytes"] and _sha(data) == wanted["sha256"] and
             _git(data) == wanted["git_blob"] and mode == wanted["mode"],
             "Complete source identity changed: " + str(path))
    return data


def c_signatures():
    return {EXPORTS[0]: {
        "parameters": ["readonly-itimerspec64-pointer"],
        "result": "bool",
    }}


def _load_lock(root):
    raw, mode = _read_regular(_under(root, LOCK))
    _require(mode == 0o644 and _sha(raw) == LOCK_SHA256, "Pinned original-C source lock changed")
    lock = _strict(raw)
    _require(lock.get("schema") == LOCK_SCHEMA and
             lock.get("repository") == LINUX_REPOSITORY and
             lock.get("commit") == LINUX_COMMIT and lock.get("version") == "7.3.4",
             "Original Linux baseline changed")
    files = lock.get("files", [])
    _require(len(files) == 6 and lock.get("whole_file_count") == 6 and
             lock.get("whole_bytes") == 22362, "Complete original inventory changed")
    observed = tuple((row.get("upstream_path"), row.get("bytes"), row.get("sha256"),
                      row.get("git_blob")) for row in files)
    _require(observed == FILE_PINS, "Complete original pins changed")
    for row in files:
        upstream = row["upstream_path"]
        _require(row.get("local_path") == PREFIX + upstream and row.get("mode") == 0o644 and
                 row.get("url") == "https://github.com/" + LINUX_REPOSITORY +
                 "/blob/" + LINUX_COMMIT + "/" + upstream,
                 "Original source path/profile binding changed")
    _require(lock.get("region_count") == 9 and lock.get("region_bytes") == 799 and
             len(lock.get("regions", [])) == 9, "Exact definition inventory changed")
    observed = tuple((row.get("name"), row.get("upstream_path"), row.get("start_byte"),
                      row.get("end_byte"), row.get("start_line"), row.get("end_line"),
                      row.get("sha256"), row.get("tu_start"), row.get("tu_end"))
                     for row in lock["regions"])
    _require(observed == REGION_PINS, "Exact source/TU region pins changed")
    profile = lock.get("profile", {})
    _require({key: profile.get(key) for key in EXPECTED_LAYOUT} == EXPECTED_LAYOUT,
             "Original LP64 layout changed")
    bridge = lock.get("bridge_scope", {})
    _require(bridge.get("export") == EXPORTS[0] and
             bridge.get("declaration") ==
             "bool oracle_itimerspec64_valid(const struct itimerspec64 *its)" and
             bridge.get("parameters") == c_signatures()[EXPORTS[0]]["parameters"] and
             bridge.get("result") == "bool" and
             bridge.get("actual_call") == "return itimerspec64_valid(its);" and
             bridge.get("ctypes_parameters") == ["c_void_p"] and
             bridge.get("ctypes_result") == "c_bool" and
             bridge.get("c_input_alignment") == 8 and bridge.get("c_input_bytes") == 32 and
             bridge.get("c_writes") == 0 and
             bridge.get("whole_linux_header_compilation") is False and
             bridge.get("transitive_kernel_include_closure") is False and
             bridge.get("isolated_active_definition_closure_complete") is True,
             "Genuine original-C bridge contract changed")
    domain = lock.get("integer_domain", {})
    _require(domain.get("all_zero_valid") is True and
             domain.get("int64_max_seconds_valid") is True and
             domain.get("normal_validation_only") is True and
             domain.get("strict_or_settod_limit_applied") is False and
             domain.get("overflow_arithmetic") is False,
             "Normal-valid finite-width contract changed")
    _require(lock.get("required_future_flags") == list(REQUIRED_FLAGS),
             "Future original-C build profile changed")
    declared = lock.get("declarations_only", {})
    names = ("source_checks_executed", "C_compilations", "C_target_calls",
             "HIA_compilations", "HIA_target_calls", "library_loads",
             "decoder_processes", "guest_executions")
    _require(set(declared) == set(names) and
             all(type(declared[name]) is int and declared[name] == 0 for name in names) and
             lock.get("default_runtime_integrated") is False and
             lock.get("full_linux_acceptance") == "HOLD",
             "Prepared source was relabeled as execution")
    return lock


def source_paths(root=None):
    selected = _root(root)
    lock = _load_lock(selected)
    return sorted({_under(selected, path) for path in
                   (LOCK, SOURCE, CHECKER, TESTS, *(row["local_path"] for row in lock["files"]))})


def _verified(root):
    selected = _root(root)
    lock = _load_lock(selected)
    originals = {}
    for row in lock["files"]:
        raw = _file(_under(selected, row["local_path"]), row)
        _require(raw.splitlines()[0].decode("ascii") == row["notice"],
                 "Original notice changed")
        originals[row["upstream_path"]] = raw
    spec = lock["translation_unit"]
    _require(spec.get("path") == SOURCE and spec.get("mode") == 0o644 and
             spec.get("status") == "C_SOURCE_ONLY_UNCOMPILED" and
             spec.get("bytes") == 3572 and
             spec.get("sha256") == "f9d586dc79c36406f2079803ffd208c9352bb2873d9637afe9be0602a3f3cf80" and
             spec.get("git_blob") == "ffa7dbed61e83ed5d0fb966cf32e6881e9ebe8f0",
             "Original translation-unit identity changed")
    result = spec["preamble"].encode("ascii")
    _require(result.startswith(b"/* SPDX-License-Identifier: GPL-2.0-only */\n"),
             "Reference license notice changed")
    total = 0
    for region in lock["regions"]:
        original = originals[region["upstream_path"]]
        start, end = region["start_byte"], region["end_byte"]
        raw = original[start:end]
        _require(region["local_path"] == PREFIX + region["upstream_path"] and
                 0 <= start < end <= len(original) and
                 raw == region["text"].encode("ascii") and
                 len(raw) == region["bytes"] and _sha(raw) == region["sha256"],
                 "Exact original region changed: " + region["name"])
        _require(original[:start].count(b"\n") + 1 == region["start_line"] and
                 original[:end].count(b"\n") == region["end_line"],
                 "Original line mapping changed")
        result += spec["region_separator"].replace("NAME", region["name"]).encode("ascii")
        _require(len(result) == region["tu_start"], "Original TU start mapping changed")
        result += raw
        _require(len(result) == region["tu_end"], "Original TU end mapping changed")
        total += len(raw)
    result += spec["wrapper"].encode("ascii")
    _require(total == 799 and b"#include" not in result,
             "Isolated definition closure changed")
    _require(_file(_under(selected, SOURCE), spec) == result,
             "Translation unit is not exact original-region assembly")
    return lock, originals, result


def reference_source(root=None):
    """Return the complete verified C source bytes; never compile or load them."""
    return _verified(root)[2]


def verify_sources(root=None):
    """Verify retained original bytes and source maps only."""
    lock, originals, result = _verified(root)
    return {
        "schema": "heptakernel.native-linux-itimerspec64-valid-v1-reference-source.v1",
        "status": "SOURCE_PASS",
        "scope": "EXACT_ORIGINAL_SOURCE_AND_FILE_ONLY_PROVENANCE",
        "linux_repository": LINUX_REPOSITORY, "linux_commit": LINUX_COMMIT,
        "whole_files": len(originals), "whole_bytes": sum(map(len, originals.values())),
        "exact_regions": len(lock["regions"]), "exact_region_bytes": lock["region_bytes"],
        "translation_unit_bytes": len(result), "translation_unit_sha256": _sha(result),
        "translation_unit_git_blob": _git(result),
        "exports": list(EXPORTS), "signatures": c_signatures(),
        "required_future_flags": list(REQUIRED_FLAGS),
        "C_compilations": 0, "C_target_calls": 0,
        "HIA_compilations": 0, "HIA_target_calls": 0, "source_VM_calls": 0,
        "library_loads": 0, "decoder_processes": 0, "guest_executions": 0,
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    report = verify_sources()
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
