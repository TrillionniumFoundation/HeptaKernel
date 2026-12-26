#!/usr/bin/env python3
"""Archive two existing aggregate-boundary SOURCE raw files. No subject execution."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import traceback
import zlib

BASE_SHA256 = "9abed39f0e645f6bc2f93ab3f57928d86efd86848f9d636514acdb86b9ccd406"
INPUT_SCHEMA = "heptakernel.task-aggregate-boundary-source-raw-archive.inputs.v1"
REPORT_SCHEMA = "heptakernel.task-aggregate-boundary-source-raw-archive.actual.v1"
SOURCE_SCHEMA = "heptakernel.task-aggregate-owner-boundary-source.actual-report.v1"
SOURCE_FILES = (("boundary-cases.jsonl", 68),
                ("boundary-checks.jsonl", 68))
CHUNK_BYTES = 1048576
MAX_PIN_BYTES = 65536
MAX_REPORT_BYTES = 1048576
SOURCE_IDENTITIES = {
    "source_identity": {
        "bytes": 116990,
        "sha256": "b5e25b8a5ef971d43bed6ab24ad3c7921190ade08d1292508ffab7a66e655600",
        "git_blob": "61e004b33c91a8a4e34abd02273dd14a0f01aa49"
    },
    "consumer_identity": {
        "bytes": 41198,
        "sha256": "c246d5c8884de1a53bde28603a10cccebaae5f2e8fb00d84e42e5e3c9ed6bdc6",
        "git_blob": "7704818d957f205892305e6d6560899382b31ce8"
    },
    "selection_identity": {
        "bytes": 1439,
        "sha256": "fae11f128884972a1ea41d870fe1da0584af7d77d70b1304ad394d12194bff55",
        "git_blob": "bc104d30cd76f4f1248d1f5fb096568178dde732"
    },
    "fixture_identity": {
        "bytes": 484786,
        "sha256": "79838ce9e5f1e7f0cd6430f2e4fc21b33c4c1f4ce1752b0ceb3665a6a687ddec",
        "git_blob": "d9bcc3e899a61cb6a6130a0bd331d22e092a31aa"
    },
    "driver_identity": {
        "bytes": 41962,
        "sha256": "32a005d4df2d23c6a52ade5524e52cc32b79c0595482b7040825017ca50f7786",
        "git_blob": "dddada14a637ba0b556c088e9c541ac02455d793"
    }
}
SOURCE_REPORT_KEYS = [
    "schema",
    "status",
    "last_stage",
    "fatal_error",
    "tests_run",
    "errors",
    "failures",
    "error_details",
    "failure_details",
    "source_identity",
    "consumer_identity",
    "fixture_identity",
    "driver_identity",
    "selection_identity",
    "expected_counts",
    "actual_attempts",
    "actual_returns",
    "observer_passes",
    "observed_outcomes",
    "attempt_summaries",
    "counters",
    "bounds",
    "source_inventory_bounds",
    "files",
    "scope",
    "observer_scope",
    "failure_scope",
    "physical_reclamation_proved",
    "native_or_privileged_qualification"
]
SOURCE_EXPECTED_COUNTS = {
    "fixture_cases": 34,
    "owner_check_accept": 28,
    "owner_check_refuse": 6,
    "rearm_plan_accept": 13,
    "rearm_plan_refuse": 21,
    "subject_calls": 68
}
SOURCE_ENTRIES = ("native_task_aggregate_owner_check_v1", "native_task_aggregate_rearm_plan_v1")
SOURCE_CASE_IDS = [
    "stale-high32-only/request-8",
    "stale-high32-only/request-24",
    "stale-high32-only/request-40",
    "stale-high32-only/request-64",
    "stale-high32-only/request-72",
    "stale-high32-only/request-80",
    "stale-high32-only/request-88",
    "stale-high32-only/request-96",
    "last-safe-registry",
    "registry-one-past-safe",
    "revision-last-increment",
    "child-incarnation-last-increment",
    "child-owner-last-increment",
    "child-tls-MAX-reset-under-new-identities",
    "new-PID-max",
    "new-PID-one-past",
    "fresh-RIP-in-range-but-mismatched",
    "new-RSP-top",
    "new-RSP-bottom",
    "new-RSP-one-above",
    "new-RSP-one-below",
    "context-exact-adjacency",
    "context-page-overlap",
    "context-upper-exclusive-end",
    "stack-top-wrap-rejected",
    "fresh-child-owner-empty-receipts",
    "fresh-child-last-receipt-byte-poison",
    "all-eight-rusage-modular-additions-wrap",
    "maxrss-equal-tie",
    "maxrss-one-bit-wrong",
    "waiting-parent/pointer-0/valid",
    "waiting-parent/pointer-0/binding-mismatch",
    "waiting-parent/pointer-1073758464/valid",
    "waiting-parent/pointer-1073758464/binding-mismatch"
]
SOURCE_EXPECTED_STATUSES = [
    "0",
    "18446744073709551605",
    "0",
    "18446744073709551605",
    "0",
    "18446744073709551605",
    "0",
    "18446744073709551605",
    "0",
    "18446744073709551605",
    "0",
    "18446744073709551605",
    "0",
    "18446744073709551605",
    "0",
    "18446744073709551605",
    "0",
    "0",
    "0",
    "18446744073709551541",
    "0",
    "0",
    "0",
    "0",
    "0",
    "0",
    "0",
    "0",
    "0",
    "0",
    "0",
    "18446744073709551594",
    "0",
    "18446744073709551594",
    "0",
    "0",
    "0",
    "0",
    "0",
    "18446744073709551594",
    "0",
    "18446744073709551594",
    "0",
    "0",
    "18446744073709551611",
    "18446744073709551611",
    "0",
    "0",
    "18446744073709551611",
    "18446744073709551611",
    "0",
    "0",
    "18446744073709551611",
    "18446744073709551611",
    "0",
    "0",
    "0",
    "0",
    "18446744073709551611",
    "18446744073709551611",
    "0",
    "18446744073709551502",
    "18446744073709551611",
    "18446744073709551611",
    "0",
    "18446744073709551502",
    "18446744073709551611",
    "18446744073709551611"
]
SOURCE_EXPECTED_OUTCOMES = {
    "native_task_aggregate_owner_check_v1": {
        "0": 28,
        "18446744073709551611": 6
    },
    "native_task_aggregate_rearm_plan_v1": {
        "0": 13,
        "18446744073709551605": 8,
        "18446744073709551541": 1,
        "18446744073709551594": 4,
        "18446744073709551611": 6,
        "18446744073709551502": 2
    }
}
SOURCE_COUNTER_KEYS = ("parses", "calls", "returns", "instructions", "blocks",
                       "internal_calls", "loads", "stores", "loans_started", "loans_ended")
SOURCE_BOUNDS = {"instruction_fuel": 65536, "block_fuel": 8192, "active_frames": 4,
                 "physical_parameters": 16, "public_physical_parameters": 6,
                 "instructions_per_block": 64}
SOURCE_INVENTORY = {"bytes": 131072, "lines": 4096, "functions": 32, "blocks_per_function": 96}
SOURCE_OUTPUT_NAMES = ("inputs.json", "boundary-cases.jsonl", "boundary-checks.jsonl",
                       "unittest.stdout.txt", "unittest.stderr.txt", "unittest.log")

def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False)


def unique_json(data):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    def no_constant(value):
        raise ValueError("nonfinite JSON constant: " + value)
    return json.loads(data, object_pairs_hook=unique, parse_constant=no_constant)


def identity(data):
    require(type(data) is bytes, "identity requires exact bytes")
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode("ascii") +
                                    b"\0" + data).hexdigest()}


def metadata(info):
    return {"bytes": info.st_size, "mode": stat.S_IMODE(info.st_mode),
            "nlink": info.st_nlink,
            "version": ":".join(str(x) for x in
                (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns))}


def current_metadata(path):
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "existing canonical path without symlinks")
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and
            info.st_nlink == 1, "regular private single-link file")
    return metadata(info)


def validate_pin(pin, relative_path, rows=None):
    expected = {"relative_path", "identity", "mode", "nlink", "version"}
    if rows is not None:
        expected.add("rows")
    require(type(pin) is dict and set(pin) == expected, "exact file-pin shape")
    require(pin["relative_path"] == relative_path, "fixed source relative path and order")
    ident = pin["identity"]
    require(type(ident) is dict and set(ident) == {"bytes", "sha256", "git_blob"},
            "three-field original identity")
    require(type(ident["bytes"]) is int and ident["bytes"] > 0, "positive exact original size")
    require(type(ident["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", ident["sha256"]) and
            type(ident["git_blob"]) is str and re.fullmatch(r"[0-9a-f]{40}", ident["git_blob"]),
            "full lowercase hash identities")
    require(type(pin["mode"]) is int and pin["mode"] == 0o600 and
            type(pin["nlink"]) is int and pin["nlink"] == 1, "fixed private mode and link count")
    require(type(pin["version"]) is str and
            re.fullmatch(r"[0-9]+:[0-9]+:[0-9]+:[0-9]+:[0-9]+", pin["version"]),
            "complete stable version")
    require(int(pin["version"].split(":")[2]) == ident["bytes"], "version size agrees")
    if rows is not None:
        require(type(pin["rows"]) is int and pin["rows"] == rows, "fixed expected LF rows")


def frozen_metadata(path, pin):
    got = current_metadata(path)
    require(got == {"bytes": pin["identity"]["bytes"], "mode": pin["mode"],
                    "nlink": pin["nlink"], "version": pin["version"]},
            "actual source metadata equals frozen pin")
    return got


def open_fixed(path, before):
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and metadata(info) == before,
                "opened descriptor equals complete before metadata")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


class Digest:
    def __init__(self, expected_size):
        require(type(expected_size) is int and expected_size >= 0, "exact expected digest length")
        self.expected_size = expected_size
        self.bytes = 0
        self.lines = 0
        self.crc = 0
        self.sha = hashlib.sha256()
        self.git = hashlib.sha1(b"blob " + str(expected_size).encode("ascii") + b"\0")

    def update(self, chunk):
        require(type(chunk) is bytes, "opaque byte chunk")
        require(self.bytes + len(chunk) <= self.expected_size, "stream does not exceed pinned size")
        self.bytes += len(chunk)
        self.lines += chunk.count(b"\n")
        self.crc = zlib.crc32(chunk, self.crc) & 0xffffffff
        self.sha.update(chunk)
        self.git.update(chunk)

    def finish(self):
        require(self.bytes == self.expected_size, "complete stream length")
        return {"identity": {"bytes": self.bytes, "sha256": self.sha.hexdigest(),
                             "git_blob": self.git.hexdigest()},
                "lines": self.lines, "crc32": self.crc}


def read_source_report(path, pin):
    require(pin["identity"]["bytes"] <= MAX_REPORT_BYTES, "bounded source report")
    before = frozen_metadata(path, pin)
    with open_fixed(path, before) as handle:
        raw = handle.read(MAX_REPORT_BYTES + 1)
        descriptor_after = metadata(os.fstat(handle.fileno()))
    require(identity(raw) == pin["identity"], "complete original source-report bytes")
    after = frozen_metadata(path, pin)
    require(before == descriptor_after == after, "source-report before/descriptor/after stable")
    report = unique_json(raw)
    require(type(report) is dict and set(report) == set(SOURCE_REPORT_KEYS) and
            report.get("schema") == SOURCE_SCHEMA and report.get("status") == "PASS" and
            report.get("last_stage") == "source-tests-completed" and
            report.get("fatal_error") is None, "actual complete supplement SOURCE report")
    require(all(type(report.get(key)) is int for key in
                ("tests_run", "errors", "failures", "actual_attempts", "actual_returns", "observer_passes")) and
            (report["tests_run"], report["errors"], report["failures"]) == (3, 0, 0) and
            report["error_details"] == [] and report["failure_details"] == [],
            "actual three-test success without errors")
    for key, expected in SOURCE_IDENTITIES.items():
        require(report.get(key) == expected, "frozen SOURCE input identity: " + key)
    require(report["expected_counts"] == SOURCE_EXPECTED_COUNTS and
            (report["actual_attempts"], report["actual_returns"], report["observer_passes"]) ==
            (68, 68, 68), "reported two-stream supplement census")
    require(report["bounds"] == SOURCE_BOUNDS and report["source_inventory_bounds"] == SOURCE_INVENTORY,
            "reported original interpreter profile unchanged")
    require(type(report["files"]) is dict and set(report["files"]) == set(SOURCE_OUTPUT_NAMES),
            "actual six-output map; report is written afterwards")
    require(all(type(report[key]) is str for key in ("scope", "observer_scope", "failure_scope")),
            "complete declared report scope strings")
    require(report["native_or_privileged_qualification"] is False and
            report["physical_reclamation_proved"] is False,
            "ordinary SOURCE and logical planning only")

    counters = report["counters"]
    require(type(counters) is dict and set(counters) == set(SOURCE_COUNTER_KEYS) and
            all(type(value) is int and value >= 0 for value in counters.values()),
            "all actual integer SOURCE counters")
    require(all(counters[key] == value for key, value in
                (("parses", 1), ("calls", 68), ("returns", 68), ("stores", 40248))),
            "reported actual SOURCE counter subset")
    summaries = report["attempt_summaries"]
    require(type(summaries) is list and len(summaries) == 68, "all original call summaries")
    summed = {key: 0 for key in SOURCE_COUNTER_KEYS}
    observed = {entry: {} for entry in SOURCE_ENTRIES}
    for ordinal, row in enumerate(summaries):
        require(type(row) is dict and set(row) ==
                {"call_ordinal", "id", "entry", "returned", "counter_delta",
                 "observer_passed", "status_u64"}, "complete ordinary call summary")
        entry = SOURCE_ENTRIES[ordinal % 2]
        require(type(row["call_ordinal"]) is int and row["call_ordinal"] == ordinal and
                row["id"] == SOURCE_CASE_IDS[ordinal // 2] and row["entry"] == entry and
                row["returned"] is True and row["observer_passed"] is True and
                row["status_u64"] == SOURCE_EXPECTED_STATUSES[ordinal],
                "exact fixed fixture/entry/result identity")
        delta = row["counter_delta"]
        require(type(delta) is dict and set(delta) == set(SOURCE_COUNTER_KEYS) and
                all(type(value) is int and value >= 0 for value in delta.values()),
                "complete actual per-call integer counter delta")
        require((delta["parses"], delta["calls"], delta["returns"]) == (0, 1, 1) and
                0 < delta["instructions"] <= SOURCE_BOUNDS["instruction_fuel"] and
                0 < delta["blocks"] <= SOURCE_BOUNDS["block_fuel"] and
                delta["loans_started"] == delta["loans_ended"],
                "ordinary returned call within unchanged reported budgets")
        expected_stores = 3096 if ordinal % 2 == 1 and row["status_u64"] == "0" else 0
        require(delta["stores"] == expected_stores, "reported rejection/success byte-store count")
        for key, value in delta.items():
            summed[key] += value
        statuses = observed[entry]
        statuses[row["status_u64"]] = statuses.get(row["status_u64"], 0) + 1
    summed["parses"] += 1
    require(summed == counters, "all68 reported deltas plus one subject parse")
    require(type(report["observed_outcomes"]) is dict and
            all(type(statuses) is dict and all(type(value) is int and value >= 0
                for value in statuses.values()) for statuses in report["observed_outcomes"].values()) and
            observed == report["observed_outcomes"] == SOURCE_EXPECTED_OUTCOMES,
            "all exact reported per-export outcomes")
    # This validates the original report binding/census only. Raw-record
    # semantic replay remains a separate reader; this program never reruns it.
    return report, {"relative_path": pin["relative_path"], "identity": pin["identity"],
                    "before": before, "descriptor_after": descriptor_after, "after": after}


def stable_compressed_identity(path):
    before = current_metadata(path)
    digest = Digest(before["bytes"])
    with open_fixed(path, before) as handle:
        while True:
            chunk = handle.read(CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
        descriptor_after = metadata(os.fstat(handle.fileno()))
    after = current_metadata(path)
    require(before == descriptor_after == after, "complete gzip hash uses one stable file")
    return {"identity": digest.finish()["identity"], "before": before,
            "descriptor_after": descriptor_after, "after": after}


def archive_one(base, output, pin):
    source = base / pin["relative_path"]
    target = output / (source.name + ".gz")
    before = frozen_metadata(source, pin)
    digest = Digest(pin["identity"]["bytes"])
    with open_fixed(source, before) as raw:
        fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as sink:
            with gzip.GzipFile(filename="", mode="wb", fileobj=sink,
                               compresslevel=6, mtime=0) as archive:
                while True:
                    chunk = raw.read(CHUNK_BYTES)
                    if not chunk:
                        break
                    digest.update(chunk)
                    archive.write(chunk)
            sink.flush()
            os.fsync(sink.fileno())
            target_after_write = metadata(os.fstat(sink.fileno()))
        descriptor_after = metadata(os.fstat(raw.fileno()))
    original = digest.finish()
    after = frozen_metadata(source, pin)
    require(before == descriptor_after == after, "raw before/descriptor/after stable")
    require(original["identity"] == pin["identity"] and original["lines"] == pin["rows"],
            "complete raw identity and LF count")

    compressed_before = stable_compressed_identity(target)
    require(compressed_before["before"] == target_after_write, "gzip has not changed since creation")
    restored_digest = Digest(pin["identity"]["bytes"])
    with open_fixed(target, compressed_before["after"]) as compressed:
        with gzip.GzipFile(fileobj=compressed, mode="rb") as decoded:
            while True:
                chunk = decoded.read(CHUNK_BYTES)
                if not chunk:
                    break
                restored_digest.update(chunk)
        compressed.seek(-8, os.SEEK_END)
        footer = compressed.read(8)
        require(len(footer) == 8, "complete gzip footer")
        crc32, isize = struct.unpack("<II", footer)
        inflate_descriptor_after = metadata(os.fstat(compressed.fileno()))
    restored = restored_digest.finish()
    require(restored == original, "full inflated size/SHA/Git/LF/CRC equals original stream")
    require(crc32 == original["crc32"] and isize == (original["identity"]["bytes"] & 0xffffffff),
            "gzip footer CRC32 and ISIZE agree")
    compressed_after = stable_compressed_identity(target)
    require(compressed_before == compressed_after and
            inflate_descriptor_after == compressed_before["after"],
            "whole gzip identity and complete version unchanged across inflate")
    final_source = frozen_metadata(source, pin)
    require(final_source == before, "source remains the frozen original after verification")
    return {"source_relative_path": pin["relative_path"], "source_identity": pin["identity"],
            "source_before": before, "source_descriptor_after": descriptor_after,
            "source_after": after, "source_final": final_source,
            "source_lines": original["lines"], "source_crc32": original["crc32"],
            "gzip_relative_path": target.name, "gzip_identity": compressed_before["identity"],
            "gzip_hash_before_inflate": compressed_before,
            "gzip_hash_after_inflate": compressed_after,
            "gzip_inflate_descriptor_after": inflate_descriptor_after,
            "gzip_footer": {"crc32": crc32, "isize": isize},
            "inflated": restored,
            "git_identity_scope": "computed byte identity; no Git CREATE performed"}


def main():
    require(len(sys.argv) == 3, "base and actual stdin SHA256 arguments")
    raw_base, stdin_sha256 = sys.argv[1], sys.argv[2]
    base = Path(raw_base)
    require(str(base) == raw_base and base.is_absolute() and base.resolve(strict=True) == base and
            base.name == "task-aggregate-owner-boundary-supplement-v1-source-r1" and base.is_dir(),
            "fixed existing canonical aggregate base")
    require(hashlib.sha256(raw_base.encode("utf-8")).hexdigest() == BASE_SHA256,
            "fixed aggregate base identity")
    require(re.fullmatch(r"[0-9a-f]{64}", stdin_sha256), "actual stdin SHA256 bound by frozen request")
    pin_raw = sys.stdin.buffer.read(MAX_PIN_BYTES + 1)
    require(0 < len(pin_raw) <= MAX_PIN_BYTES and
            hashlib.sha256(pin_raw).hexdigest() == stdin_sha256, "complete frozen explicit stdin bytes")
    pins = unique_json(pin_raw)
    require(type(pins) is dict and set(pins) == {"schema", "source_report", "files"} and
            pins["schema"] == INPUT_SCHEMA, "exact aggregate archive input contract")
    validate_pin(pins["source_report"], "source-controls-r1/report.json")
    require(type(pins["files"]) is list and len(pins["files"]) == 2, "exactly two original supplement streams")
    for pin, (name, rows) in zip(pins["files"], SOURCE_FILES):
        validate_pin(pin, "source-controls-r1/" + name, rows)
    report, source_report_capture = read_source_report(base / pins["source_report"]["relative_path"],
                                                      pins["source_report"])
    require(type(report.get("files")) is dict, "actual SOURCE file map")
    original_before = {}
    for pin, (name, rows) in zip(pins["files"], SOURCE_FILES):
        path = base / pin["relative_path"]
        expected_report_record = {"path": str(path), "identity": pin["identity"], "mode": pin["mode"]}
        require(report["files"].get(name) == expected_report_record,
                "actual report and actual raw metadata pin agree: " + name)
        original_before[name] = frozen_metadata(path, pin)

    output = base / "source-raw-gzip-archive-r1"
    require(not os.path.lexists(str(output)), "fresh archive directory must be absent")
    os.umask(0o077)
    output.mkdir(mode=0o700, exist_ok=False)
    output_before = output.lstat()
    require(stat.S_ISDIR(output_before.st_mode) and stat.S_IMODE(output_before.st_mode) == 0o700 and
            output.resolve(strict=True) == output, "created private canonical output directory")
    archives = [archive_one(base, output, pin) for pin in pins["files"]]
    original_after = {name: frozen_metadata(base / pin["relative_path"], pin)
                      for pin, (name, rows) in zip(pins["files"], SOURCE_FILES)}
    report_after = frozen_metadata(base / pins["source_report"]["relative_path"], pins["source_report"])
    require(original_before == original_after and
            report_after == source_report_capture["before"], "all original metadata unchanged")
    result = {"schema": REPORT_SCHEMA, "status": "LOSSLESS_ARCHIVE_PASS",
              "input_pin_identity": identity(pin_raw), "source_report": source_report_capture,
              "source_report_after_all_archives": report_after,
              "original_before": original_before, "original_after": original_after,
              "files": archives,
              "total_raw_bytes": sum(x["source_identity"]["bytes"] for x in archives),
              "total_gzip_bytes": sum(x["gzip_identity"]["bytes"] for x in archives),
              "total_lines": sum(x["source_lines"] for x in archives),
              "method": {"compression": "stdlib gzip", "level": 6, "mtime": 0,
                         "filename": "", "chunk_bytes": CHUNK_BYTES,
                         "verification": "complete SHA256/Git/size/LF/CRC32/ISIZE; no direct memcmp"},
              "independent_raw_semantic_validation": False, "git_archive_complete": False,
              "source_or_native_reexecuted": False}
    report_raw = (canonical(result) + "\n").encode("utf-8")
    destination = output / "report.json"
    fd = os.open(str(destination), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(report_raw)
        handle.flush()
        os.fsync(handle.fileno())
    directory_fd = os.open(str(output), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    print(canonical({"status": result["status"], "files": 2, "rows": result["total_lines"],
                     "raw_bytes": result["total_raw_bytes"], "gzip_bytes": result["total_gzip_bytes"],
                     "report": str(destination), "report_identity": identity(report_raw)}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        traceback.print_exc()
        raise SystemExit(1)
