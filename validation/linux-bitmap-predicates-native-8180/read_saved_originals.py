#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the closed bitmap-predicate campaign as bytes; never enter HIA or native code."""
from pathlib import Path, PurePosixPath
import gzip
import hashlib
import io
import json
import stat
import tarfile

ROOT = Path("/tmp/heptakernel-8180-bitmap-predicates-native-01")
MAX_FILE = 64 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024

def need(value, message):
    if not value:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def read(path):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink() and before.st_nlink == 1 and
         before.st_size <= MAX_FILE, "bounded ordinary original")
    raw = path.read_bytes()
    after = path.lstat()
    need((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
         (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) and
         len(raw) == after.st_size, "stable whole original")
    return raw, {**identity(raw), "mode": stat.S_IMODE(after.st_mode)}

def review():
    packed = read(ROOT / "originals.tar.gz")[0]
    custody_raw = read(ROOT / "custody.json")[0]
    custody = json.loads(custody_raw)
    need(identity(packed) == custody["archive"] and len(packed) < 32 * 1024 * 1024,
         "whole fixed gzip")
    tarraw = gzip.decompress(packed)
    need(len(tarraw) <= MAX_FILE and identity(tarraw) == custody["uncompressed_TAR"],
         "whole expanded TAR and gzip EOF/CRC")
    originals = {}
    with tarfile.open(fileobj=io.BytesIO(tarraw), mode="r:") as archive:
        for member in archive:
            p = PurePosixPath(member.name)
            need(member.isfile() and not member.pax_headers and member.name not in originals and
                 not p.is_absolute() and ".." not in p.parts and p.as_posix() == member.name,
                 "unique regular original member")
            need(member.name in custody["members"] and member.size <= MAX_FILE and
                 member.size == custody["members"][member.name]["bytes"], "exact member extent")
            raw = archive.extractfile(member).read()
            local, observed = read(ROOT / member.name)
            wanted = custody["members"][member.name]
            need(raw == local and observed == wanted and
                 {**identity(raw), "mode": member.mode} == wanted, "complete local/archive bytes and mode")
            originals[member.name] = raw
    need(set(originals) == set(custody["members"]) and len(originals) == 88, "all88 originals")
    actual_paths = set()
    actual_bytes = 0
    for path in ROOT.rglob("*"):
        need(not path.is_symlink(), "no runtime symlink")
        if path.is_dir():
            continue
        raw, row = read(path)
        actual_paths.add(str(path.relative_to(ROOT)))
        actual_bytes += len(raw)
    need(actual_paths == set(originals) | {"originals.tar.gz", "custody.json"},
         "no missing or unexplained retained local file")
    tools = {}
    for row in custody["actual_external_tools"]:
        need(row["path"] not in tools, "unique physical external tool")
        raw, actual = read(Path(row["path"]))
        need(actual == {key: row[key] for key in actual}, "whole measured external tool reread")
        tools[row["path"]] = actual
    total = actual_bytes + sum(row["bytes"] for row in tools.values())
    need(total <= MAX_TOTAL and total == custody["budget_before_receipt"]["physical_bytes"] + len(custody_raw),
         "complete original physical budget including final custody")
    report = json.loads(originals["output/report.json"])
    need(identity(originals["output/report.json"]) == custody["report"] and
         report["status"] == "LINUX_BITMAP_PREDICATES_30282_RETURNED_48_TRAPS_PASS",
         "original successful report identity")
    need(len(report["commands"]) == 5 and all(x.get("started") is True and x["exit_code"] == 0
         for x in report["commands"]), "five actual original commands")
    for command in report["commands"]:
        label = command["label"]
        prefix = "output/compile/" if "-compile-" in label else "output/streams/"
        stdout, stderr = originals[prefix + label + ".stdout"], originals[prefix + label + ".stderr"]
        need(identity(stdout) == command["stdout"] and identity(stderr) == command["stderr"] and
             stderr == b"", "whole original command streams")
        need(json.loads(originals["output/commands/" + label + "-result.json"]) == command,
             "original command result receipt")
    first = originals["output/compile/predicates-predicates-compile-1.stdout"]
    need(first == originals["output/compile/predicates-predicates-compile-2.stdout"] ==
         originals["output/compile/predicates.o"], "two whole original compiler outputs equal")
    need(identity(first) == report["objects"]["predicates"], "actual predicate object")
    output = originals["output/streams/native-guarded.stdout"]
    expected = originals["output/source/expected-native-stdout.txt"]
    need(output == expected and identity(output) == report["native"][0]["stdout"],
         "all370569 original native stdout bytes")
    lines = output.decode("ascii").splitlines()
    need(len(lines) == 5112 and sum(x.startswith("ROW,") for x in lines) == 5040 and
         sum(x.startswith("ZERO,") for x in lines) == 4 and
         sum(x.startswith("EARLY,") for x in lines) == 18 and
         sum(x.startswith("SHORT,") for x in lines) == 48 and
         all(x.endswith(",SIGILL") for x in lines if x.startswith("SHORT,")) and
         lines[-1] == "DONE,1680,3,6,24,18,48,30282,30330", "complete ordinary/zero/early/trap transcript")
    controls = json.loads(originals["output/metadata-negative-controls.json"])
    need(controls == report["metadata_negative_controls"] and controls["rejected"] == 85 and
         len(controls["rejections"]) == 85 and
         sum(x["mutated"] for x in controls["rejections"]) == 84 and
         all(x["status"] == "REJECTED" for x in controls["rejections"]), "all85 metadata byte controls")
    typed = json.loads(originals["output/typed-link.json"])
    need(typed == report["typed_link"] and typed["exports"] == 6 and typed["imports"] == 0 and
         typed["actual_external_CALL_relocations"] == 0 and typed["bindings"] == [],
         "original six-export no-import record")
    need(report["actual_HIA_compiler_calls"] == 2 and report["actual_GCC_builds"] == 1 and
         report["actual_native_runs"] == 1 and report["actual_native_entries"] == 30330 and
         report["actual_native_returned_entries"] == 30282 and report["actual_native_trap_entries"] == 48,
         "actual entered and returned counters kept distinct")
    need(custody["observer"]["exit_code"] == 0 and custody["observer"]["owned_group_absent"] is True,
         "original observer terminal")
    return {"schema": "heptakernel.linux-bitmap-predicates-saved-inventory-review.v1",
            "status": "ORIGINAL_BYTES_AND_COMMAND_CUSTODY_PASS", "original_members": 88,
            "whole_gzip": identity(packed), "whole_TAR": identity(tarraw),
            "original_report": identity(originals["output/report.json"]),
            "predicate_object": identity(first), "native_image": identity(originals["output/native/guarded"]),
            "native_stdout": identity(output), "original_command_count": 5,
            "original_HIA_compiler_calls": 2, "original_native_runs": 1,
            "returned_entries": 30282, "trap_entries": 48, "total_entry_attempts": 30330,
            "metadata_rejections": 85, "raw_member_bytes": sum(map(len, originals.values())),
            "actual_physical_files": len(actual_paths) + len(tools),
            "actual_physical_bytes": total, "maximum_physical_bytes": MAX_TOTAL,
            "methods_executed_here": "hash/CRC/TAR/full-file and saved-JSON consistency only",
            "HIA_compiler_calls_by_this_reader": 0, "native_calls_by_this_reader": 0,
            "oracle_reexecution": False, "all_members": custody["members"]}

if __name__ == "__main__":
    print(json.dumps(review(), sort_keys=True, indent=2))
