#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Seal the one completed scalar-five build as bytes; never run candidate tools."""
from pathlib import Path
import base64
import hashlib
import io
import json
import lzma
import os
import stat
import struct
import tarfile

ROOT = Path("/tmp/heptakernel-hia-scalar-five-8180-01")
SEAL = Path("/tmp/heptakernel-hia-scalar-five-actual-8180-01")
OUT = SEAL / "output"
LIMIT = 16 * 1024 ** 2
INPUT_PINS = {
  "inputs/original-subject-inventory.json": {
    "bytes": 12103,
    "sha256": "09c4ce7802bef837fbef3caa456c49d25d962716119ba85bd42b1d8cca8ff5d0",
    "git_blob": "b5ef914ec0ec6f5f1de5dc25ef6b58932db65bee"
  },
  "inputs/original-execution.from-git.json": {
    "bytes": 5299,
    "sha256": "a847f950a859eaf31c8a060072a150890547d500e72e36f5c7c8d81f5dc7ea62",
    "git_blob": "9d97246c28a89a08e8dd1565ce093ee3680f6463"
  },
  "inputs/source-READY.json": {
    "bytes": 10350,
    "sha256": "5319d96463e8a7e267d6f2e56c1637397066141e198c399ea22f0b40b8189495",
    "git_blob": "d346dc12fa76671c4e130e0036fba25d0bac50d9"
  },
  "inputs/source-data-stage-receipt.json": {
    "bytes": 2402,
    "sha256": "13537b6d377075f8cf4210a5bf93a1afa03dba74e3961bcf85043b0276718c01",
    "git_blob": "a952db570ca4e1831ccdd55151210168d6d6f9a7"
  },
  "inputs/read-path-failure.json": {
    "bytes": 1547,
    "sha256": "cc8efa83662e38821fe9cafb3b45a464d1035eeca9ebb8369d51ad18594a86b7",
    "git_blob": "d80aba1b94e466e16a65186ed86502b7bf7c3a5e"
  }
}
PREFLIGHT_PIN = {
  "bytes": 35948,
  "sha256": "ebb730d88cb9c2bde241ef51e6807eafd6efa1dd43c04d8841acfa14ebabfd35",
  "git_blob": "423dd1a6eebd58553ae1520fa1cf61259fe3e266"
}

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



def write_new(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
    return {"path": str(path), **identity(raw)}


def json_new(path, value):
    return write_new(path, (json.dumps(value, indent=2, sort_keys=True) + "\n").encode())


def canonical_metadata(exports):
    raw = bytearray(b"HIALVW01" + struct.pack("<3Q", 1, len(exports), 320))
    for index, row in enumerate(exports):
        name, params = row["name"].encode("ascii"), row["parameters"]
        raw += struct.pack("<5Q", 2, len(name), len(params), row["result"], row["effects"])
        raw += struct.pack("<16Q", *(params + [0] * (16 - len(params))))
        raw += name.ljust(128, b"\0") + struct.pack("<3Q", index + 2, row["call_sites"], 1)
    return bytes(raw)


def checked_object(raw, old, row):
    check(raw == old, "entire new object equals original saved object")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    shoff = header[6]
    check(shoff + 8 * 64 == len(raw), "complete ELF extent")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + n * 64) for n in range(8)]
    text = raw[sections[1][4]:sections[1][4] + sections[1][5]]
    meta = raw[sections[7][4]:sections[7][4] + sections[7][5]]
    check(meta == canonical_metadata(row["exports"]), "all independent ABI metadata bytes")
    for got, expected in ((identity(raw), row["expected_object"]),
                          (identity(text), row["expected_text"]),
                          (identity(meta), row["expected_metadata"])):
        check(all(got[k] == expected[k] for k in ("bytes", "sha256")), "complete object/text/metadata pin")
    check(sections[6][5] == 0 and not row.get("imports", []), "no imports/relocations")
    return {"object": identity(raw), "text": identity(text), "metadata": identity(meta),
            "exports": len(row["exports"]), "imports": 0, "relocations": 0,
            "whole_original_ELF_frame_equality": True, "independent_metadata_bytes_equal": True}


def main():
    check(not OUT.exists() and not OUT.is_symlink(), "fresh data-only archive output")
    OUT.mkdir(mode=0o700)
    result = {"schema": "hia-scalar-five-actual-custody-v1", "status": "STARTED",
              "original_root": str(ROOT), "archive_root": str(SEAL),
              "new_candidate_invocations": 0, "new_GCC_calls": 0,
              "new_native_entries": 0, "new_guest_entries": 0, "ref_updates": 0}
    try:
        input_bytes, input_records = {}, {}
        for name, pin in INPUT_PINS.items():
            raw, record = pinned(SEAL / name, pin)
            input_bytes[name], input_records[name] = raw, record
        first = json.loads(input_bytes["inputs/original-subject-inventory.json"])
        check(first["root"] == str(ROOT) and first["full_file_count"] == 42, "fixed original inventory")
        raw_files, records = {}, {}
        for frozen in first["files"]:
            raw, record = pinned(ROOT / frozen["path"], frozen)
            raw_files[frozen["path"]], records[frozen["path"]] = raw, record
        live_files = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*") if p.is_file() or p.is_symlink()}
        check(live_files == set(raw_files), "complete original file inventory unchanged")
        check(sum(len(x) for x in raw_files.values()) == first["complete_file_bytes"], "all original bytes")
        preflight_raw, preflight = raw_files["preflight.json"], json.loads(raw_files["preflight.json"])
        check(identity(preflight_raw) == PREFLIGHT_PIN and preflight["status"] == "PASS", "original real preflight")
        for old in preflight["task_files"]:
            name = Path(old["path"]).relative_to(ROOT).as_posix()
            got = records[name]
            check(all(got[k] == old[k] for k in ("bytes", "sha256", "git_blob", "mode", "device", "inode")), "original input post-identity")
        qualification, tools = [], []
        for group, destination in ((preflight["qualification_files"], qualification),
                                   (preflight["external_tools"], tools)):
            for old in group:
                raw, got = pinned(Path(old["path"]), old)
                check((got["device"], got["inode"]) == (old["device"], old["inode"]), "shared input inode identity")
                destination.append(got)
        receipt_raw, receipt_record = pinned(Path(preflight["qualification_recovery_receipt"]["path"]),
                                             preflight["qualification_recovery_receipt"])
        check(len(qualification) == 49 and len(tools) == 5, "complete original49 and five host roles")
        check(sum(row["bytes"] for row in qualification) == 9995714, "all original49 bytes")
        request = json.loads(raw_files["exact-request.json"])
        outer = json.loads(input_bytes["inputs/original-execution.from-git.json"])
        fixture, build = json.loads(raw_files["fixture-output-01/report.json"]), json.loads(raw_files["ordinary-output-01/report.json"])
        check(outer["fixture"]["request"] == request["requests"][0]["tool_arguments"] and
              outer["ordinary"]["request"] == request["requests"][1]["tool_arguments"], "exact original command arguments")
        for label, path in (("fixture", "fixture-output-01/report.json"), ("ordinary", "ordinary-output-01/report.json")):
            check(identity(raw_files[path]) == outer[label]["report"], "original outer report binding")
            check(outer[label]["execution"]["exit_code"] == 0, "genuine original terminal")
        expected_cases = json.loads(raw_files["saved-byte-check.json"])["fixture_static_cases"]
        check(fixture["status"] == "PASS" and fixture["actual_cases"] == 12 and fixture["accepted"] == 8 and fixture["rejected"] == 4, "all twelve fixture cases")
        check([x["name"] for x in fixture["cases"]] == expected_cases["accepted"] + expected_cases["rejected"], "whole case order")
        check([x["result"] for x in fixture["cases"]] == ["EXPECTED_ACCEPTANCE"] * 8 + ["EXPECTED_REJECTION"] * 4, "all refusal/acceptance outcomes")
        check(all(fixture[k] == 0 for k in ("Popen_attempts", "actual_subprocess_calls", "actual_HIA_compiler_calls", "actual_GCC_calls", "actual_native_entries", "actual_guest_entries")), "no fixture children")
        for old in fixture["inputs"].values():
            got = records[Path(old["path"]).relative_to(ROOT).as_posix()]
            check(all(got[k] == old[k] for k in ("bytes", "sha256", "git_blob", "mode")), "all fifteen fixture inputs")
        check(build["status"] == "PASS" and build["requested_components"] == build["resolved_components"] == ["swab", "int-pow"], "exact actual selected pair")
        check(all(build[k] == 4 for k in ("planned_compiler_calls", "compiler_attempts", "compiler_calls", "compiler_processes_completed")), "exact four completed original calls")
        check(all(build[k] == 0 for k in ("GCC_calls", "native_entries", "guest_entries", "new_bootstrap_runs")), "no added runtime qualification")
        manifest = json.loads(raw_files["repo/compatibility/hia-scalar-library-components.json"])
        check(raw_files["ordinary-output-01/manifest.json"] == raw_files["repo/compatibility/hia-scalar-library-components.json"], "entire retained manifest")
        check(identity(raw_files["ordinary-output-01/compiler"]) == request["compiler_original_identity"] and records["ordinary-output-01/compiler"]["mode"] == 0o500, "fixed retained compiler")
        check(len(build["commands"]) == 4 and len(build["components"]) == 2, "complete command/component records")
        objects, streams, stdins = [], [], []
        for component_index, identifier in enumerate(("swab", "int-pow")):
            row = next(x for x in manifest["components"] if x["id"] == identifier)
            saved = raw_files["saved-objects/" + identifier + ".o.b64"]
            old = base64.b64decode(saved[:-1], validate=True)
            check(base64.b64encode(old) + b"\n" == saved, "canonical old object transport")
            raw_object = raw_files["ordinary-output-01/objects/" + identifier + ".o"]
            canonical = checked_object(raw_object, old, row)
            original_component = build["components"][component_index]
            check(original_component["id"] == identifier and original_component["status"] == "PASS", "original component status")
            for name in ("text", "metadata"):
                check(canonical[name] == original_component["canonical"][name], "original whole canonical report")
            source = raw_files["repo/" + row["source"]["path"]]
            retained_path = "ordinary-output-01/" + identifier + "/source.hepta.in"
            check(raw_files[retained_path] == source and records[retained_path]["mode"] == 0o400, "complete retained stdin")
            stdins.append(records[retained_path])
            for number in (1, 2):
                command = build["commands"][component_index * 2 + number - 1]
                check(command["component"] == identifier and command["label"] == "compile-" + str(number), "original command order")
                check(command["launched"] is True and command["exit_code"] == 0 and command["timeout_seconds"] == 120, "original child terminal")
                check(command["argv"] == [str(ROOT / "ordinary-output-01/compiler")] and
                      command["cwd"] == str(ROOT / "ordinary-output-01" / identifier) and
                      command["environment"] == {"LC_ALL": "C", "PATH": ""}, "exact compiler launch")
                check(command["stdin"] == identity(source), "entire compiler stdin identity")
                for kind in ("stdout", "stderr"):
                    relative = Path(command[kind + "_path"]).relative_to(ROOT).as_posix()
                    raw_stream = raw_files[relative]
                    check(identity(raw_stream) == command[kind], "entire original stream identity")
                    check(raw_stream == (raw_object if kind == "stdout" else b""), "full successful stream bytes")
                    streams.append(records[relative])
            objects.append({"id": identifier, **canonical})
        post = {"schema": "hia-scalar-five-complete-saved-postcheck-v1", "status": "PASS",
                "original_execution": identity(input_bytes["inputs/original-execution.from-git.json"]),
                "original_report": identity(raw_files["ordinary-output-01/report.json"]),
                "original_fixture_report": identity(raw_files["fixture-output-01/report.json"]),
                "original_files": list(records.values()), "original_file_count": len(records),
                "original_input_count": len(preflight["task_files"]), "shared49_post": qualification,
                "five_tools_post": tools, "recovery_receipt_post": receipt_record,
                "original_streams": streams, "original_stdin": stdins, "objects": objects,
                "original_compiler_calls": 4, "new_candidate_calls": 0,
                "fixture": {"cases": 12, "accepted": 8, "rejected": 4, "Popen_calls": 0},
                "scope": "Entire saved bytes only; direct-child original execution scope retained. No subject replay, native credit or target-kernel acceptance added."}
        post_path = OUT / "postcheck.json"
        post_identity = json_new(post_path, post)
        member_sources = {}
        def add_tree(base, prefix):
            member_sources[prefix] = base
            for path in sorted(base.rglob("*")):
                member_sources[prefix + "/" + path.relative_to(base).as_posix()] = path
        add_tree(ROOT, "subject")
        member_sources["audit"] = SEAL
        member_sources["audit/inputs"] = SEAL / "inputs"
        for name in INPUT_PINS:
            member_sources["audit/" + name] = SEAL / name
        member_sources["audit/seal_saved_outputs.py"] = Path(__file__).resolve(strict=True)
        member_sources["audit/postcheck.json"] = post_path
        members, file_payload = [], {}
        for name, path in sorted(member_sources.items()):
            st = path.lstat()
            check(not path.is_symlink(), "no symlink in this original scene")
            row = {"name": name, "source_path": str(path), "mode": stat.S_IMODE(st.st_mode),
                   "uid": st.st_uid, "gid": st.st_gid, "mtime": int(st.st_mtime)}
            if stat.S_ISDIR(st.st_mode):
                row.update(type="directory", bytes=0)
            else:
                check(stat.S_ISREG(st.st_mode), "only regular/archive directory members")
                raw, record = read_regular(path)
                row.update(type="file", **identity(raw))
                file_payload[name] = raw
            members.append(row)
        check(sum(len(raw) for raw in file_payload.values()) < 32 * 1024 ** 2, "bounded entire archive payload")
        archive_path = OUT / "original-scene.tar.xz"
        with archive_path.open("xb") as destination:
            with lzma.LZMAFile(destination, "w", preset=6) as compressor:
                with tarfile.open(fileobj=compressor, mode="w|", format=tarfile.PAX_FORMAT) as archive:
                    for row in members:
                        info = tarfile.TarInfo(row["name"])
                        info.mode, info.uid, info.gid, info.mtime = row["mode"], row["uid"], row["gid"], row["mtime"]
                        info.type = tarfile.DIRTYPE if row["type"] == "directory" else tarfile.REGTYPE
                        info.size = row["bytes"]
                        archive.addfile(info, io.BytesIO(file_payload[row["name"]]) if row["type"] == "file" else None)
        archive_raw, archive_record = read_regular(archive_path)
        check(len(archive_raw) <= LIMIT, "bounded compressed archive")
        expected_members = {row["name"]: row for row in members}
        seen = set()
        with tarfile.open(archive_path, "r:xz") as archive:
            for info in archive:
                check(info.name in expected_members and info.name not in seen, "exact unique archive member")
                seen.add(info.name)
                row = expected_members[info.name]
                check(info.mode == row["mode"] and info.size == row["bytes"], "archive mode/size")
                if row["type"] == "directory":
                    check(info.isdir(), "archive directory type")
                else:
                    check(info.isfile(), "archive regular type")
                    check(archive.extractfile(info).read() == file_payload[info.name], "every archive payload byte")
        check(seen == set(expected_members), "all archive members verified")
        member_identity = json_new(OUT / "archive-members.json", {"schema": "hia-scalar-five-archive-members-v1",
            "members": members, "archive": archive_record, "file_count": len(file_payload),
            "member_count": len(members), "all_bytes_modes_checked": True})
        parts, recovered = [], bytearray()
        for index, offset in enumerate(range(0, len(archive_raw), 131072)):
            block = archive_raw[offset:offset + 131072]
            encoded = base64.b64encode(block) + b"\n"
            path = OUT / ("archive-part-%03d.b64" % index)
            record = write_new(path, encoded)
            decoded = base64.b64decode(path.read_bytes()[:-1], validate=True)
            check(decoded == block, "exact Base64 segment")
            recovered += decoded
            parts.append({"index": index, "compressed_offset": offset, "decoded_bytes": len(block), **record})
        check(bytes(recovered) == archive_raw, "complete Base64 archive roundtrip")
        for relative, previous in records.items():
            raw, current = pinned(ROOT / relative, previous)
            check(raw == raw_files[relative], "original unchanged after archive")
        after_paths = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*") if p.is_file() or p.is_symlink()}
        check(after_paths == set(raw_files), "no original additions or removals")
        current_records = list(records.values()) + qualification + tools + [receipt_record]
        for path in SEAL.rglob("*"):
            if path.is_file():
                _, rec = read_regular(path)
                current_records.append(rec)
        distinct = {(row["device"], row["inode"]): row["allocated_bytes"] for row in current_records}
        actual_allocated = sum(distinct.values())
        reserve = 10 * 1024 ** 2
        check(actual_allocated + reserve + 1024 ** 2 <= 128 * 1024 ** 2, "archive/input inventory plus final receipt allowance budget")
        result.update(status="PASS", postcheck=post_identity, archive=archive_record,
            archive_members=member_identity, archive_parts=parts, complete_original_files=42,
            archived_file_count=len(file_payload), archived_member_count=len(members),
            all_archive_bytes_modes_verified=True, original_root_unchanged_after_archive=True,
            shared_original49_currently_rechecked_not_archived=True, whole_8_streams_and_2_stdin_verified=True,
            original_execution_receipt_provenance="Exact Git copy9d97246c, archived under audit/inputs; not represented as an originally existing subject-root file.",
            original_read_path_failure_preserved=INPUT_PINS["inputs/read-path-failure.json"],
            actual_allocated_bytes=actual_allocated, reserve_bytes=reserve,
            remaining_receipt_allowance_bytes=1024 ** 2,
            bounded_total_bytes=actual_allocated + reserve + 1024 ** 2, inventory_budget_bytes=128 * 1024 ** 2,
            original_HIA_compiler_calls=4, original_fixture_cases=12,
            object_bytes=4968, text_bytes=2448, metadata_bytes=1024, exports=3, imports=0, relocations=0,
            scope="Complete saved-scene custody and current unchanged inputs only. No subject/old campaign was re-executed; full Linux acceptance remains HOLD.")
    except BaseException as exc:
        result["status"] = "FAIL"
        result["first_error"] = {"type": type(exc).__name__, "message": str(exc)}
    identity_record = json_new(OUT / "custody.json", result)
    print(json.dumps({"status": result["status"], "custody": identity_record,
                      "new_candidate_calls": 0}, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
