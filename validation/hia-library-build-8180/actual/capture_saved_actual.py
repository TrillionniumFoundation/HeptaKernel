#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read and package completed ordinary-library results; no subject execution."""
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

ROOT = Path("/tmp/heptakernel-hia-library-build-8180-01")
SEAL = Path("/tmp/heptakernel-hia-library-build-8180-seal-01")
ORDINARY = ROOT / "ordinary-output-01"
OLD = {
    "bitmap-and": "/tmp/heptakernel-bitmap-and-andnot-words-8180-01/compile-01/bitmap-and-inplace-words.o",
    "crc16": "/tmp/heptakernel-crc16-8180-02/compile-01/crc16.o",
    "crc32": "/tmp/heptakernel-crc32-8180-01/compile-01/crc32.o",
    "lcm": "/tmp/heptakernel-lcm-8180-01/compile-01/lcm.o",
    "rational": "/tmp/heptakernel-rational-8180-03/compile-01/rational-best-approximation.o",
}
HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
SECTION = struct.Struct("<IIQQQQIIQQ")
SYMBOL = struct.Struct("<IBBHQQ")


def need(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def read(path):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= 16 * 1024 ** 2,
         "Regular bounded file: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    need(fields(before) == fields(after), "File changed while reading: " + str(path))
    return raw, {"path": str(path), "mode": stat.S_IMODE(before.st_mode), **identity(raw)}


def equal_record(raw, row, label):
    got = identity(raw)
    need(all(got[key] == row[key] for key in ("bytes", "sha256")), label)
    if "git_blob" in row:
        need(got["git_blob"] == row["git_blob"], label + " Git")


def write_new(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o600)
    need(path.read_bytes() == raw, "Saved data differs")


def text_json(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    write_new(path, raw)
    return raw


def parse_object(raw, item):
    h = HEADER.unpack_from(raw)
    need(h[:6] == (b"\x7fELF\x02\x01\x01" + bytes(9), 1, 62, 1, 0, 0)
         and h[7:] == (0, 64, 0, 0, 64, 8, 4)
         and h[6] + 8 * SECTION.size == len(raw), "Complete ordinary ELF header and EOF")
    sections = [SECTION.unpack_from(raw, h[6] + i * SECTION.size) for i in range(8)]
    need(sections[0] == (0,) * 10, "Null section")
    names_section = sections[4]
    strings = raw[names_section[4]:names_section[4] + names_section[5]]
    def section_name(offset):
        end = strings.index(b"\0", offset)
        return strings[offset:end].decode("ascii")
    names = [section_name(row[0]) for row in sections]
    need(names == ["", ".text", ".symtab", ".strtab", ".shstrtab",
                   ".note.GNU-stack", ".rela.text", ".hia.abi"], "All section names")
    for row in sections:
        need(row[4] <= len(raw) and row[5] <= len(raw) - row[4], "Complete section extent")
    text_row, symbols, strtab, metadata_row = sections[1], sections[2], sections[3], sections[7]
    text = raw[text_row[4]:text_row[4] + text_row[5]]
    metadata = raw[metadata_row[4]:metadata_row[4] + metadata_row[5]]
    need(text_row[1:4] == (1, 6, 0) and text_row[4] == 64 and text_row[8:] == (16, 0),
         "Executable text profile")
    need(sections[5][1:4] == (1, 0, 0) and sections[5][5] == 0,
         "Non-executable GNU stack section")
    need(sections[6][1] == 4 and sections[6][5] == 0 and sections[6][9] == 24,
         "No external relocation records")
    exports = item["exports"]
    expected_strings = b"\0" + b"".join(e["name"].encode() + b"\0" for e in exports)
    need(raw[strtab[4]:strtab[4] + strtab[5]] == expected_strings, "Complete export name table")
    need(symbols[5] == (2 + len(exports)) * 24 and symbols[9] == 24, "Complete symbol extent")
    need(raw[symbols[4]:symbols[4] + 48] ==
         bytes(24) + SYMBOL.pack(0, 3, 0, 1, 0, 0), "Null and section symbols")
    expected_metadata = bytearray(b"HIALVW01" + struct.pack("<3Q", 1, len(exports), 320))
    offset, spans = 1, []
    for index, export in enumerate(exports):
        sym = SYMBOL.unpack_from(raw, symbols[4] + (index + 2) * 24)
        need(sym[:4] == (offset, 18, 0, 1), "Exact named global function symbol")
        need(sym[5] > 0 and sym[4] + sym[5] <= len(text), "Export code extent")
        spans.append({"name": export["name"], "offset": sym[4], "bytes": sym[5]})
        params = export["parameters"]
        expected_metadata += struct.pack("<5Q", 2, len(export["name"]), len(params),
                                         export["result"], export["effects"])
        expected_metadata += struct.pack("<16Q", *(params + [0] * (16 - len(params))))
        expected_metadata += export["name"].encode().ljust(128, b"\0")
        expected_metadata += struct.pack("<3Q", index + 2, 0, 1)
        offset += len(export["name"]) + 1
    spans.sort(key=lambda row: row["offset"])
    need(all(a["offset"] + a["bytes"] <= b["offset"] for a, b in zip(spans, spans[1:])),
         "Nonoverlapping exports")
    need(metadata == expected_metadata, "Every independently reconstructed metadata byte")
    equal_record(text, item["expected_text"], "Complete fixed text bytes")
    equal_record(metadata, item["expected_metadata"], "Complete fixed metadata bytes")
    return {"object": identity(raw), "text": identity(text), "metadata": identity(metadata),
            "section_names": names, "export_spans": spans, "external_relocations": 0,
            "all_metadata_bytes_independently_reconstructed": True}


def main():
    need(not SEAL.exists() and not SEAL.is_symlink(), "Fresh data seal root")
    SEAL.mkdir(mode=0o700)
    manifest_raw, _ = read(ROOT / "repo/compatibility/hia-library-components.json")
    manifest = json.loads(manifest_raw)
    input_raw, _ = read(ROOT / "execution-inputs.json")
    inputs = json.loads(input_raw)
    execution_raw, _ = read(ROOT / "actual/original-execution.json")
    execution = json.loads(execution_raw)
    request_raw, _ = read(ROOT / "execution-request.json")
    equal_record(request_raw, execution["exact_request"], "Frozen complete request")
    need(len(execution["actions"]) == 3, "Three original outer actions")
    for item in execution["actions"]:
        need(item["initial"]["exit_code"] == item["terminal"]["exit_code"] == 0
             and item["initial"] == item["terminal"] and item["retries"] == 0
             and item["polls"] == [], "Completed original tool receipt")
    post_inputs = []
    for row in inputs["files"]:
        path = Path(row["requested_path"]).resolve(strict=True)
        need(str(path) == row["path"], "Resolved input path changed")
        raw, got = read(path)
        equal_record(raw, row, "Original role " + row["role"])
        need(got["mode"] == row["mode"], "Original role mode changed")
        post_inputs.append({"role": row["role"], **got})
    for row in inputs["complete_existing_task_inventory_before_this_catalog"]:
        raw, got = read(Path(row["path"]))
        equal_record(raw, row, "Prior task file")
        need(got["mode"] == row["mode"], "Prior task mode changed")
    fixture_raw, _ = read(ROOT / "fixture-output-01/report.json")
    fixture = json.loads(fixture_raw)
    need(fixture["status"] == "PASS" and fixture["actual_cases"] == 11
         and len(fixture["prelaunch"]) == 7 and len(fixture["recorded_failures"]) == 4
         and fixture["simulated_Popen_calls"] == 5
         and fixture["actual_subprocess_calls"] == fixture["actual_HIA_compiler_calls"] == 0,
         "Original finite fixture result")
    for item in fixture["recorded_failures"]:
        raw, _ = read(Path(item["simulated_build_report"]["path"]))
        equal_record(raw, item["simulated_build_report"], "Original simulated failure report")
        need(json.loads(raw)["status"] == "FAIL", "Preserve intentional simulated FAIL")
    build_raw, _ = read(ORDINARY / "report.json")
    build = json.loads(build_raw)
    need(build["status"] == "PASS" and build["compiler_attempts"] == build["compiler_calls"]
         == build["compiler_processes_completed"] == 10 and len(build["commands"]) == 10
         and len(build["components"]) == 5, "Original ordinary build counters")
    need(build["all_original_inputs_unchanged"] and build["all_retained_outputs_unchanged"]
         and build["new_bootstrap_runs"] == build["GCC_calls"] == build["native_entries"]
         == build["guest_entries"] == 0, "Original ordinary scope")
    source_map = {item["id"]: (ROOT / "repo" / item["source"]["path"]).read_bytes()
                  for item in manifest["components"]}
    components = []
    for item, actual in zip(manifest["components"], build["components"]):
        name = item["id"]
        need(actual["id"] == name and actual["status"] == "PASS", "Component order and result")
        raw, record = read(ORDINARY / "objects" / (name + ".o"))
        equal_record(raw, item["expected_object"], "Complete expected object " + name)
        old, old_record = read(Path(OLD[name]))
        need(raw == old, "Every byte of previous original object " + name)
        expected = parse_object(raw, item)
        need(actual["canonical"]["text"] == expected["text"]
             and actual["canonical"]["metadata"] == expected["metadata"]
             and actual["canonical"]["export_spans"] == expected["export_spans"],
             "Original canonical receipt")
        rows = [row for row in build["commands"] if row["component"] == name]
        need(len(rows) == 2 and [row["label"] for row in rows] == ["compile-1", "compile-2"],
             "Exact two original compiler calls")
        need((ORDINARY / name / "source.hepta.in").read_bytes() == source_map[name],
             "Exact retained compiler stdin")
        for number, row in enumerate(rows, 1):
            need(row["argv"] == [str(ORDINARY / "compiler")] and row["cwd"] == str(ORDINARY / name)
                 and row["environment"] == {"PATH": "", "LC_ALL": "C"}
                 and row["timeout_seconds"] == 120 and row["exit_code"] == 0
                 and row["launched"] is True and row["pid"] > 0,
                 "Original command identity, launch and exit")
            need(row["stdin"] == identity(source_map[name]), "Original stdin identity")
            for stream in ("stdout", "stderr"):
                stream_path = ORDINARY / name / ("compile-" + str(number) + "." + stream)
                need(row[stream + "_path"] == str(stream_path), "Original stream path")
                stream_raw, stream_record = read(stream_path)
                need(identity(stream_raw) == row[stream] and stream_record["mode"] == 0o600,
                     "Complete original stream receipt")
                need(stream_raw == (raw if stream == "stdout" else b""), "Complete original stream bytes")
        components.append({"id": name, **expected, "new_original": record,
                           "previous_original": old_record, "all_previous_object_bytes_equal": True})
    need(sum(x["object"]["bytes"] for x in components) == 34440
         and sum(x["text"]["bytes"] for x in components) == 27463
         and sum(x["metadata"]["bytes"] for x in components) == 3040, "Complete byte totals")
    compiler_input = next(row for row in inputs["files"] if row["role"] == "compiler")
    need((ORDINARY / "compiler").read_bytes() == Path(compiler_input["path"]).read_bytes(),
         "Retained ordinary compiler bytes")
    need((ORDINARY / "manifest.json").read_bytes() == manifest_raw, "Retained manifest")
    inventory, contents = [], {}
    for path in sorted(ROOT.rglob("*")):
        rel = path.relative_to(ROOT).as_posix()
        info = path.lstat()
        row = {"path": rel, "mode": stat.S_IMODE(info.st_mode)}
        if stat.S_ISLNK(info.st_mode):
            row.update(kind="symlink", linkname=os.readlink(path))
        elif stat.S_ISDIR(info.st_mode):
            row.update(kind="directory")
        elif stat.S_ISREG(info.st_mode):
            raw, record = read(path)
            row.update(kind="file", **identity(raw))
            contents[rel] = raw
        else:
            raise ValueError("Unexpected saved file kind: " + rel)
        inventory.append(row)
    memory = io.BytesIO()
    with tarfile.open(fileobj=memory, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for row in inventory:
            entry = tarfile.TarInfo(row["path"])
            entry.mode, entry.uid, entry.gid, entry.mtime = row["mode"], 0, 0, 0
            entry.uname = entry.gname = ""
            if row["kind"] == "directory":
                entry.type = tarfile.DIRTYPE
                archive.addfile(entry)
            elif row["kind"] == "symlink":
                entry.type, entry.linkname = tarfile.SYMTYPE, row["linkname"]
                archive.addfile(entry)
            else:
                entry.type, entry.size = tarfile.REGTYPE, row["bytes"]
                archive.addfile(entry, io.BytesIO(contents[row["path"]]))
    tar_raw = memory.getvalue()
    compressed = lzma.compress(tar_raw, format=lzma.FORMAT_XZ, preset=6)
    need(lzma.decompress(compressed) == tar_raw, "Whole xz roundtrip")
    with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:") as archive:
        members = archive.getmembers()
        need([m.name for m in members] == [r["path"] for r in inventory], "Complete ordered archive inventory")
        for member, row in zip(members, inventory):
            need(member.mode == row["mode"], "Archive mode")
            if row["kind"] == "file":
                need(member.isfile() and archive.extractfile(member).read() == contents[row["path"]],
                     "Every archived original file byte")
            elif row["kind"] == "directory":
                need(member.isdir(), "Archive directory")
            else:
                need(member.issym() and member.linkname == row["linkname"], "Original symlink target")
    archive_path = SEAL / "complete-task.tar.xz"
    write_new(archive_path, compressed)
    b64 = base64.b64encode(compressed).decode("ascii")
    parts = []
    for index, start in enumerate(range(0, len(b64), 65536), 1):
        text = b64[start:start + 65536] + "\n"
        raw = text.encode()
        path = SEAL / ("transport.part-" + str(index).zfill(3) + ".b64")
        write_new(path, raw)
        parts.append({"path": str(path), "index": index, **identity(raw)})
    joined = b"".join(Path(row["path"]).read_bytes() for row in parts)
    need(base64.b64decode(joined, validate=False) == compressed, "Complete base64 transport roundtrip")
    external = {row["path"]: row for row in post_inputs if not str(row["path"]).startswith(str(ROOT) + "/")}
    task_bytes = sum(row.get("bytes", 0) for row in inventory)
    seal_bytes = sum(p.stat().st_size for p in SEAL.iterdir() if p.is_file())
    known_bytes = task_bytes + seal_bytes + sum(row["bytes"] for row in external.values())
    need(known_bytes + 2 * 1024 ** 2 < 128 * 1024 ** 2, "Actual inventory budget with final receipt reserve")
    result = {
        "schema": "heptakernel.hia-library-build-saved-byte-review.v1", "status": "PASS",
        "review_kind": "Only saved-byte Python parsing, hashing and archive construction; no subject execution.",
        "original_outer_terminal_chunks": [x["terminal"]["chunk_id"] for x in execution["actions"]],
        "original_execution": identity(execution_raw), "original_build_report": identity(build_raw),
        "original_fixture_report": identity(fixture_raw),
        "actual_HIA_compiler_calls": 10, "actual_GCC_calls": 0, "actual_native_entries": 0,
        "actual_guest_entries": 0, "new_subject_calls_by_this_reader": 0, "subject_retries": 0,
        "prelaunch_rejections": 7, "recorded_failure_cases": 4, "simulated_Popen_calls": 5,
        "fixture_actual_subprocess_calls": 0, "components": components,
        "complete_bytes": {"objects": 34440, "text": 27463, "metadata": 3040},
        "all_five_full_objects_equal_previous_originals": True,
        "all15_fixed_roles_and_modes_unchanged": True,
        "all19_prior_task_files_and_modes_unchanged": True,
        "post_inputs": post_inputs,
        "complete_task_inventory": inventory,
        "archive": {"format": "tar+xz", "path": str(archive_path), **identity(compressed),
                    "tar": identity(tar_raw), "members": len(inventory),
                    "file_members": len(contents), "directory_members": sum(r["kind"] == "directory" for r in inventory),
                    "symlink_members": sum(r["kind"] == "symlink" for r in inventory),
                    "all_file_bytes_modes_and_symlink_targets_roundtrip_equal": True,
                    "mtime_normalized_to_zero_for_transport_only": True},
        "transport": {"encoding": "base64", "chunk_ASCII_characters": 65536,
                      "parts": parts, "complete_concatenation_decodes_to_original_archive": True},
        "budget": {"complete_task_bytes": task_bytes, "current_seal_bytes": seal_bytes,
                   "external_fixed_role_bytes": sum(row["bytes"] for row in external.values()),
                   "counted_bytes": known_bytes, "final_receipt_reserve_bytes": 2 * 1024 ** 2,
                   "ceiling_bytes": 128 * 1024 ** 2, "is_realtime_quota": False},
        "execution_limitations": "Direct child receipts only. No new native qualification, descendant custody, independent outer supervisor or hermetic SDK is claimed.",
        "full_linux_acceptance": "HOLD"
    }
    result_raw = text_json(SEAL / "saved-byte-review.json", result)
    print(json.dumps({"status": "PASS", "review_text": result_raw.decode(),
          "review_identity": identity(result_raw), "build_report_text": build_raw.decode(),
          "fixture_report_text": fixture_raw.decode(),
          "archive": result["archive"], "transport_parts": parts,
          "counted_bytes": known_bytes}, sort_keys=True))


if __name__ == "__main__":
    main()
