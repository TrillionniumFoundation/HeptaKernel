#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prepare a data-only 32-object wait4 composition from preserved original bytes.

No native gate, compiler, linker, object loader or model is called here.
A successful preparation remains PREPARED_NOT_ADMITTED. The external receipt
digest must be fixed by the later, separately reviewed execution request.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import sys

DEPENDENCY_PATH = "validation/ordinary32-provider-recovery-8180/recovery-dependencies.json"
DEPENDENCY_SHA256 = "639c35f6c8d49fd14593796a4f13b9ab51f88d6c0d87f9685d5b9822ad7b6687"
METADATA_PATH = "validation/native-wait4-nochild-candidate-8180/expected-metadata.hex"
METADATA_SHA256 = "423992d10e1bead7f65719410f9ec57aff446841c836cf19705b7c86e086f05d"
CI_RUN = "50417046306"
CI_JOB = "155557621401"
CI_HEAD = "d6040c3b120ec63726b37013d61cde9e4aae1964"
REQUEST_BLOB = "f009bfa6f63eae127560b421db616fda56733278"
RUNNER_BLOB = "1e591c681e139c11ce946e1ec85eb427c6506bc9"
SOURCE_BLOB = "70007fdab798d2822579e9cf9b496fd9869577bd"
ABI_BLOB = "19718e8d4fc6aef2f3cf78ba2cd403f33f6ff832"
RESTORATION_INPUTS = json.loads(r'''{
  "archive": {
    "path": "validation/native-disk-init-runtime-20261211/cache-evidence.tar.xz",
    "bytes": 918416,
    "sha256": "18b6ab1bafb1ae86237b43be09ff783d4c9b32387e338b9ef1b563eb853c94e0",
    "git_blob": "91ff69e5dc32f3dda9c8e6e3ffc7ef157adfa39e"
  },
  "index": {
    "path": "validation/native-disk-init-runtime-20261211/cache-artifact-index.json",
    "bytes": 387992,
    "sha256": "7f2f5a64e3710b95bedde3b584be730efb4b70e5fc04613f2713218944466ed9",
    "git_blob": "e417b5f3f48feb47c138698069c5ddfcd2fd2900"
  },
  "dependencies": {
    "path": "validation/ordinary32-provider-recovery-8180/recovery-dependencies.json",
    "bytes": 47703,
    "sha256": "639c35f6c8d49fd14593796a4f13b9ab51f88d6c0d87f9685d5b9822ad7b6687",
    "git_blob": "a3c4f05fcdc4cac1ad367c9bc3ff4d46e6188b09"
  }
}''')
RESTORER_PATH = "tools/restore_ordinary32_providers.py"
RESTORER_ID = {"bytes": 31752, "sha256": "c3dc3e91f0e3e0c46825ee5869c7efaaa80e161ea7c31fec80e373aabf6289a5",
               "git_blob": "7b880acb714de1066904e7f674702347de89a18f"}
ORDER = tuple(i for i in range(32) if i != 26)
OBJECT_LIMIT = 1 << 20
REPORT_LIMIT = 8 << 20
BUNDLE_LIMIT = 16 << 20
MAX_RECORDS = 1024
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
SECTION = struct.Struct("<IIQQQQIIQQ")
SYMBOL = struct.Struct("<IBBHQQ")
RELOCATION = struct.Struct("<QQq")
SCALARS = frozenset(range(1, 6)) | frozenset(range(10, 16))
PARAMETERS = SCALARS | {6, 7}
RESULTS = SCALARS | {0, 16}
NAMES = b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
    }


def exact_id(row):
    need(type(row) is dict, "identity is a JSON object")
    need(type(row.get("bytes")) is int and row["bytes"] >= 0, "identity byte count")
    need(type(row.get("sha256")) is str and re.fullmatch("[0-9a-f]{64}", row["sha256"]), "SHA256 identity")
    need(type(row.get("git_blob")) is str and re.fullmatch("[0-9a-f]{40}", row["git_blob"]), "Git blob identity")
    return {key: row[key] for key in ("bytes", "sha256", "git_blob")}


def json_data(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    def invalid(value):
        raise ValueError("nonfinite JSON constant: " + value)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=invalid)


def relative(name):
    need(type(name) is str and name and "\\" not in name and "\0" not in name, "relative path text")
    path = PurePosixPath(name)
    need(not path.is_absolute() and path.as_posix() == name and all(x not in ("", ".", "..") for x in path.parts),
         "canonical relative path")
    return path


def canonical_directory(value):
    path = Path(value).absolute()
    need(path.resolve(strict=True) == path and path.is_dir() and not path.is_symlink(), "canonical input directory")
    return path


def under(root, name):
    parts = relative(name).parts
    path = root
    for part in parts:
        path = path / part
        need(not path.is_symlink(), "symlink in input path")
    need(path.resolve(strict=True) == path, "input path canonicality")
    return path


def read_whole(path, limit, mode=None):
    """No-follow, single-link regular file, bounded read, descriptor/path restat."""
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink(), "canonical regular input")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= limit, "bounded regular file")
    if mode is not None:
        need(stat.S_IMODE(before.st_mode) == mode, "exact input copy mode")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        signature = lambda row: (row.st_dev, row.st_ino, row.st_mode, row.st_nlink, row.st_size, row.st_mtime_ns, row.st_ctime_ns)
        need(signature(opened) == signature(before), "opened descriptor equals inspected file")
        chunks = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(65536, remaining))
            need(chunk, "short whole file read")
            chunks.append(chunk)
            remaining -= len(chunk)
        need(os.read(fd, 1) == b"", "whole file EOF")
        raw = b"".join(chunks)
        need(signature(os.fstat(fd)) == signature(before) and signature(path.lstat()) == signature(before),
             "input changed while reading")
    finally:
        os.close(fd)
    return raw, {**identity(raw), "mode": stat.S_IMODE(before.st_mode), "path": str(path)}


def metadata_records(data):
    """Decode then reconstruct all 320 bytes of every canonical typed record."""
    need(len(data) >= 32 and data[:8] == b"HIALVW01", "metadata magic")
    version, count, stride = struct.unpack_from("<3Q", data, 8)
    need(version == 1 and stride == 320 and 1 <= count <= MAX_RECORDS and len(data) == 32 + count * stride,
         "whole metadata extent")
    records, seen, reached_imports = [], set(), False
    exports = imports = 0
    rebuilt = bytearray(b"HIALVW01" + struct.pack("<3Q", 1, count, 320))
    for index in range(count):
        at = 32 + index * 320
        kind, length, arity, result, effects = struct.unpack_from("<5Q", data, at)
        need(kind in (1, 2) and 1 <= length <= 128 and arity <= 6, "record kind/name/arity")
        name_raw = data[at + 168:at + 168 + length]
        need(re.fullmatch(rb"[A-Za-z_][A-Za-z_0-9]*", name_raw) is not None, "ASCII identifier")
        name = name_raw.decode("ascii")
        need(name not in seen, "duplicate name inside object")
        seen.add(name)
        parameters = list(struct.unpack_from("<16Q", data, at + 40))
        need(all(x in PARAMETERS for x in parameters[:arity]) and not any(parameters[arity:]), "canonical parameter lanes")
        need(result in RESULTS and effects & ~14 == 0, "typed result/effects")
        register_words = sum(2 if x in (6, 7) else 1 for x in parameters[:arity])
        need(register_words <= 6, "SysV register word limit")
        symbol, calls, contract = struct.unpack_from("<3Q", data, at + 296)
        need(symbol == index + 2 and contract == 1, "symbol index and borrowed contract")
        if kind == 2:
            need(not reached_imports and calls == 0, "exports precede imports and have no consumer calls")
            exports += 1
        else:
            reached_imports = True
            need(1 <= calls <= 8192, "positive bounded imported call count")
            imports += 1
        rebuilt.extend(struct.pack("<5Q", kind, length, arity, result, effects))
        rebuilt.extend(struct.pack("<16Q", *parameters))
        rebuilt.extend(name_raw.ljust(128, b"\0"))
        rebuilt.extend(struct.pack("<3Q", symbol, calls, contract))
        records.append({"index": index, "kind": kind, "name": name, "parameters": parameters[:arity],
                        "result": result, "effects": effects, "register_words": register_words,
                        "symbol": symbol, "calls": calls, "contract": contract})
    need(1 <= exports <= 128 and imports <= 64, "per-object export/import capacities")
    need(bytes(rebuilt) == data, "complete record reconstruction including all padding")
    return records


def object_view(raw):
    """Strict producer layout, symbols, typed ABI and every external CALL slot."""
    need(64 + 512 <= len(raw) <= OBJECT_LIMIT, "bounded ELF object")
    header = ELF_HEADER.unpack_from(raw)
    table_at = header[6]
    need(table_at <= len(raw) and len(raw) - table_at == 512, "exact eight-section table and EOF")
    rows = [SECTION.unpack_from(raw, table_at + index * 64) for index in range(8)]
    text_size = rows[1][5]
    metadata_at, metadata_size = rows[7][4], rows[7][5]
    need(0 < text_size <= len(raw) - 64 and 0 <= metadata_at <= len(raw) and
         metadata_size <= len(raw) - metadata_at, "preliminary text and metadata bounds")
    metadata = raw[metadata_at:metadata_at + metadata_size]
    records = metadata_records(metadata)
    symbols_at = (64 + text_size + 7) & ~7
    symbol_bytes = (2 + len(records)) * 24
    strings = b"\0" + b"".join(row["name"].encode("ascii") + b"\0" for row in records)
    strings_at = symbols_at + symbol_bytes
    names_at = strings_at + len(strings)
    relocations_at = (names_at + len(NAMES) + 7) & ~7
    call_count = sum(row["calls"] for row in records)
    need(call_count <= 8192, "relocation capacity")
    relocations_size = call_count * 24
    expected_metadata_at = relocations_at + relocations_size
    expected_end = expected_metadata_at + len(metadata)
    need(expected_end + 512 == len(raw), "canonical whole object length")
    expected_header = ELF_HEADER.pack(b"\x7fELF\x02\x01\x01" + bytes(9),
        1, 62, 1, 0, 0, expected_end, 0, 64, 0, 0, 64, 8, 4)
    need(raw[:64] == expected_header, "canonical complete ELF header")
    expected_rows = [
        (0,) * 10,
        (1, 1, 6, 0, 64, text_size, 0, 0, 16, 0),
        (7, 2, 0, 0, symbols_at, symbol_bytes, 3, 2, 8, 24),
        (15, 3, 0, 0, strings_at, len(strings), 0, 0, 1, 0),
        (23, 3, 0, 0, names_at, len(NAMES), 0, 0, 1, 0),
        (33, 1, 0, 0, names_at + len(NAMES), 0, 0, 0, 1, 0),
        (49, 4, 0, 0, relocations_at, relocations_size, 2, 1, 8, 24),
        (60, 1, 0, 0, expected_metadata_at, len(metadata), 0, 0, 8, 0),
    ]
    need(rows == expected_rows, "all canonical section headers")
    need(raw[64 + text_size:symbols_at] == bytes(symbols_at - 64 - text_size) and
         raw[names_at + len(NAMES):relocations_at] == bytes(relocations_at - names_at - len(NAMES)), "all object padding")
    need(raw[strings_at:names_at] == strings and raw[names_at:names_at + len(NAMES)] == NAMES, "whole string tables")
    need(raw[symbols_at:symbols_at + 48] == bytes(24) + SYMBOL.pack(0, 3, 0, 1, 0, 0), "null/local section symbols")
    name_at, spans = 1, []
    for row in records:
        symbol = SYMBOL.unpack_from(raw, symbols_at + row["symbol"] * 24)
        exported = row["kind"] == 2
        need(symbol[:4] == (name_at, 18, 0, 1 if exported else 0), "metadata/symbol correspondence")
        if exported:
            value, size = symbol[4:]
            need(size > 0 and value < text_size and size <= text_size - value, "complete exported function span")
            spans.append({"name": row["name"], "offset": value, "bytes": size})
        else:
            need(symbol[4:] == (0, 0), "undefined imported symbol")
        name_at += len(row["name"]) + 1
    ordered = sorted(spans, key=lambda row: row["offset"])
    need(all(left["offset"] + left["bytes"] <= right["offset"] for left, right in zip(ordered, ordered[1:])),
         "nonoverlapping exported function spans")
    text = raw[64:64 + text_size]
    counts = {row["name"]: 0 for row in records if row["kind"] == 1}
    relocations = []
    for index in range(call_count):
        offset, info, addend = RELOCATION.unpack_from(raw, relocations_at + index * 24)
        symbol, kind = info >> 32, info & 0xffffffff
        need(kind == 4 and addend == -4 and 2 <= symbol < 2 + len(records), "PLT32 type/addend/symbol")
        target = records[symbol - 2]
        need(target["kind"] == 1 and target["symbol"] == symbol, "CALL resolves a declared typed import")
        need(1 <= offset and offset + 4 <= len(text) and text[offset - 1] == 0xe8 and
             text[offset:offset + 4] == bytes(4), "unpatched E8 rel32 CALL")
        counts[target["name"]] += 1
        relocations.append({"record_index": index, "offset": offset, "symbol_index": symbol,
                            "symbol": target["name"], "type": kind, "addend": addend, "width": 4})
    intervals = sorted((row["offset"] - 1, row["offset"] + 4) for row in relocations)
    need(all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:])), "complete CALL slots disjoint")
    need(counts == {row["name"]: row["calls"] for row in records if row["kind"] == 1}, "whole imported call tally")
    return {"identity": identity(raw), "text": identity(text), "metadata": identity(metadata),
            "records": records, "relocations": relocations, "export_spans": ordered,
            "complete_canonical_layout_checked": True, "complete_metadata_checked": True}


def typed_closure(objects):
    need(len(objects) == 32 and [row["index"] for row in objects] == list(range(32)), "exact ordered graph")
    need(sum(len(row["view"]["records"]) for row in objects) == 68, "68 complete ABI records")
    need(sum(len(row["view"]["relocations"]) for row in objects) == 42, "42 complete external CALL records")
    definitions = {}
    for obj in objects:
        for record in obj["view"]["records"]:
            if record["kind"] == 2:
                need(record["name"] not in definitions, "unique graph export: " + record["name"])
                definitions[record["name"]] = (obj["index"], record)
    links = []
    for obj in objects:
        for record in obj["view"]["records"]:
            if record["kind"] == 1:
                need(record["name"] in definitions, "unresolved typed import: " + record["name"])
                target_index, target = definitions[record["name"]]
                signature = lambda item: (item["parameters"], item["result"], item["effects"], item["contract"])
                need(signature(record) == signature(target), "exact consumer/provider signature: " + record["name"])
                need(target_index != obj["index"], "import and export must have distinct object owners")
                links.append({"consumer_index": obj["index"], "symbol": record["name"],
                              "provider_index": target_index, "parameters": record["parameters"],
                              "result": record["result"], "effects": record["effects"],
                              "contract": record["contract"], "calls": record["calls"]})
    need(sum(row["calls"] for row in links) == 42, "closed full CALL count")
    frame = definitions.get("native_vfs_frame_bridge")
    need(frame is not None and frame[0] == 26 and frame[1]["parameters"] == [7, 7, 7] and
         frame[1]["result"] == 3 and frame[1]["effects"] == 14, "new frame export owner and ABI")
    return {"closed": True, "objects": 32, "records": 68, "relocations": 42,
            "object_capacity": 32, "definitions": len(definitions), "typed_imports": links,
            "native_gate_called": False, "admission_status": "PREPARED_NOT_ADMITTED"}


def bundle(raws):
    need(len(raws) == 32 and all(0 < len(raw) <= OBJECT_LIMIT for raw in raws), "32 bounded whole bundle members")
    offset = 16 + 16 * len(raws)
    header = bytearray(b"HIALVS01" + struct.pack("<Q", len(raws)))
    for raw in raws:
        header.extend(struct.pack("<QQ", offset, len(raw)))
        offset += len(raw)
    need(offset <= BUNDLE_LIMIT, "gate32 bundle input bound")
    result = bytes(header) + b"".join(raws)
    need(len(result) == offset, "complete bundle EOF")
    for index, raw in enumerate(raws):
        at, size = struct.unpack_from("<QQ", result, 16 + 16 * index)
        need(result[at:at + size] == raw, "whole ordered bundle member")
    return result


def candidate_inputs(candidate, receipt_raw, receipt_sha256, expected_metadata):
    need(re.fullmatch("[0-9a-f]{64}", receipt_sha256) is not None and
         hashlib.sha256(receipt_raw).hexdigest() == receipt_sha256, "externally fixed original result receipt")
    receipt = json_data(receipt_raw)
    need(receipt.get("schema") == "heptakernel.wait4-ci-original-result-receipt.v1", "original result receipt schema")
    github = receipt.get("github")
    need(github == {"repository": "TrillionniumFoundation/HeptaKernel", "run_id": CI_RUN,
                   "job_id": CI_JOB, "attempt": 1, "head": CI_HEAD,
                   "run_status": "completed", "run_conclusion": "success",
                   "job_status": "completed", "job_conclusion": "success"}, "exact successful original job provenance")
    need(type(receipt.get("files")) is dict and set(receipt["files"]) == {"report.json", "subject.o"}, "two exact candidate inputs")
    report_raw, report_id = read_whole(under(candidate, "report.json"), REPORT_LIMIT)
    object_raw, object_id = read_whole(under(candidate, "subject.o"), OBJECT_LIMIT)
    need(identity(report_raw) == exact_id(receipt["files"]["report.json"]) and
         identity(object_raw) == exact_id(receipt["files"]["subject.o"]), "whole saved original report and object")
    report = json_data(report_raw)
    need(report.get("schema") == "heptakernel.hia-wait4-nochild-ci-result.v1" and
         report.get("status") == "PASS" and report.get("component") == "wait4" and report.get("error") is None,
         "successful original standalone runner result")
    need(report.get("github") == {"GITHUB_RUN_ID": CI_RUN, "GITHUB_RUN_ATTEMPT": "1",
         "GITHUB_SHA": CI_HEAD, "GITHUB_JOB": "finite-candidate"}, "original runner CI binding")
    need(report["subject_attempts"] == report["subject_launches"] == {"compiler": 2, "GCC": 1, "native": 1},
         "exact original four subject commands, no replay")
    need(report["full_expected_stdout_equal"] is True and report["inventory_full_hashes"] is True,
         "complete native stdout and retained inventory")
    closure = report["final_ownership_closure"]
    need(closure["closed"] is True and closure["signals"] == [] and closure["reaped"] == [], "normal original ownership closure")
    need(report["request"]["git_blob"] == REQUEST_BLOB, "original request")
    selected = report["selected_inputs"]
    need(type(selected) is dict and all(sum(row.get("git_blob") == wanted for row in selected.values()) == 1
         for wanted in (RUNNER_BLOB, SOURCE_BLOB, ABI_BLOB)), "original runner/source/ABI selection")
    need(report["postcheck"]["all_selected_inputs_and_six_tools_unchanged"] is True and
         report["postcheck"]["complete_restored42_unchanged"] is True and
         report["postcheck"]["copied_inputs_unchanged"] is True, "original final whole readback")
    need(report["standalone_finite_C_sentinel_scope_only"] is True and
         report["default_bridge_replaced"] is False and report["real_VFS_32_objects_qualified"] is False and
         report["default_90_objects_qualified"] is False, "standalone qualification scope retained")
    need(identity(object_raw) == exact_id(report["object"]), "original object receipt")
    view = object_view(object_raw)
    need(view["metadata"] == identity(expected_metadata), "complete1952 canonical candidate metadata")
    need(len(view["records"]) == 6 and len(view["relocations"]) == 6, "candidate6records6calls")
    need(view["text"] == report["canonical"]["text"] and view["metadata"] == report["canonical"]["metadata"] and
         view["export_spans"] == report["canonical"]["export_spans"] and
         report["canonical"]["complete_canonical_layout_checked"] is True and
         report["canonical"]["complete_metadata_checked"] is True, "independent canonical candidate readback")
    need(report["relocations"]["records"] == view["relocations"] and report["relocations"]["count"] == 6 and
         report["relocations"]["patch_bytes"] == 24, "independent candidate relocation readback")
    return object_raw, view, {"receipt": identity(receipt_raw), "github": github,
                             "report": report_id, "object": object_id}


def restored_inputs(restored, dependency, repo):
    need(not (restored / "restore-failure.json").exists() and not (restored / "restore-failure.json").is_symlink(),
         "no restoration failure marker")
    need({path.name for path in restored.iterdir()} == {"restore-report.json", "restored"},
         "only complete restoration receipt and data subtree")
    report_raw, report_id = read_whole(under(restored, "restore-report.json"), REPORT_LIMIT, 0o600)
    report = json_data(report_raw)
    need(report.get("schema") == "heptakernel.ordinary32-provider-restoration.v1", "restoration schema")
    need(report.get("status") == "DATA_ONLY_RESTORED" and report.get("subject_calls") == 0 and
         report.get("restored_files") == 33 and report.get("restored_bytes") == 1437200, "complete data-only restoration")
    need(report.get("requires_successful_process_exit") is True and
         report.get("handoff_failure_marker") == "restore-failure.json", "caller terminal-evidence handoff contract")
    for field in ("all_original_members_verified", "all_members_verified_before_first_restore_write",
                  "complete_selected_readback", "complete_inputs_reread_unchanged", "all_copies_are_data"):
        need(report.get(field) is True, "restoration complete verification flag: " + field)
    for field in ("subject_calls", "compiler_calls", "linker_calls", "native_calls", "gate_calls",
                  "guest_calls", "new_executable_copies"):
        need(type(report.get(field)) is int and report[field] == 0, "restoration zero execution counter: " + field)
    for field in ("runtime_qualified", "default_changed", "candidate_index26_restored",
                  "old_execution_replayed", "scene_continuity_claim"):
        need(report.get(field) is False, "restoration scope boundary: " + field)
    need(type(report.get("inputs")) is dict and set(report["inputs"]) == set(RESTORATION_INPUTS) | {"restorer_source"},
         "complete restoration input identity map")
    bound_inputs, pinned_index = {}, None
    for role, fixed in RESTORATION_INPUTS.items():
        raw_input, input_id = read_whole(under(repo, fixed["path"]), fixed["bytes"])
        observed = report["inputs"][role]
        need(identity(raw_input) == exact_id(fixed) == exact_id(observed) and observed["path"] == fixed["path"],
             "whole original restoration input binding: " + role)
        bound_inputs[role] = input_id
        if role == "index":
            pinned_index = json_data(raw_input)
    source_raw, source_id = read_whole(under(repo, RESTORER_PATH), OBJECT_LIMIT)
    need(report["inputs"]["restorer_source"]["path"] == RESTORER_PATH and
         identity(source_raw) == RESTORER_ID == exact_id(report["inputs"]["restorer_source"]), "fixed original restored-source identity")
    bound_inputs["restorer_source"] = source_id
    verification = report["archive_verification"]
    need(exact_id(verification["archive"]) == exact_id(RESTORATION_INPUTS["archive"]) and
         verification["regular_files"] == 1583 and verification["regular_bytes"] == 52818184 and
         verification["xz_streams"] == 1 and verification["all_original_regular_modes_verified"] is True and
         verification["all_members_verified_before_first_restore_write"] is True, "full original archive verification receipt")
    need(pinned_index["schema"] == "heptakernel.disk-init-cache-artifact-index.v1" and
         pinned_index["files"] == 1583 and pinned_index["uncompressed_bytes"] == 52818184 and
         pinned_index["all_regular_files_read_back"] is True, "whole pinned original index")
    expected_members = {row["path"]: row for row in pinned_index["members"]}
    observed_members = verification["all_regular_files"]
    need(len(expected_members) == len(pinned_index["members"]) == 1583 and
         type(observed_members) is dict and set(observed_members) == set(expected_members), "all1583 verification member names")
    for name, wanted in expected_members.items():
        actual = observed_members[name]
        need(actual["bytes"] == wanted["bytes"] and actual["sha256"] == wanted["sha256"] and
             actual["original_mode"] == wanted["mode"], "all1583 saved member identities and original modes")
        exact_id(actual)
    expected = dependency["mandatory_selection"]
    need([row["index"] for row in expected["providers"]] == list(ORDER) and
         len(expected["gates"]) == 2 and expected["files"] == 33 and expected["bytes"] == 1437200, "fixed restoration selection")
    need([row["index"] for row in report["providers"]] == list(ORDER) and len(report["gates"]) == 2, "complete ordered report rows")
    need(dependency["scope"]["replacement_index"] == 26 and
         dependency["scope"]["final_required_counts"] == {"objects": 32, "metadata_records": 68, "rel32_calls": 42, "capacity": 32},
         "frame-stage boundary")
    rows, originals, receipts, selected = [], {}, {}, set()
    for wanted, observed in zip(expected["providers"] + expected["gates"], report["providers"] + report["gates"]):
        name = "restored/" + wanted["archive_member"]
        need(observed["relative_path"] == name and observed["archive_member"] == wanted["archive_member"] and
             observed["role"] == wanted["role"] and observed["copy_mode"] == "0600" and
             observed["original_mode"] == wanted["mode"] and observed["mode"] == 0o600, "exact original selection/path/modes")
        need(name not in selected, "unique restored path")
        selected.add(name)
        raw, row = read_whole(under(restored, name), OBJECT_LIMIT, 0o600)
        need(len(raw) == wanted["bytes"] and row["sha256"] == wanted["sha256"] and
             identity(raw) == exact_id(observed), "whole recovered original identity")
        receipts[name] = row
        if "index" in wanted:
            need(observed["index"] == wanted["index"], "exact provider index")
            view = object_view(raw)
            need(view["text"]["sha256"] == wanted["original_text_sha256"], "whole original provider text")
            actual_rel = [{"offset": item["offset"], "symbol": item["symbol"]} for item in view["relocations"]]
            original_rel = [{"offset": item["offset"], "symbol": item["symbol"]} for item in wanted["original_report_relocations"]]
            need(actual_rel == original_rel, "all retained original provider relocation offsets and targets")
            rows.append({"index": wanted["index"], "role": wanted["role"], "archive_member": wanted["archive_member"],
                         "restored_path": name, "view": view})
            originals[wanted["index"]] = raw
    actual_paths = set()
    for directory, directories, filenames in os.walk(restored / "restored", followlinks=False):
        for name in directories:
            child = Path(directory) / name
            need(not child.is_symlink() and child.is_dir(), "regular restoration directory")
        for name in filenames:
            child = Path(directory) / name
            need(not child.is_symlink() and stat.S_ISREG(child.lstat().st_mode), "regular restoration member")
            actual_paths.add(child.relative_to(restored).as_posix())
    need(actual_paths == selected, "all33 restored data files and no extra member")
    need(sum(len(item["view"]["records"]) for item in rows) == 62 and
         sum(len(item["view"]["relocations"]) for item in rows) == 36, "complete31 original record/relocation counts")
    need(originals[29] and originals[31] and rows[-3]["index"] == 29 and rows[-1]["index"] == 31,
         "old page-plan and old start-stack positions")
    return originals, rows, {"report": report_id, "files": receipts, "bound_inputs": bound_inputs,
                             "all1583_original_member_receipts_crosschecked": True,
                             "gate_ELF_or_NX_qualification": False, "gates_loaded": False}


def write_new(root, name, raw):
    """Only data mode0600; exclusive creation; complete independent readback."""
    path = root.joinpath(*relative(name).parts)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        remaining = memoryview(raw)
        while remaining:
            count = os.write(fd, remaining)
            need(count > 0, "data write progress")
            remaining = remaining[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    reread, row = read_whole(path, BUNDLE_LIMIT, 0o600)
    need(reread == raw, "whole new data copy readback")
    return {"relative_path": name, **row}


def encode_json(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def prepare(repo, restored, candidate, receipt_path, receipt_sha256, output):
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and
         not sys.flags.optimize and __debug__, "use Python -I -S -B without optimization")
    need(sys.platform.startswith("linux") and hasattr(os, "O_NOFOLLOW"), "Linux no-follow data transport")
    repo, restored, candidate = map(canonical_directory, (repo, restored, candidate))
    output = Path(output).absolute()
    need(not output.exists() and not output.is_symlink() and output.parent.resolve(strict=True) == output.parent,
         "fresh canonical output root")
    for root in (repo, restored, candidate):
        need(output != root and output not in root.parents and root not in output.parents, "disjoint output and input trees")
    receipt_path = Path(receipt_path).absolute()
    dependency_raw, dependency_id = read_whole(under(repo, DEPENDENCY_PATH), REPORT_LIMIT)
    need(dependency_id["sha256"] == DEPENDENCY_SHA256, "fixed full provider dependency")
    dependency = json_data(dependency_raw)
    metadata_raw, metadata_id = read_whole(under(repo, METADATA_PATH), 8192)
    need(metadata_id["sha256"] == METADATA_SHA256 and re.fullmatch(rb"[0-9a-f]+\n", metadata_raw),
         "fixed complete metadata hex")
    expected_metadata = bytes.fromhex(metadata_raw.decode("ascii").strip())
    need(len(expected_metadata) == 1952, "complete candidate metadata bytes")
    receipt_raw, receipt_id = read_whole(receipt_path, REPORT_LIMIT)
    originals, rows, restoration = restored_inputs(restored, dependency, repo)
    candidate_raw, candidate_view, original_result = candidate_inputs(candidate, receipt_raw, receipt_sha256, expected_metadata)
    rows.append({"index": 26, "role": "wait4-nochild-frame-candidate", "view": candidate_view})
    rows.sort(key=lambda row: row["index"])
    graph = typed_closure(rows)
    raws = [candidate_raw if index == 26 else originals[index] for index in range(32)]
    bundled = bundle(raws)
    # No output directory or restored content is created until all input checks,
    # complete metadata closure and the whole bundle have succeeded.
    os.umask(0o077)
    output.mkdir(mode=0o700)
    report = {"schema": "heptakernel.ordinary32-data-preparation.v1", "status": "FAIL",
              "subject_calls": 0, "compiler_calls": 0, "linker_calls": 0, "native_gate_calls": 0,
              "native_fixture_calls": 0, "guest_calls": 0, "full_linux_acceptance": "HOLD",
              "default_bridge_replaced": False, "default_90_objects_qualified": False,
              "ordinary_user_return_qualified": False, "whole_kernel_stack_qualified": False,
              "original_receipt": original_result, "restoration": restoration,
              "dependency": dependency_id, "metadata": metadata_id, "receipt": receipt_id,
              "source": None, "graph": graph, "objects": [], "data_outputs": []}
    try:
        report["source"] = read_whole(Path(__file__).resolve(strict=True), OBJECT_LIMIT)[1]
        for name, raw in (("inputs/recovery-dependencies.json", dependency_raw),
                          ("inputs/expected-metadata.hex", metadata_raw), ("inputs/original-result-receipt.json", receipt_raw)):
            report["data_outputs"].append(write_new(output, name, raw))
        for index, raw in enumerate(raws):
            copied = write_new(output, "objects/" + str(index).zfill(2) + ".o", raw)
            report["objects"].append({"index": index, "copy": copied, "view": rows[index]["view"]})
        report["data_outputs"].append(write_new(output, "bundle.bin", bundled))
        report["data_outputs"].append(write_new(output, "graph.json", encode_json(graph)))
        # Recheck every physical original, report, source and freshly written data
        # object before the status can become PREPARED_NOT_ADMITTED.
        originals_after, rows_after, restoration_after = restored_inputs(restored, dependency, repo)
        candidate_after, candidate_view_after, result_after = candidate_inputs(candidate, receipt_raw, receipt_sha256, expected_metadata)
        need(originals_after == originals and rows_after == [row for row in rows if row["index"] != 26] and
             restoration_after == restoration and candidate_after == candidate_raw and candidate_view_after == candidate_view and
             result_after == original_result, "all original inputs unchanged after preparation")
        for path, expected in ((repo / DEPENDENCY_PATH, dependency_raw), (repo / METADATA_PATH, metadata_raw), (receipt_path, receipt_raw)):
            need(read_whole(path, REPORT_LIMIT)[0] == expected, "whole fixed input reread")
        need(read_whole(Path(report["source"]["path"]), OBJECT_LIMIT)[1] == report["source"], "preparer source unchanged")
        for copied in report["data_outputs"] + [item["copy"] for item in report["objects"]]:
            need(read_whole(Path(copied["path"]), BUNDLE_LIMIT, 0o600)[1] ==
                 {key: copied[key] for key in ("bytes", "sha256", "git_blob", "mode", "path")}, "new data unchanged")
        report.update(status="PREPARED_NOT_ADMITTED", complete_inputs_reread=True, all_copies_mode="0600",
                      complete_bundle=identity(bundled), metadata_records=68, rel32_calls=42,
                      preserved_original_providers=31, new_candidate_index=26, old_indices_29_31_retained=True,
                      runtime_qualified=False, real_VFS_32_objects_qualified=False)
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)[:2000]}
        raise
    finally:
        try:
            write_new(output, "preparation.json", encode_json(report))
        except BaseException as report_error:
            failure = {"schema": "heptakernel.ordinary32-preparation-finalization-failure.v1",
                       "status": "FAIL_REPORT_FINALIZATION", "subject_calls": 0,
                       "reported_status_before_write": report["status"],
                       "first_failure": report.get("error"),
                       "report_error": {"type": type(report_error).__name__, "message": str(report_error)[:2000]},
                       "consumer_must_reject_preparation_json": True, "automatic_retry": False}
            # A complete PASS-looking report could exist when its final fsync or
            # readback fails. Keep it intact, and publish an authoritative marker.
            # Future consumers must reject this marker even if preparation.json
            # contains PREPARED_NOT_ADMITTED.
            try:
                write_new(output, "preparation-failure.json", encode_json(failure))
            except BaseException as marker_error:
                failure["failure_marker_error"] = {"type": type(marker_error).__name__,
                                                   "message": str(marker_error)[:2000]}
            print(json.dumps(failure, sort_keys=True, allow_nan=False), file=sys.stderr)
            raise
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--restored", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--receipt-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = prepare(args.repo, args.restored, args.candidate, args.receipt, args.receipt_sha256, args.output)
    print(json.dumps({"status": result["status"], "objects": 32, "records": 68, "relocations": 42,
                      "subject_calls": 0, "native_gate_calls": 0, "full_linux_acceptance": "HOLD"}, sort_keys=True))


if __name__ == "__main__":
    main()
