#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prepare a separate tool-resolution ordinary32 data composition from original saved bytes.

No native gate, compiler, linker, object loader or model is called here.
A successful preparation remains PREPARED_NOT_ADMITTED. The external receipt
digest must be fixed by the later, separately reviewed execution request.
"""
from __future__ import annotations

import argparse
import base64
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
CI_RUN = "50427981769"
CI_JOB = "155594152926"
CI_HEAD = "6d675843327f13389f8a660ff0061b5f37e2b79c"
REQUEST_BLOB = "a864ac3854417de6eba39e662c3a0c5313b0bede"
RUNNER_BLOB = "154bba8c194bbfe80d070eb6ab88cbb58ae552df"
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

REPOSITORY = "TrillionniumFoundation/HeptaKernel"
BRANCH = "codex/hia-shared-vm-8180"
CAMPAIGN = "hia-wait4-nochild-8180-tool-resolution-01"
WORKFLOW_PATH = ".github/workflows/hia-wait4-nochild-tool-resolution-once.yml"
WORKFLOW_JOB = "finite-tool-resolution"
SCENE_NAME = "heptakernel-hia-wait4-nochild-tool-resolution-ci-8180-01"
ARTIFACT_NAME = "hia-wait4-nochild-tool-resolution-" + CI_HEAD + "-" + CI_RUN + "-1"
REQUEST_PATH = "validation/hia-wait4-nochild-tool-resolution-ci-8180/request.json"
REQUEST_ID = {"bytes":13982,"sha256":"9dbb570f1406c1baa69ef7f31cff1b84ec95b0e638afe5bdf888c37d1fa93294","git_blob":"a864ac3854417de6eba39e662c3a0c5313b0bede"}
RUNNER_PATH = "tools/validate_hia_wait4_nochild_tool_resolution_once.py"
RUNNER_ID = {"bytes":99447,"sha256":"3454795ba027e90cd4c2d7d282b2392a28b6a9ac40798ee5fb07f1adf60f8b28","git_blob":"154bba8c194bbfe80d070eb6ab88cbb58ae552df"}
BASELINE_PATH = "tools/prepare_ordinary32_wait4.py"
BASELINE_ID = {"bytes":37591,"sha256":"4218d06f8ebd874b017d4b35ee940ab22e32cceeedc2cd7e92b88fde5e1561cc","git_blob":"79534e50f993217433cdca75b7caad6ffbaebe85"}
CONTRACT_PATH = "validation/ordinary32-wait4-tool-resolution-preparation-8180/receipt-contract.json"
CONTRACT_ID = {"bytes":5150,"sha256":"591af7f0358eed30177dd4d6335eb50fa2765faed001fbdfe8af152bb52eb370","git_blob":"d4979ac777fb88bf2af37fb3c2900eacd2542d65"}
FROZEN_PARENT_PATH = "validation/hia-wait4-nochild-tool-resolution-ci-8180/frozen-original-parent-runner.py.txt"
PRIOR_FAILURE_POLICY = json.loads(r'''{
  "original": {
    "run_id": 50417046306,
    "job_id": 155557621401,
    "head_sha": "d6040c3b120ec63726b37013d61cde9e4aae1964",
    "run_attempt": 1,
    "run_status": "completed",
    "run_conclusion": "failure",
    "job_status": "completed",
    "job_conclusion": "failure"
  },
  "evidence_roles": [
    "prior_runner",
    "prior_request",
    "prior_workflow",
    "prior_report",
    "prior_run",
    "prior_jobs",
    "prior_log",
    "prior_observation"
  ],
  "complete_report_role": "prior_report",
  "complete_run_role": "prior_run",
  "complete_jobs_role": "prior_jobs",
  "complete_job_log_role": "prior_log",
  "observation_role": "prior_observation",
  "original_request_role": "prior_request",
  "original_runner_role": "prior_runner",
  "original_workflow_role": "prior_workflow",
  "required_subject_attempts": {
    "compiler": 0,
    "GCC": 0,
    "native": 0
  },
  "required_subject_launches": {
    "compiler": 0,
    "GCC": 0,
    "native": 0
  },
  "required_ownership_status": "NO_SUBJECT_ATTEMPTED",
  "original_run_rerun": false,
  "new_campaign_after_observed_zero_subjects": true
}''')
SERVER_FILES = ("original-run.json", "original-jobs.json", "full-job.log",
                "original-artifacts.json", "original-artifact.zip")
WORKFLOW_STEPS = (
    "Check out the exact candidate and original disjoint compiler transport",
    "Verify the exact clean source commit",
    "Run the new bounded GCC-path-corrected candidate validation",
    "Recheck the exact tracked sources",
    "Read complete saved outputs into bounded immutable log chunks",
    "Preserve the complete original scene and all failures",
)
SCENE_FILE_LIMIT = 513
SCENE_TOTAL_LIMIT = 128 << 20
SCENE_MEMBER_LIMIT = 64 << 20
SERVER_LOG_LIMIT = 48 << 20
ZIP_LIMIT = 129 << 20
MAX_FILE = SCENE_MEMBER_LIMIT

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


def object_relocations(raw, metadata, config):
    obj = elf_view(raw, 1)
    text, reloc, table = (obj["sections"][name] for name in (".text", ".rela.text", ".symtab"))
    need(reloc["type"] == 4 and reloc["stride"] == 24 and reloc["bytes"] == 144 and
         reloc["link"] == table["index"] and config["external_calls"] == 6, "complete six canonical PLT32 records")
    need(not any(row["bytes"] and row["type"] in (4, 9, 19) and row["index"] != reloc["index"]
                 for row in obj["rows"]), "no unexamined object relocation sections")
    order = metadata["source_export_order"] + metadata["source_import_order"]
    expected_indices = {name: index + 2 for index, name in enumerate(order)}
    imports = metadata["source_import_order"]
    tally = {name: 0 for name in imports}
    records = []
    for index in range(6):
        position = reloc["offset"] + index * 24
        offset, info, addend = struct.unpack_from("<QQq", raw, position)
        symbol_index, relocation_type = info >> 32, info & 0xffffffff
        need(relocation_type == 4 and addend == -4 and symbol_index >= 2 and
             symbol_index - 2 < len(order), "exact PLT32 symbol/type/addend")
        name = order[symbol_index - 2]
        need(name in imports and expected_indices[name] == symbol_index, "PLT32 targets a declared typed import")
        symbol = SYMBOL.unpack_from(raw, table["offset"] + symbol_index * 24)
        need(symbol[1:] == (18, 0, 0, 0, 0), "undefined canonical function import")
        need(1 <= offset and offset + 4 <= text["bytes"] and
             raw[text["offset"] + offset - 1] == 0xe8 and
             raw[text["offset"] + offset:text["offset"] + offset + 4] == b"\0" * 4,
             "E8 call and complete zero four-byte operand")
        records.append({"record_index": index, "offset": offset, "symbol_index": symbol_index,
                        "symbol": name, "type": relocation_type, "addend": addend, "width": 4})
        tally[name] += 1
    intervals = sorted((row["offset"], row["offset"] + 4) for row in records)
    need(all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])), "all six relocation slots are disjoint")
    need(tally == {name: metadata["imports"][name]["call_sites"] for name in imports} and
         list(tally.values()) == [2, 1, 2, 1], "complete per-import consumer call tally")
    return {"status": "ALL_SIX_CANONICAL_PLT32_RECORDS_PASS", "count": 6, "patch_bytes": 24,
            "records": records, "import_tally": tally,
            "complete_relocation_bytes": identity(raw[reloc["offset"]:reloc["offset"] + reloc["bytes"]])}


def program_headers(native):
    offset, count, stride = native["u64"](32), native["u16"](56), native["u16"](54)
    need(stride == 56 and 0 < count <= 128, "complete native program header dimensions")
    native["bounds"](offset, count * stride)
    rows = []
    for index in range(count):
        at = offset + index * stride
        row = {"index": index, "type": native["u32"](at), "flags": native["u32"](at + 4),
               "offset": native["u64"](at + 8), "address": native["u64"](at + 16),
               "file_bytes": native["u64"](at + 32), "memory_bytes": native["u64"](at + 40)}
        native["bounds"](row["offset"], row["file_bytes"])
        need(row["address"] + row["memory_bytes"] <= (1 << 53) - 1 and
             row["file_bytes"] <= row["memory_bytes"], "complete safe program segment extent")
        rows.append(row)
    stacks = [row for row in rows if row["type"] == 0x6474e551]
    need(len(stacks) == 1 and stacks[0]["flags"] & 1 == 0, "nonexecutable GNU stack")
    loads = sorted((row for row in rows if row["type"] == 1), key=lambda row: row["address"])
    need(loads and all(a["address"] + a["memory_bytes"] <= b["address"] for a, b in zip(loads, loads[1:])),
         "all native LOAD memory ranges are disjoint")
    return rows


def verify_runtime_relocations(native, segments, hia_address, hia_bytes, metadata_section):
    raw, rows = native["raw"], native["rows"]
    loads = [row for row in segments if row["type"] == 1]
    hia_file_start = native["sections"][".text"]["offset"] + hia_address - native["sections"][".text"]["address"]
    dynamic_segments = [row for row in segments if row["type"] == 2]
    dynamic_sections = [row for row in rows if row["type"] == 6]
    need(len(dynamic_segments) == len(dynamic_sections) == 1, "one complete PT_DYNAMIC and SHT_DYNAMIC")
    dynamic, section = dynamic_segments[0], dynamic_sections[0]
    need(section["flags"] & 2 and section["stride"] == 16 and section["bytes"] % 16 == 0 and
         (dynamic["offset"], dynamic["address"], dynamic["file_bytes"]) ==
         (section["offset"], section["address"], section["bytes"]) and
         dynamic["file_bytes"] == dynamic["memory_bytes"] and 0 < section["bytes"] <= 65536,
         "loader dynamic table is the complete inspected section")
    need(any(load["address"] <= dynamic["address"] and
             dynamic["address"] + dynamic["file_bytes"] <= load["address"] + load["file_bytes"] and
             load["offset"] + dynamic["address"] - load["address"] == dynamic["offset"]
             for load in loads), "dynamic table complete file-backed LOAD mapping")
    # This is the fixed GNU standalone scope, not a general ELF loader.
    # All unrecognized tags fail closed, including RELR and Android packed forms.
    known_tags = set(range(0, 31)) | {32, 33, 34, 0x6ffffef5, 0x6ffffff0,
        0x6ffffff9, 0x6ffffffa, 0x6ffffffb, 0x6ffffffc, 0x6ffffffd, 0x6ffffffe, 0x6fffffff}
    tags, ordered, terminated = {}, [], False
    for index in range(section["bytes"] // 16):
        at = section["offset"] + index * 16
        tag, value = native["u64"](at), native["u64"](at + 8)
        if terminated:
            need(tag == value == 0, "zero dynamic table tail")
            continue
        need(tag in known_tags, "unsupported dynamic tag or packed relocation encoding")
        ordered.append({"tag": tag, "value": value})
        if tag == 0:
            need(value == 0, "canonical DT_NULL")
            terminated = True
            continue
        need(tag not in tags or tag == 1, "unique dynamic scalar descriptor")
        if tag != 1:
            tags[tag] = value
    need(terminated, "complete terminated dynamic table")
    need(22 not in tags and tags.get(30, 0) & 4 == 0, "DT_TEXTREL and DF_TEXTREL unsupported")
    need(not any(row["type"] in (19, 0x60000001, 0x60000002) and row["bytes"] for row in rows),
         "packed SHT_RELR and Android relocation sections unsupported")
    relocation_sections = [row for row in rows if row["type"] in (4, 9) and row["bytes"]]
    need(all(row["flags"] & 2 for row in relocation_sections), "no unbound nonalloc native relocation sections")
    described = {}
    def bind(pointer_tag, size_tag, entry_tag, kind, label):
        descriptor_tags = (pointer_tag, size_tag) if entry_tag is None else (pointer_tag, size_tag, entry_tag)
        present = sum(tag in tags for tag in descriptor_tags)
        need(present == 0 or present == len(descriptor_tags), "complete relocation descriptor tag set")
        if not present:
            return None
        need(pointer_tag in tags and size_tag in tags and tags[size_tag] > 0, "complete nonempty loader relocation descriptor")
        stride = 24 if kind == 4 else 16
        if entry_tag is not None:
            need(tags.get(entry_tag) == stride, "loader relocation entry stride")
        matches = [row for row in relocation_sections if row["type"] == kind and
                   row["address"] == tags[pointer_tag] and row["bytes"] == tags[size_tag] and row["stride"] == stride]
        need(len(matches) == 1, "loader relocation descriptor equals one complete checked section")
        row = matches[0]
        need(row["index"] not in described and row["bytes"] % stride == 0, "distinct complete loader relocation tables")
        need(any(load["address"] <= row["address"] and
                 row["address"] + row["bytes"] <= load["address"] + load["file_bytes"] and
                 load["offset"] + row["address"] - load["address"] == row["offset"] for load in loads),
             "loader relocation table complete file mapping")
        described[row["index"]] = {"label": label, "section": row}
        return row
    rela = bind(7, 8, 9, 4, "DT_RELA")
    rel = bind(17, 18, 19, 9, "DT_REL")
    if any(tag in tags for tag in (23, 2, 20)):
        need(23 in tags and 2 in tags and tags.get(20) in (7, 17), "complete PLT loader relocation descriptor")
        bind(23, 2, None, 4 if tags[20] == 7 else 9, "DT_JMPREL")
    need(set(described) == {row["index"] for row in relocation_sections},
         "every allocated relocation section is bound to a loader descriptor")
    need(tags.get(11) == 24 and 6 in tags and 5 in tags and 10 in tags, "complete loader symbol and string descriptors")
    symbol_tables = [row for row in rows if row["type"] == 11 and row["bytes"]]
    need(len(symbol_tables) == 1, "one actual loader dynamic symbol table")
    symbol_table = symbol_tables[0]
    need(symbol_table["flags"] & 2 and symbol_table["address"] == tags[6] and symbol_table["stride"] == 24 and
         symbol_table["bytes"] % 24 == 0 and 1 <= symbol_table["bytes"] // 24 <= 65536 and
         symbol_table["link"] < len(rows), "complete dynamic symbol table geometry")
    strings = rows[symbol_table["link"]]
    need(strings["type"] == 3 and strings["flags"] & 2 and strings["address"] == tags[5] and
         strings["bytes"] == tags[10] and section["link"] == strings["index"],
         "loader strings and dynamic section link agree")
    for bound in (symbol_table, strings):
        need(any(load["address"] <= bound["address"] and bound["address"] + bound["bytes"] <=
                 load["address"] + load["file_bytes"] and load["offset"] + bound["address"] -
                 load["address"] == bound["offset"] for load in loads), "complete loader symbol/string file mapping")
    for index in range(symbol_table["bytes"] // 24):
        symbol_name_offset = native["u32"](symbol_table["offset"] + index * 24)
        need(symbol_name_offset < strings["bytes"], "every loader symbol name offset")
        name_start = strings["offset"] + symbol_name_offset
        name_end = raw.find(b"\0", name_start, strings["offset"] + strings["bytes"])
        need(name_end >= name_start and name_end - name_start <= 4096, "every complete bounded loader symbol name")
    writes, table_records = [], {}
    for relocation in relocation_sections:
        need(relocation["link"] == symbol_table["index"], "all runtime relocations use actual loader dynsym")
        stride = 24 if relocation["type"] == 4 else 16
        need(relocation["stride"] == stride and relocation["bytes"] % stride == 0,
             "complete native relocation row geometry")
        records = []
        for index in range(relocation["bytes"] // stride):
            need(len(writes) < 4096, "bounded runtime relocation inventory")
            at = relocation["offset"] + index * stride
            target, info = native["u64"](at), native["u64"](at + 8)
            kind, symbol_index = info & 0xffffffff, info >> 32
            need(symbol_index < symbol_table["bytes"] // 24, "runtime relocation symbol index")
            sp = symbol_table["offset"] + symbol_index * 24
            symbol = SYMBOL.unpack_from(raw, sp)
            need(symbol[0] < strings["bytes"], "runtime relocation symbol name offset")
            name_start = strings["offset"] + symbol[0]
            name_end = raw.find(b"\0", name_start, strings["offset"] + strings["bytes"])
            need(name_end >= name_start, "terminated runtime relocation symbol")
            symbol_name = raw[name_start:name_end].decode("ascii")
            if kind == 0:
                width = 0
            elif kind in (1, 6, 7, 8, 37):
                width = 8
            elif kind in (2, 4, 10, 11):
                width = 4
            elif kind == 5:
                width = symbol[5]
                need(symbol_index > 0 and 0 < width <= MAX_FILE, "COPY uses actual complete named nonempty dynsym st_size")
            else:
                raise ValueError("unsupported runtime relocation write width: " + str(kind))
            if kind in (8, 37):
                need(symbol_index == 0, "relative runtime relocation has no symbol")
            end = target + width
            need(end <= (1 << 53) - 1, "safe complete runtime write extent")
            mapped_files = []
            if width:
                need(any(load["flags"] & 2 and load["address"] <= target and
                         end <= load["address"] + load["memory_bytes"] for load in loads),
                     "runtime relocation write fits a complete writable LOAD")
                need(end <= hia_address or hia_address + hia_bytes <= target,
                     "whole runtime write interval excludes every HIA text byte")
                for load in loads:
                    left = max(target, load["address"])
                    right = min(end, load["address"] + load["file_bytes"])
                    if left < right:
                        file_start = load["offset"] + left - load["address"]
                        file_end = load["offset"] + right - load["address"]
                        need(file_end <= metadata_section["offset"] or
                             metadata_section["offset"] + metadata_section["bytes"] <= file_start,
                             "every file-backed runtime write mapping excludes complete HIA metadata")
                        need(file_end <= hia_file_start or hia_file_start + hia_bytes <= file_start,
                             "every file-backed runtime write mapping excludes complete HIA text")
                        mapped_files.append({"load_index": load["index"], "offset": file_start, "bytes": file_end - file_start})
            record = {"section": relocation["name"], "index": index, "type": kind,
                      "symbol_index": symbol_index, "symbol": symbol_name, "target": target,
                      "width": width, "end": end, "file_backed_mappings": mapped_files}
            if relocation["type"] == 4:
                record["addend"] = struct.unpack_from("<q", raw, at + 16)[0]
            writes.append(record)
            records.append(record)
        table_records[relocation["index"]] = records
    optimized_prefixes = []
    for count_tag, table, label in ((0x6ffffff9, rela, "DT_RELACOUNT"), (0x6ffffffa, rel, "DT_RELCOUNT")):
        if count_tag in tags:
            count = tags[count_tag]
            need(table is not None and count <= len(table_records[table["index"]]), "complete optimized relative prefix bound")
            prefix = table_records[table["index"]][:count]
            need(all(row["type"] == 8 and row["symbol_index"] == 0 and row["width"] == 8 for row in prefix),
                 "loader optimized relative prefix is exactly type8/symbol0/width8")
            optimized_prefixes.append({"tag": label, "count": count, "section": table["name"]})
    return {"all_loader_tables_bound": True, "all_runtime_write_extents_checked": True,
            "dynamic_table": identity(raw[section["offset"]:section["offset"] + section["bytes"]]),
            "dynamic_tags": ordered, "loader_relocation_sections": list(described.values()),
            "loader_dynsym": identity(raw[symbol_table["offset"]:symbol_table["offset"] + symbol_table["bytes"]]),
            "loader_dynstr": identity(raw[strings["offset"]:strings["offset"] + strings["bytes"]]),
            "optimized_relative_prefixes": optimized_prefixes, "write_extents": writes,
            "RELR_and_unknown_tags_or_widths_rejected": True,
            "metadata_protection_uses_file_backed_LOAD_mapping": True}


def elf_view(raw, expected_type):
    need(len(raw) >= 64, "ELF header length")
    def bounds(offset, size):
        need(type(offset) is int and type(size) is int and offset >= 0 and size >= 0 and offset + size <= len(raw), "ELF bounds")
    def number(fmt, offset):
        bounds(offset, struct.calcsize(fmt))
        value = struct.unpack_from(fmt, raw, offset)[0]
        need(value <= (1 << 53) - 1, "safe ELF integer")
        return value
    u16 = lambda p: number("<H", p)
    u32 = lambda p: number("<I", p)
    u64 = lambda p: number("<Q", p)
    need(raw[:7] == b"\x7fELF\x02\x01\x01" and u16(16) == expected_type and u16(18) == 62 and u32(20) == 1, "ELF64 x86-64 identity")
    need(u16(52) == 64 and u16(58) == 64, "ELF fixed header sizes")
    offset, count, names_index = u64(40), u16(60), u16(62)
    need(0 < count <= 4096 and names_index < count, "section count")
    bounds(offset, count * 64)
    rows = []
    for index in range(count):
        p = offset + index * 64
        row = {"index":index, "no":u32(p), "type":u32(p+4), "flags":u64(p+8),
               "address":u64(p+16), "offset":u64(p+24), "bytes":u64(p+32),
               "link":u32(p+40), "info":u32(p+44), "align":u64(p+48), "stride":u64(p+56)}
        if row["type"] != 8:
            bounds(row["offset"], row["bytes"])
        rows.append(row)
    def string(section, at):
        need(section["type"] == 3 and at < section["bytes"], "ELF string offset")
        start, limit = section["offset"] + at, section["offset"] + section["bytes"]
        end = raw.find(b"\0", start, limit)
        need(end >= start, "terminated ELF string")
        return raw[start:end].decode("ascii")
    sections = {}
    for row in rows:
        row["name"] = string(rows[names_index], row["no"])
        need(row["name"] not in sections, "unique ELF section names")
        sections[row["name"]] = row
    table = sections.get(".symtab")
    need(table is not None and table["type"] == 2 and table["flags"] == 0 and table["stride"] == 24 and
         table["bytes"] % 24 == 0 and 1 <= table["bytes"] // 24 <= 65536 and table["link"] < count, "static complete symbol table")
    symbols = {}
    for index in range(table["bytes"] // 24):
        p = table["offset"] + index * 24
        name, info, section = string(rows[table["link"]], u32(p)), raw[p+4], u16(p+6)
        if name and info >> 4 == 1:
            need(name not in symbols, "unique defined global symbol")
            symbols[name] = {"name":name, "info":info, "other":raw[p+5], "section":section, "value":u64(p+8), "bytes":u64(p+16)}
    return {"raw":raw,"rows":rows,"sections":sections,"symbols":symbols,"u16":u16,"u32":u32,"u64":u64,"bounds":bounds}



def verify_linked(object_raw, native_raw, canonical, expected_metadata, metadata, relocations):
    original, native = elf_view(object_raw, 1), elf_view(native_raw, 2)
    ot, nt = original["sections"].get(".text"), native["sections"].get(".text")
    om, nm = original["sections"].get(".hia.abi"), native["sections"].get(".hia.abi")
    need(all(x is not None and x["type"] == 1 for x in (ot, nt, om, nm)) and
         ot["flags"] == nt["flags"] == 6, "PROGBITS text and metadata sections")
    need(ot["bytes"] == canonical["text"]["bytes"], "entire canonical text size")
    spans = {row["name"]: row for row in canonical["export_spans"]}
    anchors, bases = [], []
    for name in metadata["source_export_order"]:
        a, b = original["symbols"].get(name), native["symbols"].get(name)
        need(a is not None and b is not None and a["info"] == b["info"] == 18 and
             a["other"] == b["other"] == 0 and a["section"] == ot["index"] and
             b["section"] == nt["index"], "export function identity")
        need(a["value"] == spans[name]["offset"] and a["bytes"] == b["bytes"] ==
             spans[name]["bytes"], "complete canonical export anchor")
        bases.append(b["value"] - a["value"])
        anchors.append({"name": name, "object": a, "native": b})
    need(len(bases) == 2 and bases[0] == bases[1], "both exports anchor one complete object placement")
    base = bases[0]
    start = nt["offset"] + base - nt["address"]
    need(start >= nt["offset"] and start + ot["bytes"] <= nt["offset"] + nt["bytes"],
         "whole HIA text within native text")
    text = object_raw[ot["offset"]:ot["offset"] + ot["bytes"]]
    linked = native_raw[start:start + ot["bytes"]]
    need(identity(text) == canonical["text"], "whole canonical source text identity")
    need(relocations == object_relocations(object_raw, metadata,
         {"external_calls": 6}), "whole current original relocation table")
    segments = program_headers(native)
    targets = {}
    for name in metadata["source_import_order"]:
        symbol = native["symbols"].get(name)
        need(symbol is not None and symbol["info"] == 18 and symbol["other"] == 0 and
             symbol["section"] == nt["index"] and symbol["bytes"] > 0 and
             nt["address"] <= symbol["value"] and symbol["value"] + symbol["bytes"] <=
             nt["address"] + nt["bytes"], "complete native C sentinel function")
        need(symbol["value"] + symbol["bytes"] <= base or base + ot["bytes"] <= symbol["value"],
             "whole C sentinel span is outside the HIA object")
        sentinel_offset = nt["offset"] + symbol["value"] - nt["address"]
        mappings = [segment for segment in segments if segment["type"] == 1 and
                    segment["address"] <= symbol["value"] and symbol["value"] + symbol["bytes"] <=
                    segment["address"] + segment["file_bytes"] and segment["offset"] + symbol["value"] -
                    segment["address"] == sentinel_offset]
        need(len(mappings) == 1 and mappings[0]["flags"] == 5, "whole C sentinel has one exact nonwritable RX mapping")
        targets[name] = symbol
    target_spans = sorted((row["value"], row["value"] + row["bytes"]) for row in targets.values())
    need(len(target_spans) == 4 and all(a[1] <= b[0] for a, b in zip(target_spans, target_spans[1:])),
         "four distinct nonoverlapping C sentinel functions")
    rebuilt, checked = bytearray(text), []
    for record in relocations["records"]:
        offset = record["offset"]
        target = targets[record["symbol"]]["value"]
        place = base + offset
        displacement = target + record["addend"] - place
        need(-(1 << 31) <= displacement < (1 << 31), "resolved PLT32 fits signed32")
        expected = struct.pack("<i", displacement)
        actual = linked[offset:offset + 4]
        need(actual == expected and place + 4 + struct.unpack("<i", actual)[0] == target,
             "each native CALL satisfies full S+A-P and reaches its exact C sentinel")
        rebuilt[offset:offset + 4] = expected
        checked.append({**record, "S": target, "A": record["addend"], "P": place,
            "signed32_displacement": displacement, "native_operand_hex": actual.hex(),
            "native_target": targets[record["symbol"]]})
    need(bytes(rebuilt) == linked, "every text byte equals original except six exact four-byte relocations")
    need(om["flags"] == nm["flags"] == 0 and nm["address"] == 0 and nm["align"] == 8 and
         om["bytes"] == nm["bytes"] == len(expected_metadata) == 1952, "complete metadata dimensions")
    need(start + ot["bytes"] <= nm["offset"] or nm["offset"] + nm["bytes"] <= start,
         "whole HIA text and metadata file ranges are disjoint")
    object_metadata = object_raw[om["offset"]:om["offset"] + om["bytes"]]
    linked_metadata = native_raw[nm["offset"]:nm["offset"] + nm["bytes"]]
    need(object_metadata == linked_metadata == expected_metadata and
         identity(object_metadata) == canonical["metadata"], "all1952 metadata bytes preserved")
    covering = []
    for segment in segments:
        if segment["type"] != 1:
            continue
        left, right = segment["address"], segment["address"] + segment["memory_bytes"]
        if base < right and left < base + ot["bytes"]:
            need(segment["flags"] == 5, "every LOAD overlapping HIA text is readable executable and nonwritable")
            need(left <= base and base + ot["bytes"] <= left + segment["file_bytes"] and
                 segment["offset"] + base - left == start, "whole HIA text has exact RX file mapping")
            covering.append(segment)
    need(len(covering) == 1, "one exact complete RX HIA load mapping")
    dynamic = verify_runtime_relocations(native, segments, base, ot["bytes"], nm)
    return {"schema": "heptakernel.wait4-nochild-linked-bytes.v1",
        "status": "COMPLETE_RELOCATED_TEXT_AND_METADATA_PASS", "object": identity(object_raw),
        "native": identity(native_raw), "original_HIA_text": identity(text), "whole_linked_HIA_text": identity(linked),
        "complete_metadata": identity(linked_metadata), "export_anchors": anchors,
        "native_HIA_text_address": base, "external_relocations": checked,
        "external_call_count": 6, "relocation_slot_bytes": 24, "unchanged_text_bytes": len(text) - 24,
        "complete_text_reconstruction_equal": True, "C_sentinel_targets": targets,
        "RX_load": covering[0], "nonexecutable_stack": True, "runtime_relocations": dynamic,
        "reader_scope": "Pure complete saved-byte validation; no objdump, linker, Analyzer or native call.",
        "real_VFS_providers_or_32_90_object_runtime_qualified": False}



def same_json(left, right):
    return encode_json(left) == encode_json(right)


def unsigned(value, limit=(1 << 64)):
    return type(value) is int and 0 <= value < limit


def original_path(value):
    need(type(value) is str and re.fullmatch(r"/[A-Za-z0-9._/-]+", value) is not None and
         all(part not in ("", ".", "..") for part in value.split("/")[1:]),
         "canonical original absolute path spelling")
    return PurePosixPath(value)


def original_row(row, path, mode=None):
    need(type(row) is dict and set(row) == {"path", "canonical_path", "mode", "bytes", "sha256", "git_blob"} and
         row["path"] == row["canonical_path"] == str(path) and
         unsigned(row["mode"], 0o1000), "whole original file row and canonical spelling")
    if mode is not None:
        need(row["mode"] == mode, "original file mode")
    return exact_id(row)


def campaign_sources(repo):
    request_raw, request_row = read_whole(under(repo, REQUEST_PATH), 65536, 0o644)
    need(identity(request_raw) == REQUEST_ID, "complete fixed new campaign request")
    baseline_raw, baseline_row = read_whole(under(repo, BASELINE_PATH), OBJECT_LIMIT, 0o644)
    need(identity(baseline_raw) == BASELINE_ID, "frozen original preparer remains separate")
    contract_raw, contract_row = read_whole(under(repo, CONTRACT_PATH), 65536, 0o644)
    need(identity(contract_raw) == CONTRACT_ID, "complete frozen receipt contract")
    request = json_data(request_raw)
    need(request["schema"] == "heptakernel.hia-wait4-nochild-tool-resolution-ci-request.v1" and
         request["campaign"] == CAMPAIGN and type(request["files"]) is dict and len(request["files"]) == 24 and
         request["files"]["runner"] == {"path": RUNNER_PATH, "mode": 0o644, **RUNNER_ID},
         "exact new source-bound campaign")
    need(same_json(request["prior_zero_subject_failure"], PRIOR_FAILURE_POLICY), "fixed original failure prerequisite")
    rows, raws = {"request": request_row, "baseline_preparer": baseline_row, "receipt_contract": contract_row}, {"request": request_raw}
    for role, fixed in request["files"].items():
        need(type(fixed) is dict and set(fixed) == {"path", "mode", "bytes", "sha256", "git_blob"} and
             fixed["mode"] == 0o644 and 0 < exact_id(fixed)["bytes"] <= SCENE_MEMBER_LIMIT,
             "fixed selected campaign source")
        raw, row = read_whole(under(repo, fixed["path"]), fixed["bytes"], 0o644)
        need(identity(raw) == exact_id(fixed), "complete selected campaign input: " + role)
        rows[role], raws[role] = row, raw
    return request, rows, raws


def read_server_inputs(candidate, receipt):
    need(type(receipt["server_files"]) is dict and set(receipt["server_files"]) == set(SERVER_FILES),
         "five complete server data inputs")
    root = canonical_directory(candidate / "server")
    need({p.name for p in root.iterdir()} == set(SERVER_FILES), "exact server input directory")
    rows, raws = {}, {}
    for name in SERVER_FILES:
        limit = ZIP_LIMIT if name.endswith(".zip") else SERVER_LOG_LIMIT if name.endswith(".log") else 1 << 20
        raw, row = read_whole(under(root, name), limit, 0o600)
        need(set(receipt["server_files"][name]) == {"bytes", "sha256", "git_blob"} and
             identity(raw) == exact_id(receipt["server_files"][name]), "whole original server input: " + name)
        rows[name], raws[name] = row, raw
    run, jobs = (json_data(raws[name]) for name in ("original-run.json", "original-jobs.json"))
    need(run["id"] == int(CI_RUN) and run["head_sha"] == CI_HEAD and run["head_commit"]["id"] == CI_HEAD and
         run["head_branch"] == BRANCH and run["run_attempt"] == 1 and run["event"] == "push" and
         run["path"] == WORKFLOW_PATH and run["status"] == "completed" and run["conclusion"] == "success" and
         run["repository"]["full_name"] == REPOSITORY and run["head_repository"]["full_name"] == REPOSITORY,
         "exact new original server run succeeded; queued or old failure never admitted")
    need(type(jobs["total_count"]) is int and jobs["total_count"] == 1 and
         type(jobs["jobs"]) is list and len(jobs["jobs"]) == 1, "complete single original job page")
    job = jobs["jobs"][0]
    need(job["id"] == int(CI_JOB) and job["run_id"] == int(CI_RUN) and job["run_attempt"] == 1 and
         job["head_sha"] == CI_HEAD and job["head_branch"] == BRANCH and job["name"] == WORKFLOW_JOB and
         job["status"] == "completed" and job["conclusion"] == "success" and
         unsigned(job["runner_id"]) and job["runner_id"] > 0 and
         type(job["completed_at"]) is str and job["completed_at"], "complete original new job terminal")
    need(type(job["steps"]) is list, "whole original step list")
    previous = 0
    for name in WORKFLOW_STEPS:
        found = [step for step in job["steps"] if step["name"] == name]
        need(len(found) == 1 and unsigned(found[0]["number"]) and found[0]["number"] > previous and
             found[0]["status"] == "completed" and found[0]["conclusion"] == "success",
             "successful ordered original workflow step: " + name)
        previous = found[0]["number"]
    need(all(step["status"] == "completed" and step["conclusion"] == "success" for step in job["steps"]),
         "no failed, skipped or unfinished original step")
    artifacts = json_data(raws["original-artifacts.json"])
    need(type(artifacts["total_count"]) is int and artifacts["total_count"] == 1 and
         type(artifacts["artifacts"]) is list and len(artifacts["artifacts"]) == 1,
         "complete one-artifact original response")
    artifact = artifacts["artifacts"][0]
    zip_id = identity(raws["original-artifact.zip"])
    expected_artifact = {"id": artifact["id"], "name": ARTIFACT_NAME, **zip_id}
    need(unsigned(artifact["id"]) and artifact["id"] > 0 and artifact["name"] == ARTIFACT_NAME and
         artifact["expired"] is False and artifact["size_in_bytes"] == zip_id["bytes"] and
         artifact["digest"] == "sha256:" + zip_id["sha256"] and
         artifact["workflow_run"]["id"] == int(CI_RUN) and
         artifact["workflow_run"]["head_sha"] == CI_HEAD and artifact["workflow_run"]["head_branch"] == BRANCH and
         same_json(receipt["artifact"], expected_artifact), "whole original ZIP equals original artifact identity and API digest")
    expected_provenance = {
        "repository": REPOSITORY, "run_id": CI_RUN, "job_id": CI_JOB, "attempt": 1, "head": CI_HEAD,
        "complete_original_run_response": True, "complete_original_jobs_response": True,
        "complete_original_job_log": True, "complete_original_artifacts_response": True,
        "complete_original_artifact_ZIP": True, "original_response_source_custody_external": True,
        "qualifying_from_log_prefix": False, "original_job_rerun": False,
    }
    need(same_json(receipt["original_server_provenance"], expected_provenance),
         "external original server-source custody is an explicit receipt obligation")
    # ZIP bytes are hashed as data only. This module never opens or extracts them.
    del raws["original-artifact.zip"]
    return rows, raws


def verify_saved_log(log_raw, expected):
    """Read only complete three-file original BEGIN/PART/END data; no code execution."""
    text = log_raw.decode("utf-8", "strict")
    if text.startswith("\ufeff"):
        text = text[1:]
    need("\0" not in text, "ordinary complete original UTF-8 job log")
    names, current, offset, ordinal, total = ("report.json", "subject.o", "native"), None, 0, 0, 0
    completed, frames = [], 0
    for raw_line in text.splitlines():
        line = re.sub(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z ", "", raw_line)
        if not line.startswith("HEPTAKERNEL_READBACK_"):
            continue
        match = re.fullmatch(r"HEPTAKERNEL_READBACK_(BEGIN|PART|END) (.+)", line)
        need(match is not None, "complete known original readback frame; MISSING is not admissible")
        tag, payload = match.groups()
        value = json_data(payload.encode("utf-8"))
        need(json.dumps(value, sort_keys=True, allow_nan=False) == payload and value["component"] == "wait4",
             "canonical unique original readback JSON")
        frames += 1
        need(frames <= 3 * (REPORT_LIMIT // 12288 + 3), "bounded whole original log readback")
        if tag == "BEGIN":
            need(current is None and len(completed) < 3 and
                 set(value) == {"component", "name", "identity", "chunks"} and
                 value["name"] == names[len(completed)] and
                 exact_id(value["identity"]) == identity(expected[value["name"]]) and
                 set(value["identity"]) == {"bytes", "sha256", "git_blob"} and
                 unsigned(value["chunks"]) and value["chunks"] == (len(expected[value["name"]]) + 12287) // 12288,
                 "ordered whole original log file")
            current, offset, ordinal = value, 0, 0
        elif tag == "PART":
            need(current is not None and set(value) == {"component", "name", "index", "offset", "sha256", "base64"} and
                 value["name"] == current["name"] and type(value["index"]) is int and value["index"] == ordinal and
                 type(value["offset"]) is int and value["offset"] == offset and type(value["base64"]) is str,
                 "one contiguous original payload part")
            part = base64.b64decode(value["base64"], validate=True)
            need(base64.b64encode(part).decode("ascii") == value["base64"] and
                 0 < len(part) == min(12288, len(expected[current["name"]]) - offset) and
                 hashlib.sha256(part).hexdigest() == value["sha256"] and
                 part == expected[current["name"]][offset:offset + len(part)], "whole original part bytes and digest")
            offset += len(part)
            ordinal += 1
            total += len(part)
        else:
            need(current is not None and same_json(value, current) and offset == current["identity"]["bytes"] and
                 ordinal == current["chunks"], "whole matching original file terminal")
            completed.append(current["name"])
            current = None
    need(completed == list(names) and current is None and total == sum(len(raw) for raw in expected.values()),
         "all three complete original report/object/native transfers")
    return {"complete_files": list(names), "raw_bytes": total, "protocol_frames": frames,
            "whole_files_equal_local_data": True, "partial_or_missing_accepted": False,
            "original_log_source_custody_external": True, "subject_calls": 0}


def read_saved_scene(candidate, receipt, report):
    need(type(receipt["scene_files"]) is dict and 4 <= len(receipt["scene_files"]) <= SCENE_FILE_LIMIT,
         "bounded complete scene identity map")
    scene = canonical_directory(candidate / "scene")
    origin_object = original_path(report["object"]["path"])
    need(origin_object.name == "subject.o" and origin_object.parent.name == SCENE_NAME,
         "fixed dedicated original output scene")
    origin = origin_object.parent
    inventory = report["output_inventory_before_report"]
    need(type(inventory) is dict and len(inventory) < SCENE_FILE_LIMIT and
         report["inventory_full_hashes"] is True, "whole original pre-report inventory")
    fixed = {}
    for path, row in inventory.items():
        absolute = original_path(path)
        need(origin in absolute.parents, "original inventory contained in its scene")
        name = absolute.relative_to(origin).as_posix()
        relative(name)
        need(len(name) <= 512 and len(absolute.relative_to(origin).parts) <= 32,
             "bounded original scene member path")
        need(name != "report.json" and name not in fixed and
             exact_id(row)["bytes"] <= SCENE_MEMBER_LIMIT and row["mode"] in (0o600, 0o500),
             "whole bounded original inventory row")
        original_row(row, absolute)
        fixed[name] = {"original_mode": row["mode"], "copy_mode": 0o600, **exact_id(row)}
    fixed["report.json"] = {"original_mode": 0o600, "copy_mode": 0o600,
                            **exact_id(receipt["scene_files"]["report.json"])}
    need(same_json(fixed, receipt["scene_files"]), "every original output plus final report bound by external receipt")
    need(not ({"runner-failure.txt", "report-overflow.json"} & set(fixed)), "no original failed/overflow report scene")
    allowed_directories = {".", "tmp"}
    for name in fixed:
        allowed_directories.update(parent.as_posix() for parent in PurePosixPath(name).parents)
    def walk_error(error):
        raise error
    rows, total, observed = {}, 0, set()
    for directory, directories, filenames in os.walk(scene, followlinks=False, onerror=walk_error):
        parent = Path(directory)
        need(parent.resolve(strict=True) == parent and not parent.is_symlink(), "canonical data scene directory")
        for name in directories:
            child = parent / name
            need(child.relative_to(scene).as_posix() in allowed_directories and
                 not child.is_symlink() and child.is_dir(), "only bounded declared scene directories")
        for name in filenames:
            path = parent / name
            relative_name = path.relative_to(scene).as_posix()
            need(relative_name in fixed and relative_name not in observed, "no missing, duplicate or extra scene file")
            observed.add(relative_name)
            wanted = fixed[relative_name]
            raw, row = read_whole(path, min(SCENE_MEMBER_LIMIT, wanted["bytes"]), 0o600)
            need(identity(raw) == exact_id(wanted), "every complete original output byte: " + relative_name)
            total += len(raw)
            need(total <= SCENE_TOTAL_LIMIT, "complete scene aggregate byte bound")
            rows[relative_name] = {"original_mode": wanted["original_mode"], "copy_mode": 0o600, **row}
    need(observed == set(fixed), "complete physical scene equals the original full inventory plus report")
    return scene, origin, rows, total


def selected_campaign_inputs(report, request):
    selected = report["selected_inputs"]
    need(type(selected) is dict and set(selected) == set(request["files"]), "all24 original selected source rows")
    runner_path = original_path(selected["runner"]["path"])
    suffix = "/" + RUNNER_PATH
    need(str(runner_path).endswith(suffix), "original executing source path")
    checkout = original_path(str(runner_path)[:-len(suffix)])
    expected_current = {}
    for role, fixed in request["files"].items():
        path = checkout / fixed["path"]
        need(original_row(selected[role], path, 0o644) == exact_id(fixed),
             "whole original selected source: " + role)
        expected_current[str(path)] = selected[role]
    request_path = checkout / REQUEST_PATH
    need(original_row(report["request"], request_path, 0o644) == REQUEST_ID, "whole original request source")
    expected_current[str(request_path)] = report["request"]
    tools = report["new_host_tools"]
    need(type(tools) is dict and set(tools) == {"gcc", "cc1", "as", "collect2", "ld", "python"},
         "six whole originally observed host tools")
    gcc_path = original_path(tools["gcc"]["path"])
    match = re.fullmatch(r"(?:x86_64-linux-gnu-)?gcc-([1-9][0-9]{0,2})", gcc_path.name)
    need(match is not None, "original observed GCC major")
    major = match.group(1)
    libexec = PurePosixPath("/usr/lib/gcc/x86_64-linux-gnu") / major
    resolved = {"gcc": str(gcc_path), "cc1": str(libexec / "cc1"), "collect2": str(libexec / "collect2"),
                "as": "/usr/bin/as", "ld": "/usr/bin/ld", "python": "/usr/bin/python3"}
    for name, row in tools.items():
        need(type(row) is dict and set(row) ==
             {"path", "canonical_path", "mode", "bytes", "sha256", "git_blob", "requested_path", "resolved_request_path"},
             "whole original tool identity")
        path = original_path(row["path"])
        base = {key: row[key] for key in ("path", "canonical_path", "mode", "bytes", "sha256", "git_blob")}
        need(original_row(base, path)["bytes"] >= 64 and row["mode"] & 0o111 and
             row["bytes"] <= SCENE_MEMBER_LIMIT and
             row["requested_path"] == request["host_tools"].get(name, "/usr/bin/python3") and
             row["resolved_request_path"] == resolved[name], "bound original tool request/resolution: " + name)
        need(str(path) not in expected_current, "distinct original charged input/tool paths")
        expected_current[str(path)] = base
    need(tools["cc1"]["path"] == str(libexec / "cc1") and
         tools["collect2"]["path"] == str(libexec / "collect2"), "GCC major and original libexec agree")
    postcheck = report["postcheck"]
    need(postcheck["all_selected_inputs_and_six_tools_unchanged"] is True and
         postcheck["complete_restored42_unchanged"] is True and postcheck["copied_inputs_unchanged"] is True and
         postcheck["old_VM_or_SDK_continuity_claim"] is False and
         same_json(postcheck["current"], expected_current), "complete original31-file source/tool reread")
    return checkout, major


def prior_failure_lineage(request, raws, selected, proof):
    old = PRIOR_FAILURE_POLICY["original"]
    zero = {"compiler": 0, "GCC": 0, "native": 0}
    closure = {"closed": True, "reaped": [], "signals": [], "status": "NO_SUBJECT_ATTEMPTED"}
    prior = json_data(raws["prior_request"])
    need(prior["schema"] == "heptakernel.hia-wait4-nochild-ci-request.v1" and
         prior["campaign"] == "hia-wait4-nochild-8180-ci-01", "frozen old request remains a distinct campaign")
    need(set(request) == set(prior) | {"prior_zero_subject_failure"}, "only declared new campaign fields")
    for key in set(prior) - {"schema", "campaign", "files", "host_tools"}:
        need(same_json(request[key], prior[key]), "unchanged original request field: " + key)
    for role, fixed in prior["files"].items():
        if role == "runner":
            need(fixed == request["files"]["prior_runner"], "frozen original runner")
        else:
            wanted = {**fixed, "path": FROZEN_PARENT_PATH} if role == "parent_runner" else fixed
            need(request["files"][role] == wanted, "unchanged original subject/helper source: " + role)
    report = json_data(raws["prior_report"])
    need(report["schema"] == "heptakernel.hia-wait4-nochild-ci-result.v1" and
         report["status"] == "FAIL" and report["component"] == "wait4" and
         same_json(report["subject_attempts"], zero) and same_json(report["subject_launches"], zero) and
         report["commands"] == [] and same_json(report["final_ownership_closure"], closure) and
         report["error"] == {"type": "FileNotFoundError",
             "message": "[Errno 2] No such file or directory: '/usr/lib/gcc/x86_64-linux-gnu/13/cc1'"},
         "complete old zero-subject preflight failure remains failure")
    need(all(report[key] is None for key in ("canonical", "linked", "native", "native_stdout",
         "native_summary", "object", "restoration", "restoration_progress")), "no old candidate or native result")
    need(report["github"] == {"GITHUB_JOB": "finite-candidate", "GITHUB_RUN_ATTEMPT": "1",
         "GITHUB_RUN_ID": str(old["run_id"]), "GITHUB_SHA": old["head_sha"]}, "old failure exact report provenance")
    run, jobs = json_data(raws["prior_run"]), json_data(raws["prior_jobs"])
    need(run["id"] == old["run_id"] and run["head_sha"] == old["head_sha"] and
         run["head_commit"]["id"] == old["head_sha"] and run["run_attempt"] == 1 and
         run["status"] == "completed" and run["conclusion"] == "failure" and run["event"] == "push" and
         run["head_branch"] == BRANCH and run["path"] == request["files"]["prior_workflow"]["path"] and
         run["repository"]["full_name"] == REPOSITORY, "complete original failed run identity")
    need(type(jobs["total_count"]) is int and jobs["total_count"] == 1 and
         type(jobs["jobs"]) is list and len(jobs["jobs"]) == 1, "one complete original failed job page")
    job = jobs["jobs"][0]
    need(job["id"] == old["job_id"] and job["run_id"] == old["run_id"] and job["run_attempt"] == 1 and
         job["head_sha"] == old["head_sha"] and job["head_branch"] == BRANCH and job["name"] == "finite-candidate" and
         job["status"] == "completed" and job["conclusion"] == "failure", "old failed job never relabeled")
    observation = json_data(raws["prior_observation"])
    need(observation["schema"] == "heptakernel.wait4-original-preflight-failure.v1" and
         observation["status"] == "ORIGINAL_FAILURE_RETAINED_ZERO_SUBJECTS" and
         same_json(observation["original"], old) and observation["complete_original_report"] == identity(raws["prior_report"]) and
         same_json(observation["subject_attempts"], zero) and same_json(observation["subject_launches"], zero) and
         observation["commands"] == [] and same_json(observation["ownership"], closure),
         "complete original retained observation matches source/server failure")
    need(all(observation[key] is False for key in ("original_job_rerun", "original_job_cancelled",
         "restoration_performed", "candidate_object_observed", "native_fixture_observed", "runtime_qualified")),
         "old failure has no substituted execution")
    expected = {
        "schema": "heptakernel.wait4-tool-resolution-prior-admission.v1",
        "status": "COMPLETE_PRIOR_ZERO_SUBJECT_FAILURE_VERIFIED", "original": old,
        "whole_provenance_inputs": {role: selected[role] for role in PRIOR_FAILURE_POLICY["evidence_roles"]},
        "subject_attempts": zero, "subject_launches": zero, "commands": [], "final_ownership_closure": closure,
        "original_run_rerun": False, "new_campaign": CAMPAIGN, "prior_artifact_ZIP_independently_read": False,
        "prior_job_log_reparsed_by_this_runner": False,
        "source_fixture_reference_expected_metadata_and_owner_helpers_unchanged": True,
        "tool_discovery_subprocesses": 0, "new_campaign_qualification": False,
    }
    need(same_json(proof, expected), "entire new prior-failure proof binds all8 complete original inputs")
    return expected


def scene_record(row, origin, rows, name, mode=0o600):
    need(name in rows and rows[name]["original_mode"] == mode and
         original_row(row, origin / name, mode) == exact_id(rows[name]), "whole bound saved output row: " + name)
    return row


def normal_closure(value, owner):
    need(type(value) is dict and set(value) == {"closed", "status", "scope", "deadline_seconds", "signals",
         "reaped", "system_wide_process_name_matching", "owner_pid", "seconds"} and value["closed"] is True and
         value["status"] == "ALL_OWNED_CHILDREN_TERMINATED_AND_REAPED" and
         value["scope"] == "only direct children of this dedicated subreaper" and
         value["signals"] == value["reaped"] == [] and value["system_wide_process_name_matching"] is False and
         type(value["owner_pid"]) is int and value["owner_pid"] == owner and
         type(value["deadline_seconds"]) in (int, float) and 0 < value["deadline_seconds"] <= 10 and
         type(value["seconds"]) in (int, float) and 0 <= value["seconds"] <= 480,
         "normal original finite owned-child closure")
    return value


def verify_command_scene(report, request, raws, origin, rows, saved, object_raw):
    ownership = json_data(saved("ownership-start.json"))
    need(type(ownership) is dict and set(ownership) == {"owner_pid", "previous_subreaper",
         "subreaper_enabled", "initial_children"} and unsigned(ownership["owner_pid"]) and
         ownership["owner_pid"] > 0 and type(ownership["previous_subreaper"]) is int and
         ownership["previous_subreaper"] == 0 and ownership["subreaper_enabled"] is True and
         ownership["initial_children"] == [], "complete original fresh ownership receipt")
    normal_closure(report["final_ownership_closure"], ownership["owner_pid"])
    commands = report["commands"]
    need(type(commands) is list and len(commands) == 4, "four exact original subject command records")
    gcc = [report["new_host_tools"]["gcc"]["path"], "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
           "-fno-builtin", "-fno-pie", "-no-pie", "-Wl,-z,noexecstack",
           str(origin / "inputs/fixture.c"), str(origin / "subject.o"), "-o", str(origin / "native")]
    specifications = (
        ("compile-1", "compiler", [str(origin / "tools/compiler")], 120, identity(raws["source"])),
        ("compile-2", "compiler", [str(origin / "tools/compiler")], 120, identity(raws["source"])),
        ("gcc", "GCC", gcc, 60, None), ("native", "native", [str(origin / "native")], 60, None),
    )
    for command, (label, kind, argv, seconds, stdin) in zip(commands, specifications):
        environment = {"PATH": "", "LC_ALL": "C"} if kind == "compiler" else {
            "PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C", "TMPDIR": str(origin / "tmp")}
        need(type(command["actual_wait_limit_seconds"]) in (int, float) and
             0 < command["actual_wait_limit_seconds"] <= seconds, "original bounded command wait")
        start = {"label": label, "kind": kind, "argv": argv, "cwd": str(origin), "environment": environment,
                 "requested_timeout_seconds": seconds, "actual_wait_limit_seconds": command["actual_wait_limit_seconds"],
                 "stdin": stdin, "launched": False, "exit_code": None, "status": "PREPARED"}
        need(type(command) is dict and set(command) == set(start) |
             {"popen_attempted", "pid", "closure", "elapsed_seconds", "stdout", "stderr"} and
             unsigned(command["pid"]) and command["pid"] > 0 and command["launched"] is True and
             command["popen_attempted"] is True and type(command["exit_code"]) is int and command["exit_code"] == 0 and
             command["status"] == "PASS" and type(command["elapsed_seconds"]) in (int, float) and
             0 <= command["elapsed_seconds"] <= 480, "original completed command without replay or hidden error")
        for key in ("label", "kind", "argv", "cwd", "environment", "requested_timeout_seconds", "stdin"):
            need(same_json(command[key], start[key]), "exact original subject invocation field: " + key)
        launched = {**start, "launched": True, "popen_attempted": True, "pid": command["pid"], "status": "LAUNCHED"}
        need(same_json(json_data(saved("commands/" + label + ".start.json")), start) and
             same_json(json_data(saved("commands/" + label + ".launched.json")), launched) and
             same_json(json_data(saved("commands/" + label + ".result.json")), command),
             "complete original start/launched/result command bytes")
        normal_closure(command["closure"], ownership["owner_pid"])
        for stream in ("stdout", "stderr"):
            name = "streams/" + label + "." + stream
            scene_record(command[stream], origin, rows, name)
            raw = saved(name)
            if stream == "stderr":
                need(raw == b"", "every original stderr complete and empty")
            elif kind == "compiler":
                need(raw == object_raw, "both complete original compiler outputs equal actual object")
            elif kind == "native":
                need(raw == raws["expected_stdout"] and len(raw) == 318 and
                     same_json(report["native_stdout"], command["stdout"]), "complete fixed original native stdout")
    need(same_json(report["native_summary"], request["components"]["wait4"]["expected_summary"]) and
         report["full_expected_stdout_equal"] is True, "whole original6056-case standalone expectation")
    return {"complete_command_records": 12, "complete_streams": 8, "compiler_outputs_equal_object": True,
            "all_original_stderr_empty": True, "original_native_stdout_bytes": 318,
            "normal_original_ownership_closures": 5, "new_subject_calls": 0}


def verify_copied_scene(report, request, raws, origin, rows, saved, major):
    copied = {
        "runner": "runner.py", "parent_runner": "parent-hash-runner.py", "owner": "owner.py", "frame": "frame.py",
        "archive": "original-static-disjoint.tar.xz", "archive_manifest": "original-archive-manifest.json",
        "bootstrap_report": "original-bootstrap-report.json", "qualification_report": "original-qualification-report.json",
        "custody_report": "original-custody-report.json", "compiler_lock": "compiler-lock.json",
        "candidate_abi": "candidate-abi.json", "request": "request.json", "source": "source.hepta",
        "fixture": "fixture.c", "expected_stdout": "expected.stdout", "expected_metadata": "expected-metadata.hex",
        "reference": "linux_wait4_nochild_reference.h",
    }
    for role, name in copied.items():
        need(saved("inputs/" + name, SCENE_MEMBER_LIMIT) == raws[role] and
             rows["inputs/" + name]["original_mode"] == 0o600, "complete original selected input copy: " + role)
    prior_roles = PRIOR_FAILURE_POLICY["evidence_roles"]
    for role in prior_roles:
        need(saved("prior/" + role + ".data", SCENE_MEMBER_LIMIT) == raws[role] and
             rows["prior/" + role + ".data"]["original_mode"] == 0o600, "complete original prior failure copy: " + role)
    proof_raw = saved("prior-zero-subject-failure.json")
    proof = prior_failure_lineage(request, raws, report["selected_inputs"], json_data(proof_raw))
    need(same_json(report["prior_zero_subject_failure"], proof), "report contains the entire saved prior failure proof")
    admission = json_data(saved("admission.json"))
    need(admission["schema"] == "heptakernel.hia-wait4-nochild-tool-resolution-ci-admission.v1" and
         admission["campaign"] == CAMPAIGN and admission["status"] == "SELECTED_INPUTS_AND_NEW_HOST_OBSERVED" and
         admission["component"] == "wait4" and admission["tool_discovery_subprocesses"] == 0 and
         admission["historical_helpers_unchanged"] is True and admission["old_host_identity_reused"] is False and
         admission["subject_calls"] == 0 and admission["gcc_major_from_resolved_filename"] == major and
         admission["libexec_directory"] == "/usr/lib/gcc/x86_64-linux-gnu/" + major and
         same_json(admission["request"], report["request"]) and same_json(admission["inputs"], report["selected_inputs"]) and
         same_json(admission["tools"], report["new_host_tools"]) and
         same_json(admission["prior_zero_subject_failure"], proof), "entire saved admission joins new source/tool/prior provenance")
    manifest = json_data(raws["archive_manifest"])
    verification_raw = saved("archive-member-verification.json")
    verification = json_data(verification_raw)
    need(manifest["schema"] == "heptakernel.native-hia-static-disjoint-raw-manifest.v1" and
         manifest["file_count"] == 731 and manifest["total_raw_bytes"] == 54950668 and
         verification["schema"] == "heptakernel.wait4-original-disjoint-archive-check.v1" and
         verification["status"] == "ALL_ORIGINAL_ARCHIVE_FILES_BYTE_BOUND" and
         verification["archive"] == identity(raws["archive"]) and verification["regular_files"] == 731 and
         verification["regular_bytes"] == 54950668 and verification["selected_bootstrap_files"] == 42 and
         verification["selected_bootstrap_bytes"] == 9063145 and
         verification["all_members_verified_before_first_restore_write"] is True and
         verification["original_source_bindings"] == {"bootstrap": 22, "qualification": 51} and
         verification["original_modes_verified"] is True and verification["new_copy_mode"] == 0o600 and
         verification["old_report_execution_replayed"] is False and verification["subject_calls"] == 0,
         "complete original compiler archive receipt; no new decompression or execution")
    members = verification["all_members"]
    need(type(members) is dict and set(members) == set(manifest["files"]) and len(members) == 731,
         "all731 original compiler member receipts")
    for name, fixed in manifest["files"].items():
        item = members[name]
        exact_id(item)
        need(item["bytes"] == fixed["bytes"] and item["sha256"] == fixed["sha256"] and
             item["original_mode"] == int(fixed["mode"], 8) and
             item["original_name"] in (name, "./" + name), "every original compiler member receipt: " + name)
    selected = {name for name in members if name.startswith("bootstrap/")}
    need(len(selected) == 42 and sum(members[name]["bytes"] for name in selected) == 9063145 and
         {name for name in rows if name.startswith("restored/")} == {"restored/" + name for name in selected},
         "complete42 original compiler data copies")
    expected_copies = {}
    for name in selected:
        local = "restored/" + name
        original = str(origin / local)
        need(rows[local]["original_mode"] == 0o600 and exact_id(rows[local]) == exact_id(members[name]),
             "all42 full physical compiler data copies")
        expected_copies[original] = report["output_inventory_before_report"][original]
    restoration = report["restoration"]
    scene_record(restoration["verification"], origin, rows, "archive-member-verification.json")
    need(same_json(restoration["all42"], expected_copies) and
         restoration["all731_original_files_verified"] is True and restoration["restored_bootstrap_files"] == 42 and
         restoration["restored_bootstrap_bytes"] == 9063145 and restoration["restored_mode"] == 0o600 and
         restoration["new_host_data_copies_only"] is True and restoration["old_scene_continuity_claim"] is False and
         restoration["new_bootstrap_runs"] == 0 and
         same_json(report["restoration_progress"], {"all731_verified": True, "regular_files_seen": 731,
             "regular_bytes_seen": 54950668, "selected_written": 42, "new_copy_mode": 0o600}),
         "whole original restoration terminal and file identities")
    compiler = identity(saved("tools/compiler", SCENE_MEMBER_LIMIT))
    need(rows["tools/compiler"]["original_mode"] == 0o500 and
         compiler == exact_id(members["bootstrap/compiler-rebuilt-2"]) == restoration["compiler_observed_identity"] and
         compiler["bytes"] == 853923 and
         compiler["sha256"] == "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07",
         "complete original executed disjoint compiler bytes retained as nonexecutable data")
    return {"selected_input_copies": 17, "prior_failure_copies": 8, "prior_proof": identity(proof_raw),
            "compiler_archive_member_receipts": 731, "complete_restored_compiler_data_files": 42,
            "compiler": compiler, "archive_expanded_here": False, "compiler_or_old_job_executed_here": False}


def candidate_inputs(candidate, receipt_raw, receipt_sha256, expected_metadata, repo):
    need(re.fullmatch("[0-9a-f]{64}", receipt_sha256) is not None and
         hashlib.sha256(receipt_raw).hexdigest() == receipt_sha256, "externally fixed complete new result receipt")
    receipt = json_data(receipt_raw)
    need(type(receipt) is dict and set(receipt) == {"schema", "github", "source_pins", "prior_original",
         "server_files", "scene_files", "artifact", "original_server_provenance"} and
         receipt["schema"] == "heptakernel.wait4-tool-resolution-original-result-receipt.v1",
         "exact frozen new campaign receipt contract")
    github = {"repository": REPOSITORY, "run_id": CI_RUN, "job_id": CI_JOB, "attempt": 1, "head": CI_HEAD,
              "run_status": "completed", "run_conclusion": "success",
              "job_status": "completed", "job_conclusion": "success"}
    need(same_json(receipt["github"], github) and
         same_json(receipt["source_pins"], {"request": REQUEST_ID, "runner": RUNNER_ID, "baseline_preparer": BASELINE_ID}) and
         same_json(receipt["prior_original"], PRIOR_FAILURE_POLICY["original"]),
         "new exact success identity and complete original failure lineage")
    need({path.name for path in candidate.iterdir()} == {"scene", "server"}, "exact data-only candidate layout")
    request, source_rows, source_raws = campaign_sources(repo)
    server_rows, server_raws = read_server_inputs(candidate, receipt)
    report_raw, report_id = read_whole(under(candidate, "scene/report.json"), REPORT_LIMIT, 0o600)
    need(identity(report_raw) == exact_id(receipt["scene_files"]["report.json"]), "whole original successful report")
    report = json_data(report_raw)
    expected_github = {"GITHUB_RUN_ID": CI_RUN, "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": CI_HEAD,
        "GITHUB_JOB": WORKFLOW_JOB, "GITHUB_REPOSITORY": REPOSITORY, "GITHUB_REF": "refs/heads/" + BRANCH,
        "GITHUB_EVENT_NAME": "push", "GITHUB_WORKFLOW_REF": REPOSITORY + "/" + WORKFLOW_PATH + "@refs/heads/" + BRANCH,
        "GITHUB_WORKFLOW_SHA": CI_HEAD}
    need(report["schema"] == "heptakernel.hia-wait4-nochild-tool-resolution-ci-result.v1" and
         report["campaign"] == CAMPAIGN and report["status"] == "PASS" and report["component"] == "wait4" and
         report["error"] is None and same_json(report["github"], expected_github),
         "original new successful report and all9 GitHub fields")
    need(same_json(report["subject_attempts"], {"compiler": 2, "GCC": 1, "native": 1}) and
         same_json(report["subject_launches"], {"compiler": 2, "GCC": 1, "native": 1}) and
         type(report["tool_discovery_subprocesses"]) is int and report["tool_discovery_subprocesses"] == 0,
         "four original subject commands and filesystem-only tool resolution")
    need(report["standalone_finite_C_sentinel_scope_only"] is True and
         all(report[key] is False for key in ("default_bridge_replaced", "real_VFS_32_objects_qualified",
             "default_90_objects_qualified", "new_default_kernel_stack_proof", "real_Linux_task_wait_executed",
             "complete_runner_SDK_claim", "old_host_identity_or_scene_continuity_claim")) and
         all(type(report[key]) is int and report[key] == 0 for key in
             ("new_historical_qualification_runs", "new_guest_runs", "new_Analyzer_runs", "new_objdump_runs")),
         "retained standalone scope without default or real32 promotion")
    need(same_json(report["limits"], request["limits"]) and report["work_deadline_reserves_seconds"] == 15 and
         type(report["elapsed_seconds"]) in (int, float) and 0 <= report["elapsed_seconds"] <= 480,
         "original finite campaign limits")
    checkout, gcc_major = selected_campaign_inputs(report, request)
    scene, origin, scene_rows, scene_bytes = read_saved_scene(candidate, receipt, report)

    def saved(name, limit=REPORT_LIMIT):
        need(name in scene_rows, "required complete original scene file: " + name)
        raw, row = read_whole(under(scene, name), limit, 0o600)
        need(exact_id(row) == exact_id(scene_rows[name]), "unchanged whole scene file: " + name)
        return raw

    object_raw, native_raw = saved("subject.o", OBJECT_LIMIT), saved("native", REPORT_LIMIT)
    scene_record(report["object"], origin, scene_rows, "subject.o")
    scene_record(report["native"], origin, scene_rows, "native", 0o500)
    need(identity(object_raw) == exact_id(report["object"]) and
         identity(native_raw) == exact_id(report["native"]), "complete actual original object and native bytes")
    transfer = verify_saved_log(server_raws["full-job.log"],
        {"report.json": report_raw, "subject.o": object_raw, "native": native_raw})
    view = object_view(object_raw)
    need(view["metadata"] == identity(expected_metadata), "complete1952 canonical candidate metadata")
    need(len(view["records"]) == 6 and len(view["relocations"]) == 6, "candidate6records6calls")
    need(view["text"] == report["canonical"]["text"] and view["metadata"] == report["canonical"]["metadata"] and
         view["export_spans"] == report["canonical"]["export_spans"] and
         report["canonical"]["complete_canonical_layout_checked"] is True and
         report["canonical"]["complete_metadata_checked"] is True, "independent canonical candidate readback")
    need(report["relocations"]["records"] == view["relocations"] and report["relocations"]["count"] == 6 and
         report["relocations"]["patch_bytes"] == 24, "independent candidate relocation readback")
    config = request["components"]["wait4"]
    linked = verify_linked(object_raw, native_raw, report["canonical"], expected_metadata,
                           config["metadata"], report["relocations"])
    need(same_json(linked, report["linked"]) and same_json(json_data(saved("linked-bytes.json")), linked),
         "complete saved native text/metadata/relocation result independently recomputed")
    canonical_receipt = {"schema": "heptakernel.wait4-nochild-canonical.v1",
        "status": "DOUBLE_COMPILE_COMPLETE_CANONICAL_PASS", "object": report["object"],
        "compiler": report["output_inventory_before_report"][str(origin / "tools/compiler")],
        "source": identity(source_raws["source"]), "canonical": report["canonical"],
        "relocations": report["relocations"], "compiler_profile": "hepta.hia.program.disjoint.v1", "compiler_calls": 2}
    need(same_json(json_data(saved("canonical-object.json")), canonical_receipt), "entire original canonical object receipt")
    copied = verify_copied_scene(report, request, source_raws, origin, scene_rows, saved, gcc_major)
    commands = verify_command_scene(report, request, source_raws, origin, scene_rows, saved, object_raw)
    physical_bytes = sum(row["bytes"] for row in report["postcheck"]["current"].values()) + scene_bytes - len(report_raw)
    budget = {"physical_files": len(report["postcheck"]["current"]) + len(scene_rows) - 1,
        "physical_bytes": physical_bytes, "pending_bytes": 0, "output_reserve_bytes": 33554432,
        "total_with_reserve": physical_bytes + 33554432, "maximum_total_bytes": 134217728,
        "maximum_member_bytes": 67108864,
        "scope": "Selected repository paths, complete output tree and six actual tool files; same canonical path only. Excludes .git and unselected runner SDK. Admission reserve, not a filesystem quota."}
    need(same_json(report["budget_before_report"], budget) and budget["total_with_reserve"] <= 134217728 and
         type(report["peak_admitted_bytes_with_reserve"]) is int and
         budget["total_with_reserve"] <= report["peak_admitted_bytes_with_reserve"] <= 134217728,
         "complete original charged input/output budget")
    return object_raw, view, {"receipt": identity(receipt_raw), "github": github,
        "source_pins": receipt["source_pins"], "source_inputs": source_rows,
        "original_failure": receipt["prior_original"], "server_inputs": server_rows, "artifact": receipt["artifact"],
        "report": report_id, "object": scene_rows["subject.o"], "native": scene_rows["native"],
        "complete_scene_files": scene_rows, "complete_scene_bytes": scene_bytes,
        "saved_log_transfer": transfer, "copied_input_and_prior_checks": copied, "command_checks": commands,
        "saved_native_ELF_recomputed_without_loading": True, "ZIP_members_reextracted_here": False,
        "original_server_response_source_custody_external": True,
        "native_or_gate_calls_here": 0, "runtime_qualified": False, "real_VFS_32_objects_qualified": False}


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
    candidate_raw, candidate_view, original_result = candidate_inputs(candidate, receipt_raw, receipt_sha256, expected_metadata, repo)
    rows.append({"index": 26, "role": "wait4-nochild-frame-candidate", "view": candidate_view})
    rows.sort(key=lambda row: row["index"])
    graph = typed_closure(rows)
    raws = [candidate_raw if index == 26 else originals[index] for index in range(32)]
    bundled = bundle(raws)
    # No output directory or restored content is created until all input checks,
    # complete metadata closure and the whole bundle have succeeded.
    os.umask(0o077)
    output.mkdir(mode=0o700)
    report = {"schema": "heptakernel.ordinary32-tool-resolution-data-preparation.v1",
              "campaign": CAMPAIGN, "baseline_preparer": BASELINE_ID, "status": "FAIL",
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
        candidate_after, candidate_view_after, result_after = candidate_inputs(candidate, receipt_raw, receipt_sha256, expected_metadata, repo)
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
