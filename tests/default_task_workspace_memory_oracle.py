#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary-byte model of workspace RAM admission.

This module never interprets HIA, loads a subject library, authenticates boot
provenance, or dereferences a candidate physical address. Provider results below
are model predictions from the unchanged complete provider protocols.
"""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import default_task_pool_pair_oracle as boot_model

MODEL_SCHEMA = "heptakernel.default-task-workspace-memory-model.v1"
SOURCE_CHECKPOINT = "2b532ba6d93aa9177ff36d9ecf7fd89d3d0246e5"
BUILD_CHECKPOINT = "643a51ca73a87a8327b30503228314e295f80972"
QUALIFICATION = "SOURCE_ONLY_NOT_EXECUTED"
NATIVE_OBJECT_PINS = {
    "caller": "PENDING", "boot_native_e820": "PENDING",
    "boot_native_reservation": "PENDING",
}
MASK = (1 << 64) - 1
PAGE = 4096
PHYSICAL_LIMIT = 1 << 52
BOOT_BYTES = 16384
RECORD_BYTES = 24576
PAYLOAD_BASE, PAYLOAD_BYTES = 0x620000, 0x100000
RESERVATION_BASE, RESERVATION_END = 0x61F000, 0x721000
RESERVATION_PAGES = 258
MAGIC = 3544417922787330888
SIZES = {
    "admit": (BOOT_BYTES, RECORD_BYTES),
    "check": (BOOT_BYTES, RECORD_BYTES, RECORD_BYTES),
}
MUTABLE_INDEX = {"admit": 1, "check": 2}
REGIONS = (
    ("header", 0, 256), ("boot", 256, 16384),
    ("e820_request", 16640, 3096), ("e820_reply", 19736, 16),
    ("e820_unused", 19752, 16), ("reservation_request", 19768, 1072),
    ("reservation_reply", 20840, 16), ("reservation_unused", 20856, 16),
    ("padding", 20872, 3704),
)
READY_WORDS = {0: MAGIC, 8: 1, 112: 0, 120: 1, 192: RECORD_BYTES}
ERR_INVALID, ERR_IO, ERR_STALE = -22, -5, -11
ERR_MEMORY, ERR_BUSY = -12, -16

# This already-qualified independent byte decoder is reused, not translated
# from the new HIA. It only admits synthetic boot records, not their origin.
u64, put64, words = boot_model.u64, boot_model.put64, boot_model.words
pattern, changed, toggled = boot_model.pattern, boot_model.changed, boot_model.toggled
admitted_boot, boot_fixture = boot_model.admitted_boot, boot_model.boot_fixture

SOURCE_IDENTITIES = {
    "src/default_task_workspace_memory.hepta": {
        "bytes": 38130,
        "sha256": "5dcf845ad4698685c0b9fc055e77bc38483063aee64b2354dd135e0057c9650b",
        "git_blob_sha1": "364a969234f02b7b1ad8afad8406e64f5214bc42"
    },
    "compatibility/default-task-workspace-memory-abi.json": {
        "bytes": 34135,
        "sha256": "0b9dcea200c6f0b8c6a1413d3c247d6cf68afb4decac44eb2c34e80f0969445c",
        "git_blob_sha1": "d56fd8c6da2b236e30579f3b388eea2b22479341"
    },
    "src/default_task_pool_pair.hepta": {
        "bytes": 92026,
        "sha256": "b95f8ab293d549179772a71d1d0d03e7a97ba69c036eb3674c0b0b510fce98a2",
        "git_blob_sha1": "d815f2ab0d349ac59c44baa58d94c51df9d6a7a9"
    },
    "src/e820_region.hepta": {
        "bytes": 19661,
        "sha256": "1195866579b208a81c3387d8cf3e1a177c84c442b8c21994cfe9059ebfbe3b6b",
        "git_blob_sha1": "0a60062c6dd84c587050fcc25dd8d7bdd3cb7d6d"
    },
    "src/reservation_gate.hepta": {
        "bytes": 11097,
        "sha256": "f5ef329e52660ec465e8e59e21063a128558edab971bc2f4f327043700d1def4",
        "git_blob_sha1": "84f4833031b59f1ac41fdf09042daf6e4697d17f"
    },
    "tests/default_task_pool_pair_oracle.py": {
        "bytes": 26379,
        "sha256": "0806276596431574f1948bd6660f9a482ef4eae491234a85a490a75186e8d8d4",
        "git_blob_sha1": "c96dc5e12b33124648e1a16e2d76aa9b3bc0481e"
    },
    "docs/native-default-task-pool-pair-model.md": {
        "bytes": 11921,
        "sha256": "b53ce5d03e3842fe069ca0a8b73f21ddae8e9fbdcab6695f09401ee090a5a6bb",
        "git_blob_sha1": "4ea93472095a66b740f46bc0ca452ecb785ef01a"
    }
}


def verify_source_files(repository_root):
    """Explicit data readback for future consumers; no import-time execution."""
    root = Path(repository_root)
    observed = {}
    for relative, expected in SOURCE_IDENTITIES.items():
        raw = (root / relative).read_bytes()
        actual = {
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob_sha1": hashlib.sha1(
                b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
            ).hexdigest(),
        }
        assert actual == expected, (relative, actual, expected)
        observed[relative] = actual
    return observed


def _union(intervals):
    """Sort and merge byte intervals, independent of the provider cursor walk."""
    merged = []
    for low, high in sorted(intervals):
        if merged and low <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return tuple(merged)


def _geometry(base, pages, reserved=0):
    return (1 <= pages <= 65536 and reserved <= pages
            and base % PAGE == 0 and base < PHYSICAL_LIMIT
            and pages * PAGE <= PHYSICAL_LIMIT - base)


def _valid_extent(base, length):
    # An exclusive end of U64_MAX is allowed; U64_MAX+1 is not.
    return length > 0 and length <= MASK - base


def e820_value(request):
    """Whole original E820 protocol after the reply-size check."""
    if len(request) < 24:
        return 2, 0, "request"
    base, pages, count = struct.unpack_from("<3Q", request)
    if count > 128 or len(request) != 24 + 24 * count:
        return 2, 0, "request"
    if not _geometry(base, pages):
        return 6, 0, "geometry"
    rows = tuple(struct.unpack_from("<QQII", request, 24 + 24 * index)
                 for index in range(count))
    # All rows, even disabled/far rows, must be geometrically valid. A later
    # malformed row wins over an already-seen overlap or complete coverage.
    if any(not _valid_extent(start, length) for start, length, _, _ in rows):
        return 6, 0, "entry"
    end = base + pages * PAGE
    if any(attributes & 1 and (kind != 1 or attributes & 2)
           and start < end and start + length > base
           for start, length, kind, attributes in rows):
        return 5, 0, "blocked"
    eligible = ((start, start + length) for start, length, kind, attributes in rows
                if kind == 1 and attributes & 1 and not attributes & 2)
    if any(start <= base and finish >= end for start, finish in _union(eligible)):
        return 0, pages, "covered"
    return 5, 0, "uncovered"


def reservation_value(request):
    """Whole original reservation protocol after the reply-size check."""
    if len(request) < 32:
        return 2, 0, "request"
    base, pages, reserved, count = struct.unpack_from("<4Q", request)
    if count > 128 or len(request) != 32 + 16 * count:
        return 2, 0, "request"
    if not _geometry(base, pages, reserved):
        return 6, 0, "geometry"
    rows = tuple(struct.unpack_from("<QQ", request, 32 + 16 * index)
                 for index in range(count))
    if any(not _valid_extent(start, length) for start, length in rows):
        return 6, 0, "entry"
    start, end = base + reserved * PAGE, base + pages * PAGE
    # Preserve the provider's exact two comparisons. When reserved==pages,
    # a row straddling that endpoint still conflicts in this original ABI.
    if any(low < end and low + length > start for low, length in rows):
        return 5, 0, "blocked"
    return 0, pages - reserved, "clear"


def provider_predict(kind, roots, lengths=None):
    """Pure model of three ordinary roots; never a native/provider execution.

    This separate API records original protocol boundaries that the fixed
    caller does not reach. Its examples must never be counted as subject or
    imported-provider coverage.
    """
    assert kind in ("e820", "reservation") and len(roots) == 3
    before = tuple(bytes(root) for root in roots)
    declared = tuple(len(root) for root in before) if lengths is None else tuple(lengths)
    assert len(declared) == 3
    assert all(type(length) is int and 0 <= length <= len(root)
               for root, length in zip(before, declared, strict=True))
    if declared[1] < 16:
        return 1, before, {"stage": "reply-shape", "reply_written": False}
    request = before[0][:declared[0]]
    status, value, stage = (e820_value(request) if kind == "e820"
                            else reservation_value(request))
    assert status in (0, 2, 5, 6) and 0 <= value <= MASK
    reply = bytearray(before[1])
    reply[:16] = words(status, value)
    after = (before[0], bytes(reply), before[2])
    return status, after, {"stage": stage, "reply_written": True}


def _protocol_result(status, reply, conflict):
    """Full-u32 transport and full-u64 reply check, without result injection."""
    assert 0 <= status < 1 << 32 and len(reply) == 16
    if status:
        return conflict if status == 5 else ERR_INVALID
    return 0 if reply == words(0, RESERVATION_PAGES) else ERR_IO


def _provider_call(kind, record, request_at, request_bytes, reply_at, unused_at,
                   counter_at, status_at, conflict, info):
    put64(record, counter_at, 1)
    arguments = (bytes(record[request_at:request_at + request_bytes]),
                 bytes(record[reply_at:reply_at + 16]),
                 bytes(record[unused_at:unused_at + 16]))
    status, after, detail = provider_predict(kind, arguments)
    record[reply_at:reply_at + 16] = after[1]
    record[unused_at:unused_at + 16] = after[2]
    put64(record, status_at, status)
    info["model_import_path"].append("boot_native_" + kind)
    info["provider_results"].append({
        "name": "boot_native_" + kind,
        "request_bytes": request_bytes,
        "request_sha256": hashlib.sha256(arguments[0]).hexdigest(),
        "raw_u32": status,
        "complete_reply_hex": after[1].hex(),
        "unused_before_hex": arguments[2].hex(),
        "unused_after_hex": after[2].hex(),
        "model_stage": detail["stage"],
        "observed_import": False,
    })
    return _protocol_result(status, after[1], conflict)


def build_record(boot, prior, info):
    """Construct all 24576 model bytes and retain the real late-failure prefix."""
    assert len(boot) == BOOT_BYTES and len(prior) >= RECORD_BYTES
    decoded = admitted_boot(boot)
    assert decoded is not None
    record = bytearray(prior)
    record[:RECORD_BYTES] = bytes(RECORD_BYTES)
    record[256:16640] = boot
    count, modules = decoded["canonical_count"], decoded["module_count"]
    fixed = {8: 1, 16: PAYLOAD_BASE, 24: PAYLOAD_BYTES,
             32: RESERVATION_BASE, 40: RESERVATION_END, 48: RESERVATION_PAGES,
             56: 2, 64: count, 72: modules, 192: RECORD_BYTES,
             200: u64(boot, 24)}
    for offset, value in fixed.items():
        put64(record, offset, value)
    info["record_cleared"] = True
    info["boot_snapshot_copied"] = True
    record[16640:16664] = words(RESERVATION_BASE, RESERVATION_PAGES, count)
    record[16664:16664 + 24 * count] = boot[3800:3800 + 24 * count]
    result = _provider_call(
        "e820", record, 16640, 24 + 24 * count, 19736, 19752,
        96, 80, ERR_MEMORY, info,
    )
    if result:
        info["stage"] = "e820-refusal"
        put64(record, 112, result & MASK)
        return result, bytes(record)
    reserved = modules + 1
    record[19768:19800] = words(RESERVATION_BASE, RESERVATION_PAGES, 0, reserved)
    record[19800:19800 + 16 * reserved] = boot[10016:10016 + 16 * reserved]
    result = _provider_call(
        "reservation", record, 19768, 32 + 16 * reserved, 20840, 20856,
        104, 88, ERR_BUSY, info,
    )
    if result:
        info["stage"] = "reservation-refusal"
        put64(record, 112, result & MASK)
        return result, bytes(record)
    put64(record, 120, 1)
    put64(record, 0, MAGIC)
    info["stage"] = "complete"
    info["model_record_ready"] = True
    return 0, bytes(record)


def predict(entry, roots, lengths=None):
    """Full roots, tails and exact u64 result for either ordinary export."""
    assert entry in SIZES
    sizes = SIZES[entry]
    before = tuple(bytes(root) for root in roots)
    declared = tuple(sizes if lengths is None else lengths)
    assert len(before) == len(declared) == len(sizes)
    assert all(type(length) is int and 0 <= length <= len(root)
               and len(root) >= size
               for root, length, size in zip(before, declared, sizes, strict=True))
    after = list(before)
    info = {
        "schema": MODEL_SCHEMA, "stage": "shape", "entry": entry,
        "record_cleared": False, "boot_snapshot_copied": False,
        "work_recomputed": False, "full_record_compared": False,
        "model_record_ready": False,
        "model_import_path": [], "provider_results": [],
        "modeled_provider_calls": 0,
        "observed_import_calls": False,
        "intermediate_publication_observed": False,
        "actual_boot_authenticated": False,
        "actual_physical_ownership": False,
        "actual_mapping_activated": False,
        "actual_physical_zero_completed": False,
        "actual_allocation_authorized": False,
        "actual_workspace_lease": False,
        "actual_loader_alias_retired": False,
        "actual_commit": False, "actual_syscall_completed": False,
        "actual_native_entries": 0, "actual_provider_entries": 0,
        "actual_privileged_entries": 0, "actual_guest_executions": 0,
        "new_fault_or_protected_memory_probes": 0,
        "modified_machine_code_executions": 0,
        "high_u32_provider_return_observed": False,
    }

    def finish(result):
        index = MUTABLE_INDEX[entry]
        info["modeled_provider_calls"] = len(info["model_import_path"])
        info["mutable_root_changed"] = after[index] != before[index]
        info["original_readonly_roots_unchanged"] = all(
            after[i] == before[i] for i in range(len(before)) if i != index
        )
        info["all_allocation_tails_unchanged"] = all(
            after[i][size:] == before[i][size:] for i, size in enumerate(sizes)
        )
        assert info["original_readonly_roots_unchanged"]
        assert info["all_allocation_tails_unchanged"]
        return result & MASK, tuple(after), info

    if declared != sizes:
        return finish(ERR_INVALID)
    boot = before[0][:BOOT_BYTES]
    info["stage"] = "boot-header"
    if admitted_boot(boot) is None:
        return finish(ERR_INVALID)
    if entry == "admit":
        result, after[1] = build_record(boot, before[1], info)
        return finish(result)
    info["stage"] = "record-header"
    record = before[1][:RECORD_BYTES]
    if any(u64(record, offset) != value for offset, value in READY_WORDS.items()):
        return finish(ERR_IO)
    info["stage"] = "freshness"
    if record[256:16640] != boot:
        return finish(ERR_STALE)
    info["work_recomputed"] = True
    result, after[2] = build_record(boot, before[2], info)
    if result:
        return finish(result)
    info["full_record_compared"] = True
    info["stage"] = "complete" if record == after[2][:RECORD_BYTES] else "record-mismatch"
    return finish(0 if record == after[2][:RECORD_BYTES] else ERR_IO)
