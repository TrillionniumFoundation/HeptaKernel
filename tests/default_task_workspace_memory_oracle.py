#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary-byte relation for the fixed workspace admission record.

All addresses are packet data. This module imports no native loader, HIA
interpreter, physical-memory operation, workspace lease or mapping publisher.
"""
from __future__ import annotations

import struct
import default_task_pool_pair_oracle as boot_model

MASK = (1 << 64) - 1
PAGE = 4096
PHYSICAL_LIMIT = 1 << 52
BOOT_BYTES = 16384
RECORD_BYTES = 24576
RESERVATION_BASE = 0x61F000
RESERVATION_END = 0x721000
WORKSPACE_BASE = 0x620000
WORKSPACE_BYTES = 0x100000
PAGES = 258
MAGIC = int.from_bytes(b"HKDWRM01", "little")
SIZES = {"admit": (BOOT_BYTES, RECORD_BYTES),
         "check": (BOOT_BYTES, RECORD_BYTES, RECORD_BYTES)}
READONLY = {"admit": (0,), "check": (0, 1)}
EXPORTS = {"admit": "native_default_task_workspace_admit",
           "check": "native_default_task_workspace_check"}
SOURCE_SHA256 = "5dcf845ad4698685c0b9fc055e77bc38483063aee64b2354dd135e0057c9650b"
ABI_SHA256 = "0b9dcea200c6f0b8c6a1413d3c247d6cf68afb4decac44eb2c34e80f0969445c"
BOOT_MODEL_SHA256 = "0806276596431574f1948bd6660f9a482ef4eae491234a85a490a75186e8d8d4"
E820 = "boot_native_e820"
RESERVATION = "boot_native_reservation"
HEADER = {8: 1, 16: WORKSPACE_BASE, 24: WORKSPACE_BYTES,
          32: RESERVATION_BASE, 40: RESERVATION_END, 48: PAGES,
          56: 2, 192: RECORD_BYTES}
SELECTED_HEADER = {0: MAGIC, 8: 1, 112: 0, 120: 1, 192: RECORD_BYTES}


def word(raw, offset):
    return struct.unpack_from("<Q", raw, offset)[0]


def put(raw, offset, value):
    assert type(value) is int and 0 <= value <= MASK
    struct.pack_into("<Q", raw, offset, value)


def words(*values):
    assert all(type(value) is int and 0 <= value <= MASK for value in values)
    return struct.pack("<" + "Q" * len(values), *values)


def errno(value):
    assert value <= 0
    return value & MASK


def e820_relation(packet):
    """Validate all rows, then union sorted usable intervals independently."""
    if len(packet) < 24:
        return 2, words(2, 0)
    base, pages, count = struct.unpack_from("<3Q", packet)
    if count > 128 or len(packet) != 24 + 24 * count:
        return 2, words(2, 0)
    if not (1 <= pages <= 65536 and base % PAGE == 0
            and base < PHYSICAL_LIMIT and pages * PAGE <= PHYSICAL_LIMIT - base):
        return 6, words(6, 0)
    end, usable, forbidden = base + pages * PAGE, [], False
    for index in range(count):
        start, length, kind, attributes = struct.unpack_from("<QQII", packet, 24 + index * 24)
        if length == 0 or start > MASK - length:
            return 6, words(6, 0)
        if attributes & 1:
            if kind == 1 and not attributes & 2:
                usable.append((start, start + length))
            elif start < end and start + length > base:
                forbidden = True
    covered = base
    for low, high in sorted(usable):
        if low > covered:
            break
        covered = max(covered, high)
        if covered >= end:
            break
    status = 0 if covered >= end and not forbidden else 5
    return status, words(status, pages if status == 0 else 0)


def reservation_relation(packet):
    """Use full Python integer intervals; preserve malformed-row precedence."""
    if len(packet) < 32:
        return 2, words(2, 0)
    base, pages, prefix, count = struct.unpack_from("<4Q", packet)
    if count > 128 or len(packet) != 32 + 16 * count:
        return 2, words(2, 0)
    if not (1 <= pages <= 65536 and prefix <= pages and base % PAGE == 0
            and base < PHYSICAL_LIMIT and pages * PAGE <= PHYSICAL_LIMIT - base):
        return 6, words(6, 0)
    low, high, blocked = base + prefix * PAGE, base + pages * PAGE, False
    for index in range(count):
        start, length = struct.unpack_from("<QQ", packet, 32 + index * 16)
        if length == 0 or length > MASK - start:
            return 6, words(6, 0)
        blocked |= start < high and start + length > low
    status = 5 if blocked else 0
    return status, words(status, 0 if blocked else pages - prefix)


def trace():
    return dict(model_only=True, physical_addresses_are_data=True,
                model_provider_path=[], model_provider_results=[],
                boot_admitted=False, private_record_built=False,
                complete_record_ready=False, recompute_attempted=False,
                request_validated=False, early_output_preserved=True,
                original_import_calls_independently_counted=False,
                actual_original_provider_calls=0, actual_physical_accesses=0,
                actual_mapping_activations=0, actual_workspace_leases=0,
                actual_zero_completions=0, actual_live_commits=0,
                guest_executions=0, runtime_qualified=False,
                full_linux_acceptance="HOLD")


def build_record(boot, info):
    """Compute private record bytes; readiness grants no physical authority."""
    assert boot_model.admitted_boot(boot) is not None
    result = bytearray(RECORD_BYTES)
    result[256:256 + BOOT_BYTES] = boot
    for offset, value in HEADER.items():
        put(result, offset, value)
    maps, modules = word(boot, 48), word(boot, 56)
    for offset, value in ((64, maps), (72, modules), (200, word(boot, 24))):
        put(result, offset, value)
    info.update(private_record_built=True, early_output_preserved=False)
    packet = words(RESERVATION_BASE, PAGES, maps) + boot[3800:3800 + 24 * maps]
    result[16640:16640 + len(packet)] = packet
    put(result, 96, 1)
    raw_status, reply = e820_relation(packet)
    result[19736:19752] = reply
    put(result, 80, raw_status)
    info["model_provider_path"].append(E820)
    info["model_provider_results"].append(dict(symbol=E820, raw_u32=raw_status,
                                                 reply_hex=reply.hex()))
    status = errno(-12 if raw_status == 5 else -22) if raw_status else (
        0 if reply == words(0, PAGES) else errno(-5))
    if status:
        put(result, 112, status)
        return status, bytes(result)
    packet = words(RESERVATION_BASE, PAGES, 0, modules + 1) + boot[10016:10016 + 16 * (modules + 1)]
    result[19768:19768 + len(packet)] = packet
    put(result, 104, 1)
    raw_status, reply = reservation_relation(packet)
    result[20840:20856] = reply
    put(result, 88, raw_status)
    info["model_provider_path"].append(RESERVATION)
    info["model_provider_results"].append(dict(symbol=RESERVATION, raw_u32=raw_status,
                                                 reply_hex=reply.hex()))
    status = errno(-16 if raw_status == 5 else -22) if raw_status else (
        0 if reply == words(0, PAGES) else errno(-5))
    if status:
        put(result, 112, status)
        return status, bytes(result)
    put(result, 120, 1)
    put(result, 0, MAGIC)
    info["complete_record_ready"] = True
    return 0, bytes(result)


def predict(entry, bodies, lengths=None):
    assert entry in SIZES
    before = tuple(bytes(raw) for raw in bodies)
    sizes = SIZES[entry]
    declared = sizes if lengths is None else tuple(lengths)
    assert len(before) == len(declared) == len(sizes)
    assert all(type(length) is int and 0 <= length <= MASK for length in declared)
    assert all(len(raw) >= max(size, length)
               for raw, size, length in zip(before, sizes, declared, strict=True))
    info = trace()
    if declared != sizes:
        return errno(-22), before, info
    boot = before[0][:BOOT_BYTES]
    if boot_model.admitted_boot(boot) is None:
        return errno(-22), before, info
    info["boot_admitted"] = True
    output_index = 1 if entry == "admit" else 2
    if entry == "check":
        record = before[1][:RECORD_BYTES]
        if any(word(record, offset) != value for offset, value in SELECTED_HEADER.items()):
            return errno(-5), before, info
        if record[256:256 + BOOT_BYTES] != boot:
            return errno(-11), before, info
        info["recompute_attempted"] = True
    status, staged = build_record(boot, info)
    after = list(before)
    after[output_index] = staged + before[output_index][RECORD_BYTES:]
    if entry == "check" and status == 0:
        status = 0 if before[1][:RECORD_BYTES] == staged else errno(-5)
        info["request_validated"] = status == 0
    return status, tuple(after), info
