#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary byte model for captured VM request admission.

The phase-zero result uses interval/set semantics. This module never imports
the old native test harness, reads HIA source or dereferences an address.
"""
from __future__ import annotations
import struct
import default_task_domain_vm_state_oracle as state_model

MASK, PAGE = (1 << 64) - 1, 4096
ENVELOPE_BYTES, CURRENT_BYTES = 128, 122880
PLAN_BYTES, BUNDLE_BYTES = 127872, 255744
REQUEST_AT, REPLY_AT, OWNER_AT, BOOK_AT = 123136, 123200, 123232, 127328
OWNER_BYTES, BOOK_BYTES = 4640, 544
ANONYMOUS_BASE, WINDOW_BYTES = 0x40200000, 64 * PAGE
FRAME_LOW, FRAME_HIGH = 0xC01000, 0x4000000
MAGIC = int.from_bytes(b"HKDVRQ01", "little")
BOOK_MAGIC = int.from_bytes(b"HKVM0001", "little")
SIZES = {"prepare": (128, 122880, 127872), "validate": (128, 122880, 255744)}
EXPORTS = {
    "prepare": "native_default_task_domain_vm_request_prepare",
    "validate": "native_default_task_domain_vm_request_validate",
}
SOURCE_SHA256 = "a48d77d22c3bc8e250e5a54f2fd1b0866ae83a3f2be9365e0900501a378b2614"
ABI_SHA256 = "f383bacab745e3d9f9182ffbde82613427bb59be959b24fd3c00775f032d510a"
STATE_SOURCE_SHA256 = "13b1d5eb9032bfa6da5333da353cb043e0e17d66fd6d3e4ac8783401576e031e"
STATE_ABI_SHA256 = "dc7a97ef1b3fc5d6b2e603a129d9cea00f1bc83cb8f1e67326ae5aaf00febf7b"
STATE_MODEL_SHA256 = "194884de766bcd93fbe80bae60c6eb8a4315b9a5a6a6b5ab4e6d2de0924797f3"
MAP_SOURCE_SHA256 = "8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a"
MAP_SOURCE_GIT_BLOB = "0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce"
OLD_MODEL_READ_ONLY_REFERENCE_BLOB = "8fb9d238776a1fb41c13445e990dffea1c3335b6"
STATE_CHECK = "native_default_task_domain_vm_state_check"
MAP_ADMIT = "native_disk_init_anon_map"
MODEL_DEPENDENCIES = (
    "tests/default_task_domain_vm_state_oracle.py",
    "tests/default_task_domain_vm_state_cases.py",
    "tests/default_task_domain_paging_oracle.py",
    "tests/default_task_domain_paging_cases.py",
    "tests/default_task_domain_owner_oracle.py",
    "tests/default_task_domain_owner_cases.py",
    "tests/default_task_pool_pair_oracle.py",
    "tests/default_task_pool_pair_cases.py",
)
assert state_model.SOURCE_SHA256 == STATE_SOURCE_SHA256
assert state_model.ABI_SHA256 == STATE_ABI_SHA256
u64, words, put64 = state_model.u64, state_model.words, state_model.put64


def _book_frames(book):
    if len(book) != BOOK_BYTES:
        return None
    magic, version, generation, slots, *frames = struct.unpack("<68Q", book)
    if (magic, version, slots) != (BOOK_MAGIC, 1, 64) or generation == 0:
        return None
    owned = [frame for frame in frames if frame]
    if (len(set(owned)) != len(owned)
            or any(frame % PAGE or not FRAME_LOW <= frame < FRAME_HIGH for frame in owned)):
        return None
    return tuple(frames)


def phase0_reply(request, book):
    """Return u32 status, complete reply32 and unchanged book544; no transition."""
    request, book = bytes(request), bytes(book)
    if len(request) != 64 or u64(request, 0) != 0:
        raise ValueError("only the exact phase-zero seam is modeled")

    def reply(value, first=0, count=0, status=0):
        return status, words(status, value & MASK, first, count), book

    frames = _book_frames(book)
    if frames is None:
        return reply(-5, status=4)
    _, number, address, length, protection, flags, _fd, offset = struct.unpack("<8Q", request)
    occupied = {index for index, frame in enumerate(frames) if frame}
    protections = {0, 1, 2, 3, 5, 6, 7}
    if number == 9:
        if length == 0 or offset % PAGE:
            return reply(-22)
        if address or offset or protection not in protections or flags != 34:
            return reply(-95)
        if length > WINDOW_BYTES:
            return reply(-12)
        pages = (length + PAGE - 1) // PAGE
        barriers = [-1, *sorted(occupied), 64]
        gaps = ((left + 1, right - left - 1) for left, right in zip(barriers, barriers[1:]))
        first = next((start for start, capacity in gaps if capacity >= pages), None)
        return reply(-12) if first is None else reply(ANONYMOUS_BASE + first * PAGE, first, pages)
    if number == 10:
        if address % PAGE:
            return reply(-22)
        if length == 0:
            return reply(0, MASK, 0)
        if protection not in protections:
            return reply(-95)
        if not ANONYMOUS_BASE <= address < ANONYMOUS_BASE + WINDOW_BYTES:
            return reply(-95)
        if length > MASK - PAGE + 1:
            return reply(-12)
        pages = (length + PAGE - 1) // PAGE
        if pages * PAGE > MASK - address:
            return reply(-12)
        first = (address - ANONYMOUS_BASE) // PAGE
        limit = min(64, first + pages)
        hole = next((index for index in range(first, limit) if index not in occupied), limit)
        count = hole - first
        return reply(-12) if count == 0 else reply(0 if count == pages else -12, first, count)
    if number == 11:
        if address % PAGE or length == 0 or length > MASK - PAGE + 1:
            return reply(-22)
        end = ANONYMOUS_BASE + WINDOW_BYTES
        if not ANONYMOUS_BASE <= address < end or length > end - address:
            return reply(-95)
        first = (address - ANONYMOUS_BASE) // PAGE
        count = (length + PAGE - 1) // PAGE
        return (reply(0, first, count) if occupied.intersection(range(first, first + count))
                else reply(0, MASK, 0))
    return reply(-38)


def _prepare(envelope, current, original_plan, info):
    """Complete ordinary relation, including private writes on late refusal."""
    info["model_import_path"].append(STATE_CHECK)
    code, unchanged, state_info = state_model.predict("check", (envelope[:64], current))
    assert unchanged == (envelope[:64], current)
    info["model_provider_results"].append(dict(
        symbol=STATE_CHECK, result_u64=code, model_stage=state_info["stage"]))
    info["model_transitive_import_path"] = list(state_info["model_import_path"])
    if code:
        return code, original_plan, "current-refusal"
    info["current_admitted"] = True
    phase, raw_number, address, length, protection, flags, fd, offset = struct.unpack("<8Q", envelope[64:])
    number = raw_number & 0xFFFFFFFF
    info["canonical_number"] = number
    if phase:
        return (-22) & MASK, original_plan, "phase-refusal"
    if number == 9:
        if protection != 3 or flags != 34:
            return (-95) & MASK, original_plan, "policy-refusal"
    elif number == 10:
        if protection > 3:
            return (-95) & MASK, original_plan, "policy-refusal"
    elif number != 11:
        return (-38) & MASK, original_plan, "number-refusal"
    canonical = words(phase, number, address, length, protection, flags, fd, offset)
    owner = current[4096:4096 + OWNER_BYTES]
    report = bytearray(bytes(128) + envelope + current + canonical + bytes(32) + owner)
    assert len(report) == PLAN_BYTES
    info["private_plan_written"] = True
    info["model_import_path"].append(MAP_ADMIT)
    raw_status, reply, staged_book = phase0_reply(canonical, owner[4096:])
    report[REPLY_AT:REPLY_AT + 32] = reply
    report[BOOK_AT:BOOK_AT + BOOK_BYTES] = staged_book
    put64(report, 80, raw_status)
    info["model_provider_results"].append(dict(
        symbol=MAP_ADMIT, return_u32=raw_status, full_reply_words=list(struct.unpack("<4Q", reply))))
    if raw_status != 0 or u64(reply, 0) != 0:
        return (-5) & MASK, bytes(report), "map-status-refusal"
    if report[OWNER_AT:OWNER_AT + OWNER_BYTES] != owner:
        return (-5) & MASK, bytes(report), "map-owner-refusal"
    result, first, count = struct.unpack("<3Q", reply[8:])
    generation = u64(current, 272)
    info.update(planned_linux_result_u64=result, planned_first=first, planned_count=count,
                model_generation=generation, complete_private_owner_preserved=True)
    partial = number == 10 and result == ((-12) & MASK) and count > 0
    return_only = (result >= 1 << 63 and not partial) or count == 0
    disposition = 1 if return_only else 2
    if not return_only:
        if generation == MASK:
            return (-75) & MASK, bytes(report), "generation-exhausted"
        if first >= 64 or count > 64 - first:
            return (-5) & MASK, bytes(report), "map-range-refusal"
    report[:128] = words(
        MAGIC, 1, disposition, result, first, count, generation, number,
        int(disposition == 2), 0, raw_status, 1, 1,
        u64(current, 288), u64(current, 40960 + 16), 0)
    info.update(model_report_ready=True, disposition=disposition,
                next_pmm_preparation_required=disposition == 2,
                partial_protection_continuation=partial and disposition == 2)
    return 0, bytes(report), "prepared"


def predict(entry, bodies, lengths=None):
    """Return full-u64 result, complete roots including tails, and model-only info."""
    if entry not in SIZES:
        raise ValueError("unknown VM request entry")
    sizes = SIZES[entry]
    before = tuple(bytes(body) for body in bodies)
    declared = sizes if lengths is None else tuple(lengths)
    if (len(before) != 3 or len(declared) != 3
            or any(type(length) is not int or not 0 <= length <= MASK
                   or len(body) < max(size, length)
                   for body, size, length in zip(before, sizes, declared, strict=True))):
        raise ValueError("all modeled views require complete ordinary allocations")
    info = dict(
        model_only=True, stage="shape", model_import_path=[], model_provider_results=[],
        model_transitive_import_path=[], observed_import_calls=False,
        modeled_direct_provider_calls=0, request_prepared=False, request_validated=False,
        current_admitted=False, private_plan_written=False, private_work_recomputed=False,
        recompute_attempted=False, model_report_ready=False, complete_private_owner_preserved=False,
        canonical_number=None, planned_linux_result_u64=None, planned_first=None, planned_count=None,
        disposition=None, next_pmm_preparation_required=False, partial_protection_continuation=False,
        actual_pmm_calls=0, actual_physical_accesses=0, actual_zeroing_operations=0,
        actual_vm_transitions=0, actual_syscall_returns=0, commit_authorized=False,
        stage_commit_authorized=False, actual_activation=False,
        intermediate_publication_observed=False, physical_addresses_are_data=True,
        whole_current_snapshot_is_atomic=False, full_linux_acceptance="HOLD")

    def finish(code, stage, after=before):
        info["stage"] = stage
        info["modeled_direct_provider_calls"] = len(info["model_import_path"])
        return code & MASK, after, info

    if declared != sizes:
        return finish(-22, "shape")
    envelope, current = before[0][:ENVELOPE_BYTES], before[1][:CURRENT_BYTES]
    if entry == "prepare":
        code, plan, stage = _prepare(envelope, current, before[2][:PLAN_BYTES], info)
        info["request_prepared"] = code == 0
        return finish(code, stage, (before[0], before[1], plan + before[2][PLAN_BYTES:]))

    plan = before[2][:PLAN_BYTES]
    if u64(plan, 0) != MAGIC or u64(plan, 8) != 1:
        return finish(-5, "invalid-plan-header")
    if plan[128:256] != envelope or plan[256:REQUEST_AT] != current:
        return finish(-11, "stale-input-snapshot")
    info["recompute_attempted"] = True
    code, work, stage = _prepare(envelope, current, before[2][PLAN_BYTES:BUNDLE_BYTES], info)
    info["private_work_recomputed"] = info["private_plan_written"]
    after = (before[0], before[1], plan + work + before[2][BUNDLE_BYTES:])
    if code:
        return finish(code, "recompute-" + stage, after)
    if plan != work:
        return finish(-5, "recomputed-plan-mismatch", after)
    info["request_validated"] = True
    return finish(0, "validated", after)
