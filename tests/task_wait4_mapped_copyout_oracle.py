#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte model for the proposed ordinary wait4 mapped copyout.

This module models allocated bytes only.  It imports neither an author script
nor HIA/native-provider code and performs no compiler, native, guest, syscall,
subprocess, or fault probe.  The predecessor event has already been consumed.

``prediction`` accepts three complete backing byte strings, optionally including
guard suffixes.  ``lengths`` represents the three logical ABI lengths.  Shape
refusal compares those full integers without accessing root payloads; this also
allows source-only tests of enormous incorrect length metadata without enormous
allocations.  For exact shapes the backing strings must contain all root bytes.

The page root is externally bound to the request's numeric page base.  This model
does not authenticate that relation, establish disjoint physical roots, model
faultable usercopy, or execute Linux.  A zero component result publishes a reply;
only its return-result-present field says whether the represented wait completed.
"""

from __future__ import annotations

import struct

MASK = (1 << 64) - 1
SIZES = (32, 336, 4096)
PREDECESSOR_BYTES = 272
REPLY_BYTES = 64
PAGE_BYTES = 4096
RUSAGE_BYTES = 144
MAXIMUM_PAGE_BASE = (1 << 47) - PAGE_BYTES
INPUT_READY = int.from_bytes(b"HIAW4R01", "little")
OUTPUT_READY = int.from_bytes(b"HIAW4C01", "little")
EINVAL = (-22) & MASK
EFAULT = (-14) & MASK
ECHILD = (-10) & MASK


def canonical_predecessor(packet: bytes) -> bool:
    """Check every public-header invariant visible without the live ledger.

    A normal snapshot is copied opaquely: its numeric normalization belongs to
    the unchanged original resource provider.  An absent snapshot must be zero.
    Canonical bytes alone do not prove producer authenticity or freshness.
    """
    if len(packet) != PREDECESSOR_BYTES:
        return False
    (
        ready, version, result_bytes, disposition, return_present,
        linux_result, status_present, wait_status, child_pid, consumed,
        registry_after, event_epoch, rusage_present, child_incarnation,
        parent_updated, reserved,
    ) = struct.unpack_from("<16Q", packet)
    if not (
        ready == INPUT_READY
        and version == 1
        and result_bytes == PREDECESSOR_BYTES
        and disposition in (0, 1, 2, 3)
        and registry_after > 0
        and reserved == 0
    ):
        return False
    if disposition == 3:
        return (
            (return_present, status_present, consumed, rusage_present, parent_updated)
            == (1, 1, 1, 1, 1)
            and 1 <= child_pid <= 0x7FFFFFFF
            and linux_result == child_pid
            and (wait_status & ~0xFF00) == 0
            and child_incarnation > 0
            and 0 < event_epoch < registry_after
        )
    expected_return = ((0, 0), (1, 0), (1, ECHILD))[disposition]
    return (
        (return_present, linux_result) == expected_return
        and (
            status_present, wait_status, child_pid, consumed, event_epoch,
            rusage_present, child_incarnation, parent_updated,
        ) == (0,) * 8
        and packet[128:272] == bytes(RUSAGE_BYTES)
    )


def _page_offset(address: int, page_base: int, width: int) -> int | None:
    """Check the lower bound before subtraction; never wrap a user address."""
    if address < page_base:
        return None
    offset = address - page_base
    return offset if offset <= PAGE_BYTES - width else None


def prediction(before, lengths=SIZES):
    """Return ``(component_u64, complete_after_roots, publication_info)``.

    Private shape/version/format/mapping refusal returns full-u64 -EINVAL and
    preserves all supplied bytes, including any old reply and guard suffixes.
    A destination-range failure is instead a published completed Linux -EFAULT.
    A completed status store remains visible when the later rusage range fails.
    """
    roots = tuple(bytes(root) for root in before)
    logical_lengths = tuple(lengths)
    if len(roots) != 3 or len(logical_lengths) != 3:
        raise ValueError("the byte oracle requires exactly three roots and lengths")
    info = {
        "published": False,
        "disposition": None,
        "return_result_present": False,
        "linux_result_u64": None,
        "status_written": False,
        "rusage_written": False,
        "private_refusal": None,
    }

    def refuse(reason):
        info["private_refusal"] = reason
        return EINVAL, roots, info

    if logical_lengths != SIZES:
        return refuse("shape")
    if any(len(root) < size for root, size in zip(roots, SIZES, strict=True)):
        raise ValueError("exact-shape modeling requires complete allocated root bytes")
    request, original_work, original_page = roots
    version, status_address, rusage_address, page_base = struct.unpack_from("<4Q", request)
    if version != 1:
        return refuse("request_version")
    predecessor = original_work[:PREDECESSOR_BYTES]
    if not canonical_predecessor(predecessor):
        return refuse("predecessor_format")
    header = struct.unpack_from("<16Q", predecessor)
    disposition, return_present, linux_result, wait_status = (
        header[3], header[4], header[5], header[7]
    )
    info["disposition"] = disposition

    def publish(result, page, status_written=False, rusage_written=False):
        reply = struct.pack(
            "<8Q", OUTPUT_READY, 1, REPLY_BYTES, return_present, result,
            disposition, int(status_written), int(rusage_written),
        )
        next_work = original_work[:272] + reply + original_work[336:]
        info.update(
            published=True,
            return_result_present=bool(return_present),
            linux_result_u64=result,
            status_written=bool(status_written),
            rusage_written=bool(rusage_written),
        )
        return 0, (request, next_work, bytes(page)), info

    if disposition != 3:
        return publish(linux_result, original_page)
    if not (status_address or rusage_address):
        return publish(linux_result, original_page)
    if not (
        page_base != 0
        and (page_base & (PAGE_BYTES - 1)) == 0
        and page_base <= MAXIMUM_PAGE_BASE
    ):
        return refuse("page_descriptor")

    page = bytearray(original_page)
    status_written = False
    if status_address:
        status_offset = _page_offset(status_address, page_base, 4)
        if status_offset is None:
            return publish(EFAULT, page)
        page[status_offset:status_offset + 4] = wait_status.to_bytes(4, "little")
        status_written = True

    if rusage_address:
        rusage_offset = _page_offset(rusage_address, page_base, RUSAGE_BYTES)
        if rusage_offset is None:
            return publish(EFAULT, page, status_written)
        page[rusage_offset:rusage_offset + RUSAGE_BYTES] = predecessor[128:272]
        return publish(linux_result, page, status_written, True)
    return publish(linux_result, page, status_written)
