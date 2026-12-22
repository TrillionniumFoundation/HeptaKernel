#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic retained-lifetime traces for the ordinary stat/enumeration graph.

Only the four allocation inputs and scripted request/copy-completion fields are
authored here. Native runners must preserve actual allocations and feed each
actual result into the next step; a generated expected state is not permission
to reset an allocation. Source/model execution is never native qualification.
"""
from __future__ import annotations
import struct
import sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit("directory stat/enumeration cases require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_dir_fd_stat_owner_v1_enumeration_reference as reference
import ext2_dir_fd_stat_owner_v1_cases as stat_cases

fd, en = reference.fd, reference.enum_model
MASK = reference.MASK

def synthetic_fixture(name, block_size, block_records):
    """Small complete allocated direct-block image, authored without HIA."""
    base = stat_cases.synthetic_image(block_size=block_size)
    payload = b"".join(fd.coordinator.model.one_block(block_size, rows) for rows in block_records)
    assert 0 < len(payload) <= 12 * block_size
    image = bytearray(base["image"])
    first = int(block_size == 1024)
    inode = base["inode_at"]
    struct.pack_into("<I", image, inode + 4, len(payload))
    for index in range(len(payload) // block_size):
        physical = base["data_block"] + index
        assert physical < first + 64
        struct.pack_into("<I", image, inode + 40 + 4 * index, physical)
        bit = physical - first
        image[base["block_bitmap"] + bit // 8] |= 1 << (bit % 8)
        image[physical * block_size:(physical + 1) * block_size] = payload[index * block_size:(index + 1) * block_size]
    return dict(name=name, image=bytes(image), directory=payload, inode=base["inode"],
        origin="independent-allocated-ext2-image", metadata_expectation=dict(
            stat_cases.expected_fields(base), st_size=len(payload)))

def scenario_specs(fixtures=()):
    normal = synthetic_fixture("synthetic-normal-1024", 1024,
        [[(2, b".", 2), (2, b"..", 2), (11, b"leaf", 1), (0, b"tail", 0)]])
    tombstone = synthetic_fixture("synthetic-cross-block-tombstones", 1024,
        [[(0, b"first-dead-block", 0)],
         [(0, b"lead", 0), (2, b".", 2), (0, b"middle", 0),
          (2, b"..", 2), (11, b"alpha", 1), (0, b"tail", 0)]])
    deleted = synthetic_fixture("synthetic-all-deleted-4096", 4096,
        [[(0, b"deleted", 0)]])
    for fixture, mode in ((normal, "full"), (tombstone, "prefix"),
                          (tombstone, "zero-copy"), (tombstone, "zero-count"),
                          (deleted, "zero-eof")):
        yield dict(name=fixture["name"] + "-" + mode, fixture=fixture, mode=mode)
    for fixture in fixtures:
        copied = dict(fixture, origin="retained-e2fsprogs-complete-image")
        yield dict(name="real-" + copied["name"] + "-full", fixture=copied, mode="full")

def initial_buffers(spec):
    fixture = spec["fixture"]
    return reference.buffers(fixture["image"],
        en.with_protocol_zero(fd.context(salt=173)), en.system(salt=71),
        fd.poison(reference.STAT_OUTPUT, 211))

def _metadata_bytes(fixture):
    if "metadata_expectation" in fixture:
        fields = fixture["metadata_expectation"]
    else:
        fields = reference.stat_model.metadata(fixture["image"], fixture["inode"], len(fixture["directory"]))
    return reference.stat_model.pack_stat(fields)

def trace(spec):
    """Yield call rows and one summary; retain four full buffers across calls.

    Each call row contains before, input, expected_after and only the explicit
    permitted transport patches. A native runner must first compare its current
    allocation bytes with before, apply just patches, then compare input. Only
    its actual returned allocation bytes may continue. All copy reports below
    are scripted ordinary protocol data, never a claim of completed usercopy.
    """
    fixture, mode = spec["fixture"], spec["mode"]
    payload = fixture["directory"]
    state = initial_buffers(spec)
    serial, stats, probes, replays = 0, 0, 0, 0
    shared_records = []
    expected_records = reference.directory_records(fixture["image"], payload)
    stat144 = _metadata_bytes(fixture)
    generation_before_reuse = None

    def issue(exported, label, *, request=None, completion=None, expected_return=None):
        nonlocal state, serial, stats, probes, replays
        before = state
        if request is not None:
            inputs, patches = reference.request_input(before, **request)
        elif completion is not None:
            inputs, patches = reference.completed_input(before, payload, **completion)
        else:
            inputs, patches = before, ()
        code, after = reference.expected(exported, *inputs,
            linear_return=len(payload), linear_payload=payload)
        serial += 1
        row = dict(kind="call", scenario=spec["name"], index=serial, name=label,
            exported=exported, before=before, input=inputs, patches=patches,
            expected_return=code, expected_after=after, linear_return=len(payload),
            linear_payload=payload, copy_completion_scripted=completion is not None)
        if expected_return is not None:
            assert code == expected_return & MASK, (spec["name"], label, code, expected_return)
        if exported == reference.DISPATCH and fd.get(inputs[1]) == 5:
            stats += 1
            assert after[1] == inputs[1] and after[2] == inputs[2]
            if code == 0:
                assert after[3] == stat144 + inputs[3][144:]
            else:
                assert after[3] == inputs[3]
        elif exported == reference.PROBE:
            probes += 1
        elif exported == reference.REPLAY:
            replays += 1
        assert after[0] == before[0]
        state = after
        return row

    def syscall(nr, descriptor=0, argument=0, count=0):
        return dict(nr=nr, descriptor=descriptor, argument=argument, count=count)

    def stat_step(descriptor, label, expected_return=0):
        return issue(reference.DISPATCH, label,
            request=syscall(5, descriptor, 0xFEDCBA9876543210, MASK),
            expected_return=expected_return)

    def same_aliases():
        left, right = (reference.descriptor(state[1], i) for i in (0, 1))
        assert left is not None and right is not None
        assert (left["index"], left["cursor"], left["generation"], left["references"]) == (
            right["index"], right["cursor"], right["generation"], right["references"])
        assert left["references"] == 2
        return left

    def independent_zero():
        left, independent = reference.descriptor(state[1], 0), reference.descriptor(state[1], 2)
        assert left is not None and independent is not None
        assert independent["index"] != left["index"] and independent["cursor"] == 0
        assert independent["references"] == 1

    def cycle(label, descriptor, *, count=4096, completion=None, collect=False,
              expected_linux=None):
        start = state
        candidate = issue(reference.PROBE, label + "-probe",
            request=syscall(217, descriptor, 0x0123456789ABCDEF, count))
        yield candidate
        if candidate["expected_return"] == 1:
            assert en.protocol(state[1]) == en.READY
            assert state[1][en.AUTHORITY:en.AUTHORITY + en.AUTHORITY_BYTES] == start[1][en.AUTHORITY:en.AUTHORITY + en.AUTHORITY_BYTES]
            # No fstat, lifecycle operation or arbitrary patch occurs in READY.
            replay = issue(reference.REPLAY, label + "-replay",
                completion={} if completion is None else completion, expected_return=0)
            yield replay
            assert en.protocol(state[1]) == en.DONE
            linux_result = en.pget(state[1], "linux_result")
            if linux_result < 1 << 63 and linux_result > 0 and collect:
                shared_records.extend(reference.emitted_records(state[2], linux_result))
        else:
            assert candidate["expected_return"] == 0
            assert en.protocol(state[1]) == en.DONE
            linux_result = en.pget(state[1], "linux_result")
        if expected_linux is not None:
            assert linux_result == expected_linux & MASK, (label, linux_result, expected_linux)

    yield issue(reference.INIT, "init", expected_return=0)
    yield issue(reference.OPEN, "open-shared-root",
        request=syscall(0, fixture["inode"], 524288), expected_return=0)
    yield stat_step(0, "stat-before-dup")
    yield issue(reference.DISPATCH, "dup-shared-alias",
        request=syscall(32, 0), expected_return=1)
    yield stat_step(1, "stat-alias-before-enumeration")
    same_aliases()
    yield issue(reference.OPEN, "open-independent-root",
        request=syscall(0, fixture["inode"], 524288), expected_return=2)
    yield stat_step(2, "stat-independent-before-enumeration")
    independent_zero()

    if mode == "prefix":
        yield from cycle("fault-at-first-record-boundary", 1,
            completion=dict(records=1), collect=True)
        assert 0 < len(shared_records) < len(expected_records)
        assert same_aliases()["cursor"] == expected_records[0][1]
    elif mode == "zero-copy":
        yield from cycle("copy-fault-before-first-record", 1,
            completion=dict(zero=True), collect=True, expected_linux=-14)
        first_live = fd.coordinator.model.parse_directory(payload, 1024, 16)
        first_live = next(row["offset"] for row in first_live if row["inode"])
        assert same_aliases()["cursor"] == first_live > 1024
        assert shared_records == []
    elif mode == "zero-count":
        yield from cycle("zero-count-commits-first-live", 1,
            count=0, collect=True, expected_linux=-22)
        first_live = fd.coordinator.model.parse_directory(payload, 1024, 16)
        first_live = next(row["offset"] for row in first_live if row["inode"])
        assert same_aliases()["cursor"] == first_live > 1024
    elif mode == "zero-eof":
        yield from cycle("zero-count-all-deleted", 1,
            count=0, collect=True, expected_linux=0)
        assert same_aliases()["cursor"] == len(payload)
    else:
        assert mode == "full"
    if mode != "full":
        yield stat_step(0, "stat-shared-after-initial-result")
        yield stat_step(2, "stat-independent-after-initial-result")
        independent_zero()

    for batch in range(len(expected_records) + 2):
        yield stat_step(0, "walk-%d-stat-before" % batch)
        before_cursor = same_aliases()["cursor"]
        yield from cycle("walk-%d" % batch, 1, collect=True)
        result = en.pget(state[1], "linux_result")
        yield stat_step(0, "walk-%d-stat-after" % batch)
        yield stat_step(2, "walk-%d-independent-stat" % batch)
        independent_zero()
        position = same_aliases()["cursor"]
        if result == 0:
            assert position == len(payload)
            break
        assert 0 < result < 1 << 63 and position > before_cursor
    else:
        raise AssertionError("complete directory walk did not reach EOF")
    assert tuple(shared_records) == expected_records
    generation_at_eof = same_aliases()["generation"]
    yield from cycle("shared-eof-count-zero", 0, count=0, expected_linux=0)
    assert same_aliases()["generation"] == generation_at_eof
    yield stat_step(1, "stat-alias-at-eof")

    independent_zero()
    yield stat_step(2, "stat-independent-before-own-probe")
    yield from cycle("independent-initial-candidate", 2)
    assert same_aliases()["cursor"] == len(payload)
    yield stat_step(2, "stat-independent-after-own-probe")
    independent = reference.descriptor(state[1], 2)
    assert independent is not None and independent["cursor"] > 0
    yield stat_step(0, "stat-shared-after-independent-probe")

    yield issue(reference.DISPATCH, "close-first-alias", request=syscall(3, 0), expected_return=0)
    assert reference.descriptor(state[1], 0) is None
    alive = reference.descriptor(state[1], 1)
    assert alive is not None and alive["references"] == 1
    yield stat_step(0, "stat-closed-first-alias", -9)
    yield stat_step(1, "stat-surviving-alias")
    generation_before_reuse = alive["generation"]
    freed_index = alive["index"]
    yield issue(reference.DISPATCH, "close-last-alias", request=syscall(3, 1), expected_return=0)
    assert reference.descriptor(state[1], 1) is None
    at = fd.ROWS + 64 * freed_index
    assert state[1][at:at + 64] == bytes(64)
    yield stat_step(1, "stat-closed-last-alias", -9)
    yield issue(reference.OPEN, "reopen-reuses-last-free-ofd",
        request=syscall(0, fixture["inode"], 524288), expected_return=0)
    reused = reference.descriptor(state[1], 0)
    assert reused is not None and reused["index"] == freed_index
    assert reused["cursor"] == 0 and reused["generation"] > generation_before_reuse
    assert reused["references"] == 1
    yield stat_step(0, "stat-reopened-directory")
    yield issue(reference.DISPATCH, "close-independent", request=syscall(3, 2), expected_return=0)
    yield issue(reference.DISPATCH, "close-reopened", request=syscall(3, 0), expected_return=0)
    yield stat_step(0, "stat-after-final-close", -9)
    final = fd.decode(state[1][fd.STATE:fd.STATE + fd.STATE_BYTES])
    assert all(row[1:] == [0, 0, 0] for row in final["fd"])
    assert state[1][fd.ROWS:fd.ROWS + 8 * 64] == bytes(8 * 64)
    assert fd.bound(state[1])
    yield dict(kind="summary", scenario=spec["name"], model_calls=serial,
        stat_calls=stats, probe_calls=probes, replay_calls=replays,
        shared_walk_records=len(shared_records), expected_directory_records=len(expected_records),
        complete_shared_directory_walk=True, mode=mode,
        same_four_allocations_required=True, scripted_copy_completion_only=True,
        final_buffers=state, final_stat_prefix=stat144, source_model_only=True,
        new_hia_compilers=0, new_native_calls=0, new_guests=0)

def validate_row(row):
    """Independent caller-write boundary and complete oracle check for a row."""
    assert row["kind"] == "call"
    assert reference.apply_patches(row["before"], row["patches"]) == row["input"]
    result, after = reference.expected_row(row)
    assert result == row["expected_return"] and after == row["expected_after"]
    assert row["input"][0] == row["before"][0] == after[0]
    if row["exported"] == reference.REPLAY:
        assert en.protocol(row["before"][1]) == en.READY
        assert [(index, offset, len(raw)) for index, offset, raw in row["patches"]] == [
            (1, en.PROTOCOL + en.FIELDS["completed_bytes"], 16)]
    else:
        assert en.protocol(row["before"][1]) in ("FRESH", en.DONE)
    return result, after
