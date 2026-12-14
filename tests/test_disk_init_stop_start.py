#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify stop-report coordination through a full-root C observer without halting."""
from __future__ import annotations

import argparse
import ast
import ctypes as C
import gzip
import hashlib
import json
import mmap
import os
from pathlib import Path
import secrets
import shutil
import signal
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Stop-start tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_stop_start_build_support as native
from hia_object_snapshot import sealed_objects, verify_originals

DOUBLE = ROOT / 'tests/fixtures/disk_init_stop_start_double.c'
sha, identity, elf = native.sha, native.identity, native.elf


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


class Root:
    def __init__(self, raw):
        assert len(raw) in SIZES
        self.owner = C.create_string_buffer(self.guarded(raw), len(raw) + 64)
        self.pointer = C.addressof(self.owner) + 32

    @staticmethod
    def guarded(raw):
        assert len(raw) in SIZES
        return b'\x69' * 32 + bytes(raw) + b'\xb7' * 32

    def read(self):
        raw = self.owner.raw
        assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
        return raw[32:-32]


def observed(library):
    metadata = list(struct.unpack('<4Q', C.string_at(library.observations(), 32)))
    snapshot = C.string_at(library.snapshots(), 528)
    assert metadata[1] == 0 and 0 <= metadata[0] <= 1
    if metadata[0] == 0:
        assert metadata == [0] * 4 and snapshot == bytes(528)
    return metadata, snapshot


def load_function(path):
    path = Path(path); library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64] * 2 + [C.c_uint64]
    function.restype = C.c_uint64
    library.configure.argtypes = [C.c_void_p, C.c_void_p, C.c_uint64]
    library.configure.restype = None
    for name in ('observations', 'snapshots'):
        getattr(library, name).argtypes = []
        getattr(library, name).restype = C.c_void_p
    parsed = elf(path.read_bytes()); section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert C.string_at(base + section['address'], section['size']) == section['data']
    reread()
    return library, function, reread


def source_paths():
    """Static local import closure plus the explicit controlled C fixture."""
    paths = {Path(__file__).resolve(), DOUBLE, *native.source_paths()}
    pending, seen = [Path(__file__).resolve()], set()
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module, *(node.module + '.' + alias.name for alias in node.names)]
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT / suffix, ROOT / 'tools' / suffix, ROOT / 'tests' / suffix):
                    if candidate.is_file():
                        pending.append(candidate)
    return sorted(paths | seen)


def serial_case(row):
    result, after, metadata, snapshot = predict(row['before'], row['lengths'],
                                               row['status'], row['result'])
    return dict(name=row['name'], before_hex=[raw.hex() for raw in row['before']],
        lengths=list(row['lengths']), fatal_status=row['status'], configured_result=row['result'],
        replay_of=row['replay_of'], expected_result=result,
        expected_after_hex=[raw.hex() for raw in after],
        expected_metadata=metadata, expected_snapshot_hex=snapshot.hex())


def inventory(seed):
    return dict(schema='heptakernel.disk-init-stop-start-cases.v1',
        guarded=[serial_case(row) for row in stop_cases(seed)],
        protected_bad_shapes=[list(row) for row in shape_cases()],
        compiled_controls=[serial_case(control_case(seed, name, changes))
                           for name, _, _, changes in controls()])


def verify_saved(path):
    """Reconstruct the seeded inventory and all complete final/import-time roots."""
    path = Path(path); seed = path.with_name('seed.bin').read_bytes()
    assert len(seed) == 32
    assert json.loads(path.with_name('case-inventory.json').read_bytes()) == inventory(seed)
    planned = {row['name']: row for row in stop_cases(seed)}
    variants = {name: control_case(seed, name, changes) for name, _, _, changes in controls()}
    assert len(variants) == 41 and not (set(planned) & set(variants))
    seen, outputs = set(), {}
    original = refused = replayed = altered = terminal_calls = control_terminals = 0
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            name = row['name']; assert name not in seen; seen.add(name)
            case = variants[name] if row['compiled_control'] else planned[name]
            assert row['input'] == serial_case(case)
            before = [bytes.fromhex(raw) for raw in row['before_guarded_hex']]
            after = [bytes.fromhex(raw) for raw in row['after_guarded_hex']]
            assert before == [Root.guarded(raw) for raw in case['before']]
            assert len(after) == 2
            for raw, size in zip(after, SIZES, strict=True):
                assert len(raw) == size + 64
                assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
            ranges = row['allocation_ranges']
            assert len(ranges) == 2 and ranges == sorted(ranges)
            assert ranges[0][1] <= ranges[1][0]
            assert sorted((pointer - 32, pointer + size + 32)
                          for pointer, size in zip(row['addresses'], SIZES, strict=True)) == [
                              tuple(interval) for interval in ranges]
            if case['replay_of'] is not None:
                assert outputs[case['replay_of']] == case['before']
                replayed += 1
            result, expected, metadata, snapshot = predict(case['before'], case['lengths'],
                                                           case['status'], case['result'])
            observation = row['observations']
            captured = bytes.fromhex(row['import_snapshot_hex'])
            assert len(observation) == 4 and observation[1] == 0 and 0 <= observation[0] <= 1
            assert len(captured) == 528
            if observation[0] == 0:
                assert observation == [0] * 4 and captured == bytes(528)
            equal = (row['actual'] == result and after == [Root.guarded(raw) for raw in expected]
                     and observation == metadata and captured == snapshot)
            assert equal is not row['compiled_control'] and row['normal_return'] is True
            if row['compiled_control']:
                altered += 1; control_terminals += observation[0]
            else:
                original += 1; terminal_calls += observation[0]
                refused += tuple(case['lengths']) != SIZES
                outputs[name] = [raw[32:-32] for raw in after]
                for at, size in PRESERVED:
                    assert after[0][32+at:32+at+size] == before[0][32+at:32+at+size]
    assert seen == set(planned) | set(variants)
    assert (original, refused, replayed, altered, terminal_calls) == (3405, 13, 32, 41, 3392)
    return dict(guarded_original_calls=original, guarded_shape_refusals=refused,
        boundary_replays=replayed, compiled_control_calls=altered,
        controlled_terminal_calls=terminal_calls, compiled_control_terminal_calls=control_terminals,
        exact_seeded_inventory_replayed=True, all_final_roots_guards_and_import_roots_replayed=True,
        native_calls_added=0)


def protected_shapes(function, observer, output):
    """A child must reject both-root malformed shapes without any payload access."""
    reader, writer = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(reader); signal.alarm(30); rows = []
        def send(value):
            data = json.dumps(value, sort_keys=True).encode()
            at = 0
            while at != len(data):
                written = os.write(writer, data[at:])
                assert written > 0
                at += written
        try:
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            libc.mprotect.restype = C.c_int
            mapping = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            pointer = C.addressof(C.c_char.from_buffer(mapping))
            assert libc.mprotect(pointer, 4096, 0) == 0
            for lengths in shape_cases():
                observer.configure(pointer, pointer, RESULTS[7])
                with (output / 'protected-attempts.jsonl').open('a', encoding='utf-8') as stream:
                    stream.write(json.dumps(dict(lengths=lengths, stage='before_call')) + '\n')
                result = int(function(pointer, lengths[0], pointer, lengths[1], FATAL_STATUSES[-1]))
                metadata, snapshot = observed(observer)
                assert result == MASK - 21 and metadata == [0] * 4 and snapshot == bytes(528)
                row = dict(lengths=list(lengths), result=result, observations=metadata,
                           import_snapshot_hex=snapshot.hex())
                rows.append(row)
                with (output / 'protected-attempts.jsonl').open('a', encoding='utf-8') as stream:
                    stream.write(json.dumps(dict(row, stage='returned')) + '\n')
            assert libc.mprotect(pointer, 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            mapping.close()
            send(dict(status='PASS', native_calls=len(rows), cases=rows,
                both_payload_pointers_inaccessible=True, controlled_terminal_calls=0,
                valid_pointer_provenance_qualified=False, aliased_valid_roots_qualified=False))
            os._exit(0)
        except BaseException as error:
            send(dict(status='FAIL', error=repr(error), native_calls=len(rows), cases=rows))
            os._exit(1)
    os.close(writer); chunks = []
    while True:
        chunk = os.read(reader, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(reader); raw = b''.join(chunks)
    _, status = os.waitpid(child, 0)
    (output / 'protected-child.stdout').write_bytes(raw)
    assert os.waitstatus_to_exitcode(status) == 0, (status, raw)
    result = json.loads(raw)
    assert result['status'] == 'PASS' and result['native_calls'] == 13
    assert [tuple(row['lengths']) for row in result['cases']] == shape_cases()
    assert all(row['result'] == MASK - 21 and row['observations'] == [0] * 4
               and bytes.fromhex(row['import_snapshot_hex']) == bytes(528)
               for row in result['cases'])
    write_json(output / 'protected-shapes.json', result)
    assert json.loads((output / 'protected-shapes.json').read_bytes()) == result
    return result


MASK = (1 << 64) - 1
SIZES = (512, 16)
PRESERVED = ((0, 24), (32, 88), (128, 384))
COUNTS = (0, 1, 7, (1 << 32) + 3, 1 << 63, MASK - 1, MASK)
PHASES = (0, 11, (1 << 32) + 3, (1 << 63) + 7, MASK)
FATAL_STATUSES = (0, (1 << 32) + 5, MASK - 21, (1 << 63) + (1 << 32) + 7)
RESULTS = (0, 1, 22, (1 << 32) - 1, 1 << 32, (1 << 32) + 1,
           1 << 63, (1 << 63) + 7, MASK - 21, MASK - 7, MASK - 1, MASK)
PRIOR_RESULTS = (0, MASK)


def word(raw, at):
    return struct.unpack_from('<Q', raw, at)[0]


def put(raw, at, value):
    struct.pack_into('<Q', raw, at, value & MASK)


def predict(before, lengths, status, result):
    """Independent complete-root oracle, with a full snapshot at the import."""
    assert tuple(map(len, before)) == SIZES
    assert 0 <= status <= MASK and 0 <= result <= MASK
    if tuple(lengths) != SIZES:
        return MASK - 21, list(map(bytes, before)), [0] * 4, bytes(528)
    runtime, observation = bytearray(before[0]), bytearray(before[1])
    put(runtime, 24, status)
    put(runtime, 120, 1)
    put(observation, 0, word(observation, 0) + 1)
    phase = word(runtime, 16)
    observed = [1, 0, phase, status]
    snapshot = bytes(runtime) + bytes(observation)
    put(observation, 8, result)
    return result, [bytes(runtime), bytes(observation)], observed, snapshot


def seeded_roots(seed, label, *, count, phase, status, prior):
    assert len(seed) == 32
    runtime = bytearray(hashlib.shake_256(seed + label.encode()).digest(512))
    put(runtime, 16, phase)
    put(runtime, 24, status ^ MASK)
    put(runtime, 120, 0xfedcba9876543210)
    runtime[511] = 0x9d
    observation = struct.pack('<2Q', count, prior)
    return [bytes(runtime), observation]


def shape_cases():
    rows = []
    for index, size in enumerate(SIZES):
        for bad in (0, size - 1, size + 1, (1 << 32) + size, MASK):
            lengths = list(SIZES); lengths[index] = bad; rows.append(tuple(lengths))
    rows.extend(((0, 0), (513, 17), (MASK, MASK)))
    assert len(set(rows)) == len(rows) == 13
    return rows


def stop_cases(seed):
    rows = []
    for count in COUNTS:
        for phase in PHASES:
            for status in FATAL_STATUSES:
                for result in RESULTS:
                    for prior in PRIOR_RESULTS:
                        name = f'matrix-{count}-{phase}-{status}-{result}-{prior}'
                        before = seeded_roots(seed, name, count=count, phase=phase,
                                              status=status, prior=prior)
                        rows.append(dict(name=name, before=before, lengths=SIZES,
                            status=status, result=result, replay_of=None))
                        if (count in (MASK - 1, MASK) and phase in (0, MASK)
                            and status in (0, FATAL_STATUSES[-1])
                            and result in (0, (1 << 63) + 7)):
                            after = predict(before, SIZES, status, result)[1]
                            rows.append(dict(name='replay-' + name, before=after,
                                lengths=SIZES, status=status, result=result, replay_of=name))
    assert len(rows) == 3392
    assert sum(row['replay_of'] is not None for row in rows) == 32
    for lengths in shape_cases():
        name = 'shape-' + '-'.join(map(str, lengths))
        before = seeded_roots(seed, name, count=MASK, phase=MASK,
                              status=FATAL_STATUSES[-1], prior=MASK)
        rows.append(dict(name=name, before=before, lengths=lengths,
            status=FATAL_STATUSES[-1], result=RESULTS[7], replay_of=None))
    assert len(rows) == len({row['name'] for row in rows}) == 3405
    return rows


def control_case(seed, name, changes):
    status = (1 << 63) + (1 << 32) + 7
    row = dict(name=name, lengths=SIZES, status=status, result=(1 << 63) + 0x1234,
        before=seeded_roots(seed, 'control-' + name, count=(1 << 32) + 3,
                           phase=(1 << 63) + 0xabcdef, status=status, prior=MASK),
        replay_of=None)
    row.update(changes)
    return row


def controls():
    """Bounded variants retain one static import and must return normally."""
    return [
        ("accept-short-runtime",
         "runtime_wanted:usize = const() {\"value\":512}",
         "runtime_wanted:usize = const() {\"value\":511}", dict(lengths=(511,16))),
        ("accept-long-runtime",
         "runtime_wanted:usize = const() {\"value\":512}",
         "runtime_wanted:usize = const() {\"value\":513}", dict(lengths=(513,16))),
        ("accept-long-observation",
         "observation_wanted:usize = const() {\"value\":16}",
         "observation_wanted:usize = const() {\"value\":17}", dict(lengths=(512,17))),
        ("truncate-runtime-shape",
         "runtime_ok:bool = compare.eq(runtime_bytes,runtime_wanted)",
         "runtime_low:u32 = int.cast(runtime_bytes) {\"mode\":\"wrap\"}\n  runtime_narrow:usize = int.cast(runtime_low) {\"mode\":\"wrap\"}\n  runtime_ok:bool = compare.eq(runtime_narrow,runtime_wanted)", dict(lengths=((1 << 32) + 512,16))),
        ("truncate-observation-shape",
         "observation_ok:bool = compare.eq(observation_bytes,observation_wanted)",
         "observation_low:u32 = int.cast(observation_bytes) {\"mode\":\"wrap\"}\n  observation_narrow:usize = int.cast(observation_low) {\"mode\":\"wrap\"}\n  observation_ok:bool = compare.eq(observation_narrow,observation_wanted)", dict(lengths=(512,(1 << 32) + 16))),
        ("wrong-shape-return",
         "shape_error:u64 = const() {\"value\":18446744073709551594}",
         "shape_error:u64 = const() {\"value\":0}", dict(lengths=(513,16))),
        ("runtime-write-before-shape",
         "  runtime_bytes:usize = buffer.len(runtime)",
         "  early_status_at:usize = const() {\"value\":24}\n  early_status:u64 = const() {\"value\":1}\n  early_saved:u32 = call(runtime,early_status_at,early_status) {\"function\":\"stop_start_write_word\"}\n  runtime_bytes:usize = buffer.len(runtime)", dict(lengths=(513,16))),
        ("observation-write-before-shape",
         "  runtime_bytes:usize = buffer.len(runtime)",
         "  early_count_at:usize = const() {\"value\":0}\n  early_count:u64 = const() {\"value\":0}\n  early_saved:u32 = call(observation,early_count_at,early_count) {\"function\":\"stop_start_write_word\"}\n  runtime_bytes:usize = buffer.len(runtime)", dict(lengths=(512,17))),
        ("omit-fatal-publication",
         "  status_saved:u32 = call(publish_runtime,status_at,publish_status) {\"function\":\"stop_start_write_word\"}",
         "  status_saved:u32 = const() {\"value\":0}", {}),
        ("truncate-fatal-publication",
         "  status_saved:u32 = call(publish_runtime,status_at,publish_status) {\"function\":\"stop_start_write_word\"}",
         "  fatal_low:u32 = int.cast(publish_status) {\"mode\":\"wrap\"}\n  fatal_narrow:u64 = int.cast(fatal_low) {\"mode\":\"wrap\"}\n  status_saved:u32 = call(publish_runtime,status_at,fatal_narrow) {\"function\":\"stop_start_write_word\"}", {}),
        ("wrong-fatal-offset",
         "status_at:usize = const() {\"value\":24}",
         "status_at:usize = const() {\"value\":32}", {}),
        ("omit-stopped-publication",
         "  stopped_saved:u32 = call(publish_runtime,stopped_at,stopped) {\"function\":\"stop_start_write_word\"}",
         "  stopped_saved:u32 = const() {\"value\":0}", {}),
        ("wrong-stopped-value",
         "stopped:u64 = const() {\"value\":1}",
         "stopped:u64 = const() {\"value\":0}", {}),
        ("wrong-stopped-offset",
         "stopped_at:usize = const() {\"value\":120}",
         "stopped_at:usize = const() {\"value\":128}", {}),
        ("omit-report-count",
         "  counted:u32 = call(publish_observation,count_at,next) {\"function\":\"stop_start_write_word\"}",
         "  counted:u32 = const() {\"value\":0}", {}),
        ("reset-report-count",
         "next:u64 = int.add.wrap(count,one)",
         "next:u64 = const() {\"value\":1}", {}),
        ("increment-report-count-twice",
         "one:u64 = const() {\"value\":1}",
         "one:u64 = const() {\"value\":2}", {}),
        ("wrong-report-count-offset",
         "count_at:usize = const() {\"value\":0}",
         "count_at:usize = const() {\"value\":8}", {}),
        ("truncate-report-count",
         "next:u64 = int.add.wrap(count,one)",
         "low_count:u32 = int.cast(count) {\"mode\":\"wrap\"}\n  low_one:u32 = const() {\"value\":1}\n  low_next:u32 = int.add.wrap(low_count,low_one)\n  next:u64 = int.cast(low_next) {\"mode\":\"wrap\"}", {}),
        ("late-fatal-publication",
         "  status_saved:u32 = call(publish_runtime,status_at,publish_status) {\"function\":\"stop_start_write_word\"}\n  stopped_at:usize = const() {\"value\":120}\n  stopped:u64 = const() {\"value\":1}\n  stopped_saved:u32 = call(publish_runtime,stopped_at,stopped) {\"function\":\"stop_start_write_word\"}\n  count_at:usize = const() {\"value\":0}\n  count:u64 = call(publish_observation,count_at) {\"function\":\"stop_start_read_word\"}\n  one:u64 = const() {\"value\":1}\n  next:u64 = int.add.wrap(count,one)\n  counted:u32 = call(publish_observation,count_at,next) {\"function\":\"stop_start_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = call(publish_runtime,phase_at) {\"function\":\"stop_start_read_word\"}\n  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}",
         "  stopped_at:usize = const() {\"value\":120}\n  stopped:u64 = const() {\"value\":1}\n  stopped_saved:u32 = call(publish_runtime,stopped_at,stopped) {\"function\":\"stop_start_write_word\"}\n  count_at:usize = const() {\"value\":0}\n  count:u64 = call(publish_observation,count_at) {\"function\":\"stop_start_read_word\"}\n  one:u64 = const() {\"value\":1}\n  next:u64 = int.add.wrap(count,one)\n  counted:u32 = call(publish_observation,count_at,next) {\"function\":\"stop_start_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = call(publish_runtime,phase_at) {\"function\":\"stop_start_read_word\"}\n  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}\n  status_saved:u32 = call(publish_runtime,status_at,publish_status) {\"function\":\"stop_start_write_word\"}", {}),
        ("late-stopped-publication",
         "  status_saved:u32 = call(publish_runtime,status_at,publish_status) {\"function\":\"stop_start_write_word\"}\n  stopped_at:usize = const() {\"value\":120}\n  stopped:u64 = const() {\"value\":1}\n  stopped_saved:u32 = call(publish_runtime,stopped_at,stopped) {\"function\":\"stop_start_write_word\"}\n  count_at:usize = const() {\"value\":0}\n  count:u64 = call(publish_observation,count_at) {\"function\":\"stop_start_read_word\"}\n  one:u64 = const() {\"value\":1}\n  next:u64 = int.add.wrap(count,one)\n  counted:u32 = call(publish_observation,count_at,next) {\"function\":\"stop_start_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = call(publish_runtime,phase_at) {\"function\":\"stop_start_read_word\"}\n  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}",
         "  status_saved:u32 = call(publish_runtime,status_at,publish_status) {\"function\":\"stop_start_write_word\"}\n  stopped_at:usize = const() {\"value\":120}\n  stopped:u64 = const() {\"value\":1}\n  count_at:usize = const() {\"value\":0}\n  count:u64 = call(publish_observation,count_at) {\"function\":\"stop_start_read_word\"}\n  one:u64 = const() {\"value\":1}\n  next:u64 = int.add.wrap(count,one)\n  counted:u32 = call(publish_observation,count_at,next) {\"function\":\"stop_start_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = call(publish_runtime,phase_at) {\"function\":\"stop_start_read_word\"}\n  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}\n  stopped_saved:u32 = call(publish_runtime,stopped_at,stopped) {\"function\":\"stop_start_write_word\"}", {}),
        ("late-report-count",
         "  status_saved:u32 = call(publish_runtime,status_at,publish_status) {\"function\":\"stop_start_write_word\"}\n  stopped_at:usize = const() {\"value\":120}\n  stopped:u64 = const() {\"value\":1}\n  stopped_saved:u32 = call(publish_runtime,stopped_at,stopped) {\"function\":\"stop_start_write_word\"}\n  count_at:usize = const() {\"value\":0}\n  count:u64 = call(publish_observation,count_at) {\"function\":\"stop_start_read_word\"}\n  one:u64 = const() {\"value\":1}\n  next:u64 = int.add.wrap(count,one)\n  counted:u32 = call(publish_observation,count_at,next) {\"function\":\"stop_start_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = call(publish_runtime,phase_at) {\"function\":\"stop_start_read_word\"}\n  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}",
         "  status_saved:u32 = call(publish_runtime,status_at,publish_status) {\"function\":\"stop_start_write_word\"}\n  stopped_at:usize = const() {\"value\":120}\n  stopped:u64 = const() {\"value\":1}\n  stopped_saved:u32 = call(publish_runtime,stopped_at,stopped) {\"function\":\"stop_start_write_word\"}\n  count_at:usize = const() {\"value\":0}\n  count:u64 = call(publish_observation,count_at) {\"function\":\"stop_start_read_word\"}\n  one:u64 = const() {\"value\":1}\n  next:u64 = int.add.wrap(count,one)\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = call(publish_runtime,phase_at) {\"function\":\"stop_start_read_word\"}\n  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}\n  counted:u32 = call(publish_observation,count_at,next) {\"function\":\"stop_start_write_word\"}", {}),
        ("clear-old-report-status",
         "  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}",
         "  old_result_at:usize = const() {\"value\":8}\n  old_result_zero:u64 = const() {\"value\":0}\n  old_result_cleared:u32 = call(publish_observation,old_result_at,old_result_zero) {\"function\":\"stop_start_write_word\"}\n  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}", {}),
        ("wrong-phase-offset",
         "phase_at:usize = const() {\"value\":16}",
         "phase_at:usize = const() {\"value\":24}", {}),
        ("truncate-phase-argument",
         "  phase:u64 = call(publish_runtime,phase_at) {\"function\":\"stop_start_read_word\"}",
         "  full_phase:u64 = call(publish_runtime,phase_at) {\"function\":\"stop_start_read_word\"}\n  low_phase:u32 = int.cast(full_phase) {\"mode\":\"wrap\"}\n  phase:u64 = int.cast(low_phase) {\"mode\":\"wrap\"}", {}),
        ("truncate-fatal-argument",
         "  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}",
         "  argument_low:u32 = int.cast(publish_status) {\"mode\":\"wrap\"}\n  argument_narrow:u64 = int.cast(argument_low) {\"mode\":\"wrap\"}\n  result:u64 = call(phase,argument_narrow) {\"function\":\"native_disk_init_stop_report\"}", {}),
        ("swap-phase-and-fatal",
         "  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}",
         "  result:u64 = call(publish_status,phase) {\"function\":\"native_disk_init_stop_report\"}", {}),
        ("overwrite-preserved-phase",
         "  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}",
         "  wrong_phase:u64 = const() {\"value\":0}\n  phase_changed:u32 = call(publish_runtime,phase_at,wrong_phase) {\"function\":\"stop_start_write_word\"}\n  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}", {}),
        ("temporarily-overwrite-phase",
         "  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}",
         "  wrong_phase:u64 = const() {\"value\":0}\n  phase_changed:u32 = call(publish_runtime,phase_at,wrong_phase) {\"function\":\"stop_start_write_word\"}\n  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}\n  phase_restored:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"stop_start_write_word\"}", {}),
        ("omit-report-result",
         "  result_saved:u32 = call(publish_observation,result_at,result) {\"function\":\"stop_start_write_word\"}",
         "  result_saved:u32 = const() {\"value\":0}", {}),
        ("truncate-report-publication",
         "  result_saved:u32 = call(publish_observation,result_at,result) {\"function\":\"stop_start_write_word\"}",
         "  result_low:u32 = int.cast(result) {\"mode\":\"wrap\"}\n  result_narrow:u64 = int.cast(result_low) {\"mode\":\"wrap\"}\n  result_saved:u32 = call(publish_observation,result_at,result_narrow) {\"function\":\"stop_start_write_word\"}", {}),
        ("wrong-report-result-offset",
         "result_at:usize = const() {\"value\":8}",
         "result_at:usize = const() {\"value\":0}", {}),
        ("return-fatal-instead-of-report",
         "  ret(result)",
         "  ret(publish_status)", {}),
        ("truncate-report-return",
         "  ret(result)",
         "  returned_low:u32 = int.cast(result) {\"mode\":\"wrap\"}\n  returned_narrow:u64 = int.cast(returned_low) {\"mode\":\"wrap\"}\n  ret(returned_narrow)", {}),
        ("wrong-success-return",
         "  ret(result)",
         "  wrong_success:u64 = const() {\"value\":1}\n  ret(wrong_success)", dict(result=0)),
        ("report-result-overwrites-fatal",
         "  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}",
         "  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}\n  fatal_replaced:u32 = call(publish_runtime,status_at,result) {\"function\":\"stop_start_write_word\"}", {}),
        ("report-result-overwrites-phase",
         "  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}",
         "  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}\n  phase_replaced:u32 = call(publish_runtime,phase_at,result) {\"function\":\"stop_start_write_word\"}", {}),
        ("reset-count-after-report",
         "  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}",
         "  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}\n  reset_count:u64 = const() {\"value\":0}\n  count_reset:u32 = call(publish_observation,count_at,reset_count) {\"function\":\"stop_start_write_word\"}", {}),
        ("write-preserved-runtime-tail",
         "  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}",
         "  tail_at:usize = const() {\"value\":511}\n  tail_zero:u8 = const() {\"value\":0}\n  _ = buffer.store(publish_runtime,tail_at,tail_zero)\n  result:u64 = call(phase,publish_status) {\"function\":\"native_disk_init_stop_report\"}", {}),
        ("write-count-to-wrong-root",
         "  counted:u32 = call(publish_observation,count_at,next) {\"function\":\"stop_start_write_word\"}",
         "  counted:u32 = call(publish_runtime,count_at,next) {\"function\":\"stop_start_write_word\"}", {}),
        ("write-result-to-wrong-root",
         "  result_saved:u32 = call(publish_observation,result_at,result) {\"function\":\"stop_start_write_word\"}",
         "  result_saved:u32 = call(publish_runtime,result_at,result) {\"function\":\"stop_start_write_word\"}", {}),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(); args.native_report = args.native_report.resolve()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-stop-start-host.v1', status='FAIL',
        output=str(output), runtime_qualified=False, guest_executions=0,
        actual_privileged_terminal_calls=0, full_linux_acceptance='HOLD',
        ordinary_native_prelink=False, physical_authority_qualified=False,
        attempted_guarded_calls=0, attempted_control_calls=0, compiled_control_calls=0,
        cases=[])
    trace = None
    try:
        built = native.verify(json.loads(args.native_report.read_bytes()))
        report['native_report'] = identity(args.native_report)
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in inputs.items():
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes(); assert sha(raw) == row['sha256']; target.write_bytes(raw)
        report['source_inputs'] = inputs
        tools = {}
        for name in ('cc', 'ld', 'nm'):
            path = shutil.which(name); assert path is not None, name
            tools[name] = identity(Path(path).resolve())
        tools['python'] = identity(Path(sys.executable).resolve())
        report['tools'] = tools
        commands = []; report['commands'] = commands
        def command(argv, *, pass_fds=()):
            argv = list(map(str, argv))
            run = subprocess.run(argv, capture_output=True, timeout=60, pass_fds=pass_fds)
            index = len(commands)
            stdout, stderr = output / f'command-{index}.stdout', output / f'command-{index}.stderr'
            stdout.write_bytes(run.stdout); stderr.write_bytes(run.stderr)
            commands.append(dict(argv=argv, returncode=run.returncode,
                                 stdout=identity(stdout), stderr=identity(stderr)))
            assert run.returncode == 0 and not run.stderr, commands[-1]
            return run.stdout
        double_objects = []
        for generation in range(2):
            path = output / f'controlled-terminals-{generation}.o'
            command([tools['cc']['path'], '-O2', '-fPIC', '-ffreestanding', '-fno-builtin',
                     '-fno-stack-protector', '-fno-ident', '-fno-asynchronous-unwind-tables',
                     '-fno-unwind-tables', '-Wall', '-Wextra', '-Werror',
                     '-c', DOUBLE, '-o', path])
            assert not command([tools['nm']['path'], '-u', path])
            double_objects.append(identity(path))
        assert Path(double_objects[0]['path']).read_bytes() == Path(double_objects[1]['path']).read_bytes()
        report['controlled_terminal_objects'] = double_objects
        double_object = Path(double_objects[0]['path'])
        def link_control(caller, destination):
            paths = [Path(caller['path']), double_object]
            hashes = [caller['object_sha256'], double_objects[0]['sha256']]
            assert native.contract.inspect_object(paths[0].read_bytes(),
                imports=native.IMPORTS, exports=native.EXPORTS) == caller['contract']
            with sealed_objects(paths, hashes) as sealed:
                command([tools['ld']['path'], '-shared', '-Bsymbolic', '-z', 'noexecstack',
                         '-o', destination, *sealed['paths']], pass_fds=sealed['descriptors'])
                verify_originals(paths, sealed['payloads'])
            assert not command([tools['nm']['path'], '-u', destination])
            binding = native.contract.linked_binding(paths[0].read_bytes(), destination,
                imports=native.IMPORTS, exports=native.EXPORTS)
            return dict(library=identity(destination), text_binding=binding,
                sealed_object_sha256=hashes, original_privileged_terminal_objects_linked=False,
                ordinary_native_prelink=False)
        linked = link_control(built['caller'], output / 'controlled-imports.so')
        report['controlled_library'] = linked
        report['controlled_import_kind'] = 'host-only full-root C observation; original stop-report body absent'
        library, function, reread = load_function(linked['library']['path'])
        retained_libraries = [(library, reread)]
        seed = secrets.token_bytes(32); (output / 'seed.bin').write_bytes(seed)
        report['seed'] = identity(output / 'seed.bin')
        write_json(output / 'case-inventory.json', inventory(seed))
        report['case_inventory'] = identity(output / 'case-inventory.json')
        trace = gzip.GzipFile(filename=str(output / 'calls.jsonl.gz'), mode='wb',
                              compresslevel=6, mtime=0)
        def journal(row):
            with (output / 'attempts.jsonl').open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(row, sort_keys=True) + '\n')
        def execute(case, *, chosen=None, observer=None, expect_difference=False):
            call = function if chosen is None else chosen
            observer = library if observer is None else observer
            roots = [Root(raw) for raw in case['before']]
            addresses = [root.pointer for root in roots]
            ranges = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.owner))
                            for root in roots)
            assert ranges[0][1] <= ranges[1][0]
            expected_result, expected, expected_metadata, expected_snapshot = predict(
                case['before'], case['lengths'], case['status'], case['result'])
            observer.configure(*addresses, case['result'])
            before_guarded = [root.owner.raw for root in roots]
            attempt = dict(name=case['name'], input=serial_case(case),
                           compiled_control=expect_difference)
            journal(dict(attempt, stage='before_call'))
            actual = int(call(addresses[0], case['lengths'][0],
                              addresses[1], case['lengths'][1], case['status']))
            metadata, snapshot = observed(observer)
            after_guarded = [root.owner.raw for root in roots]
            journal(dict(attempt, stage='returned', actual=actual,
                after_sha256=[sha(raw) for raw in after_guarded],
                observations=metadata, import_snapshot_sha256=sha(snapshot)))
            bodies = [root.read() for root in roots]
            equal = (actual == expected_result and bodies == expected
                     and metadata == expected_metadata and snapshot == expected_snapshot)
            assert equal is not expect_difference, (case['name'], actual, expected_result,
                metadata, expected_metadata, sha(snapshot), sha(expected_snapshot))
            row = dict(attempt, actual=actual, observations=metadata,
                import_snapshot_hex=snapshot.hex(), normal_return=True,
                addresses=addresses, allocation_ranges=ranges,
                before_guarded_hex=[raw.hex() for raw in before_guarded],
                after_guarded_hex=[raw.hex() for raw in after_guarded])
            trace.write((json.dumps(row, sort_keys=True) + '\n').encode()); trace.flush()
            if expect_difference:
                report['compiled_control_calls'] += 1
                return dict(name=case['name'], detected=True, normal_return=True,
                    actual=actual, expected=expected_result, guards_unchanged=True,
                    actual_root_sha256=[sha(raw) for raw in bodies],
                    expected_root_sha256=[sha(raw) for raw in expected],
                    observations=metadata, expected_observations=expected_metadata,
                    import_snapshot_sha256=sha(snapshot),
                    expected_import_snapshot_sha256=sha(expected_snapshot),
                    controlled_terminal_calls=metadata[0])
            for at, size in PRESERVED:
                assert bodies[0][at:at+size] == case['before'][0][at:at+size]
            assert word(bodies[0], 16) == word(case['before'][0], 16)
            report['cases'].append(dict(name=case['name'], result=actual,
                controlled_terminal_calls=metadata[0], lengths=list(case['lengths']),
                replay_of=case['replay_of'], complete_root_bytes_compared=528,
                guard_bytes_compared=128))
            return bodies
        outputs = {}
        for case in stop_cases(seed):
            if case['replay_of'] is not None:
                assert case['before'] == outputs[case['replay_of']]
                case['before'] = outputs[case['replay_of']]
            report['attempted_guarded_calls'] += 1
            outputs[case['name']] = execute(case)
        assert len(report['cases']) == report['attempted_guarded_calls'] == 3405
        assert sum(row['controlled_terminal_calls'] for row in report['cases']) == 3392
        report['compiled_controls'] = []
        source = native.SOURCE.read_bytes(); compiler = built['caller']['compiler']
        for index, (name, old, new, changes) in enumerate(controls()):
            old, new = old.encode(), new.encode()
            assert source.count(old) == 1 and old != new, name
            changed = source.replace(old, new, 1)
            compiled = native.compile_source(output / f'control-{index}', compiler['path'],
                                             changed, name='control')
            assert compiled['compiler'] == compiler and compiled['empty_PATH_identical_compiles'] == 2
            linked_control = link_control(compiled, output / f'control-{index}.so')
            control_library, control_function, check_loaded = load_function(linked_control['library']['path'])
            retained_libraries.append((control_library, check_loaded))
            report['attempted_control_calls'] += 1
            result = execute(control_case(seed, name, changes), chosen=control_function,
                             observer=control_library, expect_difference=True)
            report['compiled_controls'].append(dict(result, native=compiled, linked=linked_control,
                source_change=dict(before=old.decode(), after=new.decode())))
        report['protected_shapes'] = protected_shapes(function, library, output)
        trace.close(); trace = None
        replay = verify_saved(output / 'calls.jsonl.gz')
        assert report['attempted_control_calls'] == report['compiled_control_calls'] == len(controls()) == 41
        assert replay['compiled_control_terminal_calls'] == sum(
            row['controlled_terminal_calls'] for row in report['compiled_controls'])
        native.verify(built)
        assert identity(args.native_report) == report['native_report']
        assert identity(linked['library']['path']) == linked['library']
        assert native.contract.linked_binding(Path(built['caller']['path']).read_bytes(),
            linked['library']['path'], imports=native.IMPORTS,
            exports=native.EXPORTS) == linked['text_binding']
        for retained, check_loaded in retained_libraries:
            check_loaded()
        for row in report['compiled_controls']:
            compiled = row['native']; path = Path(compiled['path'])
            assert identity(row['linked']['library']['path']) == row['linked']['library']
            assert sha(path.read_bytes()) == compiled['object_sha256']
            assert identity(compiled['source']['path']) == compiled['source']
            assert sha(Path(compiled['source']['path']).read_bytes()) == compiled['source_sha256']
            assert compiled['compiler'] == compiler and identity(compiler['path']) == compiler
            assert native.contract.inspect_object(path.read_bytes(), imports=native.IMPORTS,
                exports=native.EXPORTS) == compiled['contract']
            assert native.contract.linked_binding(path.read_bytes(), row['linked']['library']['path'],
                imports=native.IMPORTS, exports=native.EXPORTS) == row['linked']['text_binding']
            for generation in range(2):
                assert (path.parent / f'compile-{generation}.stdout').read_bytes() == path.read_bytes()
                assert (path.parent / f'compile-{generation}.stderr').read_bytes() == b''
        assert set(inputs) == {str(path.relative_to(ROOT)) for path in source_paths()}
        for name, row in inputs.items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        for row in [*tools.values(), *double_objects]:
            assert identity(row['path']) == row
        for row in commands:
            assert identity(row['stdout']['path']) == row['stdout']
            assert identity(row['stderr']['path']) == row['stderr']
        assert identity(output / 'seed.bin') == report['seed']
        assert identity(output / 'case-inventory.json') == report['case_inventory']
        report.update(status='PASS', actual_coordinator_calls=3418,
            guarded_original_calls=3405, protected_bad_shape_calls=13,
            primary_matrix_cases=3360, boundary_replays=32,
            successful_shape_calls=3392, guarded_shape_refusals=13,
            controlled_terminal_calls=3392, compiled_normal_return_controls=41,
            compiled_control_terminal_calls=replay['compiled_control_terminal_calls'],
            total_native_coordinator_calls=3459,
            complete_root_bytes_per_guarded_call=528, guard_bytes_per_guarded_call=128,
            complete_root_bytes_compared=528*3405, guard_bytes_compared=128*3405,
            runtime_preserved_bytes_per_call=496, runtime_preserved_bytes_compared=496*3405,
            complete_import_root_bytes_compared=528*3392,
            phase_preserved_all_guarded_calls=True,
            accepted_calls_keep_original_fatal_status=True,
            preimport_fatal_stopped_count_and_old_report_status_observed=True,
            intra_preimport_store_order_independently_observed=False,
            independent_trace_readback=replay,
            trace=identity(output / 'calls.jsonl.gz'), attempts=identity(output / 'attempts.jsonl'),
            protected_trace=identity(output / 'protected-shapes.json'),
            protected_attempts=identity(output / 'protected-attempts.jsonl'),
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            original_terminal_objects_absent_from_host_images=True,
            compiled_controls_not_added_to_production_call_count=True,
            host_halting_executions=0, interrupt_state_qualified=False,
            boot_stack_qualified=False, fault_stack_qualified=False,
            full_runtime_binding_and_stack_qualification_pending=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        if trace is not None:
            trace.close()
        write_json(output / 'report.json', report)
    print(json.dumps({key: report[key] for key in ('status', 'actual_coordinator_calls',
        'guarded_original_calls', 'protected_bad_shape_calls', 'controlled_terminal_calls',
        'compiled_normal_return_controls', 'total_native_coordinator_calls',
        'actual_privileged_terminal_calls', 'guest_executions')}))


if __name__ == '__main__':
    main()
