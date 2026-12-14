#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify ordinary terminal publication and observed store order on owned roots."""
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
import resource
import shutil
import signal
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Exit-publication tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_exit_publish_build_support as native
from hia_object_snapshot import sealed_objects, verify_originals

MASK = (1 << 64) - 1
SIZES = (32, 512)
PHASE, STATUS, NUMBER = 16, 216, 224
PRESERVED = ((0, 16), (24, 192), (232, 280))
BOUNDARIES = (0, 1, 127, 255, 0xffffffff, 1 << 32, 1 << 63, MASK)
sha, identity, elf = native.sha, native.identity, native.elf

def word(raw, at):
    return struct.unpack_from('<Q', raw, at)[0]


def put(raw, at, value):
    struct.pack_into('<Q', raw, at, value & MASK)


class Root:
    def __init__(self, raw):
        self.owner = C.create_string_buffer(self.guarded(raw), len(raw) + 64)
        self.pointer = C.addressof(self.owner) + 32

    @staticmethod
    def guarded(raw):
        return b'\x69' * 32 + bytes(raw) + b'\xb7' * 32

    def read(self):
        raw = self.owner.raw
        assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
        return raw[32:-32]


def prediction(before, lengths):
    """An independent whole-root oracle with complete little-endian u64 copies."""
    assert tuple(map(len, before)) == SIZES
    if tuple(lengths) != SIZES:
        return MASK - 21, list(map(bytes, before))
    process, runtime = before[0], bytearray(before[1])
    runtime[216:224] = process[8:16]
    runtime[224:232] = process[16:24]
    put(runtime, 16, 16)
    return 0, [bytes(process), bytes(runtime)]


def seeded_roots(seed, label, *, status, number, phase, state=1, cleanup=0):
    process = bytearray(hashlib.shake_256(seed + label.encode() + b'process').digest(32))
    runtime = bytearray(hashlib.shake_256(seed + label.encode() + b'runtime').digest(512))
    for at, value in ((0, state), (8, status), (16, number), (24, cleanup)):
        put(process, at, value)
    put(runtime, PHASE, phase)
    put(runtime, STATUS, status ^ MASK)
    put(runtime, NUMBER, number ^ MASK)
    runtime[511] = 0x9d
    return [bytes(process), bytes(runtime)]


def shape_cases():
    rows = []
    for index, size in enumerate(SIZES):
        for bad in (0, size - 1, size + 1, (1 << 32) - 1,
                    (1 << 32) + size, (1 << 63) - 1, (1 << 63) + size, MASK):
            lengths = list(SIZES); lengths[index] = bad
            rows.append(tuple(lengths))
    rows.extend(((0, 0), (33, 513), (MASK, MASK)))
    assert len(set(rows)) == len(rows) == 19
    return rows


def planned_cases(seed):
    rows = []
    for i, status in enumerate(BOUNDARIES):
        for j, number in enumerate(BOUNDARIES):
            name = f'boundary-{status}-{number}'
            state = (0, 1, 2, MASK)[(i + j) % 4]
            before = seeded_roots(seed, name, status=status, number=number,
                phase=(0, 11, 16, MASK)[j % 4], state=state,
                cleanup=0 if state == 1 else MASK ^ (i * 8 + j))
            rows.append(dict(name=name, before=before, lengths=SIZES, replay_of=None))
            if status == MASK:
                rows.append(dict(name='replay-' + name, before=prediction(before, SIZES)[1],
                                 lengths=SIZES, replay_of=name))
    for bit in range(64):
        for selected in ('status', 'number'):
            name = f'one-bit-{selected}-{bit}'
            word_value = 1 << bit
            before = seeded_roots(seed, name,
                status=word_value if selected == 'status' else word_value ^ MASK,
                number=word_value if selected == 'number' else word_value ^ MASK,
                phase=MASK)
            rows.append(dict(name=name, before=before, lengths=SIZES, replay_of=None))
    for lengths in shape_cases():
        name = 'shape-' + '-'.join(map(str, lengths))
        before = seeded_roots(seed, name, status=MASK, number=MASK ^ 7, phase=MASK)
        rows.append(dict(name=name, before=before, lengths=lengths, replay_of=None))
    assert len(rows) == len({row['name'] for row in rows}) == 219
    assert sum(row['replay_of'] is not None for row in rows) == 8
    return rows


CONTROL_ROWS = [
  [
    "accept-wrong-process-size",
    "process_wanted:usize = const() {\"value\":32}",
    "process_wanted:usize = const() {\"value\":33}",
    [
      33,
      512
    ]
  ],
  [
    "accept-wrong-runtime-size",
    "runtime_wanted:usize = const() {\"value\":512}",
    "runtime_wanted:usize = const() {\"value\":513}",
    [
      32,
      513
    ]
  ],
  [
    "accept-one-wrong-shape",
    "shapes_ok:bool = bool.and(process_ok,runtime_ok)",
    "shapes_ok:bool = bool.or(process_ok,runtime_ok)",
    [
      31,
      512
    ]
  ],
  [
    "wrong-status-source",
    "status_source:usize = const() {\"value\":8}",
    "status_source:usize = const() {\"value\":0}",
    [
      32,
      512
    ]
  ],
  [
    "wrong-number-source",
    "number_source:usize = const() {\"value\":16}",
    "number_source:usize = const() {\"value\":24}",
    [
      32,
      512
    ]
  ],
  [
    "wrong-status-target",
    "status_target:usize = const() {\"value\":216}",
    "status_target:usize = const() {\"value\":208}",
    [
      32,
      512
    ]
  ],
  [
    "wrong-number-target",
    "number_target:usize = const() {\"value\":224}",
    "number_target:usize = const() {\"value\":232}",
    [
      32,
      512
    ]
  ],
  [
    "wrong-phase-target",
    "phase_at:usize = const() {\"value\":16}",
    "phase_at:usize = const() {\"value\":24}",
    [
      32,
      512
    ]
  ],
  [
    "wrong-phase-value",
    "phase:u64 = const() {\"value\":16}",
    "phase:u64 = const() {\"value\":15}",
    [
      32,
      512
    ]
  ],
  [
    "omit-status-publication",
    "  status_written:u32 = call(publish_runtime,status_target,status) {\"function\":\"exit_publish_write_word\"}",
    "  status_written:u32 = const() {\"value\":0}",
    [
      32,
      512
    ]
  ],
  [
    "omit-number-publication",
    "  number_written:u32 = call(publish_runtime,number_target,number) {\"function\":\"exit_publish_write_word\"}",
    "  number_written:u32 = const() {\"value\":0}",
    [
      32,
      512
    ]
  ],
  [
    "omit-phase-publication",
    "  phase_written:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"exit_publish_write_word\"}",
    "  phase_written:u32 = const() {\"value\":0}",
    [
      32,
      512
    ]
  ],
  [
    "truncate-status-to-u32",
    "  status_target:usize = const() {\"value\":216}\n  status_written:u32 = call(publish_runtime,status_target,status)",
    "  status_low:u32 = int.cast(status) {\"mode\":\"wrap\"}\n  status_narrow:u64 = int.cast(status_low) {\"mode\":\"wrap\"}\n  status_target:usize = const() {\"value\":216}\n  status_written:u32 = call(publish_runtime,status_target,status_narrow)",
    [
      32,
      512
    ]
  ],
  [
    "truncate-number-to-u32",
    "  number_target:usize = const() {\"value\":224}\n  number_written:u32 = call(publish_runtime,number_target,number)",
    "  number_low:u32 = int.cast(number) {\"mode\":\"wrap\"}\n  number_narrow:u64 = int.cast(number_low) {\"mode\":\"wrap\"}\n  number_target:usize = const() {\"value\":224}\n  number_written:u32 = call(publish_runtime,number_target,number_narrow)",
    [
      32,
      512
    ]
  ],
  [
    "reverse-source-word-byte-order",
    "  exit_publish_v153:usize = int.mul.wrap(exit_publish_byte_index,exit_publish_v152)",
    "  reverse_last:usize = const() {\"value\":7}\n  reverse_index:usize = int.sub.wrap(reverse_last,exit_publish_byte_index)\n  exit_publish_v153:usize = int.mul.wrap(reverse_index,exit_publish_v152)",
    [
      32,
      512
    ]
  ],
  [
    "skip-first-written-byte",
    "exit_publish_v161:usize = const() {\"value\":0}",
    "exit_publish_v161:usize = const() {\"value\":1}",
    [
      32,
      512
    ]
  ],
  [
    "skip-last-written-byte",
    "exit_publish_v162:usize = const() {\"value\":8}",
    "exit_publish_v162:usize = const() {\"value\":7}",
    [
      32,
      512
    ]
  ],
  [
    "wrong-success-status",
    "success:u64 = const() {\"value\":0}",
    "success:u64 = const() {\"value\":1}",
    [
      32,
      512
    ]
  ],
  [
    "high-u64-success-status",
    "success:u64 = const() {\"value\":0}",
    "success:u64 = const() {\"value\":4294967296}",
    [
      32,
      512
    ]
  ],
  [
    "wrong-shape-status",
    "shape_error:u64 = const() {\"value\":18446744073709551594}",
    "shape_error:u64 = const() {\"value\":0}",
    [
      31,
      512
    ]
  ],
  [
    "write-preserved-runtime-tail",
    "  status_source:usize = const() {\"value\":8}",
    "  unowned_at:usize = const() {\"value\":511}\n  unowned_zero:u8 = const() {\"value\":0}\n  _ = buffer.store(publish_runtime,unowned_at,unowned_zero)\n  status_source:usize = const() {\"value\":8}",
    [
      32,
      512
    ]
  ],
  [
    "skip-last-read-byte",
    "exit_publish_v149:usize = const() {\"value\":8}",
    "exit_publish_v149:usize = const() {\"value\":7}",
    [
      32,
      512
    ]
  ]
]
ORDER_CONTROL_ROWS = [
  [
    "phase-before-status",
    "  status_source:usize = const() {\"value\":8}\n  status:u64 = call(publish_process,status_source) {\"function\":\"exit_publish_read_word\"}\n  status_target:usize = const() {\"value\":216}\n  status_written:u32 = call(publish_runtime,status_target,status) {\"function\":\"exit_publish_write_word\"}\n  number_source:usize = const() {\"value\":16}\n  number:u64 = call(publish_process,number_source) {\"function\":\"exit_publish_read_word\"}\n  number_target:usize = const() {\"value\":224}\n  number_written:u32 = call(publish_runtime,number_target,number) {\"function\":\"exit_publish_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = const() {\"value\":16}\n  phase_written:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"exit_publish_write_word\"}\n",
    "  phase_at:usize = const() {\"value\":16}\n  phase:u64 = const() {\"value\":16}\n  phase_written:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"exit_publish_write_word\"}\n  status_source:usize = const() {\"value\":8}\n  status:u64 = call(publish_process,status_source) {\"function\":\"exit_publish_read_word\"}\n  status_target:usize = const() {\"value\":216}\n  status_written:u32 = call(publish_runtime,status_target,status) {\"function\":\"exit_publish_write_word\"}\n  number_source:usize = const() {\"value\":16}\n  number:u64 = call(publish_process,number_source) {\"function\":\"exit_publish_read_word\"}\n  number_target:usize = const() {\"value\":224}\n  number_written:u32 = call(publish_runtime,number_target,number) {\"function\":\"exit_publish_write_word\"}\n",
    "runtime-number-write"
  ],
  [
    "phase-before-number",
    "  status_source:usize = const() {\"value\":8}\n  status:u64 = call(publish_process,status_source) {\"function\":\"exit_publish_read_word\"}\n  status_target:usize = const() {\"value\":216}\n  status_written:u32 = call(publish_runtime,status_target,status) {\"function\":\"exit_publish_write_word\"}\n  number_source:usize = const() {\"value\":16}\n  number:u64 = call(publish_process,number_source) {\"function\":\"exit_publish_read_word\"}\n  number_target:usize = const() {\"value\":224}\n  number_written:u32 = call(publish_runtime,number_target,number) {\"function\":\"exit_publish_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = const() {\"value\":16}\n  phase_written:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"exit_publish_write_word\"}\n",
    "  status_source:usize = const() {\"value\":8}\n  status:u64 = call(publish_process,status_source) {\"function\":\"exit_publish_read_word\"}\n  status_target:usize = const() {\"value\":216}\n  status_written:u32 = call(publish_runtime,status_target,status) {\"function\":\"exit_publish_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = const() {\"value\":16}\n  phase_written:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"exit_publish_write_word\"}\n  number_source:usize = const() {\"value\":16}\n  number:u64 = call(publish_process,number_source) {\"function\":\"exit_publish_read_word\"}\n  number_target:usize = const() {\"value\":224}\n  number_written:u32 = call(publish_runtime,number_target,number) {\"function\":\"exit_publish_write_word\"}\n",
    "process-number-read"
  ],
  [
    "number-before-status",
    "  status_source:usize = const() {\"value\":8}\n  status:u64 = call(publish_process,status_source) {\"function\":\"exit_publish_read_word\"}\n  status_target:usize = const() {\"value\":216}\n  status_written:u32 = call(publish_runtime,status_target,status) {\"function\":\"exit_publish_write_word\"}\n  number_source:usize = const() {\"value\":16}\n  number:u64 = call(publish_process,number_source) {\"function\":\"exit_publish_read_word\"}\n  number_target:usize = const() {\"value\":224}\n  number_written:u32 = call(publish_runtime,number_target,number) {\"function\":\"exit_publish_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = const() {\"value\":16}\n  phase_written:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"exit_publish_write_word\"}\n",
    "  number_source:usize = const() {\"value\":16}\n  number:u64 = call(publish_process,number_source) {\"function\":\"exit_publish_read_word\"}\n  number_target:usize = const() {\"value\":224}\n  number_written:u32 = call(publish_runtime,number_target,number) {\"function\":\"exit_publish_write_word\"}\n  status_source:usize = const() {\"value\":8}\n  status:u64 = call(publish_process,status_source) {\"function\":\"exit_publish_read_word\"}\n  status_target:usize = const() {\"value\":216}\n  status_written:u32 = call(publish_runtime,status_target,status) {\"function\":\"exit_publish_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = const() {\"value\":16}\n  phase_written:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"exit_publish_write_word\"}\n",
    "process-number-read"
  ]
]


def controls():
    return [(name, old, new, tuple(lengths)) for name, old, new, lengths in CONTROL_ROWS]


def order_controls():
    return [tuple(row) for row in ORDER_CONTROL_ROWS]


def inventory(seed):
    return dict(schema='heptakernel.disk-init-exit-publish-cases.v1',
        guarded=[dict(name=row['name'], lengths=list(row['lengths']),
                      replay_of=row['replay_of'],
                      before_sha256=[sha(raw) for raw in row['before']])
                 for row in planned_cases(seed)],
        protected_bad_shapes=[list(row) for row in shape_cases()],
        compiled_controls=[dict(name=name, lengths=list(lengths))
                           for name, _, _, lengths in controls()],
        publication_probes=['process-number-read','runtime-number-write'],
        compiled_order_controls=[dict(name=name,probe=kind) for name,_,_,kind in order_controls()])


def control_case(seed, name, lengths):
    return dict(name=name, lengths=lengths, replay_of=None,
        before=seeded_roots(seed, 'control-' + name, status=0xfedcba9876543210,
            number=0x81234567000000e7, phase=MASK, state=2, cleanup=0xf00d123456789abc))


def load_function(path):
    path = Path(path)
    library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64] * 2
    function.restype = C.c_uint64
    parsed = elf(path.read_bytes()); section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert C.string_at(base + section['address'], section['size']) == section['data']
    reread()
    return library, function, reread


def source_paths():
    """Static local import closure, independent of ambient imported modules."""
    paths = {Path(__file__).resolve(), *native.source_paths()}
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


def verify_saved(path):
    """Replay the exact case inventory and all guarded roots without native calls."""
    path = Path(path); seed = path.with_name('seed.bin').read_bytes()
    assert len(seed) == 32
    assert json.loads(path.with_name('case-inventory.json').read_bytes()) == inventory(seed)
    planned = {row['name']: row for row in planned_cases(seed)}
    variants = {name: control_case(seed, name, lengths) for name, _, _, lengths in controls()}
    assert not (set(planned) & set(variants)) and len(variants) == 22
    seen, outputs = set(), {}
    ordinary = rejected = replayed = altered = 0
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            name = row['name']; assert name not in seen; seen.add(name)
            case = variants[name] if row['compiled_control'] else planned[name]
            assert tuple(row['lengths']) == tuple(case['lengths'])
            assert row['replay_of'] == case['replay_of']
            before_guarded = [bytes.fromhex(v) for v in row['before_guarded_hex']]
            after_guarded = [bytes.fromhex(v) for v in row['after_guarded_hex']]
            assert len(before_guarded) == len(after_guarded) == 2
            for raw, size in zip(before_guarded + after_guarded, SIZES * 2, strict=True):
                assert len(raw) == size + 64
                assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
            before = [raw[32:-32] for raw in before_guarded]
            assert before == case['before']
            if case['replay_of'] is not None:
                assert outputs[case['replay_of']] == before
                replayed += 1
            wanted, expected = prediction(before, row['lengths'])
            assert row['expected_result'] == wanted
            ranges = row['allocation_ranges']
            assert len(ranges) == 2 and ranges == sorted(ranges)
            assert ranges[0][1] <= ranges[1][0]
            assert sorted((address - 32, address + size + 32)
                          for address, size in zip(row['addresses'], SIZES, strict=True)) == [
                              tuple(interval) for interval in ranges]
            equal = row['actual'] == wanted and after_guarded == [Root.guarded(v) for v in expected]
            assert equal is not row['compiled_control']
            if row['compiled_control']:
                altered += 1
            else:
                ordinary += 1
                rejected += tuple(row['lengths']) != SIZES
                outputs[name] = [raw[32:-32] for raw in after_guarded]
    assert seen == set(planned) | set(variants)
    return dict(guarded_original_calls=ordinary, guarded_shape_refusals=rejected,
                boundary_replays=replayed, compiled_control_calls=altered,
                exact_seeded_inventory_replayed=True, complete_guarded_roots_replayed=True,
                native_calls_added=0)


def protected_shapes(function, output):
    """A real inaccessible page proves shape refusal precedes payload access."""
    reader, writer = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(reader)
        signal.alarm(30)
        rows = []
        try:
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            libc.mprotect.restype = C.c_int
            mapping = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            pointer = C.addressof(C.c_char.from_buffer(mapping))
            assert libc.mprotect(pointer, 4096, 0) == 0
            for lengths in shape_cases():
                with (output / 'protected-attempts.jsonl').open('a', encoding='utf-8') as stream:
                    stream.write(json.dumps(dict(lengths=lengths, stage='before_call')) + '\n')
                result = int(function(pointer, lengths[0], pointer, lengths[1]))
                assert result == MASK - 21
                row = dict(lengths=list(lengths), result=result)
                rows.append(row)
                with (output / 'protected-attempts.jsonl').open('a', encoding='utf-8') as stream:
                    stream.write(json.dumps(dict(row, stage='returned')) + '\n')
            assert libc.mprotect(pointer, 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            mapping.close()
            payload = dict(status='PASS', native_calls=len(rows), cases=rows,
                           all_payload_pointers_inaccessible=True,
                           aliased_valid_roots_qualified=False)
            os.write(writer, json.dumps(payload, sort_keys=True).encode())
            os._exit(0)
        except BaseException as error:
            os.write(writer, json.dumps(dict(status='FAIL', error=repr(error),
                                             native_calls=len(rows), cases=rows)).encode())
            os._exit(1)
    os.close(writer)
    raw = os.read(reader, 65536); os.close(reader)
    _, status = os.waitpid(child, 0)
    (output / 'protected-child.stdout').write_bytes(raw)
    assert os.waitstatus_to_exitcode(status) == 0, (status, raw)
    result = json.loads(raw)
    assert result['status'] == 'PASS' and result['native_calls'] == 19
    assert [tuple(row['lengths']) for row in result['cases']] == shape_cases()
    assert all(row['result'] == MASK - 21 for row in result['cases'])
    native.write_json(output / 'protected-shapes.json', result)
    assert json.loads((output / 'protected-shapes.json').read_bytes()) == result
    return result


def publication_probe(function, output, seed, name, kind, *, compiled_control=False):
    """Observe real intermediate stores when the next source/load page faults.

    This deliberately inaccessible input is a host observation probe, not an
    admitted runtime root. Parent mappings remain readable, and a child owns
    every native write. The expected fault neither executes a privileged
    provider nor qualifies guest fault recovery.
    """
    assert kind in ('process-number-read', 'runtime-number-write')
    output = Path(output); output.mkdir(parents=True, exist_ok=False)
    page = mmap.PAGESIZE
    assert page >= 4096 and page & (page - 1) == 0
    before = seeded_roots(seed, 'probe-' + name, status=0xfedcba9876543210,
        number=0x81234567000000e7, phase=MASK, state=1, cleanup=0)
    offsets = [page - 16 if kind == 'process-number-read' else 128,
               page - 224 if kind == 'runtime-number-write' else 128]
    maps = [mmap.mmap(-1, 2 * page, flags=mmap.MAP_SHARED,
                     prot=mmap.PROT_READ | mmap.PROT_WRITE) for _ in SIZES]
    bases = [C.addressof(C.c_char.from_buffer(mapping)) for mapping in maps]
    addresses = [base + offset for base, offset in zip(bases, offsets, strict=True)]
    ranges = sorted((base, base + 2 * page) for base in bases)
    assert ranges[0][1] <= ranges[1][0]
    for mapping, offset, raw in zip(maps, offsets, before, strict=True):
        mapping[offset - 32:offset + len(raw) + 32] = Root.guarded(raw)
    attempt = dict(name=name, kind=kind, compiled_control=compiled_control,
        addresses=addresses, allocation_ranges=[list(pair) for pair in ranges], page_bytes=page,
        before_guarded_hex=[Root.guarded(raw).hex() for raw in before],
        stage='before_native_entry')
    native.write_json(output / 'attempt.json', attempt)
    read_fd, write_fd = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(read_fd)
        signal.alarm(10)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        signal.signal(signal.SIGSEGV, signal.SIG_DFL)
        try:
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            libc.mprotect.restype = C.c_int
            protected = 0 if kind == 'process-number-read' else 1
            assert libc.mprotect(bases[protected] + page, page, 0) == 0
            result = int(function(addresses[0], 32, addresses[1], 512))
            os.write(write_fd, struct.pack('<Q', result))
            os._exit(0)
        except BaseException as error:
            os.write(write_fd, repr(error).encode())
            os._exit(1)
    os.close(write_fd)
    raw = os.read(read_fd, 65536); os.close(read_fd)
    _, status = os.waitpid(child, 0)
    after = [bytes(mapping[offset - 32:offset + size + 32])
             for mapping, offset, size in zip(maps, offsets, SIZES, strict=True)]
    for mapping in maps:
        mapping.close()
    (output / 'child.stdout').write_bytes(raw)
    assert os.waitstatus_to_exitcode(status) == -signal.SIGSEGV and raw == b'', (name, status, raw)
    expected = [bytes(before[0]), bytearray(before[1])]
    expected[1][216:224] = before[0][8:16]
    expected = [Root.guarded(raw) for raw in expected]
    for value, size in zip(after, SIZES, strict=True):
        assert len(value) == size + 64
        assert value[:32] == b'\x69' * 32 and value[-32:] == b'\xb7' * 32
    equal = after == expected
    assert equal is not compiled_control, (name, kind, equal)
    result = dict(attempt, stage='fault_observed', status='PASS',
        after_guarded_hex=[value.hex() for value in after],
        expected_guarded_hex=[value.hex() for value in expected],
        child_signal=int(signal.SIGSEGV), native_entries=1, normal_returns=0,
        expected_order_observed=equal, mutation_detected=compiled_control,
        inaccessible_payload_is_control_only=True, guest_executions=0, privileged_host_executions=0)
    native.write_json(output / 'report.json', result)
    assert json.loads((output / 'report.json').read_bytes()) == result
    return dict(result, report=identity(output / 'report.json'),
                attempt=identity(output / 'attempt.json'), stdout=identity(output / 'child.stdout'))


def verify_publication_probe(row, seed):
    """Recompute all fault-probe bytes without repeating a native invocation."""
    assert identity(row['report']['path']) == row['report']
    saved = json.loads(Path(row['report']['path']).read_bytes())
    assert saved == {key: value for key, value in row.items() if key not in ('report','attempt','stdout')}
    kinds = dict((name, kind) for name, _, _, kind in order_controls())
    originals = {name: name.removeprefix('original-') for name in
                 ('original-process-number-read', 'original-runtime-number-write')}
    assert row['name'] in kinds | originals
    control = row['name'] in kinds
    assert row['compiled_control'] is control
    assert row['kind'] == (kinds if control else originals)[row['name']]
    before = seeded_roots(seed, 'probe-' + row['name'], status=0xfedcba9876543210,
        number=0x81234567000000e7, phase=MASK, state=1, cleanup=0)
    expected = [bytes(before[0]), bytearray(before[1])]
    expected[1][216:224] = before[0][8:16]
    assert row['before_guarded_hex'] == [Root.guarded(value).hex() for value in before]
    assert row['expected_guarded_hex'] == [Root.guarded(value).hex() for value in expected]
    after = [bytes.fromhex(value) for value in row['after_guarded_hex']]
    for value, size in zip(after, SIZES, strict=True):
        assert len(value) == size + 64 and value[:32] == b'\x69' * 32 and value[-32:] == b'\xb7' * 32
    equal = after == [Root.guarded(value) for value in expected]
    assert equal is not control and row['expected_order_observed'] is equal
    assert row['mutation_detected'] is control
    assert row['child_signal'] == int(signal.SIGSEGV)
    assert row['native_entries'] == 1 and row['normal_returns'] == 0
    assert identity(row['attempt']['path']) == row['attempt']
    assert identity(row['stdout']['path']) == row['stdout'] and row['stdout']['bytes'] == 0
    attempt = json.loads(Path(row['attempt']['path']).read_bytes())
    assert attempt == {key: row[key] for key in ('name','kind','compiled_control','addresses',
        'allocation_ranges','page_bytes','before_guarded_hex')} | {'stage':'before_native_entry'}
    return dict(name=row['name'], kind=row['kind'], compiled_control=control,
        full_guarded_roots_replayed=True, native_calls_added=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.native_report = args.native_report.resolve()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-exit-publish-host.v1', status='FAIL',
        output=str(output), runtime_qualified=False, guest_executions=0,
        full_linux_acceptance='HOLD', descriptor_cleanup_performed=False,
        privileged_operations=False, provider_calls=0, physical_ownership_qualified=False,
        complete_cpl3_exit_qualified=False, intermediate_publication_order_observed=False, attempted_guarded_calls=0,
        attempted_control_calls=0, compiled_control_calls=0, cases=[])
    trace = None
    try:
        built = native.verify(json.loads(args.native_report.read_bytes()))
        report['native_report'] = identity(args.native_report)
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in inputs.items():
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes(); assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        report['source_inputs'] = inputs
        tools = {}
        for name in ('ld', 'nm'):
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
        def link_control(caller, destination):
            paths, hashes = [Path(caller['path'])], [caller['object_sha256']]
            with sealed_objects(paths, hashes) as sealed:
                command([tools['ld']['path'], '-shared', '-Bsymbolic', '-z', 'noexecstack',
                         '-o', destination, *sealed['paths']], pass_fds=sealed['descriptors'])
                verify_originals(paths, sealed['payloads'])
            assert not command([tools['nm']['path'], '-u', destination])
            return dict(library=identity(destination),
                        text_binding=native.text_bindings({native.EXPORT: caller}, destination))
        original_library, original_function, reread_original = load_function(built['shared_library']['path'])
        retained_libraries = [(original_library, reread_original)]
        seed = secrets.token_bytes(32); (output / 'seed.bin').write_bytes(seed)
        report['seed'] = identity(output / 'seed.bin')
        native.write_json(output / 'case-inventory.json', inventory(seed))
        report['case_inventory'] = identity(output / 'case-inventory.json')
        trace = gzip.GzipFile(filename=str(output / 'calls.jsonl.gz'), mode='wb',
                              compresslevel=6, mtime=0)
        def journal(row):
            with (output / 'attempts.jsonl').open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(row, sort_keys=True) + '\n')
        def execute(case, *, chosen=None, expect_difference=False):
            label, before, lengths = case['name'], case['before'], case['lengths']
            roots = [Root(raw) for raw in before]; addresses = [root.pointer for root in roots]
            ranges = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.owner))
                            for root in roots)
            assert ranges[0][1] <= ranges[1][0]
            wanted, expected = prediction(before, lengths)
            attempt = dict(name=label, lengths=list(lengths), replay_of=case['replay_of'],
                           expected_result=wanted, compiled_control=expect_difference)
            before_guarded = [root.owner.raw for root in roots]
            journal(dict(attempt, stage='before_call'))
            call = original_function if chosen is None else chosen
            result = int(call(*(value for root, size in zip(roots, lengths, strict=True)
                                for value in (root.pointer, size))))
            after_guarded = [root.owner.raw for root in roots]
            journal(dict(attempt, stage='returned', actual=result,
                         output_sha256=[sha(raw) for raw in after_guarded]))
            actual = [root.read() for root in roots]
            equal = result == wanted and actual == expected
            assert equal is not expect_difference, (label, result, wanted)
            row = dict(attempt, addresses=addresses, allocation_ranges=ranges, actual=result,
                before_guarded_hex=[raw.hex() for raw in before_guarded],
                after_guarded_hex=[raw.hex() for raw in after_guarded])
            trace.write((json.dumps(row, sort_keys=True) + '\n').encode()); trace.flush()
            if expect_difference:
                report['compiled_control_calls'] += 1
                return dict(name=label, detected=True, normal_return=True, actual=result,
                    expected=wanted, guards_unchanged=True,
                    actual_root_sha256=[sha(raw) for raw in actual],
                    expected_root_sha256=[sha(raw) for raw in expected])
            for at, size in PRESERVED:
                assert actual[1][at:at + size] == before[1][at:at + size]
            assert actual[0] == before[0]
            report['cases'].append(dict(name=label, result=result, lengths=list(lengths),
                replay_of=case['replay_of'], complete_root_bytes_compared=544,
                guard_bytes_compared=128))
            return actual
        outputs = {}
        for case in planned_cases(seed):
            if case['replay_of'] is not None:
                assert case['before'] == outputs[case['replay_of']]
                case['before'] = outputs[case['replay_of']]
            report['attempted_guarded_calls'] += 1
            outputs[case['name']] = execute(case)
        assert len(report['cases']) == report['attempted_guarded_calls'] == 219
        report['compiled_controls'] = []
        source = native.SOURCE.read_bytes()
        for index, (label, old, new, lengths) in enumerate(controls()):
            old, new = old.encode(), new.encode()
            assert source.count(old) == 1 and old != new, label
            changed = source.replace(old, new, 1)
            directory = output / f'control-{index}'; directory.mkdir()
            print(json.dumps(dict(stage='compile_control', name=label, index=index)), flush=True)
            compiled = native.unified.strict.compile_twice(
                Path(built['compilers']['disjoint']['path']), directory, 'control', changed)
            assert compiled['abi'] == built['caller']['abi']
            linked = link_control(compiled, directory / 'control.so')
            library, function, reread = load_function(linked['library']['path'])
            retained_libraries.append((library, reread))
            report['attempted_control_calls'] += 1
            result = execute(control_case(seed, label, lengths), chosen=function, expect_difference=True)
            report['compiled_controls'].append(dict(result, native=compiled, linked=linked,
                source_change=dict(before=old.decode(), after=new.decode())))
        report['protected_shapes'] = protected_shapes(original_function, output)
        report['publication_probes'] = []
        for kind in ('process-number-read', 'runtime-number-write'):
            report['publication_probes'].append(publication_probe(
                original_function, output / ('original-' + kind), seed, 'original-' + kind, kind))
        report['compiled_order_controls'] = []
        for index, (label, old, new, kind) in enumerate(order_controls()):
            old, new = old.encode(), new.encode()
            assert source.count(old) == 1 and old != new, label
            directory = output / f'order-control-{index}'; directory.mkdir()
            changed = source.replace(old, new, 1)
            print(json.dumps(dict(stage='compile_order_control', name=label, index=index)), flush=True)
            compiled = native.unified.strict.compile_twice(
                Path(built['compilers']['disjoint']['path']), directory, 'control', changed)
            assert compiled['abi'] == built['caller']['abi']
            linked = link_control(compiled, directory / 'control.so')
            library, function, reread = load_function(linked['library']['path'])
            retained_libraries.append((library, reread))
            probe = publication_probe(function, directory / 'probe', seed, label, kind,
                                      compiled_control=True)
            report['compiled_order_controls'].append(dict(name=label, native=compiled,
                linked=linked, probe=probe, source_change=dict(before=old.decode(),after=new.decode())))
        probe_replays = [verify_publication_probe(row, seed) for row in report['publication_probes']]
        probe_replays += [verify_publication_probe(row['probe'], seed)
                          for row in report['compiled_order_controls']]
        assert len(probe_replays) == 5 and len(report['compiled_order_controls']) == 3
        trace.close(); trace = None
        replay = verify_saved(output / 'calls.jsonl.gz')
        assert replay['guarded_original_calls'] == 219 and replay['guarded_shape_refusals'] == 19
        assert replay['boundary_replays'] == 8
        assert replay['compiled_control_calls'] == report['compiled_control_calls'] == len(controls()) == 22
        assert report['attempted_control_calls'] == 22
        native.verify(built)
        assert identity(args.native_report) == report['native_report']
        for library, check_loaded in retained_libraries:
            check_loaded()
        for row in report['compiled_controls'] + report['compiled_order_controls']:
            compiled = row['native']; path = Path(compiled['path'])
            assert identity(row['linked']['library']['path']) == row['linked']['library']
            assert sha(path.read_bytes()) == compiled['object_sha256']
            assert sha(path.with_suffix('.hepta').read_bytes()) == compiled['source_sha256']
            assert compiled['compiler_sha256'] == built['compilers']['disjoint']['sha256']
            assert native.abi_records(path) == compiled['abi'] == built['caller']['abi']
            assert native.text_bindings({native.EXPORT: compiled},
                row['linked']['library']['path']) == row['linked']['text_binding']
            for generation in range(2):
                assert path.with_name(f'control.compile-{generation}.stdout').read_bytes() == path.read_bytes()
                assert path.with_name(f'control.compile-{generation}.stderr').read_bytes() == b''
        assert set(inputs) == {str(path.relative_to(ROOT)) for path in source_paths()}
        for name, row in inputs.items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        for row in tools.values():
            assert identity(row['path']) == row
        for row in commands:
            assert identity(row['stdout']['path']) == row['stdout']
            assert identity(row['stderr']['path']) == row['stderr']
        assert identity(output / 'seed.bin') == report['seed']
        assert identity(output / 'case-inventory.json') == report['case_inventory']
        report.update(status='PASS', actual_coordinator_calls=240,
            unmodified_coordinator_entries=240, unmodified_normal_returns=238,
            unmodified_fault_observation_entries=2,
            guarded_original_calls=219, protected_bad_shape_calls=19,
            successful_guarded_calls=200, guarded_shape_refusals=19,
            primary_matrix_cases=192, boundary_replays=8,
            compiled_normal_return_controls=22, compiled_order_fault_controls=3,
            compiled_variant_entries=25, total_native_coordinator_calls=265,
            complete_root_bytes_per_guarded_call=544, guard_bytes_per_guarded_call=128,
            complete_root_bytes_compared=544*219, guard_bytes_compared=128*219,
            unchanged_runtime_bytes_per_call=488, unchanged_process_bytes_per_call=32,
            intermediate_publication_order_observed=True,
            publication_order_probe_scope='ordinary host calls stopped at deliberately inaccessible source/destination pages',
            publication_probe_readback=probe_replays,
            independent_trace_readback=replay, trace=identity(output / 'calls.jsonl.gz'),
            attempts=identity(output / 'attempts.jsonl'),
            protected_trace=identity(output / 'protected-shapes.json'),
            protected_attempts=identity(output / 'protected-attempts.jsonl'),
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            compiled_controls_not_added_to_production_call_count=True,
            full_runtime_binding_and_callback_stack_qualification_pending=True)

    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        if trace is not None:
            trace.close()
        native.write_json(output / 'report.json', report)
    print(json.dumps({key: report[key] for key in ('status', 'actual_coordinator_calls',
        'guarded_original_calls', 'protected_bad_shape_calls', 'compiled_normal_return_controls',
        'total_native_coordinator_calls', 'guest_executions')}))


if __name__ == '__main__':
    main()
