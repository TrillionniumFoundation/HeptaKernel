#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify ordinary callback observations with full roots and ordered stores."""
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
import resource
import secrets
import shutil
import signal
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-observation tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_callback_observe_build_support as native
from hia_object_snapshot import sealed_objects, verify_originals

MASK = (1 << 64) - 1
SIZES = (512, 8)
PRESERVED = ((0, 16), (24, 8), (40, 144), (200, 312))
BOUNDARIES = (0, 1, 127, 255, 0xffff, 0xffffffff, 1 << 32,
              (1 << 32) + 1, (1 << 63) - 1, 1 << 63, MASK - 1, MASK)
COUNTERS = (0, 1, MASK - 1, MASK)
ORDER_KINDS = ('runtime-frame-write', 'runtime-rsp-write',
               'runtime-count-write', 'runtime-phase-write')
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


def prediction(before, lengths, frame, callback_rsp):
    """Independent complete-root oracle; scalar inputs are never dereferenced."""
    assert tuple(map(len, before)) == SIZES
    assert 0 <= frame <= MASK and 0 <= callback_rsp <= MASK
    if tuple(lengths) != SIZES:
        return MASK - 21, list(map(bytes, before))
    runtime, slot = bytearray(before[0]), bytearray(before[1])
    put(slot, 0, frame)
    put(runtime, 192, frame)
    put(runtime, 184, callback_rsp)
    put(runtime, 32, word(before[0], 32) + 1)
    put(runtime, 16, 12)
    return 0, [bytes(runtime), bytes(slot)]


def seeded_roots(seed, name, frame, callback_rsp, counter, phase):
    runtime = bytearray(hashlib.shake_256(seed + name.encode() + b'runtime').digest(512))
    slot = bytearray(hashlib.shake_256(seed + name.encode() + b'slot').digest(8))
    put(runtime, 16, phase)
    put(runtime, 32, counter)
    put(runtime, 184, callback_rsp ^ MASK)
    put(runtime, 192, frame ^ MASK)
    put(slot, 0, frame ^ MASK)
    runtime[511] = 0x9d
    return [bytes(runtime), bytes(slot)]


def shape_cases():
    rows = []
    for index, size in enumerate(SIZES):
        for bad in (0, size - 1, size + 1, (1 << 32) - 1,
                    (1 << 32) + size, (1 << 63) - 1, (1 << 63) + size, MASK):
            lengths = list(SIZES); lengths[index] = bad
            rows.append(tuple(lengths))
    rows.extend(((0, 0), (513, 9), (MASK, MASK)))
    assert len(rows) == len(set(rows)) == 19
    return rows


def planned_cases(seed):
    rows = []
    for frame in BOUNDARIES:
        for callback_rsp in BOUNDARIES:
            for counter in COUNTERS:
                for phase in (0, 12):
                    name = f'boundary-{frame}-{callback_rsp}-{counter}-{phase}'
                    before = seeded_roots(seed, name, frame, callback_rsp, counter, phase)
                    rows.append(dict(name=name, before=before, lengths=SIZES,
                        frame=frame, callback_rsp=callback_rsp, replay_of=None))
                    if frame == callback_rsp == MASK:
                        rows.append(dict(name='replay-' + name,
                            before=prediction(before, SIZES, frame, callback_rsp)[1],
                            lengths=SIZES, frame=frame, callback_rsp=callback_rsp, replay_of=name))
    for bit in range(64):
        for field in ('frame', 'callback-rsp'):
            name = f'single-bit-{field}-{bit}'
            frame = (1 << bit) if field == 'frame' else MASK ^ (1 << bit)
            callback_rsp = (1 << bit) if field == 'callback-rsp' else MASK ^ (1 << bit)
            rows.append(dict(name=name,
                before=seeded_roots(seed, name, frame, callback_rsp, 1 << bit, MASK),
                lengths=SIZES, frame=frame, callback_rsp=callback_rsp, replay_of=None))
    for lengths in shape_cases():
        name = 'shape-' + '-'.join(map(str, lengths))
        rows.append(dict(name=name, before=seeded_roots(seed, name, MASK, MASK ^ 7, MASK, MASK),
                         lengths=lengths, frame=MASK, callback_rsp=MASK ^ 7, replay_of=None))
    assert len(rows) == len({row['name'] for row in rows}) == 1307
    assert sum(row['replay_of'] is not None for row in rows) == 8
    return rows

CONTROL_ROWS = [
  [
    "accept-wrong-runtime-size",
    "runtime_wanted:usize = const() {\"value\":512}",
    "runtime_wanted:usize = const() {\"value\":513}",
    [
      513,
      8
    ]
  ],
  [
    "accept-wrong-slot-size",
    "slot_wanted:usize = const() {\"value\":8}",
    "slot_wanted:usize = const() {\"value\":9}",
    [
      512,
      9
    ]
  ],
  [
    "accept-one-wrong-shape",
    "shapes_ok:bool = bool.and(runtime_ok,slot_ok)",
    "shapes_ok:bool = bool.or(runtime_ok,slot_ok)",
    [
      511,
      8
    ]
  ],
  [
    "truncate-runtime-length",
    "  runtime_bytes:usize = buffer.len(runtime)",
    "  runtime_full:usize = buffer.len(runtime)\n  runtime_low:u32 = int.cast(runtime_full) {\"mode\":\"wrap\"}\n  runtime_bytes:usize = int.cast(runtime_low) {\"mode\":\"wrap\"}",
    [
      4294967808,
      8
    ]
  ],
  [
    "truncate-slot-length",
    "  slot_bytes:usize = buffer.len(captured_slot)",
    "  slot_full:usize = buffer.len(captured_slot)\n  slot_low:u32 = int.cast(slot_full) {\"mode\":\"wrap\"}\n  slot_bytes:usize = int.cast(slot_low) {\"mode\":\"wrap\"}",
    [
      512,
      4294967304
    ]
  ],
  [
    "captured-slot-wrong-root",
    "call(publish_slot,slot_at,publish_frame)",
    "call(publish_runtime,slot_at,publish_frame)",
    [
      512,
      8
    ]
  ],
  [
    "wrong-frame-target",
    "frame_at:usize = const() {\"value\":192}",
    "frame_at:usize = const() {\"value\":200}",
    [
      512,
      8
    ]
  ],
  [
    "wrong-rsp-target",
    "rsp_at:usize = const() {\"value\":184}",
    "rsp_at:usize = const() {\"value\":176}",
    [
      512,
      8
    ]
  ],
  [
    "wrong-count-target",
    "count_at:usize = const() {\"value\":32}",
    "count_at:usize = const() {\"value\":40}",
    [
      512,
      8
    ]
  ],
  [
    "wrong-phase-target",
    "phase_at:usize = const() {\"value\":16}",
    "phase_at:usize = const() {\"value\":24}",
    [
      512,
      8
    ]
  ],
  [
    "wrong-phase-value",
    "phase:u64 = const() {\"value\":12}",
    "phase:u64 = const() {\"value\":11}",
    [
      512,
      8
    ]
  ],
  [
    "omit-slot-publication",
    "  slot_written:u32 = call(publish_slot,slot_at,publish_frame) {\"function\":\"callback_observe_write_word\"}",
    "  slot_written:u32 = const() {\"value\":0}",
    [
      512,
      8
    ]
  ],
  [
    "omit-frame-publication",
    "  frame_written:u32 = call(publish_runtime,frame_at,publish_frame) {\"function\":\"callback_observe_write_word\"}",
    "  frame_written:u32 = const() {\"value\":0}",
    [
      512,
      8
    ]
  ],
  [
    "omit-rsp-publication",
    "  rsp_written:u32 = call(publish_runtime,rsp_at,publish_rsp) {\"function\":\"callback_observe_write_word\"}",
    "  rsp_written:u32 = const() {\"value\":0}",
    [
      512,
      8
    ]
  ],
  [
    "omit-count-publication",
    "  count_written:u32 = call(publish_runtime,count_at,next_count) {\"function\":\"callback_observe_write_word\"}",
    "  count_written:u32 = const() {\"value\":0}",
    [
      512,
      8
    ]
  ],
  [
    "omit-phase-publication",
    "  phase_written:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"callback_observe_write_word\"}",
    "  phase_written:u32 = const() {\"value\":0}",
    [
      512,
      8
    ]
  ],
  [
    "truncate-slot-value",
    "  slot_written:u32 = call(publish_slot,slot_at,publish_frame) {\"function\":\"callback_observe_write_word\"}",
    "  slot_low:u32 = int.cast(publish_frame) {\"mode\":\"wrap\"}\n  slot_narrow:u64 = int.cast(slot_low) {\"mode\":\"wrap\"}\n  slot_written:u32 = call(publish_slot,slot_at,slot_narrow) {\"function\":\"callback_observe_write_word\"}",
    [
      512,
      8
    ]
  ],
  [
    "truncate-frame-value",
    "  frame_written:u32 = call(publish_runtime,frame_at,publish_frame) {\"function\":\"callback_observe_write_word\"}",
    "  frame_low:u32 = int.cast(publish_frame) {\"mode\":\"wrap\"}\n  frame_narrow:u64 = int.cast(frame_low) {\"mode\":\"wrap\"}\n  frame_written:u32 = call(publish_runtime,frame_at,frame_narrow) {\"function\":\"callback_observe_write_word\"}",
    [
      512,
      8
    ]
  ],
  [
    "truncate-rsp-value",
    "  rsp_written:u32 = call(publish_runtime,rsp_at,publish_rsp) {\"function\":\"callback_observe_write_word\"}",
    "  rsp_low:u32 = int.cast(publish_rsp) {\"mode\":\"wrap\"}\n  rsp_narrow:u64 = int.cast(rsp_low) {\"mode\":\"wrap\"}\n  rsp_written:u32 = call(publish_runtime,rsp_at,rsp_narrow) {\"function\":\"callback_observe_write_word\"}",
    [
      512,
      8
    ]
  ],
  [
    "frame-uses-rsp",
    "call(publish_runtime,frame_at,publish_frame)",
    "call(publish_runtime,frame_at,publish_rsp)",
    [
      512,
      8
    ]
  ],
  [
    "rsp-uses-frame",
    "call(publish_runtime,rsp_at,publish_rsp)",
    "call(publish_runtime,rsp_at,publish_frame)",
    [
      512,
      8
    ]
  ],
  [
    "counter-does-not-increment",
    "one:u64 = const() {\"value\":1}",
    "one:u64 = const() {\"value\":0}",
    [
      512,
      8
    ]
  ],
  [
    "counter-increments-twice",
    "one:u64 = const() {\"value\":1}",
    "one:u64 = const() {\"value\":2}",
    [
      512,
      8
    ]
  ],
  [
    "skip-first-counter-byte",
    "callback_observe_v147:usize = const() {\"value\":0}",
    "callback_observe_v147:usize = const() {\"value\":1}",
    [
      512,
      8
    ]
  ],
  [
    "skip-last-counter-byte",
    "callback_observe_v149:usize = const() {\"value\":8}",
    "callback_observe_v149:usize = const() {\"value\":7}",
    [
      512,
      8
    ]
  ],
  [
    "reverse-counter-byte-order",
    "  callback_observe_v153:usize = int.mul.wrap(callback_observe_byte_index,callback_observe_v152)",
    "  last_index:usize = const() {\"value\":7}\n  reverse_index:usize = int.sub.wrap(last_index,callback_observe_byte_index)\n  callback_observe_v153:usize = int.mul.wrap(reverse_index,callback_observe_v152)",
    [
      512,
      8
    ]
  ],
  [
    "skip-first-written-byte",
    "callback_observe_v161:usize = const() {\"value\":0}",
    "callback_observe_v161:usize = const() {\"value\":1}",
    [
      512,
      8
    ]
  ],
  [
    "skip-last-written-byte",
    "callback_observe_v162:usize = const() {\"value\":8}",
    "callback_observe_v162:usize = const() {\"value\":7}",
    [
      512,
      8
    ]
  ],
  [
    "wrong-success-result",
    "success:u64 = const() {\"value\":0}",
    "success:u64 = const() {\"value\":1}",
    [
      512,
      8
    ]
  ],
  [
    "high-u64-success-result",
    "success:u64 = const() {\"value\":0}",
    "success:u64 = const() {\"value\":4294967296}",
    [
      512,
      8
    ]
  ],
  [
    "wrong-shape-result",
    "shape_error:u64 = const() {\"value\":18446744073709551594}",
    "shape_error:u64 = const() {\"value\":0}",
    [
      511,
      8
    ]
  ],
  [
    "write-preserved-runtime-tail",
    "  slot_at:usize = const() {\"value\":0}",
    "  tail_at:usize = const() {\"value\":511}\n  tail_zero:u8 = const() {\"value\":0}\n  _ = buffer.store(publish_runtime,tail_at,tail_zero)\n  slot_at:usize = const() {\"value\":0}",
    [
      512,
      8
    ]
  ]
]

ORDER_CONTROL_ROWS = [
  [
    "swap-publications-0-1",
    "  slot_at:usize = const() {\"value\":0}\n  slot_written:u32 = call(publish_slot,slot_at,publish_frame) {\"function\":\"callback_observe_write_word\"}\n  frame_at:usize = const() {\"value\":192}\n  frame_written:u32 = call(publish_runtime,frame_at,publish_frame) {\"function\":\"callback_observe_write_word\"}\n  rsp_at:usize = const() {\"value\":184}\n  rsp_written:u32 = call(publish_runtime,rsp_at,publish_rsp) {\"function\":\"callback_observe_write_word\"}\n  count_at:usize = const() {\"value\":32}\n  prior_count:u64 = call(publish_runtime,count_at) {\"function\":\"callback_observe_read_word\"}\n  one:u64 = const() {\"value\":1}\n  next_count:u64 = int.add.wrap(prior_count,one)\n  count_written:u32 = call(publish_runtime,count_at,next_count) {\"function\":\"callback_observe_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = const() {\"value\":12}\n  phase_written:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"callback_observe_write_word\"}\n",
    "  frame_at:usize = const() {\"value\":192}\n  frame_written:u32 = call(publish_runtime,frame_at,publish_frame) {\"function\":\"callback_observe_write_word\"}\n  slot_at:usize = const() {\"value\":0}\n  slot_written:u32 = call(publish_slot,slot_at,publish_frame) {\"function\":\"callback_observe_write_word\"}\n  rsp_at:usize = const() {\"value\":184}\n  rsp_written:u32 = call(publish_runtime,rsp_at,publish_rsp) {\"function\":\"callback_observe_write_word\"}\n  count_at:usize = const() {\"value\":32}\n  prior_count:u64 = call(publish_runtime,count_at) {\"function\":\"callback_observe_read_word\"}\n  one:u64 = const() {\"value\":1}\n  next_count:u64 = int.add.wrap(prior_count,one)\n  count_written:u32 = call(publish_runtime,count_at,next_count) {\"function\":\"callback_observe_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = const() {\"value\":12}\n  phase_written:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"callback_observe_write_word\"}\n",
    "runtime-frame-write"
  ],
  [
    "swap-publications-1-2",
    "  slot_at:usize = const() {\"value\":0}\n  slot_written:u32 = call(publish_slot,slot_at,publish_frame) {\"function\":\"callback_observe_write_word\"}\n  frame_at:usize = const() {\"value\":192}\n  frame_written:u32 = call(publish_runtime,frame_at,publish_frame) {\"function\":\"callback_observe_write_word\"}\n  rsp_at:usize = const() {\"value\":184}\n  rsp_written:u32 = call(publish_runtime,rsp_at,publish_rsp) {\"function\":\"callback_observe_write_word\"}\n  count_at:usize = const() {\"value\":32}\n  prior_count:u64 = call(publish_runtime,count_at) {\"function\":\"callback_observe_read_word\"}\n  one:u64 = const() {\"value\":1}\n  next_count:u64 = int.add.wrap(prior_count,one)\n  count_written:u32 = call(publish_runtime,count_at,next_count) {\"function\":\"callback_observe_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = const() {\"value\":12}\n  phase_written:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"callback_observe_write_word\"}\n",
    "  slot_at:usize = const() {\"value\":0}\n  slot_written:u32 = call(publish_slot,slot_at,publish_frame) {\"function\":\"callback_observe_write_word\"}\n  rsp_at:usize = const() {\"value\":184}\n  rsp_written:u32 = call(publish_runtime,rsp_at,publish_rsp) {\"function\":\"callback_observe_write_word\"}\n  frame_at:usize = const() {\"value\":192}\n  frame_written:u32 = call(publish_runtime,frame_at,publish_frame) {\"function\":\"callback_observe_write_word\"}\n  count_at:usize = const() {\"value\":32}\n  prior_count:u64 = call(publish_runtime,count_at) {\"function\":\"callback_observe_read_word\"}\n  one:u64 = const() {\"value\":1}\n  next_count:u64 = int.add.wrap(prior_count,one)\n  count_written:u32 = call(publish_runtime,count_at,next_count) {\"function\":\"callback_observe_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = const() {\"value\":12}\n  phase_written:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"callback_observe_write_word\"}\n",
    "runtime-rsp-write"
  ],
  [
    "swap-publications-2-3",
    "  slot_at:usize = const() {\"value\":0}\n  slot_written:u32 = call(publish_slot,slot_at,publish_frame) {\"function\":\"callback_observe_write_word\"}\n  frame_at:usize = const() {\"value\":192}\n  frame_written:u32 = call(publish_runtime,frame_at,publish_frame) {\"function\":\"callback_observe_write_word\"}\n  rsp_at:usize = const() {\"value\":184}\n  rsp_written:u32 = call(publish_runtime,rsp_at,publish_rsp) {\"function\":\"callback_observe_write_word\"}\n  count_at:usize = const() {\"value\":32}\n  prior_count:u64 = call(publish_runtime,count_at) {\"function\":\"callback_observe_read_word\"}\n  one:u64 = const() {\"value\":1}\n  next_count:u64 = int.add.wrap(prior_count,one)\n  count_written:u32 = call(publish_runtime,count_at,next_count) {\"function\":\"callback_observe_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = const() {\"value\":12}\n  phase_written:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"callback_observe_write_word\"}\n",
    "  slot_at:usize = const() {\"value\":0}\n  slot_written:u32 = call(publish_slot,slot_at,publish_frame) {\"function\":\"callback_observe_write_word\"}\n  frame_at:usize = const() {\"value\":192}\n  frame_written:u32 = call(publish_runtime,frame_at,publish_frame) {\"function\":\"callback_observe_write_word\"}\n  count_at:usize = const() {\"value\":32}\n  prior_count:u64 = call(publish_runtime,count_at) {\"function\":\"callback_observe_read_word\"}\n  one:u64 = const() {\"value\":1}\n  next_count:u64 = int.add.wrap(prior_count,one)\n  count_written:u32 = call(publish_runtime,count_at,next_count) {\"function\":\"callback_observe_write_word\"}\n  rsp_at:usize = const() {\"value\":184}\n  rsp_written:u32 = call(publish_runtime,rsp_at,publish_rsp) {\"function\":\"callback_observe_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = const() {\"value\":12}\n  phase_written:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"callback_observe_write_word\"}\n",
    "runtime-count-write"
  ],
  [
    "swap-publications-3-4",
    "  slot_at:usize = const() {\"value\":0}\n  slot_written:u32 = call(publish_slot,slot_at,publish_frame) {\"function\":\"callback_observe_write_word\"}\n  frame_at:usize = const() {\"value\":192}\n  frame_written:u32 = call(publish_runtime,frame_at,publish_frame) {\"function\":\"callback_observe_write_word\"}\n  rsp_at:usize = const() {\"value\":184}\n  rsp_written:u32 = call(publish_runtime,rsp_at,publish_rsp) {\"function\":\"callback_observe_write_word\"}\n  count_at:usize = const() {\"value\":32}\n  prior_count:u64 = call(publish_runtime,count_at) {\"function\":\"callback_observe_read_word\"}\n  one:u64 = const() {\"value\":1}\n  next_count:u64 = int.add.wrap(prior_count,one)\n  count_written:u32 = call(publish_runtime,count_at,next_count) {\"function\":\"callback_observe_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = const() {\"value\":12}\n  phase_written:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"callback_observe_write_word\"}\n",
    "  slot_at:usize = const() {\"value\":0}\n  slot_written:u32 = call(publish_slot,slot_at,publish_frame) {\"function\":\"callback_observe_write_word\"}\n  frame_at:usize = const() {\"value\":192}\n  frame_written:u32 = call(publish_runtime,frame_at,publish_frame) {\"function\":\"callback_observe_write_word\"}\n  rsp_at:usize = const() {\"value\":184}\n  rsp_written:u32 = call(publish_runtime,rsp_at,publish_rsp) {\"function\":\"callback_observe_write_word\"}\n  phase_at:usize = const() {\"value\":16}\n  phase:u64 = const() {\"value\":12}\n  phase_written:u32 = call(publish_runtime,phase_at,phase) {\"function\":\"callback_observe_write_word\"}\n  count_at:usize = const() {\"value\":32}\n  prior_count:u64 = call(publish_runtime,count_at) {\"function\":\"callback_observe_read_word\"}\n  one:u64 = const() {\"value\":1}\n  next_count:u64 = int.add.wrap(prior_count,one)\n  count_written:u32 = call(publish_runtime,count_at,next_count) {\"function\":\"callback_observe_write_word\"}\n",
    "runtime-phase-write"
  ]
]


def controls():
    assert len(CONTROL_ROWS) == len({row[0] for row in CONTROL_ROWS}) == 32
    return [(name, old, new, tuple(lengths)) for name, old, new, lengths in CONTROL_ROWS]


def order_controls():
    assert len(ORDER_CONTROL_ROWS) == len({row[0] for row in ORDER_CONTROL_ROWS}) == 4
    return [tuple(row) for row in ORDER_CONTROL_ROWS]


def control_case(seed, name, lengths=SIZES):
    frame, callback_rsp = 0xfedcba9876543210, 0x81234567000000e7
    counter = 0x8877665544332211 if name == 'reverse-counter-byte-order' else MASK
    return dict(name=name, before=seeded_roots(seed, name, frame, callback_rsp, counter, MASK),
                lengths=lengths, frame=frame, callback_rsp=callback_rsp, replay_of=None)


def inventory(seed):
    rows = []
    cases = [(case, 'original', False) for case in planned_cases(seed)]
    cases += [(control_case(seed, name, lengths), 'semantic-control', True)
              for name, _, _, lengths in controls()]
    cases += [(control_case(seed, 'order-normal-' + name), 'order-control-normal', False)
              for name, _, _, _ in order_controls()]
    for case, kind, different in cases:
        rows.append(dict(name=case['name'], kind=kind, expected_difference=different,
            lengths=list(case['lengths']), frame=case['frame'], callback_rsp=case['callback_rsp'],
            replay_of=case['replay_of'], before_sha256=[sha(raw) for raw in case['before']]))
    assert len(rows) == len({row['name'] for row in rows}) == 1343
    return rows


def load_function(path):
    path = Path(path)
    library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64] * 2 + [C.c_uint64] * 2
    function.restype = C.c_uint64
    parsed = elf(path.read_bytes()); section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']
    digest = sha(path.read_bytes())
    def reread():
        assert sha(path.read_bytes()) == digest
        assert C.string_at(base + section['address'], section['size']) == section['data']
    reread()
    return library, function, reread


def source_paths():
    """Retain the static local import closure, including the independent oracle."""
    paths = {Path(__file__).resolve(), ROOT / 'docs/native-disk-init-callback-observe.md',
             *native.source_paths()}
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
    """Rebuild the exact seeded inventory and every guarded result without calls."""
    path = Path(path); seed = path.with_name('seed.bin').read_bytes()
    assert len(seed) == 32
    saved_inventory = json.loads(path.with_name('case-inventory.json').read_bytes())
    assert saved_inventory == inventory(seed)
    wanted_inventory = {row['name']: row for row in saved_inventory}
    planned = {case['name']: case for case in planned_cases(seed)}
    planned.update({name: control_case(seed, name, lengths) for name, _, _, lengths in controls()})
    planned.update({'order-normal-' + name: control_case(seed, 'order-normal-' + name)
                    for name, _, _, _ in order_controls()})
    seen, outputs = set(), {}
    originals = shapes = replays = semantic = normal_order = 0
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line); name = row['name']
            assert name not in seen; seen.add(name)
            case = planned[name]; recorded = wanted_inventory[name]
            for key in ('kind', 'expected_difference', 'lengths', 'frame', 'callback_rsp', 'replay_of'):
                assert row[key] == recorded[key]
            assert row['normal_return'] is True
            before_guarded = [bytes.fromhex(value) for value in row['before_guarded_hex']]
            after_guarded = [bytes.fromhex(value) for value in row['after_guarded_hex']]
            assert len(before_guarded) == len(after_guarded) == 2
            for raw, size in zip(before_guarded + after_guarded, SIZES * 2, strict=True):
                assert len(raw) == size + 64
                assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
            before = [raw[32:-32] for raw in before_guarded]
            assert before == case['before']
            assert [sha(raw) for raw in before] == recorded['before_sha256']
            if row['replay_of'] is not None:
                assert outputs[row['replay_of']] == before
                replays += 1
            expected_result, expected = prediction(before, row['lengths'], row['frame'], row['callback_rsp'])
            assert row['expected_result'] == expected_result
            ranges = row['allocation_ranges']
            assert len(ranges) == 2 and ranges == sorted(ranges) and ranges[0][1] <= ranges[1][0]
            assert sorted((address - 32, address + size + 32)
                          for address, size in zip(row['addresses'], SIZES, strict=True)) == [
                              tuple(interval) for interval in ranges]
            equal = row['actual'] == expected_result and after_guarded == [Root.guarded(raw) for raw in expected]
            assert equal is not row['expected_difference']
            if row['kind'] == 'original':
                originals += 1; shapes += tuple(row['lengths']) != SIZES
                outputs[name] = [raw[32:-32] for raw in after_guarded]
            elif row['kind'] == 'semantic-control':
                semantic += 1
            else:
                assert row['kind'] == 'order-control-normal'
                normal_order += 1
    assert seen == set(planned) == set(wanted_inventory)
    assert (originals, shapes, replays, semantic, normal_order) == (1307, 19, 8, 32, 4)
    return dict(guarded_original_calls=originals, guarded_shape_refusals=shapes,
        boundary_replays=replays, compiled_semantic_control_calls=semantic,
        compiled_order_normal_return_calls=normal_order,
        exact_seeded_inventory_replayed=True, complete_guarded_roots_replayed=True,
        native_calls_added=0)


def protected_shapes(function, output):
    """Invalid geometry returns before touching either inaccessible payload."""
    reader, writer = os.pipe(); child = os.fork()
    if child == 0:
        os.close(reader); signal.alarm(30)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        rows = []
        try:
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            libc.mprotect.restype = C.c_int
            page = mmap.PAGESIZE
            mapping = mmap.mmap(-1, page, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            pointer = C.addressof(C.c_char.from_buffer(mapping))
            assert libc.mprotect(pointer, page, 0) == 0
            for lengths in shape_cases():
                attempt = dict(lengths=list(lengths), frame=MASK, callback_rsp=1 << 63)
                with (output / 'protected-attempts.jsonl').open('a', encoding='utf-8') as stream:
                    stream.write(json.dumps(dict(attempt, stage='before_call')) + '\n')
                result = int(function(pointer, lengths[0], pointer, lengths[1], MASK, 1 << 63))
                assert result == MASK - 21
                row = dict(attempt, result=result); rows.append(row)
                with (output / 'protected-attempts.jsonl').open('a', encoding='utf-8') as stream:
                    stream.write(json.dumps(dict(row, stage='returned')) + '\n')
            assert libc.mprotect(pointer, page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            mapping.close()
            payload = dict(status='PASS', native_calls=len(rows), cases=rows,
                all_payload_pointers_inaccessible=True, aliased_valid_roots_qualified=False)
            os.write(writer, json.dumps(payload, sort_keys=True).encode())
            os._exit(0)
        except BaseException as error:
            os.write(writer, json.dumps(dict(status='FAIL', error=repr(error),
                                             native_calls=len(rows), cases=rows)).encode())
            os._exit(1)
    os.close(writer)
    raw = bytearray()
    while True:
        part = os.read(reader, 65536)
        if not part: break
        raw.extend(part)
    os.close(reader); _, status = os.waitpid(child, 0)
    (output / 'protected-child.stdout').write_bytes(raw)
    assert os.waitstatus_to_exitcode(status) == 0, (status, bytes(raw))
    result = json.loads(raw)
    assert result['status'] == 'PASS' and result['native_calls'] == 19
    assert [tuple(row['lengths']) for row in result['cases']] == shape_cases()
    assert all(row['result'] == MASK - 21 and row['frame'] == MASK and
               row['callback_rsp'] == 1 << 63 for row in result['cases'])
    attempts = [json.loads(line) for line in (output / 'protected-attempts.jsonl').read_text().splitlines()]
    assert len(attempts) == 38
    for index, row in enumerate(result['cases']):
        assert attempts[2 * index] == {key: row[key] for key in ('lengths','frame','callback_rsp')} | {'stage':'before_call'}
        assert attempts[2 * index + 1] == dict(row, stage='returned')
    native.write_json(output / 'protected-shapes.json', result)
    assert json.loads((output / 'protected-shapes.json').read_bytes()) == result
    return result


def expected_fault_prefix(before, frame, callback_rsp, kind):
    index = ORDER_KINDS.index(kind)
    runtime, slot = bytearray(before[0]), bytearray(before[1])
    put(slot, 0, frame)
    if index >= 1: put(runtime, 192, frame)
    if index >= 2: put(runtime, 184, callback_rsp)
    if index >= 3: put(runtime, 32, word(before[0], 32) + 1)
    return [bytes(runtime), bytes(slot)]


def publication_probe(function, output, seed, name, kind, *, compiled_control=False):
    """Stop a child at one unavailable store and observe all earlier writes.

    These mapped host probes deliberately violate payload accessibility. They
    are order observations only and grant no admitted-input fault recovery or
    guest execution credit. The parent retains readable MAP_SHARED mappings.
    """
    assert kind in ORDER_KINDS
    output = Path(output); output.mkdir(parents=True, exist_ok=False)
    frame, callback_rsp = 0xfedcba9876543210, 0x81234567000000e7
    before = seeded_roots(seed, 'probe-' + name, frame, callback_rsp, MASK, MASK)
    page = mmap.PAGESIZE; assert page >= 4096 and page & (page - 1) == 0
    index = ORDER_KINDS.index(kind)
    runtime_offset = page - (192 if index < 2 else 40 if index == 2 else 24)
    offsets = [runtime_offset, 128]
    maps = [mmap.mmap(-1, 2 * page, flags=mmap.MAP_SHARED,
                     prot=mmap.PROT_READ | mmap.PROT_WRITE) for _ in SIZES]
    bases = [C.addressof(C.c_char.from_buffer(mapping)) for mapping in maps]
    addresses = [base + offset for base, offset in zip(bases, offsets, strict=True)]
    ranges = sorted((base, base + 2 * page) for base in bases)
    assert ranges[0][1] <= ranges[1][0]
    for mapping, offset, raw in zip(maps, offsets, before, strict=True):
        mapping[offset - 32:offset + len(raw) + 32] = Root.guarded(raw)
    protected_page = 1 if index == 0 else 0
    protection = 0 if index == 0 else mmap.PROT_READ
    attempt = dict(name=name, kind=kind, compiled_control=compiled_control,
        frame=frame, callback_rsp=callback_rsp,
        addresses=addresses, mapping_bases=bases, root_offsets=offsets,
        allocation_ranges=[list(pair) for pair in ranges], page_bytes=page,
        protected_root=0, protected_page=protected_page, protection=protection,
        before_guarded_hex=[Root.guarded(raw).hex() for raw in before],
        stage='before_native_entry')
    native.write_json(output / 'attempt.json', attempt)
    reader, writer = os.pipe(); child = os.fork()
    if child == 0:
        os.close(reader); signal.alarm(10)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        signal.signal(signal.SIGSEGV, signal.SIG_DFL)
        try:
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            libc.mprotect.restype = C.c_int
            assert libc.mprotect(bases[0] + protected_page * page, page, protection) == 0
            result = int(function(addresses[0], 512, addresses[1], 8, frame, callback_rsp))
            os.write(writer, struct.pack('<Q', result)); os._exit(0)
        except BaseException as error:
            os.write(writer, repr(error).encode()); os._exit(1)
    os.close(writer)
    raw = os.read(reader, 65536); os.close(reader)
    _, status = os.waitpid(child, 0)
    after = [bytes(mapping[offset - 32:offset + size + 32])
             for mapping, offset, size in zip(maps, offsets, SIZES, strict=True)]
    for mapping in maps: mapping.close()
    (output / 'child.stdout').write_bytes(raw)
    assert os.waitstatus_to_exitcode(status) == -signal.SIGSEGV and raw == b'', (name, status, raw)
    expected = [Root.guarded(raw) for raw in expected_fault_prefix(before, frame, callback_rsp, kind)]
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
    assert identity(row['report']['path']) == row['report']
    saved = json.loads(Path(row['report']['path']).read_bytes())
    assert saved == {key: value for key, value in row.items() if key not in ('report','attempt','stdout')}
    controls = {name: kind for name, _, _, kind in order_controls()}
    originals = {'original-' + kind: kind for kind in ORDER_KINDS}
    assert row['name'] in controls | originals
    control = row['name'] in controls
    assert row['compiled_control'] is control
    assert row['kind'] == (controls if control else originals)[row['name']]
    frame, callback_rsp = 0xfedcba9876543210, 0x81234567000000e7
    assert row['frame'] == frame and row['callback_rsp'] == callback_rsp
    before = seeded_roots(seed, 'probe-' + row['name'], frame, callback_rsp, MASK, MASK)
    expected = [Root.guarded(raw) for raw in expected_fault_prefix(before, frame, callback_rsp, row['kind'])]
    assert row['before_guarded_hex'] == [Root.guarded(raw).hex() for raw in before]
    assert row['expected_guarded_hex'] == [raw.hex() for raw in expected]
    after = [bytes.fromhex(value) for value in row['after_guarded_hex']]
    for value, size in zip(after, SIZES, strict=True):
        assert len(value) == size + 64 and value[:32] == b'\x69' * 32 and value[-32:] == b'\xb7' * 32
    equal = after == expected
    assert equal is not control and row['expected_order_observed'] is equal
    assert row['mutation_detected'] is control
    assert row['child_signal'] == int(signal.SIGSEGV) and row['native_entries'] == 1 and row['normal_returns'] == 0
    index = ORDER_KINDS.index(row['kind']); page = row['page_bytes']
    assert page >= 4096 and page & (page - 1) == 0
    assert row['root_offsets'] == [page - (192 if index < 2 else 40 if index == 2 else 24), 128]
    assert row['protected_root'] == 0 and row['protected_page'] == (1 if index == 0 else 0)
    assert row['protection'] == (0 if index == 0 else mmap.PROT_READ)
    assert len(row['mapping_bases']) == len(row['addresses']) == 2
    assert row['addresses'] == [base + offset for base, offset in
                               zip(row['mapping_bases'], row['root_offsets'], strict=True)]
    assert row['allocation_ranges'] == sorted([[base, base + 2 * page] for base in row['mapping_bases']])
    assert row['allocation_ranges'][0][1] <= row['allocation_ranges'][1][0]
    assert identity(row['attempt']['path']) == row['attempt']
    assert identity(row['stdout']['path']) == row['stdout'] and row['stdout']['bytes'] == 0
    attempt = json.loads(Path(row['attempt']['path']).read_bytes())
    assert attempt == {key: row[key] for key in ('name','kind','compiled_control','frame','callback_rsp',
        'addresses','mapping_bases','root_offsets','allocation_ranges','page_bytes',
        'protected_root','protected_page','protection','before_guarded_hex')} | {'stage':'before_native_entry'}
    return dict(name=row['name'], kind=row['kind'], compiled_control=control,
                full_guarded_roots_replayed=True, native_calls_added=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.native_report = args.native_report.resolve()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-callback-observe-host.v1', status='FAIL',
        output=str(output), runtime_qualified=False, guest_executions=0,
        full_linux_acceptance='HOLD', privileged_host_executions=0, provider_calls=0,
        physical_ownership_qualified=False, architecture_entry_qualified=False,
        actual_runtime_rsp_provenance_qualified=False, scalar_values_dereferenced=False,
        user_return_qualified=False, intermediate_publication_order_observed=False,
        attempted_guarded_calls=0, attempted_variant_normal_calls=0,
        compiled_semantic_control_calls=0, compiled_order_normal_calls=0, cases=[])
    trace = None
    try:
        assert C.sizeof(C.c_void_p) == C.sizeof(C.c_uint64) == 8
        built = native.verify(json.loads(args.native_report.read_bytes()))
        report['native_report'] = identity(args.native_report)
        assert built['binding']['source']['sha256'] == '492c14df8e9f25c7ef1e2d173a10608c4d95d28720902b7a7ce8607ed2a9b287'
        assert (built['native_object_count'], built['external_provider_count']) == (1, 0)
        assert (built['graph']['prelink']['objects'], built['graph']['prelink']['records'],
                built['graph']['prelink']['relocations'], built['graph']['prelink']['object_capacity']) == (1, 1, 0, 24)
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in inputs.items():
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes(); assert sha(raw) == row['sha256']; target.write_bytes(raw)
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
                command([tools['ld']['path'], '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack',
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
        trace = gzip.GzipFile(filename=str(output / 'calls.jsonl.gz'), mode='wb', compresslevel=6, mtime=0)
        def journal(row):
            with (output / 'attempts.jsonl').open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(row, sort_keys=True) + '\n')
        def execute(case, *, chosen=None, kind='original', expected_difference=False):
            name, before, lengths = case['name'], case['before'], case['lengths']
            frame, callback_rsp = case['frame'], case['callback_rsp']
            roots = [Root(raw) for raw in before]; addresses = [root.pointer for root in roots]
            ranges = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.owner)) for root in roots)
            assert ranges[0][1] <= ranges[1][0]
            expected_result, expected = prediction(before, lengths, frame, callback_rsp)
            attempt = dict(name=name, lengths=list(lengths), frame=frame, callback_rsp=callback_rsp,
                replay_of=case['replay_of'], expected_result=expected_result, kind=kind,
                expected_difference=expected_difference)
            before_guarded = [root.owner.raw for root in roots]
            journal(dict(attempt, stage='before_call'))
            call = original_function if chosen is None else chosen
            actual = int(call(roots[0].pointer, lengths[0], roots[1].pointer, lengths[1], frame, callback_rsp))
            after_guarded = [root.owner.raw for root in roots]
            journal(dict(attempt, stage='returned', actual=actual,
                         output_sha256=[sha(raw) for raw in after_guarded]))
            bodies = [root.read() for root in roots]
            equal = actual == expected_result and bodies == expected
            assert equal is not expected_difference, (name, actual, expected_result)
            row = dict(attempt, actual=actual, normal_return=True, addresses=addresses,
                allocation_ranges=[list(interval) for interval in ranges],
                before_guarded_hex=[raw.hex() for raw in before_guarded],
                after_guarded_hex=[raw.hex() for raw in after_guarded])
            trace.write((json.dumps(row, sort_keys=True) + '\n').encode()); trace.flush()
            if kind != 'original':
                assert kind in ('semantic-control', 'order-control-normal')
                report['compiled_semantic_control_calls' if kind == 'semantic-control'
                       else 'compiled_order_normal_calls'] += 1
                return dict(name=name, kind=kind, normal_return=True, actual=actual,
                    expected_result=expected_result, expected_difference=expected_difference,
                    difference_observed=not equal, guards_unchanged=True,
                    actual_root_sha256=[sha(raw) for raw in bodies],
                    expected_root_sha256=[sha(raw) for raw in expected])
            for at, size in PRESERVED:
                assert bodies[0][at:at + size] == before[0][at:at + size]
            report['cases'].append(dict(name=name, result=actual, lengths=list(lengths),
                frame=frame, callback_rsp=callback_rsp, replay_of=case['replay_of'],
                complete_root_bytes_compared=520, guard_bytes_compared=128))
            return bodies
        outputs = {}
        for case in planned_cases(seed):
            if case['replay_of'] is not None:
                assert case['before'] == outputs[case['replay_of']]
                case['before'] = outputs[case['replay_of']]
            report['attempted_guarded_calls'] += 1
            outputs[case['name']] = execute(case)
        assert len(report['cases']) == report['attempted_guarded_calls'] == 1307
        source = native.SOURCE.read_bytes()
        report['compiled_controls'] = []
        for index, (name, old, new, lengths) in enumerate(controls()):
            old, new = old.encode(), new.encode()
            assert source.count(old) == 1 and old != new, name
            directory = output / f'control-{index}'; directory.mkdir()
            print(json.dumps(dict(stage='compile_semantic_control', name=name, index=index)), flush=True)
            compiled = native.compile_source(directory, built['compilers']['disjoint']['path'],
                                             source.replace(old, new, 1), name='control')
            assert compiled['abi'] == built['caller']['abi']
            linked = link_control(compiled, directory / 'control.so')
            library, function, reread = load_function(linked['library']['path'])
            retained_libraries.append((library, reread))
            report['attempted_variant_normal_calls'] += 1
            observed = execute(control_case(seed, name, lengths), chosen=function,
                               kind='semantic-control', expected_difference=True)
            report['compiled_controls'].append(dict(observed, native=compiled, linked=linked,
                source_change=dict(before=old.decode(), after=new.decode())))

        report['protected_shapes'] = protected_shapes(original_function, output)
        report['publication_probes'] = []
        for kind in ORDER_KINDS:
            name = 'original-' + kind
            report['publication_probes'].append(publication_probe(
                original_function, output / name, seed, name, kind))
        report['compiled_order_controls'] = []
        for index, (name, old, new, kind) in enumerate(order_controls()):
            old, new = old.encode(), new.encode()
            assert source.count(old) == 1 and old != new, name
            directory = output / f'order-control-{index}'; directory.mkdir()
            print(json.dumps(dict(stage='compile_order_control', name=name, index=index)), flush=True)
            compiled = native.compile_source(directory, built['compilers']['disjoint']['path'],
                                             source.replace(old, new, 1), name='control')
            assert compiled['abi'] == built['caller']['abi']
            linked = link_control(compiled, directory / 'control.so')
            library, function, reread = load_function(linked['library']['path'])
            retained_libraries.append((library, reread))
            report['attempted_variant_normal_calls'] += 1
            normal = execute(control_case(seed, 'order-normal-' + name), chosen=function,
                             kind='order-control-normal', expected_difference=False)
            probe = publication_probe(function, directory / 'probe', seed, name, kind, compiled_control=True)
            report['compiled_order_controls'].append(dict(name=name, native=compiled,
                linked=linked, normal_return_observation=normal, probe=probe,
                source_change=dict(before=old.decode(), after=new.decode())))
        probe_replays = [verify_publication_probe(row, seed) for row in report['publication_probes']]
        probe_replays += [verify_publication_probe(row['probe'], seed) for row in report['compiled_order_controls']]
        assert len(probe_replays) == 8 and len(report['compiled_order_controls']) == 4
        trace.close(); trace = None
        replay = verify_saved(output / 'calls.jsonl.gz')
        assert replay['compiled_semantic_control_calls'] == report['compiled_semantic_control_calls'] == 32
        assert replay['compiled_order_normal_return_calls'] == report['compiled_order_normal_calls'] == 4
        assert report['attempted_variant_normal_calls'] == 36
        native.verify(built)
        assert identity(args.native_report) == report['native_report']
        for library, check_loaded in retained_libraries: check_loaded()
        for row in report['compiled_controls'] + report['compiled_order_controls']:
            compiled = row['native']; path = Path(compiled['path'])
            assert identity(row['linked']['library']['path']) == row['linked']['library']
            assert sha(path.read_bytes()) == compiled['object_sha256']
            assert sha(path.with_suffix('.hepta').read_bytes()) == compiled['source_sha256']
            assert compiled['compiler_sha256'] == built['compilers']['disjoint']['sha256']
            assert native.abi_records(path) == compiled['abi'] == built['caller']['abi']
            change = row['source_change']
            assert source.count(change['before'].encode()) == 1
            assert path.with_suffix('.hepta').read_bytes() == source.replace(
                change['before'].encode(), change['after'].encode(), 1)
            assert native.text_bindings({native.EXPORT: compiled}, row['linked']['library']['path']) == row['linked']['text_binding']
            for generation in range(2):
                assert path.with_name(f'control.compile-{generation}.stdout').read_bytes() == path.read_bytes()
                assert path.with_name(f'control.compile-{generation}.stderr').read_bytes() == b''
        assert native.SOURCE.read_bytes() == source
        assert set(inputs) == {str(path.relative_to(ROOT)) for path in source_paths()}
        for name, row in inputs.items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        for row in tools.values(): assert identity(row['path']) == row
        for row in commands:
            assert identity(row['stdout']['path']) == row['stdout']
            assert identity(row['stderr']['path']) == row['stderr']
        assert identity(output / 'seed.bin') == report['seed']
        assert identity(output / 'case-inventory.json') == report['case_inventory']
        artifacts = {str(path.relative_to(output)): identity(path)
                     for path in sorted(output.rglob('*')) if path.is_file()}
        native.write_json(output / 'artifacts.json', artifacts)
        assert all(identity(output / name) == row for name, row in artifacts.items())
        report.update(status='PASS', actual_coordinator_calls=1330,
            unmodified_coordinator_entries=1330, unmodified_normal_returns=1326,
            unmodified_fault_observation_entries=4, guarded_original_calls=1307,
            successful_guarded_calls=1288, guarded_shape_refusals=19,
            protected_bad_shape_calls=19, primary_boundary_cases=1152,
            single_bit_cases=128, boundary_replays=8,
            compiled_semantic_variants=32, compiled_order_variants=4,
            compiled_source_variants=36, compiled_normal_return_entries=36,
            compiled_order_fault_entries=4, compiled_variant_entries=40,
            total_native_coordinator_entries=1370, total_normal_returns=1362,
            total_deliberate_host_faults=8,
            complete_root_bytes_per_guarded_call=520, guard_bytes_per_guarded_call=128,
            complete_original_root_bytes_compared=520 * 1307, original_guard_bytes_compared=128 * 1307,
            complete_control_root_bytes_compared=520 * 36, control_guard_bytes_compared=128 * 36,
            original_fault_probe_root_bytes_compared=520 * 4, original_fault_probe_guard_bytes_compared=128 * 4,
            unchanged_runtime_bytes_per_admitted_call=480,
            complete_slot_bytes_published=8, scalar_bits=64, counter_bits=64,
            publication_order=['captured_slot_frame','runtime_frame','runtime_callback_rsp',
                               'wrapped_callback_count','publish_phase12'],
            intermediate_publication_order_observed=True,
            order_controls_return_normally_with_correct_final_state=True,
            order_controls_detected_by_intermediate_fault_snapshots=True,
            publication_order_probe_scope='ordinary child calls stopped at deliberately inaccessible or readonly host pages',
            publication_probe_readback=probe_replays, independent_trace_readback=replay,
            trace=identity(output / 'calls.jsonl.gz'), attempts=identity(output / 'attempts.jsonl'),
            protected_trace=identity(output / 'protected-shapes.json'),
            protected_attempts=identity(output / 'protected-attempts.jsonl'),
            artifact_manifest=identity(output / 'artifacts.json'),
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            compiled_variants_not_added_to_original_entry_count=True,
            compiler_or_native_gate_replacement=False,
            full_runtime_binding_and_callback_stack_qualification_pending=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        if trace is not None: trace.close()
        native.write_json(output / 'report.json', report)
    print(json.dumps({key: report[key] for key in ('status','actual_coordinator_calls',
        'guarded_original_calls','protected_bad_shape_calls','unmodified_fault_observation_entries',
        'compiled_source_variants','compiled_normal_return_entries','compiled_order_fault_entries',
        'total_native_coordinator_entries','guest_executions')}))


if __name__ == '__main__':
    main()
