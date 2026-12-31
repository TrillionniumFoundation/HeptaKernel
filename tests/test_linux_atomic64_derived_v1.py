#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare six already-built HIA helpers with exact original Linux C.

Every pointer is owned aligned writable ordinary RAM. This entry compiles one
C oracle, runs bounded native workers, then rechecks persisted whole-page and
return records without additional native calls.
"""
from __future__ import annotations
import argparse
import ctypes as C
import fcntl
import hashlib
import importlib.util
import json
import mmap
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import time
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic64 derived native checks require assertions')

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
PUBLIC = tuple('f' + str(i) for i in range(6))
LINUX = ('inc_return', 'dec_return', 'fetch_inc', 'fetch_dec', 'andnot', 'fetch_andnot')
UNARY = {0, 1, 2, 3}
U64 = (1 << 64) - 1
PAGE = 4096
THREADS = 8
TRANSPORT = ROOT / 'tests/linux_atomic64_derived_native_transport_v1.c'
ABI = ROOT / 'compatibility/linux-atomic64-derived-v1-abi.json'
PLAN_SOURCE = ROOT / 'tests/linux_atomic64_derived_v1/plan.py'
ORIGINAL_INCLUDE = ROOT / 'tests/linux_atomic64_derived_v1/original-functions.inc'
FALLBACK = ROOT / 'tests/linux_reference/atomic64_unless_v1_locked/atomic-arch-fallback.h'
FALLBACK_SHA = 'df526d6b93b043fb2a25296d82b0c4e4187ef8ddeb4d6789897989f7ad7ed6d0'
PLAN_SHA = '15c3419815fe8cc1b5ee5477ce6292543959678ca599eae591b4ae5ddb25e575'
PLAN_JSON_SHA = '87a2c089a8f1333778b506ba16168846257cb49cd2aeeb322a229ecdf3b265ec'
CANONICAL_HIA_SHA = '31449d35ffb3ef7b12341ce88ddd836b607015018ea37e673843b6ca05f5df40'
INCLUDE_PREFIX = ('/* SPDX-License-Identifier: GPL-2.0-only */\n'
                  '/* Exact function bodies extracted from pinned Linux atomic-arch-fallback.h.\n'
                  ' * The source checker binds the complete header and each retained body.\n */\n')

HEADERS = {
    'arch/x86/include/asm/atomic64_64.h': ('atomic64_core_v1_locked', 'c7fb549ab4c2342114f9a4b097b175071c8a9926d1192da03f0e718928267757'),
    'arch/x86/include/asm/cmpxchg.h': ('atomic64_core_v1_locked', '70dc12e5c2f1bf7b3ff0fcc4f7bf908a9d2a79786ef86d8b3ba71c3e04d3ec9c'),
    'arch/x86/include/asm/cmpxchg_64.h': ('atomic64_core_v1_locked', 'e390dafe7620dbd75eae8965f01916696f5bea936f1de85f5c32a64ca517a816'),
    'arch/x86/include/asm/rmwcc.h': ('atomic_bitops_v1_locked', '648f796b6b047f14e3a7beb58d80793dd03b4e6d8c437ecbd5abcdfbd2f6a891'),
    'include/linux/args.h': ('atomic_bitops_v1_locked', '7b9a0b517d98542fedb701fe867d1902db041c3d7c50f95cffabbf04a253d1fd'),
}
SHIMS = {
    'linux/compiler.h': '''/* Explicit userspace compiler environment; no Linux body replacement. */
#ifndef HK_ATOMIC64_COMPILER_TRANSPORT
#define HK_ATOMIC64_COMPILER_TRANSPORT
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#ifndef asm_inline
#define asm_inline asm __inline
#endif
#define __compiletime_error(msg) __attribute__((error(msg)))
#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define __READ_ONCE(x) __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define __WRITE_ONCE(x, value) __atomic_store_n(&(x), (value), __ATOMIC_RELAXED)
#define BUILD_BUG_ON(condition) _Static_assert(!(condition), "BUILD_BUG_ON")
#endif
''',
    'linux/types.h': '''/* Exact host scalar/atomic64 layout transport for x86-64 LP64. */
#ifndef HK_ATOMIC64_TYPES_TRANSPORT
#define HK_ATOMIC64_TYPES_TRANSPORT
/* GNU pthread/sched headers require the host Linux UAPI __u and __s types. */
#include_next <linux/types.h>
#include <stdint.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t s64;
typedef unsigned __int128 u128;
typedef struct { s64 counter; } atomic64_t;
#endif
''',
    'asm/alternative.h': '''/* Explicit locked coherent-RAM transport. */
#ifndef LOCK_PREFIX
#define LOCK_PREFIX "lock; "
#endif
''',
    'asm/cpufeatures.h': '''/* No CPU-feature helper is called by the selected six wrappers.
 * No boot_cpu_has value or cmpxchg128 capability is supplied or asserted.
 */
''',
}

ORIGINAL_FUNCTIONS = [
  {
    "bytes": 393,
    "name": "raw_atomic64_add_return",
    "sha256": "86bc61577d9c8820cb8b75b1fd93ef900b6213de4292e2b62a640714a3c1da47"
  },
  {
    "bytes": 393,
    "name": "raw_atomic64_sub_return",
    "sha256": "6b29aa1bc51fd80ab6ffb3982292fb8254fa120d78fab47af0bb0316493af5c7"
  },
  {
    "bytes": 387,
    "name": "raw_atomic64_fetch_add",
    "sha256": "c8cbdf4a43c752a75053e92b3b216f67f82a738546b739d984e546a2d1e8f032"
  },
  {
    "bytes": 387,
    "name": "raw_atomic64_fetch_sub",
    "sha256": "e2f856f6c1117fdd38bac22a3d4f97bf12bc1596c28975142bb7611abe8d24d9"
  },
  {
    "bytes": 97,
    "name": "raw_atomic64_and",
    "sha256": "4b12150e81c5a9d1085690269e1b697ef88e13a0b1c02a9df2b4c77c065e01cc"
  },
  {
    "bytes": 387,
    "name": "raw_atomic64_fetch_and",
    "sha256": "9f547a6eb034a7d86b79a83855bdc4ed544d3cd88750dc9e8353166c000d91f6"
  },
  {
    "bytes": 369,
    "name": "raw_atomic64_inc_return",
    "sha256": "7ca9b1c34ba2ab4ae66e894a0ba88a5cd5b282720fa95e3853a64664fc5c7eee"
  },
  {
    "bytes": 369,
    "name": "raw_atomic64_dec_return",
    "sha256": "6a6c195b2007cfb9dff2a3ce30bfe601fcc0fe485160b457f8aa91b50e236138"
  },
  {
    "bytes": 363,
    "name": "raw_atomic64_fetch_inc",
    "sha256": "30c47639411b26ee18b1bc340724f2686bd72a32294d2b3ecc33870d8ca112e5"
  },
  {
    "bytes": 363,
    "name": "raw_atomic64_fetch_dec",
    "sha256": "557b2d62c9de05d88b6cf0816757ff1b9436eeb4afe6e1f0e95f579dc7a2bc2c"
  },
  {
    "bytes": 176,
    "name": "raw_atomic64_andnot",
    "sha256": "f9f89b827edfcbf49a8f91d348911bdff24852fbe1ef57e214e297bfa6f6c5cd"
  },
  {
    "bytes": 392,
    "name": "raw_atomic64_fetch_andnot",
    "sha256": "dff34f8dc3db35e1ad5e9630fb5ac276652392181d309c10efcf401ab7b24cf5"
  }
]

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve(strict=True)
    state = path.stat()
    assert stat.S_ISREG(state.st_mode) and state.st_nlink == 1, path
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))

def read(path):
    return json.loads(Path(path).read_text())

def same_payload(left, right):
    return left['bytes'] == right['bytes'] and left['sha256'] == right['sha256']

def checked(row):
    actual = identity(row['path'])
    assert actual == row, (actual, row)
    return Path(row['path'])

def save(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')

def freeze(path, destination):
    original = identity(path)
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    raw = Path(original['path']).read_bytes()
    assert len(raw) == original['bytes'] and sha(raw) == original['sha256']
    with destination.open('xb') as stream:
        stream.write(raw)
    retained = identity(destination)
    assert same_payload(original, retained)
    return dict(original=original, retained=retained)

def admit(build_path, library):
    """Admit the supplied build, including deliberate source-level controls."""
    report = read(build_path)
    assert report['schema'] == 'heptakernel.linux-atomic64-derived-build.v1'
    assert report['status'] == 'PASS' and report['hia_compiler_invocations'] == 2
    assert report['native_subject_calls'] == report['guest_executions'] == 0
    assert report['public_exports'] == list(PUBLIC) and report['locked_cmpxchg_sites'] == 6
    assert identity(library) == report['library']
    build_root = Path(build_path).resolve(strict=True).parent
    leaves = [report[name] for name in ('library', 'object', 'library_text', 'compiler_stdin')]
    labels = ['compile-0', 'compile-1', 'undefined', 'object-disassembly',
              'link', 'library-exports', 'library-text']
    assert [row['label'] for row in report['commands']] == labels
    for command in report['commands']:
        assert command['started'] is True and command['exit_code'] == 0
        assert command['timed_out'] is False
        leaves.extend(command[key] for key in ('stdout', 'stderr'))
    pairs = [report[name] for name in ('source_input', 'builder_input',
                                      'original_validator', 'original_lock', 'qualification_report')]
    pairs.extend(report['qualification_artifacts'].values())
    for pair in pairs:
        assert same_payload(pair['original'], pair['retained'])
        leaves.append(pair['retained'])
    assert report['source'] == report['source_input']['original']
    for other in (report['compiler_stdin'], report['source_input']['retained']):
        assert same_payload(report['source'], other)
    for command in report['commands'][:2]:
        assert command['environment'] == {'PATH': ''}
        assert command['stdin'] == report['compiler_stdin']
        assert same_payload(report['object'], command['stdout'])
    for leaf in leaves:
        assert checked(leaf).is_relative_to(build_root), ('Build artifact escaped', leaf)
    assert report['compiler']['sha256'] == report['compiler_qualification']['artifacts']['compiler-rebuilt-2']
    assert set(report['qualification_artifacts']) == set(report['compiler_qualification']['artifacts'])
    for name, pair in report['qualification_artifacts'].items():
        assert pair['retained']['sha256'] == report['compiler_qualification']['artifacts'][name]
    # Deliberately no canonical HIA source whitelist: behavioral controls run.
    return report

def elf_text(path, exported):
    """Read only the retained ELF64 .text and a defining dynamic symbol."""
    raw = Path(path).read_bytes()
    assert 64 <= len(raw) <= 32 * 1024 * 1024
    h = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    assert h[0][:7] == b'\x7fELF\x02\x01\x01' and h[1] == 3 and h[2] == 62
    assert h[11] == 64 and 0 < h[12] < 4096 and h[13] < h[12]
    assert h[6] + h[11] * h[12] <= len(raw)
    sections = [struct.unpack_from('<IIQQQQIIQQ', raw, h[6] + i * 64)
                for i in range(h[12])]

    def content(section):
        start, size = section[4], section[5]
        assert start + size <= len(raw)
        return raw[start:start + size]

    strings = content(sections[h[13]])
    def string(table, index):
        assert index < len(table)
        end = table.index(b'\0', index)
        return table[index:end].decode('ascii')

    names = [string(strings, section[0]) for section in sections]
    assert names.count('.text') == 1 and names.count('.dynsym') == 1
    text_index = names.index('.text')
    text_section = sections[text_index]
    assert text_section[1] == 1 and text_section[2] & 6 == 6
    assert text_section[5] > 0
    dynsym = sections[names.index('.dynsym')]
    assert dynsym[1] == 11 and dynsym[9] == 24 and dynsym[5] % 24 == 0
    assert dynsym[6] < len(sections)
    symbols = content(dynsym)
    symbol_strings = content(sections[dynsym[6]])
    matches = []
    for offset in range(0, len(symbols), 24):
        row = struct.unpack_from('<IBBHQQ', symbols, offset)
        if string(symbol_strings, row[0]) == exported:
            assert row[3] == text_index and row[1] & 15 == 2
            matches.append(row)
    assert len(matches) == 1
    value = matches[0][4]
    assert text_section[3] <= value < text_section[3] + text_section[5]
    return content(text_section), text_section[3], value

def loaded_text(library, path, symbol, destination, mapped_identity):
    expected, virtual, symbol_value = elf_text(path, symbol)
    address = C.cast(getattr(library, symbol), C.c_void_p).value
    assert address is not None
    bias = address - symbol_value
    assert bias > 0 and bias % mmap.PAGESIZE == 0
    first, end = bias + virtual, bias + virtual + len(expected)
    spans, map_lines = [], []
    for line in Path('/proc/self/maps').read_text().splitlines():
        columns = line.split(maxsplit=5)
        if len(columns) != 6 or int(columns[4]) != mapped_identity['inode']:
            continue
        device = tuple(int(word, 16) for word in columns[3].split(':'))
        if device != (mapped_identity['device_major'], mapped_identity['device_minor']):
            continue
        left, right = (int(x, 16) for x in columns[0].split('-'))
        if right <= first or left >= end:
            continue
        assert columns[1].startswith('r-x') and 'w' not in columns[1]
        spans.append((max(left, first), min(right, end)))
        map_lines.append(line)
    cursor = first
    for left, right in sorted(spans):
        assert left == cursor
        cursor = right
    assert cursor == end, 'Loaded .text is not covered by its read/execute file mapping'
    observed = C.string_at(first, len(expected))
    assert observed == expected, 'Actual loaded .text differs from the retained ELF'
    Path(destination).write_bytes(observed)
    return dict(symbol=symbol, symbol_address=address, symbol_virtual=symbol_value,
                load_bias=bias, text_virtual=virtual, text_bytes=len(expected),
                file_text_sha256=sha(expected), loaded_text=identity(destination),
                mapped_file_segments=map_lines)

def sealed_image(path, label):
    raw = Path(path).read_bytes()
    flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
    fd = os.memfd_create('heptakernel-atomic64-derived-' + label, flags)
    try:
        offset = 0
        while offset < len(raw):
            written = os.write(fd, raw[offset:])
            assert written > 0
            offset += written
        required = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, required)
        assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) == required == 15
        assert os.pread(fd, len(raw), 0) == raw
        state = os.fstat(fd)
        receipt = dict(label=label, fd=fd, bytes=len(raw), sha256=sha(raw),
                       seals=required, creation_flags=flags, inode=state.st_ino,
                       device_major=os.major(state.st_dev), device_minor=os.minor(state.st_dev))
        return fd, raw, receipt
    except BaseException:
        os.close(fd)
        raise



def generate_plan(path):
    assert identity(path)['sha256'] == PLAN_SHA
    spec = importlib.util.spec_from_file_location('checked_atomic64_derived_plan', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    result = module.plan()
    assert result['schema'] == 'heptakernel.linux-atomic64-derived-plan.v1'
    assert result['input_generation_only'] is True and result['new_native_calls'] == 0
    assert len(result['sequential']) == 1170 and len(result['parallel']) == 20
    assert sum(row['threads'] * row['iterations'] for row in result['parallel']) == 12464
    assert sha((json.dumps(result, sort_keys=True, indent=2) + '\n').encode()) == PLAN_JSON_SHA
    return result


def source_check():
    header = FALLBACK.read_bytes()
    assert len(header) == 129321 and sha(header) == FALLBACK_SHA
    retained = []
    for row in ORIGINAL_FUNCTIONS:
        found = re.findall(rb'static __always_inline (?:s64|void)\n' +
                           row['name'].encode() + rb'\([^\n]*\)\n\{\n[\s\S]*?\n\}\n', header)
        assert len(found) == 1 and len(found[0]) == row['bytes']
        assert sha(found[0]) == row['sha256']
        retained.append(found[0])
    assert ORIGINAL_INCLUDE.read_bytes() == INCLUDE_PREFIX.encode() + b'\n'.join(retained)
    assert identity(ROOT / 'src/linux_atomic64_derived_v1.hepta')['sha256'] == CANONICAL_HIA_SHA
    abi = read(ABI)
    assert abi['schema'] == 'heptakernel.linux-atomic64-derived-abi.v1'
    assert abi['source_sha256'] == CANONICAL_HIA_SHA
    assert [row['linux'] for row in abi['exports']] == ['raw_atomic64_' + name for name in LINUX]
    assert abi['reference']['exact_extracted_functions'] == ORIGINAL_FUNCTIONS
    for name, (tree, expected) in HEADERS.items():
        assert identity(ROOT / 'tests/linux_reference' / tree / name)['sha256'] == expected
    plan = generate_plan(PLAN_SOURCE)
    return dict(schema='heptakernel.atomic64-derived-source-check.v1', status='PASS',
                original_fallback=identity(FALLBACK), original_include=identity(ORIGINAL_INCLUDE),
                exact_original_functions=ORIGINAL_FUNCTIONS,
                source=identity(ROOT / 'src/linux_atomic64_derived_v1.hepta'),
                plan_source=identity(PLAN_SOURCE), sequential_cases=len(plan['sequential']),
                parallel_cases=len(plan['parallel']), hia_compiler_invocations=0,
                c_compiler_invocations=0, native_calls=0, guest_executions=0)


class Request(C.Structure):
    _fields_ = [(name, C.c_uint64) for name in
                ('function', 'slot', 'operation', 'mode', 'iterations', 'mask')]


class Counts(C.Structure):
    _fields_ = [('returned', C.c_uint64)]


class OwnedPage:
    def __init__(self):
        assert mmap.PAGESIZE == PAGE
        self.mapping = mmap.mmap(-1, PAGE * 3, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        self.anchor = (C.c_ubyte * (PAGE * 3)).from_buffer(self.mapping)
        self.address = C.addressof(self.anchor)
        self.center = self.address + PAGE
        libc = C.CDLL(None, use_errno=True)
        libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        libc.mprotect.restype = C.c_int
        assert libc.mprotect(self.address, PAGE, 0) == 0, C.get_errno()
        assert libc.mprotect(self.center + PAGE, PAGE, 0) == 0, C.get_errno()

    def load(self, raw):
        assert len(raw) == PAGE
        C.memmove(self.center, raw, PAGE)
        assert self.snapshot() == raw

    def slot(self, word):
        assert type(word) is int and 0 <= word < PAGE // 8
        address = self.center + word * 8
        assert address % 8 == 0
        return address

    def snapshot(self):
        return C.string_at(self.center, PAGE)


def effect(operation, initial, mask):
    assert type(operation) is int and 0 <= operation < 6
    assert all(type(value) is int and 0 <= value <= U64 for value in (initial, mask))
    if operation in (0, 2):
        after = (initial + 1) & U64
    elif operation in (1, 3):
        after = (initial - 1) & U64
    else:
        after = initial & (U64 ^ mask)
    return (after if operation < 2 else 0 if operation == 4 else initial), after


def initial_page(initial, word, index):
    assert type(initial) is int and 0 <= initial <= U64
    assert type(word) is int and 0 <= word < 512
    raw = bytearray((position * 37 + index * 17) & 255 for position in range(PAGE))
    struct.pack_into('<Q', raw, 8 * word, initial)
    return bytes(raw)


def changed_page(before, word, value):
    assert len(before) == PAGE and type(value) is int and 0 <= value <= U64
    assert type(word) is int and 0 <= word < 512
    raw = bytearray(before)
    struct.pack_into('<Q', raw, 8 * word, value)
    return bytes(raw)


def sequential_problem(case, before, subject_after, reference_after, subject_value, reference_value):
    expected_return, expected_counter = effect(case['operation'], case['initial'], case['mask'])
    assert expected_return == case['expected_return'] and expected_counter == case['expected_counter']
    expected = changed_page(before, case['slot_word'], expected_counter)
    if reference_value != expected_return or reference_after != expected:
        return 'ORIGINAL_C_VALUE_OR_COMPLETE_PAGE_MISMATCH'
    if subject_value != reference_value:
        return 'RETURN_VALUE_MISMATCH'
    if subject_after != expected:
        return 'COMPLETE_PAGE_MISMATCH'
    return None


class BehavioralMismatch(Exception):
    pass



def parallel_problem(case, word, before, after, values, counts):
    if counts != [case['iterations']] * THREADS:
        return 'INCOMPLETE_RETURN_RECORDS'
    if after != changed_page(before, word, case['expected_counter']):
        return 'COMPLETE_PAGE_MISMATCH'
    operation, iterations = case['operation'], case['iterations']
    if len(values) != THREADS * iterations:
        return 'RETURN_RECORD_EXTENT_MISMATCH'
    if operation < 4:
        if operation in (0, 2):
            positions = [((value - case['initial'] - (1 if operation == 0 else 0)) & U64)
                         for value in values]
        else:
            positions = [((case['initial'] - value - (1 if operation == 1 else 0)) & U64)
                         for value in values]
        if sorted(positions) != list(range(THREADS * iterations)):
            return 'UNIQUE_MODULAR_RETURN_RANGE_MISMATCH'
        for thread in range(THREADS):
            ordered = positions[thread * iterations:(thread + 1) * iterations]
            if ordered != sorted(ordered):
                return 'THREAD_RETURN_ORDER_MISMATCH'
    elif operation == 4:
        if any(values):
            return 'VOID_RETURN_ADAPTATION_MISMATCH'
    elif case['mode'] == 'fixed-mask':
        expected_after = case['initial'] & (U64 ^ case['mask'])
        if sorted(values) != sorted([case['initial']] + [expected_after] * (len(values) - 1)):
            return 'SINGLE_CLEAR_WINNER_MISMATCH'
    else:
        assert case['mode'] == 'distinct-bits' and iterations == 8
        records = [(thread, iteration, values[thread * iterations + iteration],
                    1 << (thread + THREADS * iteration))
                   for thread in range(THREADS) for iteration in range(iterations)]
        current, next_iteration = case['initial'], [0] * THREADS
        while records:
            matches = [row for row in records if row[2] == current]
            if len(matches) != 1:
                return 'DISTINCT_BIT_OLD_VALUE_CHAIN_MISMATCH'
            thread, iteration, old, mask = matches[0]
            if iteration != next_iteration[thread] or not (current & mask):
                return 'DISTINCT_BIT_THREAD_ORDER_MISMATCH'
            next_iteration[thread] += 1
            current = old & (U64 ^ mask)
            records.remove(matches[0])
        if current != case['expected_counter']:
            return 'DISTINCT_BIT_FINAL_STATE_MISMATCH'
    return None



def worker(config_path):
    config = read(config_path)
    output = Path(config['output']).resolve(strict=True)
    result = dict(schema='heptakernel.linux-atomic64-derived-native-worker.v1',
                  status='FAIL', native_call_count_known=True,
                  native_subject_calls=0, native_reference_calls=0,
                  per_export_subject_returns=[0] * 6, per_export_reference_returns=[0] * 6,
                  sequential_return_pairs=0, concurrent_trials=0,
                  behavioral_mismatch=False, first_failure=None,
                  loaded_text_observations=[], sealed_images=[], bound_functions={},
                  concurrent_observations=[], internal_hia_cas_retries_counted=False,
                  python_callbacks_in_native_threads=False, eight_native_pthreads=True,
                  complete_sealed_images_unchanged=False)
    stream_path, pages_path = output / 'cases.jsonl', output / 'sequential.pages'
    stream = stream_path.open('x')
    pages = pages_path.open('xb')
    sealed, libraries, pending = {}, {}, False

    def emit(row):
        stream.write(json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n')
        stream.flush()

    def returned(side, operation, count=1):
        assert type(count) is int and count >= 0
        result['native_' + side + '_calls'] += count
        result['per_export_' + side + '_returns'][operation] += count

    def keep(raw, name):
        path = output / name
        with path.open('xb') as destination:
            destination.write(raw)
        return identity(path)

    try:
        for key in ('test_driver', 'subject_library', 'subject_text', 'reference_library', 'case_plan'):
            checked(config[key])
        assert identity(__file__) == config['test_driver']
        assert C.sizeof(Request) == 48 and C.sizeof(Counts) == 8
        plan = read(config['case_plan']['path'])
        assert plan['schema'] == 'heptakernel.linux-atomic64-derived-plan.v1'
        assert len(plan['sequential']) == 1170 and len(plan['parallel']) == 20
        functions = {}
        for side in ('subject', 'reference'):
            sealed[side] = sealed_image(config[side + '_library']['path'], side)
            result['sealed_images'].append(sealed[side][2])
            libraries[side] = C.CDLL('/proc/self/fd/' + str(sealed[side][0]), mode=os.RTLD_LOCAL)
            functions[side] = []
            result['bound_functions'][side] = []
            for operation, name in enumerate(PUBLIC):
                symbol = name if side == 'subject' else 'oracle_' + name
                function = getattr(libraries[side], symbol)
                function.argtypes = [C.c_uint64] * (1 if operation < 4 else 2)
                function.restype = C.c_uint64
                functions[side].append(function)
                result['bound_functions'][side].append(dict(symbol=symbol,
                    address=C.cast(function, C.c_void_p).value,
                    arity=1 if operation < 4 else 2))
            result['loaded_text_observations'].append(loaded_text(
                libraries[side], config[side + '_library']['path'],
                'f0' if side == 'subject' else 'oracle_f0',
                output / (side + '.loaded.before.text'), sealed[side][2]))
        parallel = libraries['reference'].transport_parallel
        parallel.argtypes = [C.POINTER(Request), C.POINTER(C.c_uint64), C.c_uint64, C.POINTER(Counts)]
        parallel.restype = C.c_int
        owners = {side: OwnedPage() for side in ('subject', 'reference')}


        for index, case in enumerate(plan['sequential']):
            operation, word = case['operation'], case['slot_word']
            expected_return, expected_counter = effect(operation, case['initial'], case['mask'])
            assert (expected_return, expected_counter) == (case['expected_return'], case['expected_counter'])
            before = initial_page(case['initial'], word, index)
            actual, after = {}, {}
            pending = True
            for side in ('subject', 'reference'):
                owners[side].load(before)
                function = functions[side][operation]
                value = int(function(owners[side].slot(word))) if operation < 4 else int(
                    function(case['mask'], owners[side].slot(word)))
                returned(side, operation)
                actual[side] = value
                after[side] = owners[side].snapshot()
            offset = pages.tell()
            assert pages.write(before + after['subject'] + after['reference']) == 3 * PAGE
            pages.flush()
            problem = sequential_problem(case, before, after['subject'], after['reference'],
                                         actual['subject'], actual['reference'])
            row = dict(kind='sequential', case=index, case_name=case['name'],
                       operation=operation, export=PUBLIC[operation], page_offset=offset,
                       subject_return=actual['subject'], reference_return=actual['reference'],
                       before_sha256=sha(before), subject_after_sha256=sha(after['subject']),
                       reference_after_sha256=sha(after['reference']), problem=problem)
            emit(row)
            result['sequential_return_pairs'] += 1
            pending = False
            if problem is not None:
                result['behavioral_mismatch'] = True
                result['first_failure'] = dict(kind='sequential', case=index,
                    case_name=case['name'], export=PUBLIC[operation], reason=problem,
                    subject_return=actual['subject'], reference_return=actual['reference'])
                raise BehavioralMismatch(result['first_failure'])


        for index, case in enumerate(plan['parallel']):
            operation, iterations = case['operation'], case['iterations']
            assert type(operation) is int and 0 <= operation < 6
            assert case['threads'] == THREADS and type(iterations) is int and 0 < iterations <= 512
            word = (index * 61 + 511) % 512
            before = initial_page(case['initial'], word, index + 10000)
            before_record = keep(before, 'parallel-%02d.before.bin' % index)
            observation = dict(kind='parallel', case=index, case_name=case['name'],
                               operation=operation, export=PUBLIC[operation],
                               slot_word=word, before=before_record)
            pending = True
            for side in ('subject', 'reference'):
                owners[side].load(before)
                capacity = THREADS * iterations
                values_buffer = (C.c_uint64 * capacity)()
                thread_counts = (Counts * THREADS)()
                function_address = C.cast(functions[side][operation], C.c_void_p).value
                assert function_address is not None
                request = Request(function_address, owners[side].slot(word), operation,
                    {'unary': 0, 'fixed-mask': 1, 'distinct-bits': 2}[case['mode']],
                    iterations, case['mask'])
                code = int(parallel(C.byref(request), values_buffer, capacity, thread_counts))
                counts = [int(row.returned) for row in thread_counts]
                assert all(0 <= count <= iterations for count in counts)
                returned(side, operation, sum(counts))
                values = list(map(int, values_buffer))
                after = owners[side].snapshot()
                observation[side] = dict(
                    function_pointer=function_address, transport_exit_code=code,
                    thread_return_counts=counts, returned=sum(counts),
                    return_values=keep(struct.pack('<' + str(capacity) + 'Q', *values),
                                       'parallel-%02d.%s.returns.u64le' % (index, side)),
                    after=keep(after, 'parallel-%02d.%s.after.bin' % (index, side)),
                    problem=parallel_problem(case, word, before, after, values, counts))
            emit(observation)
            result['concurrent_observations'].append(observation)
            result['concurrent_trials'] += 1
            pending = False
            if any(observation[side]['transport_exit_code'] != 0 for side in ('subject', 'reference')):
                raise RuntimeError('Native pthread transport did not complete normally')
            if any(observation[side]['problem'] is not None for side in ('subject', 'reference')):
                result['behavioral_mismatch'] = True
                result['first_failure'] = dict(kind='parallel', case=index,
                    case_name=case['name'], export=PUBLIC[operation],
                    subject_reason=observation['subject']['problem'],
                    reference_reason=observation['reference']['problem'])
                raise BehavioralMismatch(result['first_failure'])
        result['status'] = 'PASS'
    except BaseException as error:
        result['status'] = 'FAIL'
        result['error'] = repr(error)
        result['traceback'] = traceback.format_exc()
    finally:
        result['native_call_count_known'] = not pending
        try:
            assert len(sealed) == len(libraries) == 2
            for side in ('subject', 'reference'):
                fd, raw, receipt = sealed[side]
                assert os.pread(fd, len(raw), 0) == raw
                assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) == receipt['seals'] == 15
                result['loaded_text_observations'].append(loaded_text(
                    libraries[side], config[side + '_library']['path'],
                    'f0' if side == 'subject' else 'oracle_f0',
                    output / (side + '.loaded.after.text'), receipt))
            result['complete_sealed_images_unchanged'] = True
        except BaseException as error:
            result['status'] = 'FAIL'
            result['custody_error'] = repr(error)
        finally:
            for fd, _, _ in sealed.values():
                os.close(fd)
        stream.close()
        pages.close()
        result['case_stream'] = identity(stream_path)
        result['sequential_memory'] = identity(pages_path)
        for side in ('subject', 'reference'):
            assert sum(result['per_export_' + side + '_returns']) == result['native_' + side + '_calls']
        save(output / 'worker-result.json', result)
    print(json.dumps({key: result[key] for key in (
        'status', 'native_subject_calls', 'native_reference_calls',
        'native_call_count_known', 'behavioral_mismatch')}, sort_keys=True))
    return 0 if result['status'] == 'PASS' else 1



def verify_execution(output, execution, config):
    """Read actual persisted return/page data; do not load or call either image."""
    output = Path(output).resolve(strict=True)
    assert execution['schema'] == 'heptakernel.linux-atomic64-derived-native-worker.v1'
    assert execution['native_call_count_known'] is True
    assert execution['status'] in ('PASS', 'FAIL')
    plan_path = checked(config['case_plan'])
    assert plan_path.is_relative_to(output)
    assert identity(plan_path)['sha256'] == PLAN_JSON_SHA
    plan = read(plan_path)
    assert plan['schema'] == 'heptakernel.linux-atomic64-derived-plan.v1'
    assert len(plan['sequential']) == 1170 and len(plan['parallel']) == 20
    stream = checked(execution['case_stream'])
    memory = checked(execution['sequential_memory'])
    assert stream.is_relative_to(output) and memory.is_relative_to(output)
    events = [json.loads(line) for line in stream.read_text().splitlines()]
    counts = {side: [0] * 6 for side in ('subject', 'reference')}
    sequential, parallel_index = 0, 0
    failures, observer_failures, parallel_events = [], [], []
    with memory.open('rb') as pages:
        for event_index, event in enumerate(events):
            kind = event['kind']
            if kind == 'sequential':
                assert parallel_index == 0
                assert sequential < len(plan['sequential'])
                case = plan['sequential'][sequential]
                assert event['case'] == sequential and event['case_name'] == case['name']
                operation = case['operation']
                assert event['operation'] == operation and event['export'] == PUBLIC[operation]
                assert event['page_offset'] == sequential * 3 * PAGE
                raw = pages.read(3 * PAGE)
                assert len(raw) == 3 * PAGE
                before, subject_after, reference_after = raw[:PAGE], raw[PAGE:2 * PAGE], raw[2 * PAGE:]
                assert before == initial_page(case['initial'], case['slot_word'], sequential)
                assert sha(before) == event['before_sha256']
                assert sha(subject_after) == event['subject_after_sha256']
                assert sha(reference_after) == event['reference_after_sha256']
                for side in ('subject', 'reference'):
                    value = event[side + '_return']
                    assert type(value) is int and 0 <= value <= U64
                    counts[side][operation] += 1
                problem = sequential_problem(case, before, subject_after, reference_after,
                                             event['subject_return'], event['reference_return'])
                assert event['problem'] == problem
                if problem is not None:
                    failures.append(dict(kind='sequential', case=sequential, case_name=case['name'],
                        export=PUBLIC[operation], reason=problem,
                        subject_return=event['subject_return'], reference_return=event['reference_return']))
                sequential += 1
            else:
                assert kind == 'parallel' and sequential == len(plan['sequential'])
                assert parallel_index < len(plan['parallel'])
                case = plan['parallel'][parallel_index]
                operation = case['operation']
                word = (parallel_index * 61 + 511) % 512
                assert event['case'] == parallel_index and event['case_name'] == case['name']
                assert event['operation'] == operation and event['export'] == PUBLIC[operation]
                assert event['slot_word'] == word
                before_path = checked(event['before'])
                assert before_path.is_relative_to(output)
                before = before_path.read_bytes()
                assert before == initial_page(case['initial'], word, parallel_index + 10000)
                for side in ('subject', 'reference'):
                    record = event[side]
                    path = checked(record['return_values'])
                    after_path = checked(record['after'])
                    assert path.is_relative_to(output) and after_path.is_relative_to(output)
                    raw = path.read_bytes()
                    capacity = THREADS * case['iterations']
                    assert len(raw) == capacity * 8
                    values = list(struct.unpack('<' + str(capacity) + 'Q', raw))
                    actual_counts = record['thread_return_counts']
                    assert len(actual_counts) == THREADS
                    assert all(type(n) is int and 0 <= n <= case['iterations'] for n in actual_counts)
                    assert record['returned'] == sum(actual_counts)
                    counts[side][operation] += sum(actual_counts)
                    after = after_path.read_bytes()
                    assert len(after) == PAGE
                    problem = parallel_problem(case, word, before, after, values, actual_counts)
                    assert record['problem'] == problem
                    assert type(record['transport_exit_code']) is int
                    if record['transport_exit_code'] != 0:
                        observer_failures.append(dict(case=parallel_index, side=side,
                                                      code=record['transport_exit_code']))
                if not any(event[side]['transport_exit_code'] for side in ('subject', 'reference')):
                    if any(event[side]['problem'] is not None for side in ('subject', 'reference')):
                        failures.append(dict(kind='parallel', case=parallel_index,
                            case_name=case['name'], export=PUBLIC[operation],
                            subject_reason=event['subject']['problem'],
                            reference_reason=event['reference']['problem']))
                parallel_events.append(event)
                parallel_index += 1
            if failures or observer_failures:
                assert event_index == len(events) - 1, 'Execution continued past its recorded failure'
        assert pages.read(1) == b''
    assert memory.stat().st_size == sequential * 3 * PAGE
    assert execution['sequential_return_pairs'] == sequential
    assert execution['concurrent_trials'] == parallel_index
    assert execution['concurrent_observations'] == parallel_events
    assert execution['behavioral_mismatch'] is bool(failures)
    assert len(failures) <= 1
    assert execution['first_failure'] == (failures[0] if failures else None)
    if execution['status'] == 'PASS':
        assert sequential == 1170 and parallel_index == 20 and not failures and not observer_failures
    else:
        assert failures or observer_failures or 'error' in execution or 'custody_error' in execution
    for side in ('subject', 'reference'):
        assert counts[side] == execution['per_export_' + side + '_returns']
        assert sum(counts[side]) == execution['native_' + side + '_calls']


    assert execution['complete_sealed_images_unchanged'] is True
    seals, observations = execution['sealed_images'], execution['loaded_text_observations']
    assert len(seals) == 2 and len(observations) == 4
    assert [row['label'] for row in seals] == ['subject', 'reference']
    assert len({(row['device_major'], row['device_minor'], row['inode']) for row in seals}) == 2
    assert set(execution['bound_functions']) == {'subject', 'reference'}
    for side_index, side in enumerate(('subject', 'reference')):
        library = checked(config[side + '_library'])
        assert library.is_relative_to(output)
        receipt = seals[side_index]
        assert same_payload(receipt, config[side + '_library']) and receipt['seals'] == 15
        assert receipt['creation_flags'] == os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
        assert type(receipt['inode']) is int and receipt['inode'] > 0
        symbol = 'f0' if side == 'subject' else 'oracle_f0'
        file_text, text_virtual, symbol_virtual = elf_text(library, symbol)
        before_observation, after_observation = observations[side_index], observations[side_index + 2]
        assert before_observation['load_bias'] == after_observation['load_bias']
        bias = before_observation['load_bias']
        assert type(bias) is int and bias > 0 and bias % PAGE == 0
        for observation in (before_observation, after_observation):
            assert observation['symbol'] == symbol
            assert observation['symbol_virtual'] == symbol_virtual
            assert observation['symbol_address'] == bias + symbol_virtual
            assert observation['text_virtual'] == text_virtual
            assert observation['text_bytes'] == len(file_text)
            assert observation['file_text_sha256'] == sha(file_text)
            observed = checked(observation['loaded_text'])
            assert observed.is_relative_to(output) and observed.read_bytes() == file_text
            first, end = bias + text_virtual, bias + text_virtual + len(file_text)
            spans = []
            for line in observation['mapped_file_segments']:
                columns = line.split(maxsplit=5)
                assert len(columns) == 6 and int(columns[4]) == receipt['inode']
                assert tuple(int(word, 16) for word in columns[3].split(':')) == (
                    receipt['device_major'], receipt['device_minor'])
                assert columns[1].startswith('r-x') and 'w' not in columns[1]
                left, right = (int(value, 16) for value in columns[0].split('-'))
                assert left < end and right > first
                spans.append((max(left, first), min(right, end)))
            cursor = first
            for left, right in sorted(spans):
                assert left == cursor
                cursor = right
            assert cursor == end
        functions = execution['bound_functions'][side]
        assert len(functions) == 6
        for operation, name in enumerate(PUBLIC):
            exported = name if side == 'subject' else 'oracle_' + name
            _, function_text_virtual, value = elf_text(library, exported)
            assert function_text_virtual == text_virtual
            assert functions[operation] == dict(symbol=exported, address=bias + value,
                                                arity=1 if operation < 4 else 2)
        for event in parallel_events:
            assert event[side]['function_pointer'] == functions[event['operation']]['address']
    assert checked(config['subject_text']).read_bytes() == elf_text(
        config['subject_library']['path'], 'f0')[0]
    return dict(schema='heptakernel.linux-atomic64-derived-native-readback.v1',
                status='PASS', functional_status=execution['status'],
                native_call_count_known=True,
                native_subject_calls=sum(counts['subject']),
                native_reference_calls=sum(counts['reference']),
                per_export_subject_returns=counts['subject'],
                per_export_reference_returns=counts['reference'],
                sequential_return_pairs=sequential, concurrent_trials=parallel_index,
                sequential_complete_pages_checked=sequential * 3,
                concurrent_complete_pages_checked=parallel_index * 3,
                all_non_counter_bytes_checked=True, all_wire_values_retained=True,
                complete_sealed_images_and_loaded_text_bound=True,
                behavioral_mismatch=bool(failures),
                first_failure=failures[0] if failures else None,
                observer_failures=observer_failures,
                new_native_calls=0, new_c_compiler_invocations=0,
                new_hia_compiler_invocations=0, guest_executions=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report', type=Path, required=True)
    parser.add_argument('--library', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    build_path, library = args.build_report.resolve(strict=True), args.library.resolve(strict=True)
    output = args.output.resolve()
    assert not output.exists() and not output.is_relative_to(ROOT)
    assert not output.is_relative_to(build_path.parent)
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.linux-atomic64-derived-native.v1', status='FAIL', commands=[],
                  hia_compiler_invocations=0, reference_c_compiler_invocations=0,
                  native_subject_calls=0, native_reference_calls=0, native_call_count_known=True,
                  guest_executions=0, default_runtime_adopted=False, runtime_qualified=False,
                  full_linux_acceptance='HOLD', hardware_or_guest_kernel_claimed=False,
                  linux_reference_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', weak_memory_model_proof_claimed=False)
    frozen = []
    build = None
    report_path = output / 'report.json'

    def snapshot():
        save(report_path, report)

    def retain(path, relative):
        pair = freeze(path, output / 'inputs' / relative)
        frozen.extend(pair.values())
        return pair

    def run(label, argv, timeout=60, c_compiler=False, check=True):
        row = dict(label=label, argv=list(map(str, argv)), timeout_seconds=timeout,
                   started=False, exit_code=None, timed_out=False, start_new_session=True,
                   process_group_stopped=False, stdout_captured=False, stderr_captured=False)
        report['commands'].append(row)
        snapshot()
        process = None
        started = time.monotonic_ns()
        try:
            process = subprocess.Popen(row['argv'], stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       start_new_session=True, cwd=ROOT)
            row['started'] = True
            if c_compiler:
                report['reference_c_compiler_invocations'] += 1
            if label == 'native-worker':
                report['native_call_count_known'] = False
                report['native_subject_calls'] = None
                report['native_reference_calls'] = None
                report['native_execution_outcome'] = 'UNKNOWN_UNTIL_WORKER_TERMINAL_RECORD'
            snapshot()
            try:
                stdout, stderr = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                row['timed_out'] = True
                os.killpg(process.pid, signal.SIGKILL)
                stdout, stderr = process.communicate()
            row['exit_code'] = process.returncode
            for name, raw in (('stdout', stdout), ('stderr', stderr)):
                path = output / (label + '.' + name)
                path.write_bytes(raw)
                row[name] = identity(path)
                row[name + '_captured'] = True
        except OSError as error:
            row['launch_error'] = repr(error)
            raise
        finally:
            if process is not None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                if process.poll() is None:
                    process.wait(timeout=10)
                try:
                    os.killpg(process.pid, 0)
                except ProcessLookupError:
                    row['process_group_stopped'] = True
            row['duration_monotonic_ns'] = time.monotonic_ns() - started
            snapshot()
        assert row['process_group_stopped'] and not row['timed_out'], row
        if check:
            assert row['exit_code'] == 0, row
        return row

    snapshot()
    try:
        report['source_check'] = source_check()
        frozen.append(report['source_check']['source'])
        build = admit(build_path, library)
        report['build_report'] = retain(build_path, 'build/report.json')
        report['library_input'] = retain(library, 'subject/linux-atomic64-derived.so')
        report['test_driver'] = retain(__file__, 'source/test_linux_atomic64_derived_v1.py')
        report['transport_input'] = retain(TRANSPORT, 'source/linux_atomic64_derived_native_transport_v1.c')
        report['plan_source_input'] = retain(PLAN_SOURCE, 'source/linux_atomic64_derived_v1/plan.py')
        report['original_functions_input'] = retain(
            ORIGINAL_INCLUDE, 'source/linux_atomic64_derived_v1/original-functions.inc')
        report['full_fallback_input'] = retain(
            FALLBACK, 'linux-reference/include/linux/atomic/atomic-arch-fallback.h')
        assert checked(report['full_fallback_input']['retained']).read_bytes() == FALLBACK.read_bytes()
        plan = generate_plan(report['plan_source_input']['retained']['path'])
        plan_path = output / 'plan.json'
        save(plan_path, plan)
        report['case_plan'] = identity(plan_path)
        frozen.append(report['case_plan'])
        report['subject_source'] = dict(build['source'])
        report['subject_source_retained'] = retain(build['source_input']['retained']['path'],
                                                   'subject/linux_atomic64_derived_v1.hepta')
        report['subject_admission'] = 'Exact given build/report/library binding; no canonical HIA source whitelist'
        report['source_variation_admitted_for_behavioral_controls'] = True
        report['build_profile_qualification'] = build['compiler_qualification']
        report['abi_input'] = retain(ABI, 'source/linux-atomic64-derived-v1-abi.json')
        abi = read(report['abi_input']['retained']['path'])
        assert [row['symbol'] for row in abi['exports']] == list(PUBLIC)
        assert [len(row['arguments']) for row in abi['exports']] == [
            1 if op in UNARY else 2 for op in range(6)]
        report['subject_text_input'] = retain(build['library_text']['path'], 'subject/library.text')
        text_bytes, _, _ = elf_text(report['library_input']['retained']['path'], 'f0')
        assert text_bytes == checked(report['subject_text_input']['retained']).read_bytes()
        headers = {}
        for name, (tree, expected) in HEADERS.items():
            source = ROOT / 'tests/linux_reference' / tree / name
            assert identity(source)['sha256'] == expected, source
            headers[name] = retain(source, 'linux-reference/' + name)
        report['linux_original_headers'] = headers
        shim_root = output / 'host-transport'
        shim_records = {}
        for name, body in SHIMS.items():
            path = shim_root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('x') as stream:
                stream.write(body)
            shim_records[name] = identity(path)
            frozen.append(shim_records[name])
        report['host_transport_shims'] = shim_records
        report['reference_contract'] = dict(
            original_header_bytes_unchanged=True, full_original_headers_included=True,
            linux_functions_called=[row['linux'] for row in abi['exports']],
            scalar_transport='memcpy identical u64 bits into s64; signed arithmetic uses -fwrapv',
            configuration={'CONFIG_64BIT': 1, 'CONFIG_X86_64': 1, 'CONFIG_X86_32': 'undefined'},
            lock_prefix='lock; ', ordinary_owned_rw_memory_only=True,
            python_atomic_operation_reference=False, eight_native_pthreads=True,
            void_returns_adapted_to_zero=True,
            exact_fallback_bodies=ORIGINAL_FUNCTIONS,
            selected_original_branches=abi['selected_original_branches'],
            all_non_counter_bytes_compared=True,
            internal_cas_retry_counts_claimed=False)
        cc, nm, objdump = (Path(shutil.which(name)).resolve(strict=True)
                           for name in ('cc', 'nm', 'objdump'))
        report['reference_tools'] = {name: identity(path) for name, path in
                                     (('cc', cc), ('nm', nm), ('objdump', objdump))}
        frozen.extend(report['reference_tools'].values())
        reference = output / 'linux-atomic64-derived-reference.so'
        original_include = output / 'inputs/linux-reference'
        run('compile-original-linux-reference',
            [cc, '-std=gnu11', '-O2', '-fwrapv', '-fno-strict-aliasing', '-fPIC',
             '-fno-ipa-icf', '-shared', '-pthread', '-Wl,-z,noexecstack', '-Wl,-z,defs',
             '-Wall', '-Wextra', '-Werror', '-I', shim_root,
             '-I', original_include / 'arch/x86/include', '-I', original_include / 'include',
             '-o', reference, report['transport_input']['retained']['path']],
            c_compiler=True)
        report['reference_library'] = identity(reference)
        frozen.append(report['reference_library'])
        export_command = run('reference-exports', [nm, '-D', '--defined-only', '--format=posix', reference])
        exports = {row.split()[0] for row in checked(export_command['stdout']).read_text().splitlines()
                   if row.split()}
        required = {'oracle_' + name for name in PUBLIC} | {'transport_parallel'}
        assert required <= exports
        assembly_command = run('reference-disassembly', [objdump, '-d', '-M', 'intel', reference])
        assembly = checked(assembly_command['stdout']).read_text()
        for opcode in ('xadd', 'cmpxchg', 'and'):
            assert re.search(r'\block\s+' + opcode + r'\b', assembly), opcode
        reference_text, _, _ = elf_text(reference, 'oracle_f0')
        reference_text_path = output / 'reference.file.text'
        reference_text_path.write_bytes(reference_text)
        report['reference_library_text'] = identity(reference_text_path)
        frozen.append(report['reference_library_text'])
        report['reference_public_exports'] = sorted(required)
        for row in frozen:
            checked(row)
        configuration = dict(output=str(output), test_driver=report['test_driver']['retained'],
                             subject_text=report['subject_text_input']['retained'],
                             subject_library=report['library_input']['retained'],
                             reference_library=report['reference_library'], case_plan=report['case_plan'])
        config_path = output / 'worker-config.json'
        save(config_path, configuration)
        report['worker_configuration'] = identity(config_path)
        worker_command = run('native-worker',
                             [sys.executable, '-I', '-S', '-B', report['test_driver']['retained']['path'],
                              '--worker', config_path], timeout=180, check=False)
        worker_path = output / 'worker-result.json'
        if worker_path.exists():
            execution = read(worker_path)
            report['execution'] = execution
            report['worker_result'] = identity(worker_path)
            report['native_call_count_known'] = execution['native_call_count_known']
            if report['native_call_count_known'] is True:
                report['native_subject_calls'] = execution['native_subject_calls']
                report['native_reference_calls'] = execution['native_reference_calls']
            else:
                report['partial_completed_subject_returns'] = execution['native_subject_calls']
                report['partial_completed_reference_returns'] = execution['native_reference_calls']
                report['native_subject_calls'] = None
                report['native_reference_calls'] = None
            report['native_execution_outcome'] = execution['status']
            report['behavioral_mismatch'] = execution['behavioral_mismatch']
        if worker_path.exists():
            persisted = verify_execution(output, report['execution'], configuration)
            readback_path = output / 'readback.json'
            save(readback_path, persisted)
            report['independent_return_record_readback'] = identity(readback_path)
            report['independent_return_counts'] = persisted
            worker_summary = json.loads(checked(worker_command['stdout']).read_text())
            assert worker_summary == {key: report['execution'][key] for key in worker_summary}
            assert checked(report['execution']['case_stream']).is_relative_to(output)
            for observation in report['execution']['loaded_text_observations']:
                assert checked(observation['loaded_text']).is_relative_to(output)
            for observation in report['execution']['concurrent_observations']:
                for implementation in ('reference', 'subject'):
                    assert checked(observation[implementation]['return_values']).is_relative_to(output)
        assert worker_command['exit_code'] == 0 and report['execution']['status'] == 'PASS'
        checked(report['worker_configuration'])
        assert identity(__file__) == report['test_driver']['original']
        report['status'] = 'PASS'
    except BaseException as error:
        report.update(error=repr(error), traceback=traceback.format_exc())
    finally:
        try:
            for row in frozen:
                checked(row)
            if build is not None:
                assert admit(build_path, library) == build
            report['final_custody_readback_completed'] = True
        except BaseException as error:
            report['status'] = 'FAIL'
            report['final_custody_readback_completed'] = False
            report['custody_error'] = repr(error)
        snapshot()
    print(json.dumps({key: report[key] for key in
                      ('status', 'native_subject_calls', 'native_reference_calls',
                       'native_call_count_known', 'hia_compiler_invocations',
                       'reference_c_compiler_invocations', 'guest_executions')}, sort_keys=True))
    return 0 if report['status'] == 'PASS' else 1



if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--worker':
        raise SystemExit(worker(Path(sys.argv[2])))
    if sys.argv[1:] == ['--source-check']:
        print(json.dumps(source_check(), sort_keys=True))
        raise SystemExit(0)
    raise SystemExit(main())

