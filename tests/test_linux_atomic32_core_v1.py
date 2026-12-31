#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare an already-built HIA atomic32 core library with retained Linux C.

All subject addresses are owned aligned ordinary RW memory. Native pthreads
call real function pointers; this driver compiles only the original C oracle.
No guest, HIA compilation, LKMM proof, or production integration is performed.
"""
from __future__ import annotations
import argparse
import ctypes as C
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import random
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import time
import traceback
import types

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic32 core native checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
WIRE = (1 << 64) - 1
WORD = (1 << 32) - 1
SIGN = 1 << 31
PROFILE = 'hepta.hia.program.kcas32.v1'
PROVIDER = ROOT / 'tools/qualify_hia_kernel_cas32_v1.py'
PROVIDER_READER = ROOT / 'tests/read_kernel_cas32_native_v1.py'
PROVIDER_READER_SHA256 = 'f03a313d3c5ca764c1c10d0ca641e5518a36bfa59941be8a17cdb6d184296b43'
PUBLIC = tuple('f' + str(i) for i in range(23))
UNARY = {0, 5, 6, 7, 8}
VOID = {1, 2, 3, 5, 6, 17, 19, 21}
BOOLEAN = {4, 7, 8, 9, 15}
TRANSPORT = ROOT / 'tests/linux_atomic32_core_native_transport_v1.c'
ABI = ROOT / 'compatibility/linux-atomic32-core-v1-abi.json'
HEADERS = {
    'arch/x86/include/asm/atomic.h': ('atomic32_core_v1_locked', '1ba1e1ef1403c9be2f00494c1ba22cff87044d442ef90a5da18a863877e88b18'),
    'arch/x86/include/asm/atomic64_64.h': ('atomic64_core_v1_locked', 'c7fb549ab4c2342114f9a4b097b175071c8a9926d1192da03f0e718928267757'),
    'arch/x86/include/asm/cmpxchg.h': ('atomic64_core_v1_locked', '70dc12e5c2f1bf7b3ff0fcc4f7bf908a9d2a79786ef86d8b3ba71c3e04d3ec9c'),
    'arch/x86/include/asm/cmpxchg_64.h': ('atomic64_core_v1_locked', 'e390dafe7620dbd75eae8965f01916696f5bea936f1de85f5c32a64ca517a816'),
    'arch/x86/include/asm/rmwcc.h': ('atomic_bitops_v1_locked', '648f796b6b047f14e3a7beb58d80793dd03b4e6d8c437ecbd5abcdfbd2f6a891'),
    'include/linux/args.h': ('atomic_bitops_v1_locked', '7b9a0b517d98542fedb701fe867d1902db041c3d7c50f95cffabbf04a253d1fd'),
}
SHIMS = {
    'linux/compiler.h': '''/* Explicit userspace compiler environment; no Linux body replacement. */
#ifndef HK_ATOMIC32_COMPILER_TRANSPORT
#define HK_ATOMIC32_COMPILER_TRANSPORT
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
    'linux/types.h': '''/* Exact host scalar/atomic32 layout transport for x86-64 LP64. */
#ifndef HK_ATOMIC32_TYPES_TRANSPORT
#define HK_ATOMIC32_TYPES_TRANSPORT
/* GNU pthread/sched headers require the host Linux UAPI __u and __s types. */
#include_next <linux/types.h>
#include <stdint.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t s64;
typedef unsigned __int128 u128;
typedef struct { int counter; } atomic_t;
/* atomic.h also includes the complete atomic64_64.h dependency. */
typedef struct { s64 counter; } atomic64_t;
#endif
''',
    'asm/barrier.h': '''/* The retained atomic.h includes this environment header.
 * None of its selected 23 wrapper bodies references a barrier definition.
 * No additional ordering primitive or CPU feature is fabricated here.
 */
''',
    'asm/alternative.h': '''/* Explicit locked coherent-RAM transport. */
#ifndef LOCK_PREFIX
#define LOCK_PREFIX "lock; "
#endif
''',
    'asm/cpufeatures.h': '''/* No CPU-feature helper is called by the selected 23 wrappers.
 * No boot_cpu_has value or cmpxchg128 capability is supplied or asserted.
 */
''',
}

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
    destination.chmod(Path(original['path']).stat().st_mode & 0o777)
    retained = identity(destination)
    assert same_payload(original, retained)
    return dict(original=original, retained=retained)


def provider_admission(directory, validator_path=PROVIDER):
    """Read a complete CAS32 qualification; this must never invoke a compiler."""
    directory = Path(directory).resolve(strict=True)
    validator_path = Path(validator_path).resolve(strict=True)
    before = identity(validator_path)
    raw = validator_path.read_bytes()
    assert sha(raw) == before['sha256'] and len(raw) == before['bytes']
    validator = types.ModuleType('heptakernel_atomic32_native_provider')
    validator.__file__ = str(validator_path)
    exec(compile(raw, str(validator_path), 'exec', dont_inherit=True), validator.__dict__)
    assert callable(getattr(validator, 'validate_compiler', None))
    admission = validator.validate_compiler(directory)
    assert admission['status'] == 'PASS' and admission['profile'] == PROFILE
    assert admission['new_compiler_invocations'] == 0
    assert admission['new_native_subject_invocations'] == 0
    for key, name in (('compiler', 'compiler'), ('qualification_report', 'qualification.json'),
                      ('evidence_index', 'evidence-index.json')):
        record = admission[key]
        assert record['path'] == name
        actual = identity(directory / name)
        assert same_payload(actual, record)
        payload = (directory / name).read_bytes()
        assert hashlib.sha1(b'blob ' + str(len(payload)).encode() + b'\0' + payload).hexdigest() == record['git_blob_sha1']
    assert admission['compiler_sha256'] == admission['compiler']['sha256']
    assert identity(validator_path) == before
    return admission


def admit(build_path, library, compiler_directory):
    """Admit an exact CAS32 build, including deliberate source-level controls."""
    report = read(build_path)
    assert report['schema'] == 'heptakernel.linux-atomic32-core-build.v1'
    assert report['status'] == 'PASS' and report['hia_compiler_invocations'] == 2
    assert report['native_subject_calls'] == report['guest_executions'] == 0
    assert report['profile'] == PROFILE
    assert report['public_exports'] == list(PUBLIC) and report['locked_cmpxchg_sites'] == 12
    assert report['locked_cmpxchg_operand_bits'] == 32
    assert report['cas_return_normalization_sites'] == 12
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
                                      'original_validator', 'qualification_report', 'evidence_index')]
    assert set(report['provider_inputs']) == set(report['provider_file_inventory'])
    pairs.extend(report['provider_inputs'].values())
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
    current = provider_admission(compiler_directory)
    assert current == report['compiler_admission'] == report['compiler_qualification']
    assert same_payload(identity(PROVIDER), report['original_validator']['retained'])
    assert report['retained_provider_admission_equal'] is True
    assert provider_admission(build_root / 'inputs/compiler-provider') == current
    assert Path(report['compiler_directory']).is_absolute()
    assert report['compiler']['path'] == str(Path(report['compiler_directory']) / 'compiler')
    assert same_payload(report['compiler'], current['compiler'])
    assert report['qualification_report'] == report['provider_inputs']['qualification.json']
    assert report['evidence_index'] == report['provider_inputs']['evidence-index.json']
    assert identity(PROVIDER_READER)['sha256'] == PROVIDER_READER_SHA256
    # Deliberately no canonical HIA source whitelist: behavioral controls run.
    return report


class Request(C.Structure):
    _fields_ = [(name, C.c_uint64) for name in
                ('function', 'operation', 'mode', 'slot', 'iterations',
                 'initial', 'token_base', 'attempts_limit')] + [
                    ('operand', C.c_uint64 * 8), ('expected_slot', C.c_uint64 * 8)]


class Counts(C.Structure):
    _fields_ = [(name, C.c_uint64) for name in
                ('returned', 'zero', 'one', 'other', 'cas_success', 'cas_failure',
                 'completed', 'exhausted', 'expected_errors')]


class OwnedWords:
    words = 17
    base_index = 8

    def __init__(self):
        self.page = mmap.PAGESIZE
        assert self.page >= 1024 and self.page % 8 == 0
        self.mapping = mmap.mmap(-1, self.page * 3, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        self.anchor = (C.c_ubyte * (self.page * 3)).from_buffer(self.mapping)
        self.address = C.addressof(self.anchor)
        self.center = self.address + self.page
        self.select_offset(64)
        libc = C.CDLL(None, use_errno=True)
        libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        libc.mprotect.restype = C.c_int
        assert libc.mprotect(self.address, self.page, 0) == 0, C.get_errno()
        assert libc.mprotect(self.center + self.page, self.page, 0) == 0, C.get_errno()

    def select_offset(self, offset):
        assert offset in (64, 68)
        self.data_offset = offset
        self.data = self.center + offset
        self.base = self.word_address(self.base_index)
        assert self.base % 4 == 0

    def word_address(self, index):
        assert 0 <= index < self.words
        return self.data + 4 * index

    def reset(self, words):
        assert len(words) == self.words and all(0 <= value <= WORD for value in words)
        raw = struct.pack('<17I', *words)
        C.memset(self.center, 0xa5, self.page)
        C.memmove(self.data, raw, len(raw))
        return self.snapshot()

    def snapshot(self):
        return C.string_at(self.center, self.page)

    def values(self):
        return struct.unpack('<17I', C.string_at(self.data, 4 * self.words))

    def neighbors(self, before, after, selected):
        assert len(before) == len(after) == self.page
        allowed = set()
        for index in selected:
            assert 0 <= index < self.words
            first = self.data_offset + 4 * index
            allowed.update(range(first, first + 4))
        return all(a == b for i, (a, b) in enumerate(zip(before, after)) if i not in allowed)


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
    fd = os.memfd_create('heptakernel-atomic32-' + label, flags)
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


def call(function, op, owner, operand, expected, replacement):
    if op in UNARY:
        return int(function(owner.base))
    if op == 1:
        return int(function(owner.base, operand))
    if op == 14:
        return int(function(owner.base, expected, replacement))
    if op == 15:
        return int(function(owner.base, owner.word_address(0), replacement))
    if op == 16:
        return int(function(owner.base, replacement))
    return int(function(operand, owner.base))

def worker(config_path):
    config = read(config_path)
    output = Path(config['output'])
    for key in ('test_driver', 'subject_library', 'subject_text', 'reference_library',
                'provider_validator', 'provider_reader'):
        checked(config[key])
    assert config['provider_reader']['sha256'] == PROVIDER_READER_SHA256
    assert provider_admission(config['provider_directory'], config['provider_validator']['path']) == config['provider_admission']
    assert C.sizeof(Request) == 192 and C.sizeof(Counts) == 72
    sealed = {}
    for label in ('subject', 'reference'):
        sealed[label] = sealed_image(config[label + '_library']['path'], label)
    subject = C.CDLL('/proc/self/fd/' + str(sealed['subject'][0]), mode=os.RTLD_LOCAL)
    reference = C.CDLL('/proc/self/fd/' + str(sealed['reference'][0]), mode=os.RTLD_LOCAL)
    subjects, originals = [], []
    for op, name in enumerate(PUBLIC):
        arity = 1 if op in UNARY else 3 if op in (14, 15) else 2
        for library, symbol, target in ((subject, name, subjects),
                                        (reference, 'oracle_' + name, originals)):
            function = getattr(library, symbol)
            function.argtypes = [C.c_uint64] * arity
            function.restype = C.c_uint64
            target.append(function)
    parallel = reference.transport_parallel
    parallel.argtypes = [C.POINTER(Request), C.POINTER(C.c_uint64),
                        C.c_uint64, C.POINTER(Counts)]
    parallel.restype = C.c_int
    mixed = reference.transport_set_rmw
    mixed.argtypes = [C.c_uint64, C.c_uint64, C.c_uint64,
                     C.POINTER(C.c_uint64), C.POINTER(Counts)]
    mixed.restype = C.c_int
    actual_owner, reference_owner = OwnedWords(), OwnedWords()
    result = dict(schema='heptakernel.linux-atomic32-core-native-worker.v1', status='FAIL',
                  native_subject_calls=0, native_reference_calls=0,
                  native_call_count_known=True, sequential_cases=0,
                  sequential_attempts=0, sequential_return_comparisons=0,
                  concurrent_trials=0, mixed_set_rmw_trials=0,
                  per_export_subject_returns=[0] * 23, per_export_reference_returns=[0] * 23,
                  concurrent_observations=[], mixed_set_rmw_observations=[],
                  behavioral_mismatch=False, eight_native_pthreads=True,
                  mixed_set_rmw_native_pthreads=2, python_callbacks_in_native_threads=False,
                  internal_hia_cas_retries_counted=False, loaded_text_observations=[],
                  sealed_images=[sealed[label][2] for label in ('subject', 'reference')])
    events = (output / 'cases.jsonl').open('x')
    last_before = None

    def emit(row):
        events.write(json.dumps(row, sort_keys=True) + '\n')
        events.flush()

    def pending(row):
        save(output / 'pending-case.json',
             dict(row, completed_subject_calls_before=result['native_subject_calls'],
                  completed_reference_calls_before=result['native_reference_calls']))

    def account(which, op, count):
        assert count >= 0
        result['native_' + which + '_calls'] += count
        result['per_export_' + which + '_returns'][op] += count

    def records(rows):
        return [{name: int(getattr(row, name)) for name, _ in Counts._fields_}
                for row in rows]

    def totals(rows):
        return {name: sum(int(getattr(row, name)) for row in rows)
                for name, _ in Counts._fields_}

    def check(condition, description, row):
        if not condition:
            result['behavioral_mismatch'] = True
            result['first_failure'] = dict(row, reason=description)
            if last_before is not None:
                (output / 'failure-before.bin').write_bytes(last_before)
            (output / 'failure-subject.bin').write_bytes(actual_owner.snapshot())
            (output / 'failure-reference.bin').write_bytes(reference_owner.snapshot())
            raise AssertionError(description)

    def words_for(value, expected=0):
        words = [((i + 1) * 0x9e3779b97f4a7c15 ^ 0xc65d8ab31472e901) & WORD
                 for i in range(OwnedWords.words)]
        words[8], words[0] = value & WORD, expected & WORD
        return words

    def capture_text(stage):
        for label, library, path, symbol in (
                ('subject', subject, config['subject_library']['path'], 'f0'),
                ('reference', reference, config['reference_library']['path'], 'oracle_f0')):
            observation = loaded_text(library, path, symbol,
                                      output / (label + '.loaded-' + stage + '.text'), sealed[label][2])
            observation.update(label=label, stage=stage)
            if label == 'subject':
                assert same_payload(observation['loaded_text'], config['subject_text'])
            result['loaded_text_observations'].append(observation)

    try:
        capture_text('before')
        patterns = (0, 1, 2, 0x7fff, 0x8000, 0xffff, 0x10000,
                    SIGN - 2, SIGN - 1, SIGN, SIGN + 1, WORD - 1, WORD,
                    0xaaaaaaaa, 0x55555555, 0x8123fedc)
        rng = random.Random(0x41544f4d49433332)

        def sequential_cases():
            # The first two calls execute each deliberate source-level defect.
            yield dict(kind='control-sensitive', op=12, old=0x8123fedc,
                       operand=7, expected=0, replacement=0)
            yield dict(kind='control-sensitive', op=15, old=0x8123fedc,
                       operand=0, expected=0x8123fedd, replacement=0xfedcba98)
            for op in range(23):
                for old_index, old in enumerate(patterns):
                    for operand_index, operand in enumerate((0,) if op in UNARY else patterns):
                        for match in ((True, False) if op in (14, 15) else (False,)):
                            expected = old if match else old ^ SIGN
                            expected |= 0xb6b6f00d00000000 if old_index & 1 else 0
                            value_wire = operand | (0xa5a5f00d00000000 if operand_index & 1 else 0)
                            replacement = operand | (0xc3c35aa500000000 if (old_index + operand_index) & 1 else 0)
                            yield dict(kind='boundary', op=op, old=old, operand=value_wire,
                                       expected=expected, replacement=replacement)
                for _ in range(128):
                    old = rng.getrandbits(32)
                    expected = old if rng.getrandbits(1) else old ^ (1 << rng.randrange(32))
                    expected |= rng.getrandbits(32) << 32
                    yield dict(kind='random', op=op, old=old, operand=rng.getrandbits(64),
                               expected=expected, replacement=rng.getrandbits(64))

        for number, case in enumerate(sequential_cases()):
            op = case['op']
            actual_owner.select_offset(64 + 4 * (number & 1))
            reference_owner.select_offset(actual_owner.data_offset)
            words = words_for(case['old'], case['expected'])
            last_before = actual_owner.reset(words)
            assert reference_owner.reset(words) == last_before
            row = dict(case, case=number, export=PUBLIC[op], input_words=[hex(x) for x in words],
                       word_data_offset=actual_owner.data_offset, counter_bytes=4, expected_bytes=4,
                       subject_slot_address=actual_owner.base, reference_slot_address=reference_owner.base)
            pending(row)
            result['sequential_attempts'] += 1
            expected = call(originals[op], op, reference_owner, case['operand'],
                            case['expected'], case['replacement'])
            account('reference', op, 1)
            observed = call(subjects[op], op, actual_owner, case['operand'],
                            case['expected'], case['replacement'])
            account('subject', op, 1)
            aa, rr = actual_owner.snapshot(), reference_owner.snapshot()
            row.update(actual=observed, expected_return=expected,
                       subject_after_sha256=sha(aa), reference_after_sha256=sha(rr))
            emit(row)
            check(observed == expected, 'Native return differs from original Linux C', row)
            check(aa == rr, 'Native memory differs from original Linux C', row)
            selected = set() if op == 0 else {8}
            if op == 15:
                selected.add(0)
                success = (case['expected'] & WORD) == case['old']
                check(observed == int(success), 'Strong try_cmpxchg success result differs', row)
                after_expected = actual_owner.values()[0]
                check(after_expected == ((case['expected'] & WORD) if success else case['old']),
                      'try_cmpxchg expected word was not preserved or refreshed', row)
            check(actual_owner.neighbors(last_before, aa, selected) and
                  reference_owner.neighbors(last_before, rr, selected),
                  'Sequential neighbor or guard bytes changed', row)
            if op in VOID:
                check(observed == 0, 'A Linux void wrapper returned nonzero', row)
            if op in BOOLEAN:
                check(observed in (0, 1), 'A Linux Boolean result was not normalized', row)
            result['sequential_cases'] += 1
            result['sequential_return_comparisons'] += 1

        iterations = 257
        total = 8 * iterations
        masks = [1 << bit for bit in (0, 1, 7, 8, 15, 16, 30, 31)]
        trials = []
        for op in range(23):
            if op == 0:
                trials.append(dict(op=op, name='stable-read', initial=0x8123fedc))
            elif op == 1:
                trials.append(dict(op=op, name='same-value-set', initial=WORD, operand=0x8123fedc))
            elif op in (2, 3, 5, 6, 10, 11, 12, 13):
                trials.append(dict(op=op, name='wrap-arithmetic',
                                   initial=total // 2 if op in (3, 6, 11, 13) else WORD - total // 2,
                                   operand=1))
            elif op in (4, 7):
                trials.append(dict(op=op, name='one-zero-result', initial=total // 2, operand=1))
            elif op == 8:
                trials.append(dict(op=op, name='one-zero-result', initial=(-total // 2) & WORD))
            elif op == 9:
                trials.append(dict(op=op, name='sign-boundary', initial=SIGN - total // 2, operand=1))
                trials.append(dict(op=op, name='zero-boundary', initial=(-total // 2) & WORD, operand=1))
            elif op in (14, 15):
                trials.append(dict(op=op, name='one-cas-winner', initial=0, operand=0, iterations=1))
                trials.append(dict(op=op, name='cas-retry-increment', initial=WORD - total // 2, mode=1))
            elif op == 16:
                trials.append(dict(op=op, name='unique-exchange-tokens', initial=WORD))
            elif op in (17, 18):
                trials.append(dict(op=op, name='independent-and-bits', initial=WORD,
                                   operands=[WORD ^ mask for mask in masks]))
            else:
                trials.append(dict(op=op, name='independent-or-xor-bits', initial=0,
                                   operands=masks))

        for trial_index, spec in enumerate(trials):
            op = spec['op']
            n = spec.get('iterations', iterations)
            count = 8 * n
            initial = spec['initial']
            operands = spec.get('operands', [spec.get('operand', 0)] * 8)
            mode = spec.get('mode', 0)
            row = dict(kind='parallel', trial=trial_index, export=PUBLIC[op], threads=8,
                       name=spec['name'], initial=initial, operands=operands,
                       iterations_per_thread=n, mode=mode, maximum_attempts_per_thread=500000)
            pending(row)
            actual_owner.select_offset(64 + 4 * (trial_index & 1))
            reference_owner.select_offset(actual_owner.data_offset)
            row.update(word_data_offset=actual_owner.data_offset, counter_bytes=4, expected_bytes=4)
            words = words_for(initial)
            if op == 15:
                words[9:17] = [initial] * 8
            last_before = actual_owner.reset(words)
            assert reference_owner.reset(words) == last_before
            captured = []

            for which, funcs, owner in (('reference', originals, reference_owner),
                                       ('subject', subjects, actual_owner)):
                counts = (Counts * 8)()
                values = (C.c_uint64 * count)(*[0xd15ea5e0bad0cafe] * count)
                request = Request()
                request.function = C.cast(funcs[op], C.c_void_p).value
                request.operation, request.mode, request.slot = op, mode, owner.base
                request.iterations, request.initial = n, initial
                request.token_base, request.attempts_limit = 0x40000000, 500000
                for thread in range(8):
                    request.operand[thread] = operands[thread]
                    request.expected_slot[thread] = owner.word_address(9 + thread)
                code = parallel(C.byref(request), values, count, counts)
                if code:
                    result['native_call_count_known'] = False
                    raise RuntimeError((which, 'pthread transport failed', code))
                aggregate = totals(counts)
                account(which, op, aggregate['returned'])
                returned_values = list(values)
                returns_file = output / ('parallel-%02d-%s.returns.u64le' % (trial_index, which))
                returns_file.write_bytes(struct.pack('<' + str(count) + 'Q', *returned_values))
                after = owner.snapshot()
                entry = dict(implementation=which, counts=aggregate, threads=records(counts),
                             return_values=identity(returns_file), final_words=list(owner.values()),
                             after_sha256=sha(after), function_address=request.function,
                             slot_address=owner.base, expected_slot_addresses=list(request.expected_slot))
                captured.append(entry)
                emit(dict(row, observation=entry))
                if aggregate['exhausted']:
                    result['bounded_progress_inconclusive'] = True
                    raise RuntimeError('Bounded external CAS retries exhausted; no fairness conclusion')
                check(aggregate['expected_errors'] == 0,
                      'Native try_cmpxchg failed its private expected-word contract', dict(row, **entry))
                check(aggregate['completed'] == count and
                      all(item.completed == n for item in counts),
                      'A pthread did not complete every requested operation', dict(row, **entry))
                check(aggregate['returned'] == aggregate['zero'] + aggregate['one'] + aggregate['other'],
                      'Returned-call accounting is inconsistent', dict(row, **entry))
                selected = set() if op == 0 else {8}
                if op == 15:
                    selected.update(range(9, 17))
                check(owner.neighbors(last_before, after, selected),
                      'Concurrent neighbor or guard bytes changed', dict(row, **entry))
                final = owner.values()[8]
                if mode:
                    check(aggregate['cas_success'] == count and
                          aggregate['cas_failure'] + count == aggregate['returned'],
                          'External CAS retry accounting is inconsistent', dict(row, **entry))
                    check(sorted(returned_values) == sorted((initial + i) & WORD for i in range(count)) and
                          final == (initial + count) & WORD,
                          'CAS retry success values were lost, repeated, or incorrectly updated',
                          dict(row, **entry))
                    continue

                check(aggregate['returned'] == count and all(item.returned == n for item in counts),
                      'Actual returns differ from the bounded parallel request', dict(row, **entry))
                if op in VOID:
                    check(all(value == 0 for value in returned_values),
                          'Concurrent Linux void wrapper returned nonzero', dict(row, **entry))
                if op in BOOLEAN:
                    check(aggregate['other'] == 0,
                          'Concurrent Linux Boolean result was not normalized', dict(row, **entry))
                if op == 0:
                    check(final == initial and returned_values == [initial] * count,
                          'Stable atomic read changed memory or value', dict(row, **entry))
                elif op == 1:
                    check(final == operands[0], 'Concurrent set did not install its value', dict(row, **entry))
                elif op in (2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13):
                    sign = -1 if op in (3, 4, 6, 7, 11, 13) else 1
                    states = [(initial + sign * i) & WORD for i in range(count + 1)]
                    check(final == states[-1], 'Concurrent arithmetic lost an update', dict(row, **entry))
                    if op in (4, 7, 8):
                        check(aggregate['one'] == sum(value == 0 for value in states[1:]),
                              'Zero-result Boolean distribution differs', dict(row, **entry))
                    elif op == 9:
                        check(aggregate['one'] == sum(bool(value & SIGN) for value in states[1:]),
                              'Signed-result Boolean distribution differs', dict(row, **entry))
                    elif op in (10, 11, 12, 13):
                        required = states[1:] if op in (10, 11) else states[:-1]
                        check(sorted(returned_values) == sorted(required),
                              'Atomic old/new return multiset lost or repeated a value', dict(row, **entry))
                elif op in (14, 15):
                    tokens = [request.token_base + i + 1 for i in range(8)]
                    check(aggregate['cas_success'] == 1 and aggregate['cas_failure'] == 7,
                          'Strong CAS race did not have exactly one winner', dict(row, **entry))
                    winners = [i for i, value in enumerate(returned_values)
                               if value == (initial if op == 14 else 1)]
                    check(len(winners) == 1 and final == tokens[winners[0]],
                          'Strong CAS winner token differs from the final counter', dict(row, **entry))
                    if op == 14:
                        check(sorted(returned_values) == sorted([initial] + [final] * 7),
                              'Failed cmpxchg did not return the observed winner', dict(row, **entry))
                    else:
                        expected_words = [initial if i == winners[0] else final for i in range(8)]
                        check(list(owner.values()[9:17]) == expected_words,
                              'Strong try_cmpxchg did not preserve success and refresh failures',
                              dict(row, **entry))
                elif op == 16:
                    tokens = [request.token_base + i + 1 for i in range(count)]
                    check(final in tokens and
                          sorted(returned_values + [final]) == sorted([initial] + tokens),
                          'Atomic exchange lost or repeated a unique token', dict(row, **entry))
                else:
                    union = sum(masks)
                    required_final = WORD ^ union if op in (17, 18) else union
                    check(final == required_final, 'Concurrent bitwise update lost a selected bit',
                          dict(row, **entry))
                    if op in (18, 20, 22):
                        outside = WORD ^ union
                        check(all(value & outside == initial & outside for value in returned_values),
                              'Bitwise old value changed an unselected bit', dict(row, **entry))
                        for thread, mask in enumerate(masks):
                            own = returned_values[thread * n:(thread + 1) * n]
                            expected_ones = 1 if op == 18 else n - 1 if op == 20 else n // 2
                            check(sum(bool(value & mask) for value in own) == expected_ones,
                                  'Per-thread bitwise old-bit sequence differs', dict(row, **entry))
            row.update(reference=captured[0], subject=captured[1])
            if op not in (14, 15, 16):
                check(captured[0]['after_sha256'] == captured[1]['after_sha256'],
                      'Deterministic concurrent memory differs from original Linux C', row)
            result['concurrent_observations'].append(row)
            result['concurrent_trials'] += 1

        for trial in range(64):
            actual_owner.select_offset(64 + 4 * (trial & 1))
            reference_owner.select_offset(actual_owner.data_offset)
            words = words_for(1)
            last_before = actual_owner.reset(words)
            assert reference_owner.reset(words) == last_before
            row = dict(kind='mixed-set-rmw', trial=trial, threads=2, initial=1,
                       operations=['f12(1,slot)', 'f1(slot,0)'],
                       allowed_final_and_old=[[0, 1], [1, 0]], word_data_offset=actual_owner.data_offset,
                       counter_bytes=4)
            pending(row)
            captured = []
            for which, funcs, owner in (('reference', originals, reference_owner),
                                       ('subject', subjects, actual_owner)):
                counts, values = (Counts * 8)(), (C.c_uint64 * 8)()
                code = mixed(C.cast(funcs[12], C.c_void_p).value,
                             C.cast(funcs[1], C.c_void_p).value, owner.base, values, counts)
                if code:
                    result['native_call_count_known'] = False
                    raise RuntimeError((which, 'mixed pthread transport failed', code))
                account(which, 12, int(counts[0].returned))
                account(which, 1, int(counts[1].returned))
                entry = dict(implementation=which, threads=records(counts),
                             fetch_add_old=int(values[0]), set_return=int(values[1]),
                             final_counter=owner.values()[8], after_sha256=sha(owner.snapshot()))
                captured.append(entry)
                emit(dict(row, observation=entry))
                check(counts[0].returned == counts[1].returned == 1 and
                      counts[0].completed == counts[1].completed == 1 and
                      all(item.returned == 0 for item in counts[2:]),
                      'Mixed operation return counts differ', dict(row, **entry))
                check(values[1] == 0 and (owner.values()[8], int(values[0])) in {(0, 1), (1, 0)},
                      'Atomic set/RMW race produced a forbidden result', dict(row, **entry))
                check(owner.neighbors(last_before, owner.snapshot(), {8}),
                      'Mixed set/RMW changed neighbor or guard bytes', dict(row, **entry))
            row.update(reference=captured[0], subject=captured[1])
            result['mixed_set_rmw_observations'].append(row)
            result['mixed_set_rmw_trials'] += 1

        capture_text('after')
        for fd, raw, receipt in sealed.values():
            assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) == receipt['seals'] == 15
            assert os.fstat(fd).st_size == len(raw) and os.pread(fd, len(raw), 0) == raw
        result['complete_sealed_images_unchanged'] = True
        assert provider_admission(config['provider_directory'], config['provider_validator']['path']) == config['provider_admission']
        for key in ('test_driver', 'subject_library', 'subject_text', 'reference_library',
                    'provider_validator', 'provider_reader'):
            checked(config[key])
        check(all(result['per_export_subject_returns']) and all(result['per_export_reference_returns']),
              'A public export was not actually called', dict(kind='final-accounting'))
        assert sum(result['per_export_subject_returns']) == result['native_subject_calls']
        assert sum(result['per_export_reference_returns']) == result['native_reference_calls']
        result['status'] = 'PASS'
    except BaseException as error:
        result.update(error=repr(error), traceback=traceback.format_exc())
    finally:
        events.close()
        try:
            if not any(row['stage'] == 'after' for row in result['loaded_text_observations']):
                capture_text('after')
            for fd, raw, receipt in sealed.values():
                assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) == receipt['seals'] == 15
                assert os.fstat(fd).st_size == len(raw) and os.pread(fd, len(raw), 0) == raw
            result['complete_sealed_images_unchanged'] = True
        except BaseException as error:
            result['status'] = 'FAIL'
            result['image_custody_error'] = repr(error)
        for fd, raw, receipt in sealed.values():
            os.close(fd)
        result['case_stream'] = identity(output / 'cases.jsonl')
        save(output / 'worker-result.json', result)
    print(json.dumps({key: result[key] for key in
                      ('status', 'native_subject_calls', 'native_reference_calls',
                       'native_call_count_known', 'sequential_cases', 'concurrent_trials',
                       'mixed_set_rmw_trials', 'behavioral_mismatch')}, sort_keys=True), flush=True)
    return 0 if result['status'] == 'PASS' else 1

def verify_execution(output, execution, config):
    """Recount persisted return records without loading or calling either image."""
    assert execution['schema'] == 'heptakernel.linux-atomic32-core-native-worker.v1'
    assert config['provider_admission']['status'] == 'PASS'
    assert config['provider_admission']['profile'] == PROFILE
    assert config['provider_reader']['sha256'] == PROVIDER_READER_SHA256
    assert execution['native_call_count_known'] is True
    stream_path = checked(execution['case_stream'])
    assert stream_path.is_relative_to(output)
    events = [json.loads(line) for line in stream_path.read_text().splitlines()]
    counts = {side: [0] * 23 for side in ('subject', 'reference')}
    sequential, parallel_seen, mixed_seen = 0, set(), set()
    count_names = [name for name, _ in Counts._fields_]
    for row in events:
        kind = row['kind']
        if kind in ('control-sensitive', 'boundary', 'random'):
            op = row['op']
            assert 0 <= op < 23 and row['export'] == PUBLIC[op] and row['case'] == sequential
            assert 0 <= row['actual'] <= WIRE and 0 <= row['expected_return'] <= WORD
            assert row['counter_bytes'] == row['expected_bytes'] == 4
            assert row['word_data_offset'] == 64 + 4 * (sequential & 1)
            counts['subject'][op] += 1
            counts['reference'][op] += 1
            sequential += 1
            if execution['status'] == 'PASS':
                assert 0 <= row['actual'] <= WORD
                assert row['actual'] == row['expected_return']
                assert row['subject_after_sha256'] == row['reference_after_sha256']
            continue
        assert kind in ('parallel', 'mixed-set-rmw')
        observed = row['observation']
        side = observed['implementation']
        assert side in counts
        thread_rows = observed['threads']
        assert len(thread_rows) == 8
        for thread in thread_rows:
            assert set(thread) == set(count_names)
            assert all(type(value) is int and 0 <= value <= 1000000 for value in thread.values())
            assert thread['returned'] == thread['zero'] + thread['one'] + thread['other']
        if kind == 'mixed-set-rmw':
            key = row['trial'], side
            assert key not in mixed_seen
            mixed_seen.add(key)
            assert thread_rows[0]['returned'] == thread_rows[1]['returned'] == 1
            assert all(thread['returned'] == 0 for thread in thread_rows[2:])
            counts[side][12] += 1
            counts[side][1] += 1
            assert observed['set_return'] == 0
            assert (observed['final_counter'], observed['fetch_add_old']) in {(0, 1), (1, 0)}
            continue
        key = row['trial'], side
        assert key not in parallel_seen
        parallel_seen.add(key)
        op = int(row['export'][1:])
        assert row['export'] == PUBLIC[op]
        aggregate = {name: sum(thread[name] for thread in thread_rows) for name in count_names}
        assert aggregate == observed['counts']
        counts[side][op] += aggregate['returned']
        values_path = checked(observed['return_values'])
        assert values_path.is_relative_to(output)
        raw = values_path.read_bytes()
        n = row['iterations_per_thread']
        assert len(raw) == 8 * 8 * n
        values = [value[0] for value in struct.iter_unpack('<Q', raw)]
        for thread, record in enumerate(thread_rows):
            if row['mode'] == 0:
                returned = values[thread * n:(thread + 1) * n]
                assert record['returned'] == record['completed'] == n
                assert record['zero'] == returned.count(0) and record['one'] == returned.count(1)
                assert record['other'] == n - returned.count(0) - returned.count(1)
            else:
                assert op in (14, 15)
                assert record['cas_success'] == record['completed']
                assert record['cas_success'] + record['cas_failure'] == record['returned']
                if op == 15:
                    assert record['one'] == record['cas_success']
                    assert record['zero'] == record['cas_failure'] and record['other'] == 0
        if execution['status'] == 'PASS':
            assert all(0 <= value <= WORD for value in values)
            assert aggregate['completed'] == 8 * n
            assert aggregate['expected_errors'] == aggregate['exhausted'] == 0
    for side in counts:
        assert counts[side] == execution['per_export_' + side + '_returns']
        assert sum(counts[side]) == execution['native_' + side + '_calls']
    if execution['status'] == 'PASS':
        assert sequential == execution['sequential_cases'] == execution['sequential_return_comparisons'] == 8146
        assert execution['concurrent_trials'] == 26
        assert parallel_seen == {(trial, side) for trial in range(26) for side in counts}
        assert execution['mixed_set_rmw_trials'] == 64
        assert mixed_seen == {(trial, side) for trial in range(64) for side in counts}
    else:
        assert execution['sequential_cases'] <= sequential <= execution['sequential_attempts']
    assert execution['complete_sealed_images_unchanged'] is True
    assert {row['label'] for row in execution['sealed_images']} == {'subject', 'reference'}
    for receipt in execution['sealed_images']:
        assert receipt['seals'] == 15
        assert same_payload(receipt, config[receipt['label'] + '_library'])
    observed_texts = execution['loaded_text_observations']
    assert {(row['label'], row['stage']) for row in observed_texts} == {
        (side, stage) for side in counts for stage in ('before', 'after')}
    for row in observed_texts:
        assert checked(row['loaded_text']).is_relative_to(output)
        assert row['loaded_text']['sha256'] == row['file_text_sha256']
        if row['label'] == 'subject':
            assert same_payload(row['loaded_text'], config['subject_text'])
    return dict(schema='heptakernel.linux-atomic32-core-native-readback.v1', status='PASS',
                functional_status=execution['status'], sequential_return_events=sequential,
                parallel_records=len(parallel_seen), mixed_set_rmw_records=len(mixed_seen),
                per_export_returned=counts, native_subject_calls=sum(counts['subject']),
                native_reference_calls=sum(counts['reference']),
                external_retry_counts_are_returned_thread_counters=True,
                hidden_internal_retry_count_claimed=False, new_native_calls=0)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path, required=True)
    parser.add_argument('--build-report', type=Path, required=True)
    parser.add_argument('--library', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    build_path, library = args.build_report.resolve(strict=True), args.library.resolve(strict=True)
    compiler_directory = args.compiler_dir.resolve(strict=True)
    output = args.output.resolve()
    assert not output.exists() and not output.is_relative_to(ROOT)
    assert not output.is_relative_to(build_path.parent)
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.linux-atomic32-core-native.v1', status='FAIL', commands=[],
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
        build = admit(build_path, library, compiler_directory)
        report['build_report'] = retain(build_path, 'build/report.json')
        report['library_input'] = retain(library, 'subject/linux-atomic32-core.so')
        report['test_driver'] = retain(__file__, 'source/test_linux_atomic32_core_v1.py')
        report['transport_input'] = retain(TRANSPORT, 'source/linux_atomic32_core_native_transport_v1.c')
        report['subject_source'] = dict(build['source'])
        report['subject_source_retained'] = retain(build['source_input']['retained']['path'],
                                                   'subject/linux_atomic32_core_v1.hepta')
        report['subject_admission'] = 'Exact given build/report/library binding; no canonical HIA source whitelist'
        report['source_variation_admitted_for_behavioral_controls'] = True
        report['compiler_directory'] = str(compiler_directory)
        report['build_profile_qualification'] = build['compiler_admission']
        report['provider_validator_input'] = retain(PROVIDER, 'source/qualify_hia_kernel_cas32_v1.py')
        report['provider_reader_input'] = retain(PROVIDER_READER, 'source/read_kernel_cas32_native_v1.py')
        provider_source = build_path.parent / 'inputs/compiler-provider'
        provider_copy = output / 'inputs/compiler-provider'
        provider_copy.mkdir(parents=True, mode=0o700, exist_ok=False)
        provider_copy.chmod(provider_source.stat().st_mode & 0o777)
        for name in build['provider_directory_inventory']:
            path = provider_copy / name
            path.mkdir(parents=True, exist_ok=True)
            path.chmod((provider_source / name).stat().st_mode & 0o777)
        report['provider_inputs'] = {}
        for name in build['provider_file_inventory']:
            original = checked(build['provider_inputs'][name]['retained'])
            assert original == (provider_source / name).resolve(strict=True)
            report['provider_inputs'][name] = retain(original, 'compiler-provider/' + name)
        report['provider_admission'] = provider_admission(
            provider_copy, report['provider_validator_input']['retained']['path'])
        assert report['provider_admission'] == build['compiler_admission']
        report['compiler_profile_qualified'] = True
        report['provider_native_checks_are_preexisting_read_only_evidence'] = True
        report['abi_input'] = retain(ABI, 'source/linux-atomic32-core-v1-abi.json')
        abi = read(report['abi_input']['retained']['path'])
        assert [row['symbol'] for row in abi['exports']] == list(PUBLIC)
        assert [len(row['arguments']) for row in abi['exports']] == [
            1 if op in UNARY else 3 if op in (14, 15) else 2 for op in range(23)]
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
            scalar_transport='low32 u64 wire to uint32_t then memcpy into int; integer results cast uint32_t then u64; -fwrapv',
            configuration={'CONFIG_64BIT': 1, 'CONFIG_X86_64': 1, 'CONFIG_X86_32': 'undefined'},
            lock_prefix='lock; ', ordinary_owned_rw_memory_only=True,
            python_atomic_operation_reference=False, eight_native_pthreads=True,
            mixed_set_rmw_native_pthreads=2, void_returns_adapted_to_zero=True,
            private_expected_word_exclusive_per_caller=True,
            internal_cas_retry_counts_claimed=False,
            finite_external_cas_retry_counts_retained_separately=True)
        cc, nm, objdump = (Path(shutil.which(name)).resolve(strict=True)
                           for name in ('cc', 'nm', 'objdump'))
        report['reference_tools'] = {name: identity(path) for name, path in
                                     (('cc', cc), ('nm', nm), ('objdump', objdump))}
        frozen.extend(report['reference_tools'].values())
        reference = output / 'linux-atomic32-core-reference.so'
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
        required = {'oracle_' + name for name in PUBLIC} | {'transport_parallel', 'transport_set_rmw'}
        assert required <= exports
        assembly_command = run('reference-disassembly', [objdump, '-d', '-M', 'intel', reference])
        assembly = checked(assembly_command['stdout']).read_text()
        for opcode in ('xadd', 'cmpxchg', 'add', 'sub', 'inc', 'dec', 'and', 'or', 'xor'):
            assert re.search(r'\block\s+' + opcode + r'\b', assembly), opcode
        assert re.search(r'\bxchg\s+DWORD PTR', assembly), 'Original atomic exchange missing'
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
                             reference_library=report['reference_library'],
                             provider_directory=str(provider_copy), provider_admission=report['provider_admission'],
                             provider_validator=report['provider_validator_input']['retained'],
                             provider_reader=report['provider_reader_input']['retained'])
        config_path = output / 'worker-config.json'
        save(config_path, configuration)
        report['worker_configuration'] = identity(config_path)
        worker_command = run('native-worker',
                             [sys.executable, '-I', '-S', '-B', report['test_driver']['retained']['path'],
                              '--worker', config_path], timeout=300, check=False)
        worker_path = output / 'worker-result.json'
        if worker_path.exists():
            execution = read(worker_path)
            report['execution'] = execution
            report['worker_result'] = identity(worker_path)
            report['native_call_count_known'] = execution['native_call_count_known']
            if execution['native_call_count_known']:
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
                assert admit(build_path, library, compiler_directory) == build
            if 'provider_admission' in report:
                assert provider_admission(provider_copy, report['provider_validator_input']['retained']['path']) == report['provider_admission']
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
        raise SystemExit(worker(sys.argv[2]))
    raise SystemExit(main())
