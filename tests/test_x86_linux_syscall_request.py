#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native qualification driver for the separate Linux syscall-number adapter.

Authored while the executor was offline: this file is NOT_EXECUTED draft code,
not a qualification receipt. A PASS report requires this driver to run all
native, protected-memory, mutation and restricted Linux-reference checks.
The original full-width IO/PIO owners remain unchanged.
"""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import json
import mmap
import os
from pathlib import Path
import random
import resource
import shutil
import struct
import subprocess
import sys
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_guest_open_pio_native import Model

SOURCE = ROOT / 'src/x86_linux_syscall_request.hepta'
OWNER_SOURCES = {
    'io': ROOT / 'src/x86_vfs_exec_io_syscalls.hepta',
    'pio': ROOT / 'src/x86_vfs_exec_pio_syscalls.hepta',
}
LOCK = ROOT / 'compatibility/hia-toolchain-lock.json'
SHAPES = (128, 128, 0)
U64 = (1 << 64) - 1
PAGE = mmap.PAGESIZE
BASE = 0x600000
PIN_MAGIC = 3544385981132393288
SEED = 20261208032
FILL = bytes([0xA7]) * 128
USER = bytes((19 * i + 7) & 255 for i in range(4096))
ALLOWED_LINUX_LOW32 = frozenset((0, 1, 17, 18, 4095, 0xFFFFFFFF))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def dump(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')


def ensure(condition, detail):
    if not condition:
        raise AssertionError(detail)


def oracle(raw, output, unused):
    """Independent signed integer conversion; no byte-wise extension loop."""
    if tuple(map(len, (raw, output, unused))) != SHAPES:
        return 1, output, unused
    number = int.from_bytes(raw[:4], 'little', signed=True)
    return 0, number.to_bytes(8, 'little', signed=True) + raw[8:], unused


def frame(number, salt=0):
    tail = bytes((29 * i + 11 + salt) & 255 for i in range(120))
    return (number & U64).to_bytes(8, 'little') + tail


def syscall_frame(number, fd=-1, address=0, count=0, offset=0, salt=0):
    result = bytearray(frame(number, salt))
    for at, value in ((24, fd), (32, address), (40, count), (64, offset)):
        struct.pack_into('<Q', result, at, value & U64)
    return bytes(result)


def state_of(model):
    state = model.encode() + struct.pack('<4Q', PIN_MAGIC, 1, 0, 0)
    ensure(len(state) == 9024, 'canonical state plus inactive executable pin')
    return state


class Journal:
    def __init__(self, path):
        self.path = path
        self.stream = path.open('x')
        self.records = 0

    def add(self, **row):
        self.stream.write(json.dumps(row, sort_keys=True) + '\n')
        self.stream.flush()
        self.records += 1

    def close(self):
        self.stream.close()


def protect(address, length, flags):
    function = C.CDLL(None, use_errno=True).mprotect
    function.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    function.restype = C.c_int
    ensure(function(address, length, flags) == 0,
           ('mprotect', address, length, flags, C.get_errno()))


class Guarded:
    """Full accessible-page canaries, RO input, inaccessible leading/trailing pages."""
    def __init__(self, data, readonly=False, start=False):
        self.data = bytes(data)
        self.size = len(self.data)
        self.pages = max(1, (self.size + PAGE - 1) // PAGE)
        self.extent = self.pages * PAGE
        self.total = self.extent + 2 * PAGE
        self.mapping = mmap.mmap(-1, self.total, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        self.base = C.addressof(C.c_char.from_buffer(self.mapping))
        self.middle = self.base + PAGE
        self.ptr = self.middle if start else self.middle + self.extent - self.size
        # A zero-length view points into an inaccessible guard in both placements.
        if not self.size:
            self.ptr = self.middle + self.extent
        C.memset(self.middle, 0xD6, self.extent)
        if self.data:
            C.memmove(self.ptr, self.data, self.size)
        self.before_page = C.string_at(self.middle, self.extent)
        protect(self.base, PAGE, 0)
        protect(self.middle + self.extent, PAGE, 0)
        if readonly:
            protect(self.middle, self.extent, mmap.PROT_READ)

    def read(self):
        return C.string_at(self.ptr, self.size) if self.size else b''

    def verify(self, value):
        expected = bytearray(self.before_page)
        offset = self.ptr - self.middle
        expected[offset:offset + self.size] = value
        ensure(C.string_at(self.middle, self.extent) == bytes(expected),
               'full-page canary or bytes outside declared view changed')

    def close(self):
        protect(self.base, self.total, mmap.PROT_READ | mmap.PROT_WRITE)
        self.mapping.close()


def invoke(fn, parts, readonly=(True, False, False), start=False):
    buffers = []
    try:
        for data, ro in zip(parts, readonly):
            buffers.append(Guarded(data, readonly=ro, start=start))
        result = int(fn(*(x for b in buffers for x in (b.ptr, b.size))))
        after = tuple(b.read() for b in buffers)
        for index, (buf, original, actual) in enumerate(zip(buffers, parts, after)):
            buf.verify(actual)
            if readonly[index]:
                ensure(actual == bytes(original), ('readonly view changed', index))
        # The first view is always the immutable source/request, even if a
        # caller accidentally relaxes a protection flag in a future test.
        ensure(after[0] == bytes(parts[0]), 'immutable input changed')
        return result, after[1], after[2]
    finally:
        for buf in reversed(buffers):
            buf.close()


def normalizer_call(fn, parts, start=False, protect_refusal=True):
    refused = tuple(map(len, parts)) != SHAPES
    return invoke(fn, parts, readonly=(True, bool(refused and protect_refusal), True),
                  start=start)


def elf(path):
    """Read ELF64 LE .text and f0 independently of command-line formatting."""
    data = path.read_bytes()
    ensure(len(data) >= 64 and data[:6] == b'\x7fELF\x02\x01', ('ELF64 LE', str(path)))
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', data)
    ensure(header[2] == 62 and header[11] == 64 and header[12] > 0, 'x86-64 section table')
    offset, size, count, strings = header[6], header[11], header[12], header[13]
    ensure(0 <= strings < count and offset + size * count <= len(data), 'section bounds')
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, offset + size * i)
                for i in range(count)]

    def section_bytes(section):
        at, length = section[4], section[5]
        ensure(at + length <= len(data), ('section file bounds', str(path)))
        return data[at:at + length]

    names = section_bytes(sections[strings])

    def string_at(table, at):
        ensure(0 <= at < len(table), 'string-table offset')
        end = table.find(b'\0', at)
        ensure(end >= at, 'terminated ELF name')
        return table[at:end].decode('ascii')

    labels = [string_at(names, section[0]) for section in sections]
    ensure(labels.count('.text') == 1 and labels.count('.symtab') == 1,
           'one text and symbol table')
    text_index = labels.index('.text')
    text = sections[text_index]
    symbols = sections[labels.index('.symtab')]
    ensure(symbols[9] == 24 and symbols[5] % 24 == 0, 'ELF64 symbol entries')
    ensure(0 <= symbols[6] < count, 'symbol string-table link')
    symbol_strings = section_bytes(sections[symbols[6]])
    entries = []
    raw_symbols = section_bytes(symbols)
    for at in range(0, len(raw_symbols), 24):
        record = struct.unpack_from('<IBBHQQ', raw_symbols, at)
        name = string_at(symbol_strings, record[0])
        if name == 'f0' and record[3] == text_index:
            entries.append(record)
    ensure(len(entries) == 1, 'exactly one defined f0 in .text')
    entry_offset = entries[0][4] - text[3]
    native = section_bytes(text)
    ensure(native and 0 <= entry_offset < len(native), 'entry lies inside complete .text')
    relocation_bytes = sum(s[5] for s in sections if s[1] in (4, 9))
    return dict(data=data, text=native, entry_offset=entry_offset,
                relocation_bytes=relocation_bytes)


def load_native(path):
    path = path.resolve()
    metadata = elf(path)
    lib = C.CDLL(str(path))
    fn = lib.f0
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    fn._hia_library = lib
    address = C.cast(fn, C.c_void_p).value
    loaded = C.string_at(address - metadata['entry_offset'], len(metadata['text']))
    ensure(loaded == metadata['text'], 'complete linked and loaded text differ')
    return fn, dict(shared_sha256=sha(metadata['data']),
                    native_text_sha256=sha(loaded), native_text_bytes=len(loaded),
                    entry_offset=metadata['entry_offset'], loaded_text_identical=True)


def case_rows():
    rng = random.Random(SEED)
    lows = (0, 1, 17, 18, 4095, 0x40000000, 0x40000011,
            0x7FFFFFFE, 0x7FFFFFFF, 0x80000000, 0x80000001,
            0xFFFFFFFE, 0xFFFFFFFF)
    highs = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
    for low in lows:
        for high in highs:
            yield 'low32-high32-matrix', (frame((high << 32) | low), FILL, b'')
    for bit in range(64):
        for number in (1 << bit, U64 ^ (1 << bit)):
            yield 'individual-bits-and-complements', (frame(number, bit), FILL, b'')
    for _ in range(128):
        yield 'random-full-register-frame', (rng.randbytes(128), rng.randbytes(128), b'')
    for byte in (0, 0x55, 0xAA, 0xFF):
        yield 'uniform', (bytes([byte]) * 128, FILL, b'')
    valid = frame(0xAABBCCDD00000011)
    for index in (0, 1):
        for length in (0, 1, 7, 127, 129, 256, 4096):
            parts = [valid, FILL, b'']
            parts[index] = (parts[index] * 33)[:length]
            yield 'shape-' + str(index), tuple(parts)
    for length in (1, 2, 8, 128, 4096):
        yield 'shape-2', (valid, FILL, b'\x59' * length)
    yield 'multiple-shape-errors', (valid[:127], FILL + b'!', b'!')
    yield 'all-empty', (b'', b'', b'')


def guards(fn, journal):
    groups, statuses = {}, {'0': 0, '1': 0}
    count = 0
    for start in (False, True):
        for kind, parts in case_rows():
            expected = oracle(*parts)
            journal.add(kind='attempt', case=kind, placement='start' if start else 'end',
                        raw_hex=parts[0].hex(), request_before_hex=parts[1].hex(),
                        unused_before_hex=parts[2].hex(), shape=list(map(len, parts)))
            actual = normalizer_call(fn, parts, start=start)
            journal.add(kind='returned', case=kind, status=actual[0],
                        expected_status=expected[0], request_after_hex=actual[1].hex(),
                        unused_after_hex=actual[2].hex())
            ensure(actual == expected, ('normalizer versus signed-integer model', kind))
            if actual[0] == 0:
                ensure(actual[1][:4] == parts[0][:4], 'low 32 bits changed')
                ensure(actual[1][8:] == parts[0][8:], 'other 120 register bytes changed')
            groups[kind] = groups.get(kind, 0) + 1
            statuses[str(actual[0])] += 1
            count += 1
    # All three pointers are inaccessible and distinct; no data access can
    # precede the exact shape checks, including enormous declared lengths.
    shapes = [(length, 128, 0) for length in (0, 127, 129, U64)]
    shapes += [(128, length, 0) for length in (0, 127, 129, U64)]
    shapes += [(128, 128, length) for length in (1, 2, 8, U64)]
    shapes += [(0, 0, 0), (U64, U64, U64), (127, 129, 1)]
    memory = mmap.mmap(-1, 3 * PAGE, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    base = C.addressof(C.c_char.from_buffer(memory))
    protect(base, 3 * PAGE, 0)
    try:
        for lengths in shapes:
            journal.add(kind='inaccessible-shape-attempt', shape=list(lengths))
            actual = int(fn(base, lengths[0], base + PAGE, lengths[1],
                            base + 2 * PAGE, lengths[2]))
            journal.add(kind='inaccessible-shape-returned', shape=list(lengths), status=actual)
            ensure(actual == 1, ('inaccessible shape was not refused', lengths, actual))
    finally:
        protect(base, 3 * PAGE, mmap.PROT_READ | mmap.PROT_WRITE)
        memory.close()
    return dict(status='PASS', calls=count, by_status=statuses, groups=groups,
                inaccessible_shape_calls=len(shapes), readonly_raw=True,
                readonly_request_on_refusal=True, zero_length_unused_inaccessible=True,
                complete_page_canaries=True, exact_start_and_end_guards=True,
                other_120_bytes_preserved=True)


def mutations(source):
    """All controls keep accesses inside supplied buffers and must return normally."""
    text = source.decode('utf-8')
    positive = (frame(0xAABBCCDD00000011), FILL, b'')
    negative = (frame(0x1234567880000000), FILL, b'')
    specs = {
        'omit-copy': (
            '  _ = buffer.copy(copy_request,copy_raw,copy_count)\n', '', positive),
        'short-copy': (
            'copy_count:usize = const() {"value":128}',
            'copy_count:usize = const() {"value":127}', positive),
        'preserve-original-high': (
            '  _ = buffer.store(store_request,store_index,store_extension)\n', '', positive),
        'always-zero-extend': (
            'extension:u8 = select(negative,full_byte,zero_byte)',
            'extension:u8 = const() {"value":0}', negative),
        'always-ones-extend': (
            'extension:u8 = select(negative,full_byte,zero_byte)',
            'extension:u8 = const() {"value":255}', positive),
        'use-bit63-instead-of-bit31': (
            'sign_at:usize = const() {"value":3}',
            'sign_at:usize = const() {"value":7}',
            (frame(0x8000000000000011), FILL, b'')),
        'skip-first-extension-byte': (
            'high_begin:usize = const() {"value":4}',
            'high_begin:usize = const() {"value":5}', positive),
        'skip-last-extension-byte': (
            'high_end:usize = const() {"value":8}',
            'high_end:usize = const() {"value":7}', positive),
        'overwrite-first-tail-byte': (
            'high_end:usize = const() {"value":8}',
            'high_end:usize = const() {"value":9}', positive),
        'skip-raw-shape': (
            'raw_exact:bool = compare.eq(raw_length,request_size)',
            'raw_exact:bool = const() {"value":true}',
            (positive[0] + b'!', FILL, b'')),
        'skip-request-shape': (
            'request_exact:bool = compare.eq(request_length,request_size)',
            'request_exact:bool = const() {"value":true}',
            (positive[0], FILL + b'!', b'')),
        'skip-unused-shape': (
            'unused_exact:bool = compare.eq(unused_length,empty_size)',
            'unused_exact:bool = const() {"value":true}',
            (positive[0], FILL, b'!')),
        'wrong-success-status': (
            'okay:u32 = const() {"value":0}',
            'okay:u32 = const() {"value":1}', positive),
        'wrong-refusal-status': (
            'refused:u32 = const() {"value":1}',
            'refused:u32 = const() {"value":0}',
            (positive[0], FILL + b'!', b'')),
    }
    results = {}
    for name, (old, new, parts) in specs.items():
        ensure(text.count(old) == 1, ('exact mutation anchor', name, text.count(old)))
        results[name] = (text.replace(old, new).encode('utf-8'), parts)
    return results


def mutation_check(fn, name, journal):
    _, parts = mutations(SOURCE.read_bytes())[name]
    expected = oracle(*parts)
    journal.add(kind='control-attempt', name=name, shape=list(map(len, parts)),
                raw_hex=parts[0].hex(), request_before_hex=parts[1].hex(),
                unused_before_hex=parts[2].hex())
    # A wrong shape implementation is allowed to write its accessible output
    # here, so the independent refusal oracle can detect it after normal return.
    actual = normalizer_call(fn, parts, protect_refusal=False)
    journal.add(kind='control-returned', name=name, status=actual[0],
                expected_status=expected[0], actual_request_hex=actual[1].hex(),
                expected_request_hex=expected[1].hex(),
                actual_unused_hex=actual[2].hex(), expected_unused_hex=expected[2].hex())
    ensure(actual != expected, ('compiled error escaped independent oracle', name))
    differences = [i for i, (a, b) in enumerate(zip(actual[1], expected[1])) if a != b]
    return dict(status='DETECTED', normal_return=True, name=name,
                actual_status=actual[0], expected_status=expected[0],
                differing_output_bytes=differences, source_readonly_and_unchanged=True,
                unused_unchanged=actual[2] == parts[2], complete_page_canaries=True)


def linux_raw_limited(number):
    """The only raw Linux oracle: invalid fd, NULL, count zero and offset zero."""
    ensure(sys.platform == 'linux' and os.uname().machine == 'x86_64',
           'restricted Linux oracle requires Linux x86-64')
    ensure(0 <= number <= U64 and (number & 0xFFFFFFFF) in ALLOWED_LINUX_LOW32,
           ('number outside explicit raw Linux oracle allowlist', number))
    libc = C.CDLL(None, use_errno=True)
    function = libc.syscall
    function.restype = C.c_long
    C.set_errno(0)
    result = function(C.c_long(C.c_int64(number).value),
                      C.c_ulonglong(U64), C.c_ulonglong(0), C.c_ulonglong(0),
                      C.c_ulonglong(0), C.c_ulonglong(0), C.c_ulonglong(0))
    return -C.get_errno() if result == -1 else int(result)


def owner_call(fn, request, user, state, readonly_user=False, readonly_state=False):
    result, after_user, after_state = invoke(
        fn, (request, user, state),
        readonly=(True, readonly_user, readonly_state), start=False)
    return C.c_int32(result).value, after_user, after_state


def integration(normalize, owners, journal, directory):
    rng = random.Random(SEED + 1)
    highs = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
    highs += tuple(rng.getrandbits(32) for _ in range(8))
    ensure(len(set(highs)) == len(highs), 'independent high32 samples')
    initial = Model()
    ensure(initial.operate(0, 1, 3)[0] == 0, 'open independent model fd zero')
    state = state_of(initial)
    (directory / 'linux-reference-user.bin').write_bytes(USER)
    (directory / 'linux-reference-state.bin').write_bytes(state)
    linux_calls = owner_calls = strict_calls = 0
    for low in (0, 1, 17, 18, 4095, 0xFFFFFFFF):
        for high in highs:
            number = (high << 32) | low
            raw = syscall_frame(number, salt=high & 255)
            expected = oracle(raw, FILL, b'')
            journal.add(kind='linux-reference-attempt', raw_number=number, low32=low,
                        high32=high, raw_hex=raw.hex(), fd=-1, pointer=0, count=0, offset=0)
            observed = normalizer_call(normalize, (raw, FILL, b''))
            ensure(observed == expected, 'normalizer before restricted Linux comparison')
            request = observed[1]
            actual_linux = linux_raw_limited(number)
            desired = -9 if low in (0, 1, 17, 18) else -38
            ensure(actual_linux == desired,
                   ('Linux reference disagrees; do not waive or skip this host', number, actual_linux))
            names = ('io',) if low in (0, 1) else ('pio',) if low in (17, 18) else ('io', 'pio')
            matched = {}
            for name in names:
                actual = owner_call(owners[name], request, USER, state,
                                    readonly_user=True, readonly_state=True)
                ensure(actual == (actual_linux, USER, state),
                       ('normalized request plus unchanged owner versus Linux', name, number, actual[0]))
                matched[name] = actual[0]
                owner_calls += 1
                # Existing owners deliberately retain their prior strict full-u64
                # number contract. Record its unchanged result separately.
                legacy = owner_call(owners[name], raw, USER, state,
                                    readonly_user=True, readonly_state=True)
                legacy_expected = -38 if high or low not in (0, 1, 17, 18) else desired
                ensure(legacy == (legacy_expected, USER, state),
                       ('existing full-width owner contract changed', name, number, legacy[0]))
                matched[name + '_strict_without_adapter'] = legacy[0]
                strict_calls += 1
            journal.add(kind='linux-reference-returned', raw_number=number,
                        normalized_hex=request.hex(), signed_low32=int.from_bytes(raw[:4], 'little', signed=True),
                        linux_result=actual_linux, native_results=matched,
                        user_sha256=sha(USER), state_sha256=sha(state),
                        raw_unchanged=True, readonly_user_and_state_unchanged=True)
            linux_calls += 1

    # Native-only positive operations preserve real argument bytes, including
    # the R10 positional offset, shared OFD cursor and full canonical state.
    # No valid host fd is passed to the Linux oracle.
    model = Model()
    ensure(model.operate(0, 1, 3)[0] == 0 and model.operate(1, 0)[0] == 1,
           'independent shared-OFD model')
    user = USER
    history = ((0, 0, 2, 0), (17, 1, 3, 1), (18, 1, 2, 3),
               (0, 1, 4, 0), (1, 0, 1, 0), (17, 0, 7, 0),
               (18, 0, 2, 10), (0, 0, 2, 0))
    positive_dir = directory / 'native-positive-history'
    positive_dir.mkdir()
    for index, (low, fd, count, offset) in enumerate(history):
        before = state_of(model)
        address_offset = 17 + 13 * index
        high = (rng.getrandbits(32) or 1) << 32
        rawfd = 0xAABBCCDD00000000 | fd
        raw = syscall_frame(high | low, rawfd, BASE + address_offset,
                            count, offset, salt=index)
        journal.add(kind='native-positive-attempt', index=index, raw_hex=raw.hex(),
                    operation=low, fd=rawfd, count=count, offset=offset,
                    state_before_sha256=sha(before), user_before_sha256=sha(user))
        actual_request = normalizer_call(normalize, (raw, FILL, b''))
        ensure(actual_request == oracle(raw, FILL, b''), 'positive request normalization')
        request = actual_request[1]
        part = user[address_offset:address_offset + count]
        operation = low + 3 if low in (0, 1) else low - 12
        expected_value, expected_part = model.operate(operation, rawfd, count, offset, user=part)
        expected_user = user[:address_offset] + expected_part + user[address_offset + count:]
        expected_state = state_of(model)
        name = 'io' if low in (0, 1) else 'pio'
        actual = owner_call(owners[name], request, user, before,
                            readonly_user=low in (1, 18),
                            readonly_state=low == 17)
        ensure(actual == (expected_value, expected_user, expected_state),
               ('positive independent object model', index, low, actual[0], expected_value))
        for suffix, data in (('raw', raw), ('request', request),
                             ('user-before', user), ('user-after', actual[1]),
                             ('state-before', before), ('state-after', actual[2])):
            (positive_dir / ('%02d-%s.bin' % (index, suffix))).write_bytes(data)
        journal.add(kind='native-positive-returned', index=index, result=actual[0],
                    normalized_hex=request.hex(), user_after_sha256=sha(actual[1]),
                    state_after_sha256=sha(actual[2]), raw_unchanged=True,
                    all_120_other_register_bytes_preserved=request[8:] == raw[8:])
        user = actual[1]
    return dict(status='PASS', linux_calls=linux_calls, matched_owner_calls=owner_calls,
                existing_strict_owner_calls=strict_calls, native_positive_calls=len(history),
                linux_release=os.uname().release, linux_machine=os.uname().machine,
                raw_linux_low32_allowlist=sorted(ALLOWED_LINUX_LOW32),
                raw_linux_arguments=[-1, 0, 0, 0, 0, 0],
                random_high32_values=list(highs[5:]), no_valid_host_descriptor_used=True,
                original_io_pio_sources_unchanged=True, shared_ofd_and_r10_checked=True)


def run_command(command, prefix, *, input_bytes=None, empty_path=False, timeout=60):
    argv = [str(arg) for arg in command]
    environment = {'PATH': ''} if empty_path else None
    metadata = dict(argv=argv, empty_PATH=empty_path, timeout_seconds=timeout)
    try:
        result = subprocess.run(argv, input=input_bytes, env=environment,
                                capture_output=True, timeout=timeout, cwd=ROOT)
    except subprocess.TimeoutExpired as error:
        prefix.with_suffix('.stdout').write_bytes(error.stdout or b'')
        prefix.with_suffix('.stderr').write_bytes(error.stderr or b'')
        dump(prefix.with_suffix('.command.json'), dict(metadata, timed_out=True))
        raise
    prefix.with_suffix('.stdout').write_bytes(result.stdout)
    prefix.with_suffix('.stderr').write_bytes(result.stderr)
    dump(prefix.with_suffix('.command.json'), dict(metadata, returncode=result.returncode))
    ensure(result.returncode == 0,
           ('command failed; crash or timeout is never control detection', argv, result.returncode,
            result.stderr[-2000:].decode('utf-8', 'replace')))
    return result


def build(compiler, source, directory, tools):
    directory.mkdir()
    (directory / 'source.hepta').write_bytes(source)
    first = run_command([compiler], directory / 'compile-1',
                        input_bytes=source, empty_path=True, timeout=30)
    second = run_command([compiler], directory / 'compile-2',
                         input_bytes=source, empty_path=True, timeout=30)
    ensure(first.stdout and first.stdout == second.stdout,
           'two empty-PATH compiles must produce identical nonempty object bytes')
    obj = directory / 'subject.o'
    lib = directory / 'subject.so'
    obj.write_bytes(first.stdout)
    before = elf(obj)
    ensure(before['relocation_bytes'] == 0, 'native object has unexpected relocations')
    undefined = run_command([tools['nm']['path'], '-u', obj], directory / 'nm')
    ensure(not undefined.stdout.strip(), 'undefined native symbols')
    run_command([tools['readelf']['path'], '-rW', obj], directory / 'readelf-relocations')
    run_command([tools['objdump']['path'], '-drw', obj], directory / 'disassembly')
    run_command([tools['ld']['path'], '-shared', '-Bsymbolic', '-z', 'noexecstack',
                 '-o', lib, obj], directory / 'link')
    after = elf(lib)
    ensure(after['relocation_bytes'] == 0, 'linked native object has unexpected relocations')
    ensure(before['text'] == after['text'], 'object and linked .text differ')
    ensure(before['entry_offset'] == after['entry_offset'], 'object and linked f0 entry offsets differ')
    _, loaded = load_native(lib)
    ensure(loaded['native_text_sha256'] == sha(before['text']),
           'object and loaded .text differ')
    metadata = dict(source_sha256=sha(source), object_sha256=sha(first.stdout),
                    shared_sha256=sha(lib.read_bytes()),
                    native_text_sha256=sha(before['text']),
                    native_text_bytes=len(before['text']),
                    object_entry_offset=before['entry_offset'],
                    linked_entry_offset=after['entry_offset'],
                    empty_PATH_identical_compiles=2, undefined_symbols=[],
                    object_relocation_bytes=0, linked_relocation_bytes=0,
                    object_linked_loaded_text_identical=True,
                    library=str(lib.resolve()))
    dump(directory / 'build.json', metadata)
    return lib, metadata


def identities(compiler):
    programs = {'python': Path(sys.executable).resolve(), 'compiler': compiler}
    for name in ('ld', 'nm', 'readelf', 'objdump'):
        found = shutil.which(name)
        ensure(found is not None, ('required executable', name))
        programs[name] = Path(found).resolve()
    return {name: dict(path=str(path), sha256=sha(path.read_bytes()))
            for name, path in programs.items()}


def input_paths():
    paths = {SOURCE, LOCK, Path(__file__).resolve(), *OWNER_SOURCES.values()}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return sorted(paths)


def run_worker(kind, library, directory, *, name=None, owners=None):
    directory.mkdir()
    result_path = directory / 'report.json'
    argv = [sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()),
            '--' + kind + '-worker', str(library.resolve()), '--output', str(result_path)]
    if name is not None:
        argv += ['--case-name', name]
    if owners is not None:
        argv += ['--io-library', str(owners['io'].resolve()),
                 '--pio-library', str(owners['pio'].resolve())]
    run_command(argv, directory / 'worker', timeout=120)
    result = json.loads(result_path.read_text())
    expected = 'DETECTED' if kind == 'control' else 'PASS'
    ensure(result['status'] == expected, ('worker did not complete', kind, result))
    journal = result_path.with_suffix('.jsonl')
    ensure(journal.is_file(), 'worker observation journal missing')
    return dict(result=result, report=str(result_path),
                report_sha256=sha(result_path.read_bytes()),
                journal=str(journal), journal_sha256=sha(journal.read_bytes()))


def bind_worker(receipt, key, metadata):
    loaded = receipt['result'][key]
    for field in ('shared_sha256', 'native_text_sha256', 'native_text_bytes'):
        ensure(loaded[field] == metadata[field], ('worker native identity', key, field))
    ensure(loaded['entry_offset'] == metadata['linked_entry_offset']
           and loaded['loaded_text_identical'], ('worker loaded entry identity', key))


def worker(args):
    ensure(sys.platform == 'linux' and os.uname().machine == 'x86_64'
           and C.sizeof(C.c_void_p) == 8 and C.sizeof(C.c_size_t) == 8,
           'native qualification requires Linux x86-64 with 64-bit view lengths')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    result_path = args.output.resolve()
    result_path.parent.mkdir(parents=True, exist_ok=True)
    ensure(not result_path.exists(), 'worker result path must be fresh')
    report = dict(schema='heptakernel.linux-syscall-request-worker.v1',
                  status='NOT_EXECUTED', full_linux_acceptance='HOLD')
    dump(result_path, report)
    journal = Journal(result_path.with_suffix('.jsonl'))
    try:
        report['status'] = 'FAIL'
        if args.guard_worker is not None:
            fn, native = load_native(args.guard_worker)
            report.update(native=native, **guards(fn, journal))
        elif args.control_worker is not None:
            ensure(args.case_name is not None, '--case-name required for a control')
            fn, native = load_native(args.control_worker)
            report.update(native=native, **mutation_check(fn, args.case_name, journal))
        else:
            ensure(args.integration_worker is not None and args.io_library is not None
                   and args.pio_library is not None, 'integration libraries required')
            fn, native = load_native(args.integration_worker)
            io, io_identity = load_native(args.io_library)
            pio, pio_identity = load_native(args.pio_library)
            report.update(native=native, original_io=io_identity, original_pio=pio_identity,
                          **integration(fn, {'io': io, 'pio': pio}, journal, result_path.parent))
        report['journal_records'] = journal.records
    except BaseException:
        report['exception'] = traceback.format_exc()
        raise
    finally:
        journal.close()
        report['journal_sha256'] = sha(journal.path.read_bytes())
        dump(result_path, report)
    print(json.dumps(dict(status=report['status'], report=str(result_path)), sort_keys=True))


def qualification(args):
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    report = dict(
        schema='heptakernel.native-linux-syscall-request.v1',
        status='NOT_EXECUTED',
        authored_as='NOT_EXECUTED offline draft; this report records the actual later invocation',
        full_linux_acceptance='HOLD',
        scope='Separate signed-low32 syscall request adapter plus unchanged IO/PIO host composition',
        guest_execution=False,
        general_borrow_ownership_proof=False,
        caller_contract='Valid external views; writable request disjoint from immutable raw source',
        required_raw_saved_registers_unchanged=True,
        required_original_full_width_owner_contract_unchanged=True,
        requested_shapes=list(SHAPES),
        independent_model='int.from_bytes(raw[:4], little, signed=True).to_bytes(8, little, signed=True)',
        seed=SEED,
        controls={},
    )
    dump(out / 'report.json', report)
    try:
        report['status'] = 'FAIL'
        ensure(__debug__, 'run without -O: qualification assertions must remain enabled')
        ensure(sys.platform == 'linux' and os.uname().machine == 'x86_64'
               and C.sizeof(C.c_void_p) == 8 and C.sizeof(C.c_size_t) == 8,
               'native qualification requires Linux x86-64')
        compiler = args.compiler.resolve()
        lock_bytes = LOCK.read_bytes()
        lock = json.loads(lock_bytes)
        ensure(sha(compiler.read_bytes()) == lock['compiler_sha256'], 'locked Core compiler SHA256')
        tools = identities(compiler)
        paths = input_paths()
        inputs = {str(path.relative_to(ROOT)): path.read_bytes() for path in paths}
        ensure(inputs[str(LOCK.relative_to(ROOT))] == lock_bytes, 'compiler lock changed before snapshot')
        initial_hashes = {path: sha(data) for path, data in inputs.items()}
        report.update(inputs=initial_hashes, execution_tools=tools,
                      host=dict(system=sys.platform, machine=os.uname().machine,
                                release=os.uname().release, page_bytes=PAGE))
        for relative, data in inputs.items():
            target = out / 'inputs' / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        dump(out / 'inputs.json', initial_hashes)
        objects = out / 'objects'
        jobs = out / 'jobs'
        objects.mkdir()
        jobs.mkdir()
        source = inputs[str(SOURCE.relative_to(ROOT))]
        library, normalizer = build(compiler, source, objects / 'normalizer', tools)
        report['normalizer'] = normalizer
        report['guards'] = run_worker('guard', library, jobs / 'guards')
        bind_worker(report['guards'], 'native', normalizer)
        owners, owner_metadata = {}, {}
        for name, path in OWNER_SOURCES.items():
            owners[name], owner_metadata[name] = build(
                compiler, inputs[str(path.relative_to(ROOT))], objects / ('original-' + name), tools)
        report['original_owners'] = owner_metadata
        report['integration'] = run_worker('integration', library, jobs / 'integration', owners=owners)
        bind_worker(report['integration'], 'native', normalizer)
        for name in owners:
            bind_worker(report['integration'], 'original_' + name, owner_metadata[name])
        for name, (changed, _) in mutations(source).items():
            mutant, metadata = build(compiler, changed, objects / ('control-' + name), tools)
            ensure(metadata['native_text_sha256'] != normalizer['native_text_sha256'],
                   ('mutation did not change native text', name))
            receipt = run_worker('control', mutant, jobs / ('control-' + name), name=name)
            bind_worker(receipt, 'native', metadata)
            report['controls'][name] = dict(native=metadata, **receipt)
        reread = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
        ensure(reread == initial_hashes, 'source or observer inputs changed during qualification')
        ensure(tools == identities(compiler), 'execution tool bytes changed during qualification')
        for relative, digest in initial_hashes.items():
            ensure(sha((out / 'inputs' / relative).read_bytes()) == digest,
                   ('archived observer input mismatch', relative))
        # Re-read every compiled source, object and library after all native
        # execution; a build-time hash alone does not establish final artifacts.
        records = [('normalizer', normalizer)]
        records += [('original-' + name, meta) for name, meta in owner_metadata.items()]
        records += [('control-' + name, receipt['native'])
                    for name, receipt in report['controls'].items()]
        for label, metadata in records:
            directory = objects / label
            ensure(sha((directory / 'source.hepta').read_bytes()) == metadata['source_sha256'],
                   ('compiled source reread', label))
            ensure(sha((directory / 'subject.o').read_bytes()) == metadata['object_sha256'],
                   ('native object reread', label))
            ensure(sha((directory / 'subject.so').read_bytes()) == metadata['shared_sha256'],
                   ('native shared image reread', label))
            ensure(sha(elf(directory / 'subject.o')['text']) == metadata['native_text_sha256'],
                   ('native text reread', label))
        artifacts = {str(path.relative_to(out)): sha(path.read_bytes())
                     for path in sorted(out.rglob('*'))
                     if path.is_file() and path != out / 'report.json'}
        report.update(status='PASS', all_inputs_reread=True,
                      raw_saved_registers_unchanged=True,
                      original_full_width_owner_contract_unchanged=True,
                      worker_loaded_identities_bound=True,
                      compiled_objects_and_libraries_reread=True,
                      artifact_sha256=artifacts,
                      controls_normally_returned_and_detected=len(report['controls']))
    except BaseException:
        report['exception'] = traceback.format_exc()
        raise
    finally:
        dump(out / 'report.json', report)
    print(json.dumps(dict(status=report['status'], report=str(out / 'report.json'),
                          guard_calls=report['guards']['result']['calls'],
                          inaccessible_shape_calls=report['guards']['result']['inaccessible_shape_calls'],
                          linux_calls=report['integration']['result']['linux_calls'],
                          native_positive_calls=report['integration']['result']['native_positive_calls'],
                          controls=len(report['controls'])), sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    workers = parser.add_mutually_exclusive_group()
    workers.add_argument('--guard-worker', type=Path)
    workers.add_argument('--control-worker', type=Path)
    workers.add_argument('--integration-worker', type=Path)
    parser.add_argument('--case-name')
    parser.add_argument('--io-library', type=Path)
    parser.add_argument('--pio-library', type=Path)
    args = parser.parse_args()
    if args.guard_worker is not None or args.control_worker is not None or args.integration_worker is not None:
        worker(args)
    else:
        if args.compiler is None:
            parser.error('--compiler and --output required')
        qualification(args)


if __name__ == '__main__':
    main()
