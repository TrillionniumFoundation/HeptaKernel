#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare the three HIA atomic64 unless helpers with original Linux C.

The native campaign needs an explicitly supplied HIA shared library. A fresh
worker process owns every tested word and has an outer 90-second timeout.
--source-only checks the retained original definitions and prepares the exact
C translation unit; it executes no compiler, library or native helper.
"""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import threading
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('atomic64 native assertions require Python without -O or -OO')

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/linux_atomic64_unless_v1.hepta'
ORIGINAL = ROOT / 'tests/linux_reference/atomic64_unless_v1_locked/atomic-arch-fallback.h'
ORIGINAL_SHA = 'df526d6b93b043fb2a25296d82b0c4e4187ef8ddeb4d6789897989f7ad7ed6d0'
LINUX_COMMIT = '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
FUNCTIONS = {
    'raw_atomic64_fetch_add_unless': (332, 'd6cc95161d4e3edced48017e4236c620566ecf039ae9b7d3d936513c2f8dd34d'),
    'raw_atomic64_add_unless': (232, '54b5707e0c7655dd99d57c0c797446fdeb5bac1ceafa66209bdba2d27df64aa5'),
    'raw_atomic64_inc_not_zero': (207, '2006e839342f6167308f6221a50258c44f02c1a359df4bd2f3ef801007c150a4'),
}
U64 = (1 << 64) - 1
LEFT, RIGHT = 0x13E8A4F05BC27D69, 0x97A40E3BD6215FC8
PREFIX = '''/* SPDX-License-Identifier: GPL-2.0-only */
/* Original Linux functions below are unchanged. These declarations only
 * provide the scalar/atomic transport of their documented fallback API. */
#include <stdbool.h>
#include <stdint.h>
typedef int64_t s64;
typedef struct { s64 counter; } atomic64_t;
_Static_assert(sizeof(s64) == 8, "s64 width");
_Static_assert(sizeof(atomic64_t) == 8, "atomic64 owner extent");
_Static_assert(_Alignof(atomic64_t) == 8, "atomic64 owner alignment");
#ifdef __always_inline
#undef __always_inline
#endif
#define __always_inline inline __attribute__((__always_inline__))
#define unlikely(x) __builtin_expect(!!(x), 0)
static __always_inline s64 raw_atomic64_read(const atomic64_t *v)
{
    return __atomic_load_n(&v->counter, __ATOMIC_RELAXED);
}
static __always_inline bool raw_atomic64_try_cmpxchg(atomic64_t *v, s64 *expected, s64 desired)
{
    return __atomic_compare_exchange_n(&v->counter, expected, desired, false,
                                      __ATOMIC_SEQ_CST, __ATOMIC_RELAXED);
}
'''
SUFFIX = '''
s64 oracle_fetch(atomic64_t *v, s64 a, s64 u)
{
    return raw_atomic64_fetch_add_unless(v, a, u);
}
bool oracle_add(atomic64_t *v, s64 a, s64 u)
{
    return raw_atomic64_add_unless(v, a, u);
}
bool oracle_inc(atomic64_t *v)
{
    return raw_atomic64_inc_not_zero(v);
}
'''


def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def reference_source():
    raw = ORIGINAL.read_bytes()
    assert len(raw) == 129321 and hashlib.sha256(raw).hexdigest() == ORIGINAL_SHA
    regions = []
    for name, (size, digest) in FUNCTIONS.items():
        found = re.findall(rb'static __always_inline (?:s64|bool)\n' + name.encode() +
                           rb'\([^\n]*\)\n\{\n[\s\S]*?\n\}\n', raw)
        assert len(found) == 1 and len(found[0]) == size
        assert hashlib.sha256(found[0]).hexdigest() == digest
        regions.append(found[0])
    return PREFIX.encode() + b'\n'.join(regions) + SUFFIX.encode()


def source_check():
    raw = SOURCE.read_bytes()
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0,f1,f2)\n')
    assert re.findall(rb'^fn ([a-z0-9]+)\(', raw, re.M) == [b'f0', b'f1', b'f2']
    assert raw.count(b'x86.atomic.cmpxchg64(') == 2
    assert b'initial:u64 = x86.atomic.cmpxchg64(slot,unless,unless)' in raw
    assert b'next:u64 = int.add.wrap(previous,amount)' in raw
    assert b'branch matched done(previous) retry(destination,amount,sentinel,observed)' in raw
    assert not re.findall(rb'^import ', raw, re.M)
    return dict(hia_source=identity(SOURCE), original_linux=identity(ORIGINAL),
                linux_commit=LINUX_COMMIT, original_functions=FUNCTIONS,
                source_check_only=True, native_calls=0, compiler_calls=0)


def bind(library, original=False):
    lib = C.CDLL(str(library))
    if original:
        names = ('oracle_fetch', 'oracle_add', 'oracle_inc')
        result_types = (C.c_int64, C.c_bool, C.c_bool)
        parameter_types = ([C.c_void_p, C.c_int64, C.c_int64],
                           [C.c_void_p, C.c_int64, C.c_int64], [C.c_void_p])
    else:
        names = ('f0', 'f1', 'f2')
        result_types = (C.c_uint64,) * 3
        parameter_types = ([C.c_uint64] * 3, [C.c_uint64] * 3, [C.c_uint64])
    result = []
    for name, returns, parameters in zip(names, result_types, parameter_types, strict=True):
        fn = getattr(lib, name)
        fn.argtypes, fn.restype = parameters, returns
        result.append(fn)
    return lib, result


def owner(value):
    array = (C.c_uint64 * 3)(LEFT, value, RIGHT)
    address = C.addressof(array) + 8
    assert address % 8 == 0
    return array, address


def check_guards(array):
    assert array[0] == LEFT and array[2] == RIGHT


def model(operation, old, add=1, stop=0):
    changed = old != stop
    next_word = (old + add) & U64 if changed else old
    return (old if operation == 0 else int(changed)), next_word


def native_worker(hia_path, oracle_path):
    hia_handle, hia = bind(hia_path)
    oracle_handle, oracle = bind(oracle_path, True)
    assert hia_handle and oracle_handle
    calls = [0, 0, 0]
    negative_c_fetches = high_hia_fetches = no_add_true_calls = 0

    def compare(operation, hia_owner, c_owner, add=1, stop=0):
        nonlocal negative_c_fetches, high_hia_fetches, no_add_true_calls
        h_array, h_address = hia_owner
        c_array, c_address = c_owner
        before = h_array[1]
        assert before == c_array[1]
        expected, after = model(operation, before, add, stop)
        h_args = (h_address,) if operation == 2 else (h_address, add, stop)
        c_args = (c_address,) if operation == 2 else (c_address, add, stop)
        h_value = hia[operation](*h_args)
        c_value = oracle[operation](*c_args)
        if operation == 0:
            assert type(c_value) is int
            negative_c_fetches += c_value < 0
            high_hia_fetches += h_value > 0xFFFFFFFF
            c_bits = c_value & U64
        else:
            assert type(c_value) is bool
            c_bits = int(c_value)
        assert h_value == c_bits == expected, (operation, before, add, stop, h_value, c_value, expected)
        assert h_array[1] == c_array[1] == after, (operation, before, add, stop, h_array[1], c_array[1], after)
        assert bytes(h_array) == bytes(c_array)
        check_guards(h_array)
        check_guards(c_array)
        no_add_true_calls += operation == 1 and add == 0 and expected == 1
        calls[operation] += 1

    boundaries = (0, 1, 2, (1 << 31) - 1, 1 << 31, (1 << 32) - 1,
                  1 << 32, (1 << 63) - 1, 1 << 63, (1 << 63) + 1, U64 - 1, U64)
    for old in boundaries:
        for add in boundaries:
            for stop in boundaries:
                for operation in (0, 1):
                    compare(operation, owner(old), owner(old), add, stop)
        compare(2, owner(old), owner(old))
    for bit in range(64):
        for old in (1 << bit, U64 ^ (1 << bit)):
            for add in (1, U64, 1 << bit):
                for stop in (0, old, old ^ U64):
                    for operation in (0, 1):
                        compare(operation, owner(old), owner(old), add, stop)
            compare(2, owner(old), owner(old))
    random_source = random.Random(20261231)
    for _ in range(512):
        old, add = random_source.getrandbits(64), random_source.getrandbits(64)
        stop = old if random_source.randrange(4) == 0 else random_source.getrandbits(64)
        for operation in (0, 1):
            compare(operation, owner(old), owner(old), add, stop)
        compare(2, owner(old), owner(old))

    # Each side carries its own preceding native state; only initial words match.
    h_owner, c_owner = owner(U64 - 2), owner(U64 - 2)
    for step in range(256):
        operation = step % 3
        if operation == 2:
            compare(operation, h_owner, c_owner)
        else:
            add = (0, 1, U64, 1 << 63)[step % 4]
            stop = h_owner[0][1] if step % 7 == 0 else 0
            compare(operation, h_owner, c_owner, add, stop)
    sequential_calls = sum(calls)

    def race(function, initial, arguments, workers=8, iterations=64):
        allocation, address = owner(initial)
        barrier = threading.Barrier(workers)
        values, errors = [None] * workers, []

        def run(index):
            try:
                barrier.wait(timeout=10)
                values[index] = [function(address, *arguments) for _ in range(iterations)]
            except BaseException as error:
                errors.append(repr(error))

        threads = [threading.Thread(target=run, args=(index,), daemon=True) for index in range(workers)]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + 20
        for thread in threads:
            thread.join(max(0, deadline - time.monotonic()))
        assert not any(thread.is_alive() for thread in threads), 'native atomic worker exceeded deadline'
        assert not errors and all(row is not None for row in values), errors
        check_guards(allocation)
        return allocation[1], [value for row in values for value in row]

    contention = []
    for side, functions in (('hia', hia), ('original_c', oracle)):
        for round_id in range(4):
            final, values = race(functions[0], 0, (1, 64))
            assert final == 64 and sorted(int(value) for value in values if int(value) != 64) == list(range(64))
            assert values.count(64) == 448
            contention.append(dict(side=side, operation='fetch-cap', round=round_id,
                                   calls=len(values), successful_updates=64, final=final))
            final, values = race(functions[1], 0, (1, 64))
            assert final == 64 and sum(int(value) for value in values) == 64
            assert set(values) <= {0, 1}
            contention.append(dict(side=side, operation='add-cap', round=round_id,
                                   calls=len(values), successful_updates=64, final=final))
            final, values = race(functions[2], 1, (), iterations=256)
            assert final == 2049 and all(value == 1 for value in values)
            contention.append(dict(side=side, operation='inc-live', round=round_id,
                                   calls=len(values), successful_updates=2048, final=final))
            final, values = race(functions[2], 0, ())
            assert final == 0 and all(value == 0 for value in values)
            contention.append(dict(side=side, operation='inc-zero', round=round_id,
                                   calls=len(values), successful_updates=0, final=final))

        # Taking a reference races with the last release. Once release wins
        # from 1 to 0, inc_not_zero must observe zero and cannot resurrect it.
        release_wins = acquire_wins = 0
        for round_id in range(128):
            allocation, address = owner(1)
            barrier = threading.Barrier(2)
            observed, errors = [None, None], []

            def last_reference(index):
                try:
                    barrier.wait(timeout=10)
                    observed[index] = (functions[2](address) if index == 0 else
                                       functions[0](address, U64, 0))
                except BaseException as error:
                    errors.append(repr(error))

            threads = [threading.Thread(target=last_reference, args=(index,), daemon=True)
                       for index in range(2)]
            # Alternate which participant arrives last at the start barrier.
            # This broadens actual schedules without assuming either wins.
            for thread in threads[::1 if round_id % 2 == 0 else -1]:
                thread.start()
            deadline = time.monotonic() + 20
            for thread in threads:
                thread.join(max(0, deadline - time.monotonic()))
            assert not any(thread.is_alive() for thread in threads), 'last-reference race exceeded deadline'
            assert not errors, errors
            result = (int(observed[0]), int(observed[1]), allocation[1])
            assert result in ((0, 1, 0), (1, 2, 1)), result
            release_wins += result == (0, 1, 0)
            acquire_wins += result == (1, 2, 1)
            check_guards(allocation)
        contention.append(dict(side=side, operation='last-release-versus-acquire',
                               calls=256, rounds=128, release_wins=release_wins,
                               acquire_wins=acquire_wins, zero_resurrections=0,
                               thread_start_order='alternating per round'))

    return dict(status='PASS', sequential_hia_calls=sequential_calls,
                sequential_original_c_calls=sequential_calls, per_export_sequential=calls,
                retained_owner_calls=256, negative_original_c_fetch_returns=negative_c_fetches,
                hia_fetch_returns_above_u32=high_hia_fetches, zero_add_reports_updated=no_add_true_calls,
                concurrent_campaigns=contention,
                concurrent_hia_calls=sum(row['calls'] for row in contention if row['side'] == 'hia'),
                concurrent_original_c_calls=sum(row['calls'] for row in contention if row['side'] == 'original_c'),
                pointers='owned aligned writable ordinary RAM only', native_retry_count_observed=False,
                precise_memory_order_litmus_executed=False, guest_executions=0,
                default_runtime_adopted=False, full_linux_acceptance='HOLD')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--source-only', action='store_true')
    parser.add_argument('--cc', default='cc')
    args = parser.parse_args()
    assert args.source_only != (args.library is not None), 'choose --source-only or --library'
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(status='FAIL', source_check=source_check(),
                  test_driver=identity(Path(__file__)))
    try:
        c_source = output / 'original-linux-atomic64-unless.c'
        c_source.write_bytes(reference_source())
        report['reference_translation_unit'] = identity(c_source)
        if args.source_only:
            report.update(status='SOURCE_CHECK_PASS', native_calls=0, compiler_calls=0)
        else:
            library = args.library.resolve(strict=True)
            report['hia_library'] = identity(library)
            compiler = Path(shutil.which(args.cc) or args.cc).resolve(strict=True)
            report['c_compiler'] = identity(compiler)
            oracle = output / 'original-linux-atomic64-unless.so'
            argv = [str(compiler), '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-fwrapv', '-fPIC', '-shared', '-Wl,-z,noexecstack',
                    str(c_source), '-o', str(oracle)]
            result = subprocess.run(argv, capture_output=True, timeout=30)
            report['c_compile_argv'] = argv
            report['c_compile_exit_code'] = result.returncode
            (output / 'c-compile.stdout').write_bytes(result.stdout)
            (output / 'c-compile.stderr').write_bytes(result.stderr)
            assert result.returncode == 0, result.stderr.decode(errors='replace')
            report['original_c_library'] = identity(oracle)
            argv = [sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()),
                    '--worker', str(library), str(oracle)]
            report['worker_argv'] = argv
            try:
                result = subprocess.run(argv, capture_output=True, timeout=90)
            except subprocess.TimeoutExpired as error:
                (output / 'worker.stdout').write_bytes(error.stdout or b'')
                (output / 'worker.stderr').write_bytes(error.stderr or b'')
                raise
            report['worker_exit_code'] = result.returncode
            (output / 'worker.stdout').write_bytes(result.stdout)
            (output / 'worker.stderr').write_bytes(result.stderr)
            assert result.returncode == 0, result.stderr.decode(errors='replace')
            report['execution'] = json.loads(result.stdout)
            assert report['execution']['status'] == 'PASS'
            assert identity(library) == report['hia_library']
            report.update(status='PASS', hia_compiler_calls=0, c_compiler_calls=1)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--worker':
        print(json.dumps(native_worker(Path(sys.argv[2]), Path(sys.argv[3])), sort_keys=True))
    else:
        main()
