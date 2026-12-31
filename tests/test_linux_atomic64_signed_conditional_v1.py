#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare three signed conditional HIA atomic64 helpers with original Linux C.

Every native address belongs to an aligned guarded allocation in an isolated,
bounded worker. The complete pinned original header and unchanged scalar C
transport are shared with the existing atomic64-unless qualification.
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
    raise SystemExit('signed atomic64 native assertions require Python without -O or -OO')

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import test_linux_atomic64_unless_v1 as scalar

SOURCE = ROOT / 'src/linux_atomic64_signed_conditional_v1.hepta'
ORIGINAL = ROOT / 'tests/linux_reference/atomic64_unless_v1_locked/atomic-arch-fallback.h'
SUPPORT_SHA256 = '01a186b985d098970ddcee68487e17bde56f32101b1ba30c0dc9a1c3d92ac9f1'
ORIGINAL_SHA256 = 'df526d6b93b043fb2a25296d82b0c4e4187ef8ddeb4d6789897989f7ad7ed6d0'
LINUX_COMMIT = '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
FUNCTIONS = {
    'raw_atomic64_dec_if_positive': (330, 'fd01c8e69755e56c65fd5efb8ec3493371d3bb41803ff97d3680555b46edc720'),
    'raw_atomic64_inc_unless_negative': (331, '53a40936f822db03dd76f1ee4ff5a6068f4603e4e2d8d14388ec7ec35fa558a1'),
    'raw_atomic64_dec_unless_positive': (331, '236d9329440b2d4d95ff61d60802557309da50b470bf5129e8b1dc5a62be74c0'),
}
U64, SIGN, MAX_SIGNED = (1 << 64) - 1, 1 << 63, (1 << 63) - 1
identity, owner, check_guards = scalar.identity, scalar.owner, scalar.check_guards
SUFFIX = '''
s64 oracle_dec_if_positive(atomic64_t *v)
{
    return raw_atomic64_dec_if_positive(v);
}
bool oracle_inc_unless_negative(atomic64_t *v)
{
    return raw_atomic64_inc_unless_negative(v);
}
bool oracle_dec_unless_positive(atomic64_t *v)
{
    return raw_atomic64_dec_unless_positive(v);
}
'''


def reference_source():
    raw = ORIGINAL.read_bytes()
    assert len(raw) == 129321 and hashlib.sha256(raw).hexdigest() == ORIGINAL_SHA256
    assert identity(Path(scalar.__file__))['sha256'] == SUPPORT_SHA256
    regions = []
    for name, (size, digest) in FUNCTIONS.items():
        found = re.findall(rb'static __always_inline (?:s64|bool)\n' + name.encode() +
                           rb'\([^\n]*\)\n\{\n[\s\S]*?\n\}\n', raw)
        assert len(found) == 1 and len(found[0]) == size
        assert hashlib.sha256(found[0]).hexdigest() == digest
        regions.append(found[0])
    return scalar.PREFIX.encode() + b'\n'.join(regions) + SUFFIX.encode()


def source_check():
    raw = SOURCE.read_bytes()
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0,f1,f2)\n')
    assert re.findall(rb'^fn ([a-z0-9]+)\(', raw, re.M) == [b'f0', b'f1', b'f2']
    assert raw.count(b'x86.atomic.cmpxchg64(') == 6
    assert not re.findall(rb'^import ', raw, re.M)
    return dict(hia_source=identity(SOURCE), original_linux=identity(ORIGINAL),
                scalar_transport=identity(Path(scalar.__file__)), linux_commit=LINUX_COMMIT,
                original_functions=FUNCTIONS, source_check_only=True,
                native_calls=0, compiler_calls=0)


def bind(path, original=False):
    library = C.CDLL(str(path))
    names = (('oracle_dec_if_positive', 'oracle_inc_unless_negative', 'oracle_dec_unless_positive')
             if original else ('f0', 'f1', 'f2'))
    functions = []
    for operation, name in enumerate(names):
        function = getattr(library, name)
        function.argtypes = [C.c_void_p] if original else [C.c_uint64]
        function.restype = (C.c_int64 if operation == 0 else C.c_bool) if original else C.c_uint64
        functions.append(function)
    return library, functions


def model(operation, old):
    decrement = (old - 1) & U64
    if operation == 0:
        return decrement, decrement if decrement < SIGN else old
    changed = old < SIGN if operation == 1 else (old == 0 or old >= SIGN)
    after = ((old + 1) if operation == 1 else decrement) & U64
    return int(changed), after if changed else old


def normalize(operation, result):
    return int(result) & U64 if operation == 0 else int(result)


def native_worker(hia_path, oracle_path):
    assert identity(Path(scalar.__file__))['sha256'] == SUPPORT_SHA256
    hia_handle, hia = bind(hia_path)
    c_handle, original = bind(oracle_path, True)
    assert hia_handle and c_handle
    calls = [0, 0, 0]
    wrapped_boundary_updates = [0, 0, 0]
    negative_c_returns = high_hia_returns = 0

    def compare(operation, h_owner, c_owner):
        nonlocal negative_c_returns, high_hia_returns
        h_array, h_address = h_owner
        c_array, c_address = c_owner
        before = h_array[1]
        assert before == c_array[1]
        expected, after = model(operation, before)
        h_result, c_result = hia[operation](h_address), original[operation](c_address)
        assert type(c_result) is (int if operation == 0 else bool)
        assert h_result == normalize(operation, c_result) == expected, (
            operation, before, h_result, c_result, expected)
        assert h_array[1] == c_array[1] == after, (
            operation, before, h_array[1], c_array[1], after)
        assert bytes(h_array) == bytes(c_array)
        check_guards(h_array)
        check_guards(c_array)
        calls[operation] += 1
        if operation == 0:
            negative_c_returns += c_result < 0
            high_hia_returns += h_result > 0xFFFFFFFF
        if (operation in (0, 2) and before == SIGN and after == MAX_SIGNED
                or operation == 1 and before == MAX_SIGNED and after == SIGN):
            wrapped_boundary_updates[operation] += 1

    boundaries = (0, 1, 2, 3, (1 << 31) - 1, 1 << 31, (1 << 32) - 1, 1 << 32,
                  SIGN - 2, SIGN - 1, SIGN, SIGN + 1, SIGN + 2, U64 - 2, U64 - 1, U64)
    for old in boundaries:
        for operation in range(3):
            compare(operation, owner(old), owner(old))
    for bit in range(64):
        for old in (1 << bit, U64 ^ (1 << bit)):
            for operation in range(3):
                compare(operation, owner(old), owner(old))
    generator = random.Random(2026123102)
    for _ in range(512):
        old = generator.getrandbits(64)
        for operation in range(3):
            compare(operation, owner(old), owner(old))
    retained_calls = 0
    for initial in (0, 1, U64, SIGN, SIGN + 1, MAX_SIGNED):
        h_owner, c_owner = owner(initial), owner(initial)
        for step in range(96):
            compare(step % 3, h_owner, c_owner)
            retained_calls += 1
    assert all(wrapped_boundary_updates)
    sequential_calls = sum(calls)

    def race(function, operation, initial, workers=8, iterations=64):
        allocation, address = owner(initial)
        barrier = threading.Barrier(workers)
        values, errors = [None] * workers, []

        def run(index):
            try:
                barrier.wait(timeout=10)
                values[index] = [normalize(operation, function(address)) for _ in range(iterations)]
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
        return allocation[1], values

    contention = []
    campaigns = (
        ('decrement_to_zero', 0, 257),
        ('decrement_llong_min_wrap', 0, SIGN),
        ('increment_to_negative', 1, MAX_SIGNED - 127),
        ('decrement_to_positive', 2, SIGN + 127),
        ('decrement_from_zero', 2, 0),
    )
    for side, functions in (('hia', hia), ('original_c', original)):
        for name, operation, initial in campaigns:
            final, by_thread = race(functions[operation], operation, initial)
            values = [value for row in by_thread for value in row]
            assert len(values) == 512
            if name == 'decrement_to_zero':
                assert final == 0 and values.count(U64) == 512 - 257
                assert sorted(value for value in values if value != U64) == list(range(257))
            elif name == 'decrement_llong_min_wrap':
                assert final == MAX_SIGNED - 511
                assert sorted(values) == list(range(MAX_SIGNED - 511, MAX_SIGNED + 1))
            elif name == 'increment_to_negative':
                assert final == SIGN and values.count(1) == 128 and values.count(0) == 384
            elif name == 'decrement_to_positive':
                assert final == MAX_SIGNED and values.count(1) == 128 and values.count(0) == 384
            else:
                assert name == 'decrement_from_zero' and final == (-512 & U64) and values == [1] * 512
            contention.append(dict(side=side, case=name, operation=operation, initial_raw=initial,
                final_raw=final, calls=len(values), workers=8, iterations=64,
                return_values_by_thread=by_thread))

        # Two complete serial orders give the permitted outcomes. The two
        # native sides have independent allocations and independent schedules.
        outcomes = []
        for index in range(64):
            initial = 0 if index % 2 == 0 else SIGN
            allocation, address = owner(initial)
            barrier, values, errors = threading.Barrier(2), [None, None], []

            def paired(operation):
                try:
                    barrier.wait(timeout=10)
                    values[operation] = normalize(operation, functions[operation](address))
                except BaseException as error:
                    errors.append(repr(error))

            threads = [threading.Thread(target=paired, args=(operation,), daemon=True)
                       for operation in (0, 1)]
            for thread in threads[::1 if index % 4 < 2 else -1]:
                thread.start()
            deadline = time.monotonic() + 20
            for thread in threads:
                thread.join(max(0, deadline - time.monotonic()))
            assert not any(thread.is_alive() for thread in threads), 'paired native worker exceeded deadline'
            assert not errors and all(value is not None for value in values), errors
            allowed = ({(U64, 1, 1), (0, 1, 0)} if initial == 0 else
                       {(MAX_SIGNED, 1, SIGN), (MAX_SIGNED, 0, MAX_SIGNED)})
            observed = (values[0], values[1], allocation[1])
            assert observed in allowed, (side, initial, observed)
            check_guards(allocation)
            outcomes.append(dict(initial_raw=initial, results_raw=values, final_raw=allocation[1],
                                 first_started=index // 2 % 2))
        contention.append(dict(side=side, case='mixed_dec_and_inc', calls=128, rounds=64,
                               workers=2, outcomes=outcomes))

    return dict(status='PASS', sequential_hia_calls=sequential_calls,
        sequential_original_c_calls=sequential_calls, per_export_sequential=calls,
        retained_owner_calls=retained_calls, wrapped_boundary_updates=wrapped_boundary_updates,
        negative_original_c_returns=negative_c_returns, hia_returns_above_u32=high_hia_returns,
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
    report = dict(schema='heptakernel.atomic64-signed-conditional-native.v1', status='FAIL',
                  commands=[], hia_compiler_calls=0, c_compile_attempts=0, c_compiler_calls=0,
                  native_subject_call_count_known=True, native_subject_calls=0,
                  test_driver=identity(Path(__file__)), guest_executions=0)

    def run(label, argv, timeout):
        record = dict(label=label, argv=[str(value) for value in argv], timeout_seconds=timeout,
                      exit_code=None, timed_out=False, stdout_captured=False, stderr_captured=False)
        report['commands'].append(record)
        if label == 'c-compile':
            report['c_compile_attempts'] += 1
        try:
            result = subprocess.run(record['argv'], capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            if label == 'c-compile':
                report['c_compiler_calls'] += 1
            record.update(timed_out=True, stdout_captured=error.stdout is not None,
                          stderr_captured=error.stderr is not None)
            stdout, stderr = error.stdout or b'', error.stderr or b''
            raise
        else:
            if label == 'c-compile':
                report['c_compiler_calls'] += 1
            record.update(exit_code=result.returncode, stdout_captured=True, stderr_captured=True)
            stdout, stderr = result.stdout, result.stderr
        finally:
            if 'stdout' in locals():
                for suffix, raw in (('stdout', stdout), ('stderr', stderr)):
                    path = output / (label + '.' + suffix)
                    path.write_bytes(raw)
                    record[suffix] = identity(path)
        assert result.returncode == 0, (label, result.returncode, stderr.decode(errors='replace'))
        return stdout

    try:
        report['source_check'] = source_check()
        inputs = {path: identity(path) for path in (SOURCE, ORIGINAL, Path(scalar.__file__), Path(__file__))}
        c_source = output / 'original-linux-atomic64-signed-conditional.c'
        c_source.write_bytes(reference_source())
        report['reference_translation_unit'] = identity(c_source)
        if args.source_only:
            report.update(status='SOURCE_CHECK_PASS')
        else:
            library = args.library.resolve(strict=True)
            report['hia_library'] = identity(library)
            compiler = Path(shutil.which(args.cc) or args.cc).resolve(strict=True)
            report['c_compiler'] = identity(compiler)
            oracle = output / 'original-linux-atomic64-signed-conditional.so'
            run('c-compile', [compiler, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                '-fwrapv', '-fPIC', '-shared', '-Wl,-z,noexecstack', c_source, '-o', oracle], 30)
            report['original_c_library'] = identity(oracle)
            report['native_subject_call_count_known'] = False
            raw = run('worker', [sys.executable, '-I', '-S', '-B', Path(__file__).resolve(),
                                '--worker', library, oracle], 90)
            result = json.loads(raw)
            assert result['status'] == 'PASS'
            report['execution'] = result
            report['native_subject_calls'] = sum(result[key] for key in (
                'sequential_hia_calls', 'sequential_original_c_calls',
                'concurrent_hia_calls', 'concurrent_original_c_calls'))
            report['native_subject_call_count_known'] = True
            assert identity(library) == report['hia_library']
            assert identity(oracle) == report['original_c_library']
            report['status'] = 'PASS'
        assert all(identity(path) == expected for path, expected in inputs.items())
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status=report['status'], report=str(output / 'report.json'),
                         native_subject_calls=report['native_subject_calls']), sort_keys=True))


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--worker':
        print(json.dumps(native_worker(Path(sys.argv[2]), Path(sys.argv[3])), sort_keys=True))
    else:
        main()
