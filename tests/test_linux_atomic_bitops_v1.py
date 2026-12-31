#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare an already-built HIA bitops library with retained Linux C functions.

Addresses are ordinary owned RW memory. Native pthreads call function pointers
without Python callbacks. No HIA compilation, guest or weak-memory-model claim.
"""
from __future__ import annotations
import argparse
import ctypes as C
import hashlib
import json
import mmap
import os
from pathlib import Path
import shutil
import signal
import stat
import struct
import subprocess
import sys
import time
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic bitops native checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
U64 = (1 << 64) - 1
PUBLIC = tuple('f' + str(i) for i in range(8))
REFERENCE_ROOT = ROOT / 'tests/linux_reference/atomic_bitops_v1_locked'
TRANSPORT = ROOT / 'tests/linux_atomic_bitops_native_transport_v1.c'
HEADERS = {
    'arch/x86/include/asm/bitops.h': '90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008',
    'arch/x86/include/asm/rmwcc.h': '648f796b6b047f14e3a7beb58d80793dd03b4e6d8c437ecbd5abcdfbd2f6a891',
    'arch/x86/include/asm/asm.h': '359a9534ee3233bf9104b971ad1e8abb9c5027d1e5283c63ee92eacf63122084',
    'include/linux/args.h': '7b9a0b517d98542fedb701fe867d1902db041c3d7c50f95cffabbf04a253d1fd',
}
SHIMS = {
    'linux/compiler.h': '''/* Explicit userspace compiler spelling transport. */
#ifndef HK_BITOPS_COMPILER_TRANSPORT
#define HK_BITOPS_COMPILER_TRANSPORT
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#ifndef __pure
#define __pure __attribute__((pure))
#endif
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
#ifndef asm_inline
#define asm_inline asm __inline
#endif
#ifndef ASM_INPUT_RM
#define ASM_INPUT_RM "rm"
#endif
#endif
''',
    'linux/annotate.h': '/* Kernel-only annotations unused in this userspace lane. */\n',
    'linux/stringify.h': '''/* Two-level preprocessor string spelling transport. */
#define __stringify_1(...) #__VA_ARGS__
#define __stringify(...) __stringify_1(__VA_ARGS__)
''',
    'asm/alternative.h': '/* Explicit locked ordinary-memory transport. */\n#define LOCK_PREFIX "lock; "\n',
    'asm/barrier.h': '#define barrier() __asm__ __volatile__("" ::: "memory")\n',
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
    retained = identity(destination)
    assert same_payload(original, retained)
    return dict(original=original, retained=retained)


def admit(build_path, library):
    """Admit the supplied build, including deliberate source-level controls."""
    report = read(build_path)
    assert report['schema'] == 'heptakernel.linux-atomic-bitops-build.v1'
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
        assert same_payload(report['object'], command['stdout'])
    for leaf in leaves:
        assert checked(leaf).is_relative_to(build_root), ('Build artifact escaped', leaf)
    assert report['compiler']['sha256'] == report['compiler_qualification']['artifacts']['compiler-rebuilt-2']
    # Deliberately no canonical HIA source whitelist: behavioral controls run.
    return report


class Counts(C.Structure):
    _fields_ = [(name, C.c_uint64) for name in
                ('returned', 'zero', 'one', 'other', 'lock_attempts',
                 'critical_entries', 'unlock_returns', 'exhausted')]


class LockObservation(C.Structure):
    _fields_ = [(name, C.c_uint64) for name in ('counter', 'overlaps', 'active_at_end', 'stopped')]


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
        self.data = self.center + 64
        self.base = self.data + self.base_index * 8
        libc = C.CDLL(None, use_errno=True)
        libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        libc.mprotect.restype = C.c_int
        assert libc.mprotect(self.address, self.page, 0) == 0, C.get_errno()
        assert libc.mprotect(self.center + self.page, self.page, 0) == 0, C.get_errno()

    def target(self, nr):
        assert -(1 << 63) <= nr < (1 << 63)
        index = self.base_index + (nr >> 6)
        assert 0 <= index < self.words, ('Outside owned array', nr, index)
        return index

    def reset(self, words):
        assert len(words) == self.words
        raw = struct.pack('<17Q', *words)
        C.memset(self.center, 0xa5, self.page)
        C.memmove(self.data, raw, len(raw))
        return self.snapshot()

    def snapshot(self):
        return C.string_at(self.center, self.page)

    def neighbors(self, before, after, selected):
        assert len(before) == len(after) == self.page
        allowed = set()
        for index in selected:
            assert 0 <= index < self.words
            allowed.update(range(64 + 8 * index, 72 + 8 * index))
        assert all(a == b for i, (a, b) in enumerate(zip(before, after)) if i not in allowed), \
            'Neighbor or guard bytes changed'


def worker(config_path):
    config = read(config_path)
    output = Path(config['output'])
    for key in ('test_driver', 'subject_library', 'reference_library'):
        checked(config[key])
    assert C.sizeof(Counts) == 64 and C.sizeof(LockObservation) == 32
    subject = C.CDLL(config['subject_library']['path'], mode=os.RTLD_LOCAL)
    reference = C.CDLL(config['reference_library']['path'], mode=os.RTLD_LOCAL)
    subjects, originals = [], []
    for name in PUBLIC:
        for library, symbol, target in ((subject, name, subjects),
                                        (reference, 'oracle_' + name, originals)):
            function = getattr(library, symbol)
            function.argtypes = [C.c_uint64, C.c_uint64]
            function.restype = C.c_uint64
            target.append(function)
    parallel = reference.transport_parallel
    parallel.argtypes = [C.c_uint64, C.c_uint64, C.POINTER(C.c_uint64),
                        C.POINTER(C.c_uint64), C.POINTER(Counts)]
    parallel.restype = C.c_int
    lock_pair = reference.transport_lock_pair
    lock_pair.argtypes = [C.c_uint64, C.c_uint64, C.c_uint64, C.c_uint64,
                         C.c_uint64, C.c_uint64, C.POINTER(Counts),
                         C.POINTER(LockObservation)]
    lock_pair.restype = C.c_int
    actual_owner, reference_owner = OwnedWords(), OwnedWords()
    result = dict(schema='heptakernel.linux-atomic-bitops-native-worker.v1', status='FAIL',
                  native_subject_calls=0, native_reference_calls=0,
                  native_call_count_known=True, sequential_cases=0,
                  sequential_return_comparisons=0, concurrent_trials=0, lock_pair_trials=0,
                  concurrent_observations=[], lock_pair_observations=[],
                  behavioral_mismatch=False, eight_native_pthreads=True,
                  python_callbacks_in_native_threads=False)
    events = (output / 'cases.jsonl').open('x')
    last_before = None

    def emit(row):
        events.write(json.dumps(row, sort_keys=True) + '\n')
        events.flush()

    def pending(row):
        save(output / 'pending-case.json',
             dict(row, completed_subject_calls_before=result['native_subject_calls'],
                  completed_reference_calls_before=result['native_reference_calls']))

    def total(rows):
        return {name: sum(int(getattr(row, name)) for row in rows)
                for name, _ in Counts._fields_}

    def record(rows):
        return [{name: int(getattr(row, name)) for name, _ in Counts._fields_}
                for row in rows]

    def check(condition, description, row):
        if not condition:
            result['behavioral_mismatch'] = True
            result['first_failure'] = dict(row, reason=description)
            if last_before is not None:
                (output / 'failure-before.bin').write_bytes(last_before)
            (output / 'failure-subject.bin').write_bytes(actual_owner.snapshot())
            (output / 'failure-reference.bin').write_bytes(reference_owner.snapshot())
            raise AssertionError(description)

    def words_for(index, value):
        words = [((i + 1) * 0x9e3779b97f4a7c15 ^ 0xc65d8ab31472e901) & U64
                 for i in range(OwnedWords.words)]
        words[index] = value
        return words

    try:
        patterns = (0, U64, 0xaaaaaaaaaaaaaaaa, 0x8123fedc4567ba90)
        positions = list(range(64)) + [64, 65, 127, 128, 191, 255, 256, 511, 575,
                                      -1, -2, -63, -64, -65, -127, -128, -255, -256, -511, -512]
        for nr in positions:
            selected = actual_owner.target(nr)
            assert reference_owner.target(nr) == selected
            for op in range(8):
                for pattern_index, value in enumerate(patterns):
                    words = words_for(selected, value)
                    last_before = actual_owner.reset(words)
                    assert reference_owner.reset(words) == last_before
                    case = dict(kind='sequential', export=PUBLIC[op], nr_signed=nr,
                                nr_u64_hex=hex(nr & U64), selected_word=selected,
                                pattern=pattern_index, input_words=[hex(x) for x in words])
                    result['sequential_cases'] += 1
                    for repetition in range(2 if op in (2, 5) else 3):
                        row = dict(case, repetition=repetition)
                        pending(row)
                        expected = int(originals[op](nr & U64, reference_owner.base))
                        result['native_reference_calls'] += 1
                        observed = int(subjects[op](nr & U64, actual_owner.base))
                        result['native_subject_calls'] += 1
                        aa, rr = actual_owner.snapshot(), reference_owner.snapshot()
                        row.update(actual=observed, expected=expected,
                                   subject_after_sha256=sha(aa), reference_after_sha256=sha(rr),
                                   native_subject_calls=result['native_subject_calls'],
                                   native_reference_calls=result['native_reference_calls'])
                        emit(row)
                        check(observed == expected, 'Native return differs from original Linux C', row)
                        check(aa == rr, 'Native memory differs from original Linux C', row)
                        actual_owner.neighbors(last_before, aa, {selected})
                        reference_owner.neighbors(last_before, rr, {selected})
                        result['sequential_return_comparisons'] += 1

        cases = [
            ('same-bit-zero', [0] * 8, [2048] * 8, 0),
            ('same-bit-one', [63] * 8, [1024] * 8, U64),
            ('same-bit-odd-total', [0] * 8, [1024] * 7 + [1025], 0),
            ('different-bits-same-word', [0, 7, 8, 31, 32, 47, 56, 63], [1025] * 8, 0),
            ('negative-bits-same-word', [-1, -2, -3, -4, -5, -6, -7, -8], [1025] * 8, 0),
            ('separate-positive-negative-words', [0, 64, 128, 192, -1, -65, -129, -193],
             [513] * 8, 0),
        ]
        for label, numbers, iterations, value in cases:
            selected = {actual_owner.target(nr) for nr in numbers}
            words = words_for(8, value)
            for index in selected:
                words[index] = value
            nr_array = (C.c_uint64 * 8)(*[nr & U64 for nr in numbers])
            iteration_array = (C.c_uint64 * 8)(*iterations)
            for op in range(8):
                last_before = actual_owner.reset(words)
                assert reference_owner.reset(words) == last_before
                row = dict(kind='parallel', name=label, export=PUBLIC[op], threads=8,
                           numbers=numbers, iterations=iterations, input_words=[hex(x) for x in words])
                pending(row)
                original_rows, actual_rows = (Counts * 8)(), (Counts * 8)()
                rc = parallel(C.cast(originals[op], C.c_void_p).value,
                              reference_owner.base, nr_array, iteration_array, original_rows)
                if rc:
                    result['native_call_count_known'] = False
                    raise RuntimeError(('Reference pthread transport failed', rc))
                expected_counts = total(original_rows)
                result['native_reference_calls'] += expected_counts['returned']
                rc = parallel(C.cast(subjects[op], C.c_void_p).value,
                              actual_owner.base, nr_array, iteration_array, actual_rows)
                if rc:
                    result['native_call_count_known'] = False
                    raise RuntimeError(('Subject pthread transport failed', rc))
                observed_counts = total(actual_rows)
                result['native_subject_calls'] += observed_counts['returned']
                aa, rr = actual_owner.snapshot(), reference_owner.snapshot()
                row.update(actual_counts=observed_counts, expected_counts=expected_counts,
                           actual_threads=record(actual_rows), reference_threads=record(original_rows),
                           subject_after_sha256=sha(aa), reference_after_sha256=sha(rr))
                emit(row)
                result['concurrent_observations'].append(row)
                check(observed_counts['returned'] == expected_counts['returned'] == sum(iterations),
                      'Completed native call count differs from bounded request', row)
                check(all(int(ar.returned) == int(er.returned) == count
                          for ar, er, count in zip(actual_rows, original_rows, iterations)),
                      'A native pthread did not return every requested call', row)
                check({k: observed_counts[k] for k in ('zero', 'one', 'other')} ==
                      {k: expected_counts[k] for k in ('zero', 'one', 'other')},
                      'Concurrent old-bit return distribution differs from Linux C', row)
                check(aa == rr, 'Concurrent memory differs from Linux C', row)
                actual_owner.neighbors(last_before, aa, selected)
                reference_owner.neighbors(last_before, rr, selected)
                if label == 'same-bit-zero' and op in (0, 6):
                    check(observed_counts['zero'] == 1, 'Same-bit test-and-set lacks one winner', row)
                if label == 'same-bit-one' and op == 1:
                    check(observed_counts['one'] == 1, 'Same-bit test-and-clear lacks one winner', row)
                result['concurrent_trials'] += 1

        for nr in (0, 63, -1, 64):
            selected = actual_owner.target(nr)
            words = words_for(selected, 0)
            last_before = actual_owner.reset(words)
            assert reference_owner.reset(words) == last_before
            row = dict(kind='lock-pair', exports=['f6', 'f7'], threads=8,
                       nr_signed=nr, critical_sections_per_thread=128,
                       maximum_lock_attempts_per_thread=10000000,
                       input_words=[hex(x) for x in words])
            pending(row)
            captured = []
            for funcs, owner, counter in ((originals, reference_owner, 'native_reference_calls'),
                                           (subjects, actual_owner, 'native_subject_calls')):
                counts, observation = (Counts * 8)(), LockObservation()
                code = lock_pair(C.cast(funcs[6], C.c_void_p).value,
                                 C.cast(funcs[7], C.c_void_p).value, owner.base,
                                 nr & U64, 128, 10000000, counts, C.byref(observation))
                if code:
                    result['native_call_count_known'] = False
                    raise RuntimeError(('Lock pthread transport failed', code))
                aggregate = total(counts)
                result[counter] += aggregate['returned']
                observed = {name: int(getattr(observation, name))
                            for name, _ in LockObservation._fields_}
                captured.append(dict(counts=aggregate, threads=record(counts), observation=observed))
            row.update(reference=captured[0], actual=captured[1],
                       subject_after_sha256=sha(actual_owner.snapshot()),
                       reference_after_sha256=sha(reference_owner.snapshot()))
            emit(row)
            result['lock_pair_observations'].append(row)
            # Retry distributions are scheduler dependent. They are retained
            # separately, and are deliberately not required to be equal.
            for captured_row in captured:
                if captured_row['counts']['exhausted'] or captured_row['observation']['stopped']:
                    result['bounded_progress_inconclusive'] = True
                    raise RuntimeError('Bounded lock attempts stopped; no fairness claim')
                check(captured_row['counts']['critical_entries'] ==
                      captured_row['counts']['unlock_returns'] == 8 * 128,
                      'Lock/unlock did not complete every critical section', row)
                check(captured_row['counts']['returned'] ==
                      captured_row['counts']['lock_attempts'] + captured_row['counts']['unlock_returns'],
                      'Lock return accounting differs from actual calls', row)
                check(captured_row['counts']['other'] == 0, 'Lock returned a non-Boolean value', row)
                check(captured_row['observation'] ==
                      dict(counter=8 * 128, overlaps=0, active_at_end=0, stopped=0),
                      'Protected counter or exclusion differs from the lock contract', row)
            aa, rr = actual_owner.snapshot(), reference_owner.snapshot()
            check(aa == rr == last_before, 'Lock/unlock did not restore the owned lock word', row)
            actual_owner.neighbors(last_before, aa, {selected})
            reference_owner.neighbors(last_before, rr, {selected})
            result['lock_pair_trials'] += 1
        for key in ('test_driver', 'subject_library', 'reference_library'):
            checked(config[key])
        result['status'] = 'PASS'
    except BaseException as error:
        result.update(error=repr(error), traceback=traceback.format_exc())
    finally:
        events.close()
        result['case_stream'] = identity(output / 'cases.jsonl')
        save(output / 'worker-result.json', result)
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if result['status'] == 'PASS' else 1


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
    report = dict(schema='heptakernel.linux-atomic-bitops-native.v1', status='FAIL', commands=[],
                  hia_compiler_invocations=0, reference_c_compiler_invocations=0,
                  native_subject_calls=0, native_reference_calls=0, native_call_count_known=True,
                  guest_executions=0, default_runtime_adopted=False, runtime_qualified=False,
                  full_linux_acceptance='HOLD', hardware_or_guest_kernel_claimed=False,
                  linux_reference_revision='7595a62d', weak_memory_model_proof_claimed=False)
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
                   process_group_stopped=False)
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
        build = admit(build_path, library)
        report['build_report'] = retain(build_path, 'build/report.json')
        report['library_input'] = retain(library, 'subject/linux-atomic-bitops.so')
        report['test_driver'] = retain(__file__, 'source/test_linux_atomic_bitops_v1.py')
        report['transport_input'] = retain(TRANSPORT, 'source/linux_atomic_bitops_native_transport_v1.c')
        report['subject_source'] = dict(build['source'])
        report['subject_source_retained'] = retain(build['source_input']['retained']['path'],
                                                   'subject/linux_atomic_bitops_v1.hepta')
        report['subject_admission'] = 'Exact given build/report/library binding; no canonical HIA source whitelist'
        report['source_variation_admitted_for_behavioral_controls'] = True
        report['build_profile_qualification'] = build['compiler_qualification']
        headers = {}
        for name, expected in HEADERS.items():
            source = REFERENCE_ROOT / name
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
            linux_functions_called=['arch_test_and_set_bit', 'arch_test_and_clear_bit',
                                   'arch_test_and_change_bit', 'arch_set_bit', 'arch_clear_bit',
                                   'arch_change_bit', 'arch_test_and_set_bit_lock', 'arch_clear_bit_unlock'],
            signed_nr_transport='memcpy identical uint64 bits into LP64 long',
            lock_prefix='lock; ', ordinary_owned_rw_memory_only=True,
            python_bit_operation_reference=False, eight_native_pthreads=True,
            void_returns_adapted_to_zero=True)
        cc, nm, objdump = (Path(shutil.which(name)).resolve(strict=True)
                           for name in ('cc', 'nm', 'objdump'))
        report['reference_tools'] = {name: identity(path) for name, path in
                                     (('cc', cc), ('nm', nm), ('objdump', objdump))}
        frozen.extend(report['reference_tools'].values())
        reference = output / 'linux-bitops-reference.so'
        original_include = output / 'inputs/linux-reference'
        run('compile-original-linux-reference',
            [cc, '-std=gnu11', '-O2', '-fPIC', '-fno-ipa-icf', '-shared', '-pthread',
             '-Wall', '-Wextra', '-Werror', '-I', shim_root,
             '-I', original_include / 'arch/x86/include', '-I', original_include / 'include',
             '-o', reference, report['transport_input']['retained']['path']],
            c_compiler=True)
        report['reference_library'] = identity(reference)
        frozen.append(report['reference_library'])
        export_command = run('reference-exports', [nm, '-D', '--defined-only', '--format=posix', reference])
        exports = {row.split()[0] for row in checked(export_command['stdout']).read_text().splitlines()
                   if row.split()}
        required = {'oracle_' + name for name in PUBLIC} | {'transport_parallel', 'transport_lock_pair'}
        assert required <= exports
        assembly_command = run('reference-disassembly', [objdump, '-d', '-M', 'intel', reference])
        assembly = checked(assembly_command['stdout']).read_text()
        import re
        for opcode in ('bts', 'btr', 'btc'):
            assert re.search(r'\block\s+' + opcode + r'\b', assembly), opcode
        for row in frozen:
            checked(row)
        configuration = dict(output=str(output), test_driver=identity(__file__),
                             subject_library=report['library_input']['retained'],
                             reference_library=report['reference_library'])
        config_path = output / 'worker-config.json'
        save(config_path, configuration)
        report['worker_configuration'] = identity(config_path)
        worker_command = run('native-worker',
                             [sys.executable, '-I', '-S', '-B', Path(__file__).resolve(),
                              '--worker', config_path], timeout=300, check=False)
        worker_path = output / 'worker-result.json'
        if worker_path.exists():
            execution = read(worker_path)
            report['execution'] = execution
            report['worker_result'] = identity(worker_path)
            report['native_subject_calls'] = execution['native_subject_calls']
            report['native_reference_calls'] = execution['native_reference_calls']
            report['native_call_count_known'] = execution['native_call_count_known']
            report['behavioral_mismatch'] = execution['behavioral_mismatch']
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
        raise SystemExit(worker(sys.argv[2]))
    raise SystemExit(main())
