#!/usr/bin/env python3
"""Synthetic DATA ONLY tests for the CAS32 reader; zero native qualification."""
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import traceback

ROOT = Path('/tmp/heptakernel-a10c-cas32-reader-v1')
SOURCE = ROOT / 'tests/read_kernel_cas32_native_v1.py'
OUT = ROOT / 'synthetic-reader-checks'
MASK = (1 << 32) - 1
PAGE = 4096
VALUES = (0, 1, 0x7fffffff, 0x80000000, 0xfffffffe, MASK)
BASES = (0x7ffff800, 0xfffff800)


def save(path, value):
    path.write_text(json.dumps(value, separators=(',', ':')) + '\n')


def initial_page(salt, offset, value):
    data = bytearray((0xa7 ^ (position * 37) ^ salt) & 255 for position in range(PAGE))
    struct.pack_into('<I', data, offset, value)
    return data


def fixture(name, control=None):
    folder = OUT / name
    artifacts = folder / 'artifacts'
    artifacts.mkdir(parents=True, mode=0o700)
    (folder / 'SYNTHETIC-NOT-NATIVE.txt').write_text(
        'These records were generated as data. No observer or CAS32 subject ran.\n')
    plan = [(64 + 4 * (high % 2), initial, wanted, match, high)
            for initial in VALUES for wanted in VALUES for match in (False, True) for high in range(4)]
    plan += [(PAGE - 4, value, VALUES[5 - position], match, high)
             for position, value in enumerate(VALUES) for match in (False, True) for high in range(4)]
    sequence = []
    for index, (offset, value, wanted, match, high) in enumerate(plan):
        if control == 'missing-zero-extension' and index == 6:
            break
        before = initial_page(index, offset, value)
        after = bytearray(before)
        if match:
            struct.pack_into('<I', after, offset, wanted)
        expected_wire = (value if match else value ^ 1) | (0xa5a5f00d00000000 if high & 1 else 0)
        desired_wire = wanted | (0xc3c35aa500000000 if high & 2 else 0)
        observed = expected_wire if control == 'missing-zero-extension' and index == 5 else value
        (artifacts / ('sequential-%04d.before.bin' % index)).write_bytes(before)
        (artifacts / ('sequential-%04d.after.bin' % index)).write_bytes(after)
        sequence.append(dict(id=index, offset=offset, initial=value,
            expected_wire='%016x' % expected_wire, desired_wire='%016x' % desired_wire,
            observed='%016x' % observed, match=match, memory_equal=True))
    (artifacts / 'sequential.jsonl').write_text(
        ''.join(json.dumps(row, separators=(',', ':')) + '\n' for row in sequence))
    misaligned = []
    if control != 'missing-zero-extension':
        for index in range(1, 2 if control else 4):
            before = initial_page(0x200 + index, 64 + index, 0xfedcba98)
            after = bytearray(before)
            bad = control == 'missing-alignment-guard'
            if bad:
                struct.pack_into('<I', after, 65, 1)
            (artifacts / ('misaligned-%d.before.bin' % index)).write_bytes(before)
            (artifacts / ('misaligned-%d.after.bin' % index)).write_bytes(after)
            misaligned.append(dict(offset=64 + index, wait_status=0 if bad else (4 if index % 2 else 132),
                signal=0 if bad else 4, returned=int(bad), observed='%016x' % (0xfedcba98 if bad else 0),
                unchanged=not bad))
        (artifacts / 'misaligned.jsonl').write_text(
            ''.join(json.dumps(row, separators=(',', ':')) + '\n' for row in misaligned))
    declarations = []
    total_returns = 0
    if control is None:
        for phase, base in enumerate(BASES):
            before = initial_page(0x400 + phase, 68, base)
            after = bytearray(before)
            struct.pack_into('<I', after, 68, (base + 4096) & MASK)
            (artifacts / ('parallel-%d.before.bin' % phase)).write_bytes(before)
            (artifacts / ('parallel-%d.after.bin' % phase)).write_bytes(after)
            records = [[] for _ in range(4)]
            counter = base
            if phase == 0:
                # A legal serial schedule exercises first loads at ordinals
                # 0,1024,2048,3072 and crosses the signed-u32 boundary.
                for thread in range(4):
                    expected = counter
                    for _ in range(1024):
                        records[thread].append((len(records[thread]),
                            0xb6b6000000000000 | (thread << 32) | expected,
                            0xd4d4000000000000 | (thread << 32) | ((expected + 1) & MASK),
                            counter, 1))
                        counter = (counter + 1) & MASK
                        expected = counter
            else:
                # All initial loads happen at base, followed by a legal
                # round-robin retry/success schedule crossing UINT32_MAX.
                expected = [base] * 4
                for _ in range(1024):
                    for thread in range(4):
                        while True:
                            success = counter == expected[thread]
                            records[thread].append((len(records[thread]),
                                0xb6b6000000000000 | (thread << 32) | expected[thread],
                                0xd4d4000000000000 | (thread << 32) | ((expected[thread] + 1) & MASK),
                                counter, int(success)))
                            if success:
                                counter = (counter + 1) & MASK
                                expected[thread] = counter
                                break
                            expected[thread] = counter
            for thread, calls in enumerate(records):
                raw = b''.join(struct.pack('<QQQQQ', *row) for row in calls)
                (artifacts / ('parallel-%d-thread-%d.calls.bin' % (phase, thread))).write_bytes(raw)
                declarations.append(dict(phase=phase, thread=thread, base=base,
                    returns=len(calls), successes=1024, failures=len(calls) - 1024, error=0))
                total_returns += len(calls)
        (artifacts / 'parallel.jsonl').write_text(
            ''.join(json.dumps(row, separators=(',', ':')) + '\n' for row in declarations))
    child_returns = sum(row['returned'] for row in misaligned)
    failure = 'none' if control is None else \
        'sequential-old-value-or-zero-extension' if control == 'missing-zero-extension' else \
        'misalignment-not-rejected-before-memory-change'
    summary = dict(schema='heptakernel.kernel-cas32-native-observer.v1',
        status='PASS' if control is None else 'FAIL', failure=failure, page_bytes=PAGE,
        sequential_cases=len(sequence), sequential_native_returns=len(sequence),
        misaligned_cases=len(misaligned), unexpected_child_returns=child_returns,
        parallel_phases=2 if control is None else 0, parallel_native_returns=total_returns,
        native_returns=len(sequence) + child_returns + total_returns,
        native_return_count_known=True, threads_per_phase=4, successful_increments_per_thread=1024,
        attempt_cap_per_thread=65536, raw_call_record_bytes=40,
        raw_call_record_words=['index', 'expected_wire', 'desired_wire', 'observed', 'success'],
        raw_byte_order='little', guest_executions=0, runtime_integrated=False, full_linux_acceptance='HOLD')
    save(artifacts / 'summary.json', summary)
    (folder / 'stdout').write_bytes((artifacts / 'summary.json').read_bytes())
    (folder / 'stderr').write_bytes(b'')
    return folder


def main():
    OUT.mkdir(exist_ok=False)
    spec = importlib.util.spec_from_file_location('cas32_reader', SOURCE)
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    report = dict(schema='heptakernel.cas32-reader-synthetic-controls.v1',
                  status='FAIL', actual_subject_calls=0, actual_native_observer_executions=0,
                  actual_c_compiles=0, actual_hia_compiles=0, guest_executions=0,
                  native_qualification_credit=False, accepted=[], rejected=[], guards=[])
    report_path = OUT / 'report.json'

    def persist():
        report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')

    def check_folder(folder, control=None):
        if control:
            return reader.verify_control(folder / 'artifacts', folder / 'stdout', folder / 'stderr', 1, control)
        return reader.verify(folder / 'artifacts', folder / 'stdout', folder / 'stderr', 0)

    def reject(name, folder, changes, expected_message, control=None):
        saved = {path: path.read_bytes() if path.exists() else None for path in changes}
        try:
            for path, data in changes.items():
                path.write_bytes(data)
            try:
                check_folder(folder, control)
            except reader.ReadbackError as error:
                if expected_message not in str(error):
                    raise RuntimeError((name, 'Rejected at unexpected condition', str(error)))
                report['rejected'].append(dict(name=name, reason=str(error)))
            else:
                raise RuntimeError('Invalid synthetic data accepted: ' + name)
        finally:
            for path, original in saved.items():
                if original is None:
                    path.unlink()
                else:
                    path.write_bytes(original)
        persist()

    def json_change(path, edit):
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        edit(rows)
        return ''.join(json.dumps(row, separators=(',', ':')) + '\n' for row in rows).encode()

    def record_change(path, number, field, value):
        raw = bytearray(path.read_bytes())
        struct.pack_into('<Q', raw, number * 40 + field * 8, value)
        return bytes(raw)

    try:
        correct = fixture('correct-data')
        low = fixture('zero-extension-control-data', 'missing-zero-extension')
        align = fixture('alignment-control-data', 'missing-alignment-guard')
        for folder, control in ((correct, None), (low, 'missing-zero-extension'),
                                (align, 'missing-alignment-guard')):
            receipt = check_folder(folder, control)
            report['accepted'].append(dict(fixture=folder.name, reader_status=receipt['status'],
                represented_returns=receipt['native_returns'], actual_subject_calls=0,
                artifact_files=len(receipt['artifacts'])))
        a = correct / 'artifacts'
        summary = json.loads((a / 'summary.json').read_bytes())
        summary['native_returns'] += 1
        changed = (json.dumps(summary, separators=(',', ':')) + '\n').encode()
        reject('summary-count-not-trusted', correct,
               {a / 'summary.json': changed, correct / 'stdout': changed}, 'Summary counters differ')
        path = a / 'sequential.jsonl'
        changed = json_change(path, lambda rows: rows[0].update(expected_wire=rows[0]['expected_wire'][1:]))
        reject('wire-must-have16hex', correct, {path: changed}, 'Sequential expected wire')
        changed = json_change(path, lambda rows: rows[0].update(observed='0000000100000000'))
        reject('sequential-zero-extension', correct, {path: changed}, 'Sequential old value')
        path = a / 'sequential-0335.after.bin';raw = bytearray(path.read_bytes());raw[PAGE - 8] ^= 1
        reject('page-tail-neighbor-change', correct, {path: bytes(raw)}, 'Sequential complete page')
        path = a / 'misaligned.jsonl'
        changed = json_change(path, lambda rows: rows[0].update(wait_status=11, signal=11))
        reject('wrong-signal', correct, {path: changed}, 'Misaligned call did not trap')
        changed = json_change(path, lambda rows: rows[0].update(observed='00000000fedcba98'))
        reject('child-note-write-without-return-flag', correct, {path: changed}, 'Misaligned call did not trap')
        path = a / 'parallel-0-thread-0.calls.bin'
        reject('return-index-gap', correct, {path: record_change(path, 0, 0, 1)}, 'return index')
        old = struct.unpack_from('<Q', path.read_bytes(), 8)[0]
        reject('expected-wire-high-tag', correct, {path: record_change(path, 0, 1, old ^ (1 << 32))},
               'wire high bits')
        old = struct.unpack_from('<Q', path.read_bytes(), 16)[0]
        reject('desired-low-not-next', correct, {path: record_change(path, 0, 2, old + 1)}, 'desired u32')
        old = struct.unpack_from('<Q', path.read_bytes(), 24)[0]
        reject('parallel-zero-extension', correct, {path: record_change(path, 0, 3, old | (1 << 32))},
               'not zero-extended')
        path = a / 'parallel-1-thread-1.calls.bin'
        reject('failed-old-final-domain', correct,
               {path: record_change(path, 0, 3, (BASES[1] + 4096) & MASK)}, 'phase or caller progress domain')
        reject('failed-old-does-not-advance', correct,
               {path: record_change(path, 2, 3, (BASES[1] + 1) & MASK)}, 'did not advance')
        raw = bytearray(path.read_bytes())
        struct.pack_into('<Q', raw, 40 + 8, 0xb6b6000100000000 | ((BASES[1] + 2) & MASK))
        struct.pack_into('<Q', raw, 40 + 16, 0xd4d4000100000000 | ((BASES[1] + 3) & MASK))
        reject('retry-expected-chain', correct, {path: bytes(raw)}, 'retry expected chain')
        path = a / 'parallel-0-thread-1.calls.bin'
        raw = bytearray((a / 'parallel-0-thread-0.calls.bin').read_bytes())
        for offset in range(0, len(raw), 40):
            old = struct.unpack_from('<Q', raw, offset + 8)[0]
            wanted = struct.unpack_from('<Q', raw, offset + 16)[0]
            struct.pack_into('<Q', raw, offset + 8, (old & MASK) | 0xb6b6000100000000)
            struct.pack_into('<Q', raw, offset + 16, (wanted & MASK) | 0xd4d4000100000000)
        reject('duplicate-cross-thread-success', correct, {path: bytes(raw)}, 'successful old value was returned twice')
        path = a / 'parallel-0-thread-0.calls.bin'
        reject('truncated-call-record', correct, {path: path.read_bytes()[:-1]}, 'Truncated five-word')
        path = a / 'parallel.jsonl'
        changed = json_change(path, lambda rows: rows[0].update(returns=1025, failures=1))
        reject('thread-summary-count-not-trusted', correct, {path: changed}, 'declared counts differ')
        reject('extra-artifact', correct, {a / 'extra.bin': b'x'}, 'Missing, extra')
        reject('stdout-not-exact', correct, {correct / 'stdout': (correct / 'stdout').read_bytes() + b'\n'},
               'Raw stdout differs')
        reject('nonempty-stderr', correct, {correct / 'stderr': b'unexpected\n'}, 'stderr is not empty')
        path = low / 'artifacts/sequential.jsonl'
        changed = json_change(path, lambda rows: rows[5].update(observed='0000000000000000'))
        reject('zero-control-must-have-actual-difference', low, {path: changed},
               'precise first changed return', 'missing-zero-extension')
        path = align / 'artifacts/misaligned-1.after.bin'
        reject('alignment-control-must-write-four-bytes', align,
               {path: (align / 'artifacts/misaligned-1.before.bin').read_bytes()},
               'precise returned call and four-byte mutation', 'missing-alignment-guard')
        # Recheck repaired data once, without any subject invocation.
        receipt = check_folder(correct)
        report['restored_correct_fixture_readback'] = receipt['status']
        for flag in ('-O', '-OO'):
            output = OUT / ('must-not-create-' + flag[1:] + '.json')
            argv = [sys.executable, '-I', '-S', '-B', flag, str(SOURCE),
                    '--artifacts', str(correct / 'artifacts'), '--stdout', str(correct / 'stdout'),
                    '--stderr', str(correct / 'stderr'), '--returncode', '0', '--output', str(output)]
            completed = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, timeout=10)
            (OUT / ('guard-' + flag[1:] + '.stdout')).write_bytes(completed.stdout)
            (OUT / ('guard-' + flag[1:] + '.stderr')).write_bytes(completed.stderr)
            if completed.returncode != 1 or completed.stdout or \
               completed.stderr != b'CAS32 observer readback requires unoptimized Python\n' or output.exists():
                raise RuntimeError('Optimization entry guard did not reject before output')
            report['guards'].append(dict(argv=argv, exit_code=completed.returncode,
                                         output_created=False, native_subject_calls=0))
        report['status'] = 'SYNTHETIC_READER_CHECKS_PASS'
    except BaseException as error:
        report['error'] = repr(error)
        report['traceback'] = traceback.format_exc()
        raise
    finally:
        persist()
    print(json.dumps({key: report[key] for key in ('status', 'actual_subject_calls',
          'actual_native_observer_executions', 'actual_c_compiles', 'actual_hia_compiles',
          'native_qualification_credit')}, sort_keys=True))
    print(json.dumps(dict(accepted=len(report['accepted']), rejected=len(report['rejected']),
                          optimization_guards=len(report['guards'])), sort_keys=True))


if __name__ == '__main__':
    main()
