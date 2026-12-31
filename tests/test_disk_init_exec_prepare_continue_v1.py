#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute native continuation bytes on owned buffers; READY fixtures are synthetic.

This checks the small continuation contract, not full exec packet admission.
An optional unchanged callback library exercises actual errno completion.
"""
from __future__ import annotations
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native continuation checks require assertions')
U64 = (1 << 64) - 1
SIGN = 1 << 63
WORK_BYTES = 522800
READY = {123040: 3544385972157827912, 131912: 3544385972409486152,
         132096: 3544421156914547528}
BEFORE_RAW = 522176
EXPORT = 'native_disk_init_exec_prepare_continue_v1'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=digest(raw))


class Owned:
    def __init__(self, size):
        self.size = size
        self.owner = C.create_string_buffer(size + 64)
        self.base = C.addressof(self.owner)
        self.address = self.base + 32
        C.memset(self.base, 0xA5, size + 64)

    def write(self, raw):
        assert len(raw) == self.size
        C.memmove(self.address, raw, len(raw))

    def read(self):
        return C.string_at(self.address, self.size)

    def guards(self):
        assert C.string_at(self.base, 32) == b'\xa5' * 32
        assert C.string_at(self.address + self.size, 32) == b'\xa5' * 32


def frame(number=59):
    raw = bytearray((index * 37 + 11) & 255 for index in range(160))
    struct.pack_into('<Q', raw, 112, number)
    return bytes(raw)


def prepared_fixture(raw):
    work = bytearray(WORK_BYTES)
    work[:160] = raw
    work[BEFORE_RAW:BEFORE_RAW + 160] = raw
    for at, value in READY.items():
        struct.pack_into('<Q', work, at, value)
    return bytes(work)


def execute(library, callback_library):
    subject = C.CDLL(str(library))
    function = getattr(subject, EXPORT)
    function.argtypes = [C.c_uint64, C.c_void_p, C.c_uint64, C.c_void_p, C.c_uint64]
    function.restype = C.c_uint64
    callback = None
    if callback_library is not None:
        callbacks = C.CDLL(str(callback_library))
        callback = callbacks.native_disk_init_callback_dispatch
        callback.argtypes = [C.c_void_p, C.c_uint64, C.c_void_p, C.c_uint64, C.c_uint64, C.c_uint64]
        callback.restype = C.c_uint64
    raw_owner, work_owner, runtime_owner = Owned(161), Owned(WORK_BYTES + 1), Owned(512)
    rows = []
    result = dict(status='FAIL', native_subject_call_count_known=True,
                  continuation_calls=0, retained_callback_dispatch_calls=0, cases=rows,
                  synthetic_ready_fixtures=True, full_prepare_provider_executed=False,
                  current_status_and_exclusive_lifetime_remain_caller_preconditions=True,
                  workspace_packet_is_not_revalidated_as_a_commit_authority=True,
                  guest_executions=0, live_image_commits=0, default_runtime_adopted=False,
                  full_linux_acceptance='HOLD')

    def case(label, status, raw, work, expected, *, raw_length=160, work_length=WORK_BYTES):
        raw_input = raw + b'\x91'
        work_input = work + b'\x92'
        raw_owner.write(raw_input)
        work_owner.write(work_input)
        row = dict(label=label, current_status=status, raw_length=raw_length, work_length=work_length,
                   raw_before=raw_input.hex(), workspace_before_sha256=digest(work_input))
        rows.append(row)
        actual = int(function(status, raw_owner.address, raw_length, work_owner.address, work_length))
        result['continuation_calls'] += 1
        after = raw_owner.read()
        work_after = work_owner.read()
        row.update(observed_action=actual, raw_after=after.hex(), workspace_after_sha256=digest(work_after))
        raw_owner.guards()
        work_owner.guards()
        assert actual == expected, (label, actual, expected)
        expected_raw = bytearray(raw_input)
        if expected == 0:
            struct.pack_into('<Q', expected_raw, 112, status)
        assert after == expected_raw, (label, 'raw write boundary or full-width errno')
        assert work_after == work_input, (label, 'read-only workspace changed')
        if expected == 0 and callback is not None:
            runtime = bytearray(512)
            struct.pack_into('<Q', runtime, 40, U64)
            runtime_owner.write(bytes(runtime))
            completed = int(callback(raw_owner.address, 160, runtime_owner.address, 512,
                                     raw_owner.address, actual))
            result['retained_callback_dispatch_calls'] += 1
            observed_runtime = runtime_owner.read()
            row.update(callback_action=completed, callback_runtime=observed_runtime.hex())
            assert completed == 0, (label, 'original callback refused errno completion')
            struct.pack_into('<Q', runtime, 16, 11)
            struct.pack_into('<Q', runtime, 40, 0)
            struct.pack_into('<Q', runtime, 112, status)
            struct.pack_into('<Q', runtime, 200, raw_owner.address)
            assert observed_runtime == runtime, (label, 'original callback publication differs')
            runtime_owner.guards()

    try:
        normal = frame()
        prepared = prepared_fixture(normal)
        poison = bytes([0x6D]) * WORK_BYTES
        negatives = [SIGN, SIGN + 1, SIGN + 0x12345678, U64, U64 - 1, U64 - 4,
                     U64 - 13, U64 - 21, U64 - 70, (-(1 << 32)) & U64, (-(1 << 32) - 1) & U64]
        for index, status in enumerate(negatives):
            case('errno-poison-' + str(index), status, frame((0xFEDCBA98 << 32) | 59), poison, 0)
            case('errno-stale-ready-' + str(index), status, normal, prepared, 0)
        for status in (1, 16, 32, 1 << 32, SIGN - 1):
            case('positive-status-' + str(status), status, normal, prepared, (-71) & U64)
        case('ready-holds-original-frame', 0, normal, prepared, 32)
        high = frame((0xFEDCBA98 << 32) | 59)
        case('ready-low32-syscall-number', 0, high, prepared_fixture(high), 32)
        for at in READY:
            for index in range(8):
                damaged = bytearray(prepared)
                damaged[at + index] ^= 1
                case('ready-byte-' + str(at + index), 0, normal, bytes(damaged), (-71) & U64)
        for base in (0, BEFORE_RAW):
            for index in range(160):
                damaged = bytearray(prepared)
                damaged[base + index] ^= 1
                case('snapshot-byte-' + str(base + index), 0, normal, bytes(damaged), (-71) & U64)
        for number in (0, 16, 58, 60, U64):
            wrong = frame(number)
            for status in (0, U64 - 13):
                case('wrong-number-' + str(number) + '-' + str(status), status,
                     wrong, prepared_fixture(wrong), (-71) & U64)
        for raw_length, work_length in ((0, WORK_BYTES), (159, WORK_BYTES), (161, WORK_BYTES),
                                        (160, 0), (160, WORK_BYTES - 1), (160, WORK_BYTES + 1)):
            for status in (0, U64 - 13, 32):
                case('shape-' + str(raw_length) + '-' + str(work_length) + '-' + str(status),
                     status, normal, prepared, (-22) & U64, raw_length=raw_length, work_length=work_length)
        case('reuse-ready', 0, normal, prepared, 32)
        case('reuse-current-error-wins-over-ready', U64 - 13, normal, prepared, 0)
        case('reuse-missing-ready', 0, normal, bytes(WORK_BYTES), (-71) & U64)
        result['status'] = 'PASS'
    except BaseException as error:
        result.update(error=repr(error), traceback=traceback.format_exc())
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', type=Path, required=True)
    parser.add_argument('--callback-library', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    library = args.library.resolve(strict=True)
    callback = args.callback_library.resolve(strict=True) if args.callback_library else None
    report = dict(schema='heptakernel.exec-prepare-continue-native.v1', status='FAIL',
                  library=identity(library), test_driver=identity(__file__),
                  callback_library=identity(callback) if callback else None,
                  native_subject_call_count_known=False, hia_compiler_invocations=0,
                  guest_executions=0, live_image_commits=0, default_runtime_adopted=False,
                  runtime_qualified=False, full_linux_acceptance='HOLD')
    argv = [sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()), '--worker',
            str(library), str(callback) if callback else '-']
    report['worker'] = dict(argv=argv, exit_code=None, timeout_seconds=90, timed_out=False)
    try:
        process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        report['worker']['started'] = True
        try:
            stdout, stderr = process.communicate(timeout=90)
        except subprocess.TimeoutExpired:
            report['worker']['timed_out'] = True
            process.kill()
            stdout, stderr = process.communicate()
        report['worker']['exit_code'] = process.returncode
        for name, raw in (('stdout', stdout), ('stderr', stderr)):
            path = output / ('worker.' + name)
            path.write_bytes(raw)
            report['worker'][name] = identity(path)
        if not report['worker']['timed_out'] and stdout:
            execution = json.loads(stdout)
            report['execution'] = execution
            report['native_subject_call_count_known'] = execution['native_subject_call_count_known']
            report['native_subject_calls'] = execution['continuation_calls'] + execution['retained_callback_dispatch_calls']
        assert not report['worker']['timed_out'] and process.returncode == 0
        assert report['execution']['status'] == 'PASS'
        assert identity(library) == report['library']
        assert callback is None or identity(callback) == report['callback_library']
        assert identity(__file__) == report['test_driver']
        report['status'] = 'PASS'
    except BaseException as error:
        report['error'] = repr(error)
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status=report['status'], report=str(output / 'report.json'),
                          native_subject_call_count_known=report['native_subject_call_count_known'],
                          native_subject_calls=report.get('native_subject_calls'))))
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--worker':
        observation = execute(Path(sys.argv[2]), None if sys.argv[3] == '-' else Path(sys.argv[3]))
        print(json.dumps(observation, sort_keys=True))
        raise SystemExit(0 if observation['status'] == 'PASS' else 1)
    raise SystemExit(main())
