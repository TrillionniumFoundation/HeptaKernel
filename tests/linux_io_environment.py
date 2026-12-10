#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe Linux I/O boundary assumptions without changing test expectations.

All syscalls operate on private eight-byte regular files. Large offsets are
probed with seeks, zero-byte writes and one-byte reads; no sparse allocation
or large transfer is performed.
This is an environment diagnostic, not a Linux or HIA acceptance gate.
"""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile

U64 = (1 << 64) - 1
POSITION_MAX = (1 << 63) - 1
FOUR_LEVEL_END = (1 << 47) - 4096
BACKING = b'hepta-io'


def raw_syscall():
    function = C.CDLL(None, use_errno=True).syscall
    function.restype = C.c_long
    def raw(number, *arguments):
        C.set_errno(0)
        result = function(C.c_long(number),
                          *(C.c_ulonglong(value & U64) for value in arguments))
        return -C.get_errno() if result == -1 else result
    return raw


def file_observations(fd, kind, raw):
    statfs = C.create_string_buffer(256)
    # x86-64 Linux syscall 138; its first two native-long fields are f_type
    # and f_bsize. Retain the whole zero-initialized output as diagnostic data.
    statfs_result = raw(138, fd, C.addressof(statfs))
    rows = []
    def observe(label, number, *arguments):
        result = raw(number, fd, *arguments)
        rows.append({'probe': label, 'syscall': number,
                     'arguments_after_fd': list(arguments), 'result': result})
        return result
    seek = observe('seek-signed-limit', 8, POSITION_MAX, os.SEEK_SET)
    observe('restore-cursor-before-positional-probes', 8, 0, os.SEEK_SET)
    observe('pread-zero-at-signed-limit', 17, 0, 0, POSITION_MAX)
    observe('pwrite-zero-at-signed-limit', 18, 0, 0, POSITION_MAX)
    observe('null-before-cursor-overflow', 17, 0, 1, POSITION_MAX)
    four_level = observe('four-level-address-before-cursor-overflow',
                         17, 1 << 47, 1, POSITION_MAX)
    observe('high-invalid-address-before-cursor-overflow',
            17, 1 << 63, 1, POSITION_MAX)
    observe('zero-count-at-fixed-four-level-end', 17, FOUR_LEVEL_END, 0, 0)
    observe('zero-count-above-fixed-four-level-end', 17, FOUR_LEVEL_END + 1, 0, 0)
    info = os.fstat(fd)
    final_bytes = os.pread(fd, len(BACKING) + 1, 0)
    return {'backing': kind, 'probes': rows,
            'filesystem': {'fstatfs_result': statfs_result,
                           'f_type': hex(struct.unpack_from('<Q', statfs.raw)[0])
                           if statfs_result == 0 else None,
                           'f_bsize': struct.unpack_from('<Q', statfs.raw, 8)[0]
                           if statfs_result == 0 else None,
                           'raw_buffer_hex': statfs.raw.hex()},
            'signed_limit_seek_supported': seek == POSITION_MAX,
            'fixed_four_level_address_probe_matches_EFAULT': four_level == -14,
            'file_size_after': info.st_size, 'file_bytes_after_hex': final_bytes.hex(),
            'backing_unchanged': info.st_size == len(BACKING) and final_bytes == BACKING}


def collect(directory):
    directory = Path(directory).resolve()
    uname = os.uname()
    report = {'schema': 'heptakernel.linux-io-environment.v1', 'status': 'OBSERVED',
              'diagnostic_only': True, 'comparison_expectations_unchanged': True,
              'full_linux_acceptance': 'HOLD', 'directory': str(directory),
              'kernel': dict(zip(('sysname', 'nodename', 'release', 'version', 'machine'), uname)),
              'pointer_bits': C.sizeof(C.c_void_p) * 8,
              'diagnostic_source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'backings': [], 'errors': [],
              'interpretation': 'Observed host behavior only. A different address result '
              'does not by itself prove the cause of a guest ELF failure.'}
    try:
        with open('/proc/cpuinfo', 'rb') as stream:
            cpuinfo = stream.read(1024 * 1024)
        first = cpuinfo.split(b'\n\n', 1)[0].decode('utf-8', errors='replace')
        fields = dict(line.split(':', 1) for line in first.splitlines() if ':' in line)
        fields = {key.strip(): value.strip() for key, value in fields.items()}
        report['cpu'] = {'model_name': fields.get('model name'),
                         'address_sizes': fields.get('address sizes'),
                         'la57_advertised': 'la57' in fields.get('flags', '').split(),
                         'first_processor_record': first,
                         'read_limit_bytes': 1024 * 1024,
                         'la57_flag_is_not_active_paging_mode_proof': True}
    except OSError as error:
        report['errors'].append({'stage': 'cpuinfo', 'error': repr(error)})
    if sys.platform != 'linux' or uname.machine != 'x86_64':
        report['status'] = 'UNSUPPORTED_DIAGNOSTIC_HOST'
        return report
    raw = raw_syscall()
    try:
        with tempfile.TemporaryFile(dir=directory) as file:
            file.write(BACKING)
            file.flush()
            report['backings'].append(file_observations(file.fileno(), 'oracle-directory', raw))
    except OSError as error:
        report['errors'].append({'stage': 'oracle-directory', 'error': repr(error)})
    try:
        fd = os.memfd_create('heptakernel-linux-io-diagnostic', os.MFD_CLOEXEC)
        try:
            if os.pwrite(fd, BACKING, 0) != len(BACKING):
                raise OSError('incomplete private diagnostic backing initialization')
            report['backings'].append(file_observations(fd, 'memfd-shmem', raw))
        finally:
            os.close(fd)
    except OSError as error:
        report['errors'].append({'stage': 'memfd-shmem', 'error': repr(error)})
    if report['errors']:
        report['status'] = 'PARTIAL_OBSERVATION'
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, default=Path(tempfile.gettempdir()))
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = collect(args.directory)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    summary = [{key: backing[key] for key in
                ('backing', 'signed_limit_seek_supported',
                 'fixed_four_level_address_probe_matches_EFAULT', 'backing_unchanged')}
               for backing in report['backings']]
    print(json.dumps({'status': report['status'], 'diagnostic_only': True,
                      'output': str(args.output), 'backings': summary,
                      'errors': report['errors']}, sort_keys=True))


if __name__ == '__main__':
    main()
