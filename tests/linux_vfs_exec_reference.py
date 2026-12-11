#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit pinned Linux VM references for the existing canonical VFS ELF.

The existing caller supplies its model, prefix results and final file bytes.
Those expectations stay on the host; the original self-checking ELF is passed
unchanged to the reference VM and is never executed on the host by this path.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import linux_shmem_exec_reference as reference

VARIABLES = ('HEPTAKERNEL_LINUX_REFERENCE_BUILD',
             'HEPTAKERNEL_LINUX_REFERENCE_QEMU',
             'HEPTAKERNEL_LINUX_REFERENCE_QEMU_BINARY')
U64 = (1 << 64) - 1


def configured():
    present = [name in os.environ for name in VARIABLES]
    if not any(present):
        return False
    if not all(present) or not all(os.environ[name] for name in VARIABLES):
        raise RuntimeError('Explicit Linux reference requires all of: ' + ', '.join(VARIABLES))
    return True


def configurations():
    assert configured()
    paths = [Path(os.environ[name]) for name in VARIABLES]
    if not all(path.is_absolute() for path in paths):
        raise RuntimeError('Explicit Linux reference paths must be absolute')
    build, qemu, binary = (path.resolve() for path in paths)
    return [reference.Configuration(build, build / 'arch/x86/boot/bzImage', qemu, binary, board)
            for board in ('pc', 'q35')]


def verify(observed, image, rows, model_factory, advance, final_beta, syscall_high32):
    assert observed['status'] == 'COMPLETE' and observed['prefix_ready']
    assert not observed['exec_returned_to_collector']
    environment = observed['environment']
    assert environment['normal_exit'] and environment['exit_status'] == 0
    assert environment['signal'] is None and environment['report_fd'] >= 64
    assert environment['actual_virtual_address_bits'] == 48
    assert environment['actual_la57_capability'] is False and environment['no5lvl_observed']
    assert bytes.fromhex(observed['final_alpha_hex']) == image
    assert bytes.fromhex(observed['final_beta_hex']) == final_beta
    assert len(observed['prefix']) == len(rows)
    model = model_factory()
    for phase, (case, actual) in enumerate(zip(rows, observed['prefix'])):
        kind, nr, a, b, c, d, expected, _payload = case
        assert (actual['phase'], actual['kind'], actual['syscall'], actual['result']) == (
            phase, kind, (nr | syscall_high32) & U64, expected), (phase, case, actual)
        assert actual['arguments'] == [value & U64 for value in (a, b, c, d)]
        advance(model, case)
        descriptors = {str(fd): dict(cloexec=int(clo), cursor=model.ofds[obj][2])
                       for fd, (_unused, obj, clo) in enumerate(model.fds) if obj is not None}
        assert actual['descriptors'] == descriptors, (phase, actual['descriptors'], descriptors)
        all_fds = actual['all_descriptor_observations']
        assert [row['fd'] for row in all_fds] == list(range(len(model.fds)))
        for row in all_fds:
            if str(row['fd']) not in descriptors:
                assert (row['cloexec'], row['cursor'], row['status_flags']) == (-9, -9, -9)
    for name, fd, expected in (('alpha', 6, image), ('beta', 2, b'UVWXYZ')):
        snapshot = observed['preexec_files'][name]
        assert snapshot['requested'] and snapshot['fd'] == fd
        assert snapshot['result'] == len(expected)
        assert bytes.fromhex(snapshot['returned_hex']) == expected
        assert bytes.fromhex(snapshot['full_buffer_hex']) == expected + bytes(reference.LIMIT - len(expected))


def linux_reference(image, path, *, prefix_rows, model_factory, advance, final_beta, syscall_high32=0):
    """Retain both real VM observations and compare the original expectations."""
    path = Path(path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = list(prefix_rows)
    report = dict(schema='heptakernel.canonical-vfs-linux-reference.v1', status='FAIL',
                  backend='pinned-linux-qemu', reference_only=True, full_linux_acceptance='HOLD',
                  supplied_elf_host_executions=0, comparison_expectations_unchanged=True,
                  file_sha256=hashlib.sha256(image).hexdigest(), file_bytes=len(image),
                  prefix_high32=syscall_high32, boards=[], board_observations=[])
    try:
        observations = []
        for configuration in configurations():
            board_path = path.with_name(path.stem + '-' + configuration.board + path.suffix)
            observed = reference.linux_reference(
                image, board_path, prefix_rows=rows, configuration=configuration,
                preexec_fds=(6, 2), syscall_high32=syscall_high32, subject_contains_assertions=True)
            verify(observed, image, rows, model_factory, advance, final_beta, syscall_high32)
            observations.append(observed)
            report['boards'].append(configuration.board)
            report['board_observations'].append(dict(
                board=configuration.board, report=str(board_path),
                report_sha256=hashlib.sha256(board_path.read_bytes()).hexdigest(),
                matching_raw_prefix_calls=len(observed['prefix']), program_exit_status=0))
        releases = {row['environment']['kernel']['release'] for row in observations}
        assert len(releases) == 1 and report['boards'] == ['pc', 'q35']
        report.update(status='PASS', linux_release=releases.pop(),
                      matching_raw_prefix_calls=len(rows), total_matching_raw_prefix_calls=2 * len(rows),
                      prefix=observations[0]['prefix'], actual_execve_entered_identical_elf=True,
                      program_exit_status=0, final_beta_hex=final_beta.hex(),
                      reference_backing=dict(kind='guest-tmpfs', boards=report['boards']))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        path.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report
