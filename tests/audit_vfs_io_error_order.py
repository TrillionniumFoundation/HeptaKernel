#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Diagnostic reproduction of published sequential-I/O compatibility gaps.

This is not a qualification campaign. Exit 1 means actual Linux/HIA differences
were observed. Output retains exact inputs, complete before/after hashes and
the fixed compiler/native object identities; it never promotes a Linux gate.
"""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import itertools
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import test_x86_vfs_exec_io_syscalls as old
from test_x86_vfs_fcntl_syscalls import raw_syscall

MAX = (1 << 63) - 1
TOP = (1 << 47) - 4096
SOURCE = ROOT / 'src/x86_vfs_exec_io_syscalls.hepta'
PUBLISHED_TEXT_SHA = 'aa7e1f6925ac477fcf978b6432ab24dc0dae05865093d7883e9266776f4f6917'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def cases():
    for nr, address in itertools.product((0, 1), (TOP - 1, TOP, TOP + 1, (1 << 47) - 1, 1 << 47, old.U64)):
        yield dict(group='zero-count-top-page', nr=nr, append=0, cursor=0, address=address, count=0, mode=3, badfd=False)
    for nr, append, span, address in itertools.product((0, 1), (0, 1024),
            ((MAX, 1), (MAX - 4095, 4096)), (old.BASE, 0, 1, old.U64, TOP + 1)):
        cursor, count = span
        yield dict(group='cursor-overflow-versus-address', nr=nr, append=append,
                   cursor=cursor, address=address, count=count, mode=3, badfd=False)
    for nr, append, address in itertools.product((0, 1), (0, 1024), (old.BASE, 0, TOP + 1)):
        yield dict(group='zero-count-max-cursor', nr=nr, append=append, cursor=MAX,
                   address=address, count=0, mode=3, badfd=False)
    for nr, badfd, address in itertools.product((0, 1), (False, True), (0, old.U64, TOP + 1)):
        yield dict(group='fd-permission-priority', nr=nr, append=0, cursor=MAX,
                   address=address, count=1, mode=3 if badfd else (2 if nr == 0 else 1), badfd=badfd)


def internal_cases(fn):
    base = old.state_of(old.layout(cursor=MAX))
    states = {
        'valid-inactive-pin': base,
        'bad-pin-magic': old.with_word(base, 8992, 0),
        'active-writable-pin': old.state_of(old.layout(cursor=MAX), 1),
        'bad-ofd-refcount': old.with_word(base, 424, 9),
        'fd-object-out-of-range': old.with_word(base, 8, 9),
        'bad-addressed-fd-reserved': old.with_word(base, 24, 1),
    }
    rows = []
    for name, state in states.items():
        for address, count in ((old.BASE, 1), (0, 1), (old.U64, 1), (0, 0)):
            request = old.saved(0, 0, address, count)
            result, user, after = old.invoke(fn, request, old.PAGE, state)
            assert result <= 0 and user == old.PAGE and after == state
            rows.append(dict(state=name, address=address, count=count, result=result,
                request_hex=request.hex(), state_before_sha256=sha(state),
                state_after_sha256=sha(after), user_before_sha256=sha(old.PAGE), user_after_sha256=sha(user),
                linux_comparison=False, reason='Malformed internal owner states have no Linux syscall counterpart.'))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    compiler = args.compiler.resolve()
    compiler_sha = sha(compiler.read_bytes())
    assert compiler_sha == json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    source = SOURCE.read_bytes()
    obj, shared = out / 'subject.o', out / 'subject.so'
    obj.write_bytes(old.compile_hia(compiler, source))
    subprocess.run(['ld', '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', str(shared), str(obj)], check=True)
    native_text = old.text_bytes(obj)
    assert native_text == old.text_bytes(shared) and sha(native_text) == PUBLISHED_TEXT_SHA
    fn, raw = old.load(shared), raw_syscall()
    inputs = {'src/x86_vfs_exec_io_syscalls.hepta': sha(source),
              'src/x86_vfs_io_syscalls.hepta': sha((ROOT / 'src/x86_vfs_io_syscalls.hepta').read_bytes()),
              'src/x86_guest_io_admit.hepta': sha((ROOT / 'src/x86_guest_io_admit.hepta').read_bytes()),
              'tests/audit_vfs_io_error_order.py': sha(Path(__file__).read_bytes())}
    report = dict(schema='heptakernel.sequential-io-error-order-audit.v1', status='INCOMPLETE',
        audited_source_commit='66d98a4', full_linux_acceptance='HOLD', new_guest_runs=0,
        full_syscall_qualification=False, linux_release=os.uname().release,
        compiler_sha256=compiler_sha, source_inputs=inputs, object_sha256=sha(obj.read_bytes()),
        shared_sha256=sha(shared.read_bytes()), native_text_sha256=sha(native_text),
        native_text_bytes=len(native_text), cases=[], internal_precedence=[])
    try:
        with tempfile.TemporaryDirectory(prefix='hepta-io-order-audit-') as temporary:
            path = Path(temporary) / 'regular-file'
            for case in cases():
                model = old.layout(mode=case['mode'], append=case['append'], cursor=case['cursor'])
                before = old.state_of(model)
                backing = bytes(model.inodes[0][2][:model.inodes[0][1]])
                path.write_bytes(backing)
                fd = os.open(path, (case['mode'] - 1) | case['append'])
                alias = os.dup(fd)
                try:
                    assert raw(8, fd, case['cursor'], 0) == case['cursor']
                    actual_fd = old.U64 if case['badfd'] else fd
                    logical_fd = old.U64 if case['badfd'] else 0
                    request = old.saved(case['nr'], logical_fd, case['address'], case['count'])
                    native, after_user, after = old.invoke(fn, request, old.PAGE, before)
                    memory = C.create_string_buffer(old.PAGE, 4096)
                    address = C.addressof(memory) if case['address'] == old.BASE else case['address']
                    linux = raw(case['nr'], actual_fd, address, case['count'])
                    # Every selected case refuses or has an empty transfer.
                    assert native <= 0 and linux <= 0
                    assert (after_user, after) == (old.PAGE, before)
                    assert memory.raw == old.PAGE and path.read_bytes() == backing
                    assert raw(8, fd, 0, 1) == raw(8, alias, 0, 1) == case['cursor']
                    report['cases'].append(dict(case, hia_result=native, linux_result=linux,
                        match=native == linux, request_hex=request.hex(),
                        state_before_sha256=sha(before), state_after_sha256=sha(after),
                        user_before_sha256=sha(old.PAGE), user_after_sha256=sha(after_user),
                        raw_linux_user_sha256=sha(memory.raw), backing_sha256=sha(backing),
                        shared_cursor_after=case['cursor'], pin32_unchanged=True,
                        no_state_user_file_or_cursor_mutation=True))
                finally:
                    os.close(alias); os.close(fd)
        report['internal_precedence'] = internal_cases(fn)
        assert source == SOURCE.read_bytes() and compiler_sha == sha(compiler.read_bytes())
        tools = {'python': Path(sys.executable).resolve(), 'ld': Path(shutil.which('ld')).resolve(),
                 'objcopy': Path(shutil.which('objcopy')).resolve()}
        report['tools'] = {name: dict(path=str(path), sha256=sha(path.read_bytes())) for name, path in tools.items()}
        differences = [row for row in report['cases'] if not row['match']]
        report.update(status='CONFIRMED_COMPATIBILITY_GAPS' if differences else 'NO_DIFFERENCES_IN_SELECTED_CASES',
            actual_native_calls=len(report['cases']) + len(report['internal_precedence']),
            actual_linux_io_calls=len(report['cases']), differential_mismatches=len(differences),
            complete_before_after_hashes_retained=True, unchanged_published_native_text=True)
    finally:
        (out / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'actual_native_calls', 'actual_linux_io_calls', 'differential_mismatches')}, sort_keys=True))
    return 1 if report['differential_mismatches'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
