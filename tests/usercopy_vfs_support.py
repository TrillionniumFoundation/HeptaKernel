#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic resident-VFS fixtures for the separate native usercopy guest.

This module builds the unchanged read/write providers and models their complete
roots.  It does not generate a copier, alter a compiler, access user mappings, or
claim that the host process has executed the privileged copy operation.

The fixture coordinator first calls vfs_write_preflight (write) or vfs_read_stage
(read).  A nonpositive result is final and skips both copy and commit.  Otherwise
it copies exactly the admitted amount, stores the returned prefix at request+128,
and calls the corresponding commit while holding exclusive, stable VFS state.
"""
from __future__ import annotations

import ctypes as C
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]

import build_hia_vfs_read_stage as read_build
import vfs_write_commit_support as write_build
import test_x86_vfs_read_stage as read_model
import test_x86_vfs_write_commit as write_model
from test_guest_open_native import get, words
from test_x86_vfs_exec_io_syscalls import state_of, with_word
from test_x86_vfs_io_syscalls import BASE, HIGH, layout, saved
from vfs_unified_dispatch_support import invoke, load_checked, signed

U64 = (1 << 64) - 1
REQUEST_BYTES, STAGE_BYTES, STATE_BYTES, USER_BYTES = 136, 4096, 9024, 8192
COPIED_OFFSET = 128
CONTEXT_SEED = 0x5A5A5A5A5A5A5A5A
STAGE = bytes((23 * i + 0x5D) & 255 for i in range(STAGE_BYTES))
USER = bytes((31 * i + 67 * (i // 4096) + 0x91) & 255 for i in range(USER_BYTES))
ROOT_KEYS = ('request', 'stage', 'state', 'user')
EXPORTS = ('vfs_write_preflight', 'native_vfs_write_commit',
           'vfs_read_preflight', 'vfs_read_stage', 'vfs_read_commit',
           'vfs_exec_io_syscalls')
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def abi():
    """Public provider ABI; the raw usercopy ABI is deliberately separate."""
    return dict(
        preflight=dict(exports=['vfs_write_preflight', 'vfs_read_preflight'],
                       registers=dict(rdi='request', rsi=REQUEST_BYTES,
                                      rdx='state', rcx=STATE_BYTES),
                       result='RAX full-u64 admitted amount or sign-extended errno'),
        stage_and_commit=dict(
            exports=['vfs_read_stage', 'vfs_read_commit', 'native_vfs_write_commit'],
            registers=dict(rdi='request', rsi=REQUEST_BYTES, rdx='stage',
                           rcx=STAGE_BYTES, r8='state', r9=STATE_BYTES),
            result='RAX full-u64 staged/committed count or sign-extended errno'),
        copied_count_offset=COPIED_OFFSET, copied_count_bits=64,
        resident_stage_prefix_offset=0,
        request_offsets=dict(syscall=0, fd=24, user_address=32, count=40),
        required_roots='resident, pairwise disjoint; VFS state exclusive and stable',
        usercopy=dict(rdi='original numeric user address', rsi='stage',
                      rdx='positive admitted amount', rcx='0 write/from-user; 1 read/to-user',
                      result='RAX copied prefix in 0..admitted'),
        full_linux_acceptance='HOLD')


def projected_copy(operation, address, amount, stage, user, pages):
    """Independent byte/permission oracle, never a native fault injection."""
    assert operation in ('read', 'write') and len(stage) == STAGE_BYTES
    assert len(user) == USER_BYTES and len(pages) == 2
    assert all(rights in ('rw', 'ro', 'none') for rights in pages)
    assert 0 < amount <= STAGE_BYTES and BASE <= address
    assert address + amount <= BASE + USER_BYTES
    offset = address - BASE
    copied = 0
    fault = None
    while copied < amount:
        rights = pages[(offset + copied) // 4096]
        if rights == 'none' or operation == 'read' and rights == 'ro':
            error = (2 if operation == 'read' else 0) | (rights != 'none')
            fault = dict(address=address + copied, error=error, prefix=copied)
            break
        copied += 1
    if operation == 'write':
        return copied, user[offset:offset + copied] + stage[copied:], user, fault
    after = user[:offset] + stage[:copied] + user[offset + copied:]
    assert len(after) == USER_BYTES
    return copied, stage, after, fault


def fixture(name, operation, *, address=BASE + 128, count=16,
            pages=('rw', 'rw'), mode=3, cursor=3, size=64, append=0,
            fd=0, ofd=0, inode=0, request_fd=None, alias=3):
    """Return initial and expected complete roots plus exact scalar observations."""
    assert operation in ('read', 'write')
    model = layout(mode=mode, append=append, cursor=cursor, size=size,
                   ofd=ofd, inode=inode, fd=fd, alias=alias)
    state = state_of(model)
    selected = fd if request_fd is None else request_fd
    q = saved(HIGH | (operation == 'write'), HIGH | selected,
              address, count) + words(CONTEXT_SEED)
    if operation == 'write':
        admitted = write_model.admission.expected(q, state)
        after_admission = STAGE
    else:
        staged = read_model.expected('stage', q, STAGE, state)
        admitted, after_admission = signed(staged[0]), staged[2]
        assert staged[1] == q and staged[3] == state
        assert admitted == read_model.admission_cases.expected(q, state)
    if admitted <= 0:
        copied, fault = None, None
        answer = (admitted & U64, q, after_admission, state)
        after_user = USER
    else:
        copied, after_copy, after_user, fault = projected_copy(
            operation, address, admitted, after_admission, USER, pages)
        cq = with_word(q, COPIED_OFFSET, copied)
        answer = (write_model.expected(cq, after_copy, state) if operation == 'write'
                  else read_model.expected('commit', cq, after_copy, state))
        assert answer[1] == cq and answer[2] == after_copy
    assert tuple(map(len, answer[1:])) == (REQUEST_BYTES, STAGE_BYTES, STATE_BYTES)
    return dict(
        name=name, operation=operation, direction=int(operation == 'read'),
        address=address, count=count, pages=tuple(pages),
        request=q, stage=STAGE, state=state, user=USER,
        stage_after_admission=after_admission,
        expected_request=answer[1], expected_stage=answer[2],
        expected_state=answer[3], expected_user=after_user,
        admission_entry='vfs_write_preflight' if operation == 'write' else 'vfs_read_stage',
        commit_entry='native_vfs_write_commit' if operation == 'write' else 'vfs_read_commit',
        admission_signed=admitted, admission_u64=admitted & U64,
        copy_called=admitted > 0, commit_called=admitted > 0,
        copy_count=max(0, admitted), copied=copied,
        final_u64=answer[0], final_signed=signed(answer[0]),
        fault=fault, page_faults=int(fault is not None))


def cases():
    """Stable order, names, byte patterns, and expectations; no host dependence."""
    rows = []
    for operation in ('write', 'read'):
        rows.append(fixture(operation + '-normal', operation))
        rows.append(fixture(operation + '-full-page', operation, address=BASE,
                            count=4096, cursor=0, size=4096))
        rows.append(fixture(operation + '-zero-inaccessible', operation,
                            address=BASE + 4096, count=0, pages=('none', 'none')))
        rows.append(fixture(operation + '-cross-missing-prefix8', operation,
                            address=BASE + 4088, pages=('rw', 'none')))
        rows.append(fixture(operation + '-first-missing', operation,
                            address=BASE + 4096, pages=('rw', 'none')))
        rows.append(fixture(operation + '-bad-fd-inaccessible', operation,
                            request_fd=8, address=BASE + 4096, pages=('none', 'none')))
        rows.append(fixture(operation + '-permission-inaccessible', operation,
                            mode=1 if operation == 'write' else 2,
                            address=BASE + 4096, pages=('none', 'none')))
    rows.extend((
        fixture('read-first-readonly', 'read', address=BASE + 4096, pages=('rw', 'ro')),
        fixture('read-cross-readonly-prefix8', 'read', address=BASE + 4088, pages=('rw', 'ro')),
        fixture('write-readonly-source', 'write', address=BASE + 4096, pages=('rw', 'ro')),
        fixture('read-eof-inaccessible', 'read', cursor=64, size=64,
                address=BASE + 4096, pages=('none', 'none')),
        fixture('read-short-before-missing', 'read', size=11,
                address=BASE + 4088, pages=('rw', 'none')),
        fixture('write-capacity-before-missing', 'write', cursor=4088,
                address=BASE + 4088, pages=('rw', 'none')),
        fixture('write-sparse-first-missing', 'write', cursor=17, size=6,
                address=BASE + 4096, pages=('rw', 'none')),
        fixture('write-sparse-prefix8', 'write', cursor=17, size=6,
                address=BASE + 4088, pages=('rw', 'none')),
        fixture('write-append-normal', 'write', cursor=2, size=19, append=1024),
        fixture('write-append-prefix8', 'write', cursor=2, size=19, append=1024,
                address=BASE + 4088, pages=('rw', 'none')),
        fixture('write-append-first-missing', 'write', cursor=2, size=19, append=1024,
                address=BASE + 4096, pages=('rw', 'none')),
        fixture('read-shared-alias-prefix8', 'read', fd=5, alias=2, request_fd=2,
                ofd=7, inode=1, cursor=9, size=41,
                address=BASE + 4088, pages=('rw', 'none')),
    ))
    assert len(rows) == 26 and len({row['name'] for row in rows}) == len(rows)
    return rows


def manifest(rows=None):
    """JSON-ready scalar expectations and complete-root identities."""
    selected = cases() if rows is None else rows
    result = []
    for row in selected:
        scalars = {key: value for key, value in row.items() if not isinstance(value, bytes)}
        scalars['roots'] = {
            key: dict(bytes=len(value), sha256=sha(value))
            for key, value in row.items() if isinstance(value, bytes)}
        result.append(scalars)
    return dict(schema='heptakernel.usercopy-vfs-fixtures.v1', abi=abi(), cases=result)


def write_fixtures(output):
    """Write reproducible binary roots plus a deterministic manifest."""
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    rows = cases()
    for row in rows:
        directory = output / row['name']
        directory.mkdir()
        for key, value in row.items():
            if isinstance(value, bytes):
                (directory / (key + '.bin')).write_bytes(value)
    receipt = manifest(rows)
    (output / 'manifest.json').write_text(json.dumps(receipt, sort_keys=True, indent=2) + '\n')
    return receipt


def build_bundle(compiler, views_compiler, core_compiler, output):
    """Build both unchanged bundles and seal their six unique native objects."""
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.usercopy-vfs-build.v1', status='FAIL',
                  production=True, abi=abi(), exports=list(EXPORTS),
                  native_usercopy_executions=0, full_linux_acceptance='HOLD')
    try:
        write = write_build.build_bundle(compiler, views_compiler, core_compiler, output / 'write')
        read = read_build.build_bundle(compiler, views_compiler, core_compiler, output / 'read')
        assert write['status'] == read['status'] == 'PASS'
        assert write['production'] and read['production']
        wo, ro = write['objects']['owner'], read['objects']['owner']
        assert wo['object_sha256'] == ro['object_sha256']
        assert Path(wo['path']).read_bytes() == Path(ro['path']).read_bytes()
        selected = [('write_preflight', write['objects']['preflight']),
                    ('owner', wo), ('write_commit', write['objects']['commit']),
                    ('read_preflight', read['objects']['preflight']),
                    ('read_stage', read['objects']['stage']),
                    ('read_commit', read['objects']['commit'])]
        objects = [Path(row['path']) for _, row in selected]
        hashes = [row['object_sha256'] for _, row in selected]
        combined = output / 'combined'
        combined.mkdir()
        joined = write_build.admit_and_link(
            Path(core_compiler).resolve(), combined, objects, write_build.EXPORT,
            expected_object_sha256=hashes)
        assert tuple(joined['prelink'][key] for key in ('objects', 'records', 'relocations')) == (6, 11, 5)
        report.update(write=write, read=read, objects=dict(selected),
                      object_paths=[str(path) for path in objects], object_sha256=hashes,
                      identical_owner_deduplicated=True, **joined)
        report.update(status='PASS', source_helper_sha256=sha(Path(__file__).read_bytes()),
                      fixture_manifest_sha256=sha(json.dumps(
                          manifest(), sort_keys=True, separators=(',', ':')).encode()))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


def validate_native_semantics(bundle, rows=None):
    """Compare resident native VFS calls with fixture models; no privileged copy."""
    selected = cases() if rows is None else rows
    loaded = {entry: load_checked(bundle['linked']['path'], entry)
              for entry in EXPORTS if entry != 'vfs_exec_io_syscalls'}
    functions = {entry: item[1] for entry, item in loaded.items()}
    for entry in ('vfs_write_preflight', 'vfs_read_preflight'):
        functions[entry].argtypes = [C.c_void_p, C.c_size_t] * 2
    calls = dict(preflight=0, stage=0, commit=0)
    for row in selected:
        q, stage, state = (row[key] for key in ('request', 'stage', 'state'))
        preflight = functions['vfs_' + row['operation'] + '_preflight']
        assert write_model.admission.call(preflight, q, state) == row['admission_signed'], row['name']
        calls['preflight'] += 1
        if row['operation'] == 'read':
            actual = invoke(functions['vfs_read_stage'], q, stage, state)
            wanted = (row['admission_u64'], q, row['stage_after_admission'], state)
            assert actual == wanted, row['name']
            calls['stage'] += 1
        if row['commit_called']:
            actual = invoke(functions[row['commit_entry']], row['expected_request'],
                            row['expected_stage'], state)
            wanted = (row['final_u64'], row['expected_request'],
                      row['expected_stage'], row['expected_state'])
            assert actual == wanted, row['name']
            calls['commit'] += 1
        else:
            assert row['expected_request'] == q and row['expected_state'] == state
            assert row['expected_stage'] == stage and row['expected_user'] == row['user']
    return dict(status='PASS', cases=len(selected), native_calls=calls,
                loaded=[item[2] for item in loaded.values()],
                whole_native_roots_and_canaries_checked=True,
                user_permissions_and_prefix_are_independent_model_inputs=True,
                native_usercopy_executions=0, full_linux_acceptance='HOLD')
