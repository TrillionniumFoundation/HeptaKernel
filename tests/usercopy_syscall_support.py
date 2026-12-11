#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent, fully mapped user read/write sequences for the syscall seam.

Two precreated descriptors have separate open-file descriptions of one inode.
The fixtures exercise ordinary write/read results and an unsupported call;
they do not construct faults or execute privileged objects in the host.
"""
from __future__ import annotations
import copy
import json
from pathlib import Path
import usercopy_vfs_support as vfs

BASE, U64 = vfs.BASE, vfs.U64
USER_CODE, USER_RESULTS, USER_STACK_TOP = 0x40000000, 0x40001000, 0x40003000
RAW_ORDER = ('r15', 'r14', 'r13', 'r12', 'r11', 'r10', 'r9', 'r8',
             'rbp', 'rdi', 'rsi', 'rdx', 'rcx', 'rbx', 'rax')
SAVED_ORDER = ('rax', 'rbx', 'rbp', 'rdi', 'rsi', 'rdx', 'r8', 'r9',
               'r10', 'r12', 'r13', 'r14', 'r15', 'rcx', 'r11', 'rsp')
SEEDS = dict(r15=0x1111000010101010, r14=0x2222000020202020,
             r13=0x3333000030303030, r12=0x4444000040404040,
             r10=0x6666000060606060, r9=0x7777000070707070,
             r8=0x8888000080808080, rbp=0x9999000090909090,
             rbx=0xEEEE0000E0E0E0E0)
INITIAL_REQUEST = b'\xA5' * 128 + vfs.words(vfs.CONTEXT_SEED)


def cases():
    specs = (
        ('one-byte', 17, 5003, 1, 0, 0),
        ('unaligned-37', 137, 5003, 37, 0, 0),
        ('cross-page-32', 4088, 4601, 32, 0, 0),
        ('full-page', 0, 4096, 4096, 0, 0),
        ('short-at-capacity', 127, 4143, 16, 4088, 4088),
        ('zero-count-mapped', 127, 4143, 0, 7, 31),
    )
    rows = []
    for name, source, destination, count, cursor, size in specs:
        model = vfs.layout(mode=2, cursor=cursor, size=size, alias=None)
        model.fds[1] = [model.fds[1][0], 1, False]
        model.ofds[1] = [model.ofds[1][0], 0, cursor, 1, 0, 1]
        calls = (dict(nr=1, fd=0, address=BASE + source, count=count),
                 dict(nr=0, fd=1, address=BASE + destination, count=count),
                 dict(nr=39, fd=0, address=BASE + source, count=count))
        assert all(BASE <= row['address'] <= row['address'] + row['count'] <= BASE + 8192
                   for row in calls)
        rows.append(dict(name=name, source=source, destination=destination,
                         count=count, cursor=cursor, size=size, calls=calls,
                         request=INITIAL_REQUEST, stage=vfs.STAGE,
                         state=vfs.state_of(model), user=vfs.USER, model=model))
    return rows


def expected(case, return_rips):
    """Bind full expected roots to linked RIPs, with two independent models."""
    assert len(return_rips) == len(case['calls']) == 3
    model = copy.deepcopy(case['model'])
    state, stage, user = (case[key] for key in ('state', 'stage', 'user'))
    rows = []
    for index, (call, rip) in enumerate(zip(case['calls'], return_rips)):
        regs = dict(SEEDS, rax=call['nr'], rdi=call['fd'], rsi=call['address'],
                    rdx=call['count'], rcx=rip, r11=0x202, rsp=USER_STACK_TOP)
        raw_before = vfs.words(*(regs[name] for name in RAW_ORDER), rip, 0x43,
                               0x202, USER_STACK_TOP, 0x3B)
        q = vfs.words(*(regs[name] for name in SAVED_ORDER), vfs.CONTEXT_SEED)
        assert len(raw_before) == 160 and len(q) == 136
        admission = None
        if call['nr'] == 39:
            result = -38
        else:
            offset, count = call['address'] - BASE, call['count']
            previous_user = user
            if call['nr'] == 1:
                admission = vfs.write_model.admission.expected(q, state)
                assert 0 <= admission <= count
                if admission:
                    stage = user[offset:offset + admission] + stage[admission:]
                    q = vfs.with_word(q, 128, admission)
                    result, actual_q, actual_stage, state = vfs.write_model.expected(q, stage, state)
                    assert (actual_q, actual_stage) == (q, stage)
                else:
                    result = 0
            else:
                admission, actual_q, stage, actual_state = vfs.read_model.expected('stage', q, stage, state)
                assert actual_q == q and actual_state == state and 0 <= admission <= count
                if admission:
                    assert stage[:admission] != user[offset:offset + admission], 'read must change destination bytes'
                    user = user[:offset] + stage[:admission] + user[offset + admission:]
                    q = vfs.with_word(q, 128, admission)
                    result, actual_q, actual_stage, state = vfs.read_model.expected('commit', q, stage, state)
                    assert (actual_q, actual_stage) == (q, stage)
                else:
                    result = 0
            value, part = model.operate(call['nr'] + 3, call['fd'], count,
                                        user=previous_user[offset:offset + count])
            assert value == result == admission and vfs.state_of(model) == state
            assert previous_user[:offset] + part + previous_user[offset + count:] == user
        result &= U64
        raw_after = vfs.with_word(raw_before, 112, result)
        returned = dict(regs, rax=result)
        user_registers = vfs.words(*(returned[name] for name in RAW_ORDER),
                                   USER_STACK_TOP, 0x202, 0x43, 0x3B, 0x3B)
        rows.append(dict(index=index, **call, admission=admission, result=result,
                         signed_result=vfs.signed(result), raw_before=raw_before,
                         raw_after=raw_after, user_registers=user_registers,
                         request=q, stage=stage, state=state, user=user,
                         coordinator_called=call['nr'] in (0, 1),
                         ofd_cursors=(vfs.get(state, 400), vfs.get(state, 448)),
                         inode_size=vfs.get(state, 776)))
    return rows


def manifest(rows):
    return dict(schema='heptakernel.usercopy-syscall-positive-fixtures.v1',
                pages=['rw-user-nx', 'rw-user-nx'], calls_per_guest=3,
                user_stack_top=USER_STACK_TOP, full_linux_acceptance='HOLD',
                cases=[dict(name=row['name'], calls=row['calls'],
                            roots={key: dict(bytes=len(row[key]), sha256=vfs.sha(row[key]))
                                   for key in vfs.ROOT_KEYS}) for row in rows])


def write_fixtures(output, rows):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    for row in rows:
        directory = output / row['name']
        directory.mkdir()
        for key in vfs.ROOT_KEYS:
            (directory / (key + '.bin')).write_bytes(row[key])
    receipt = manifest(rows)
    (output / 'manifest.json').write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
    return receipt
