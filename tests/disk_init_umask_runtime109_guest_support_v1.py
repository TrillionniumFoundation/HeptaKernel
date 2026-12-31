#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent syscall stimuli and complete singleton fs-context expectations.

The guest submits Linux syscall registers and records the returned frame.
Private identity, revisions and request bytes are predicted from the plan;
native results never seed this oracle.
"""
from __future__ import annotations
import struct
from pathlib import Path
import disk_init_runtime_support as support

MASK = (1 << 64) - 1
HIGH = 0x1234567800000000
OWNER_OFFSET, OWNER_BYTES = 119040, 64
ADAPTER_OFFSET, ADAPTER_BYTES = 119104, 112
END_OFFSET = ADAPTER_OFFSET + ADAPTER_BYTES
PRIVATE_REQUEST = 79312
words, sha = support.words, support.sha
OWNER_MAGIC = int.from_bytes(b'HIAUMK01', 'little')


def initial_fs():
    return words(OWNER_MAGIC, 1, 1, 1, 1, 0o022, 0, 0) + words(1, 1, 1, 1) + bytes(80)


def plan(variant, prefix=None):
    rows = []
    def add(label, nr, rdi=0, rsi=0, rdx=0, r10=0):
        index = len(rows)
        rows.append(dict(label=label, nr=nr & MASK, rdi=rdi & MASK, rsi=rsi & MASK,
                         rdx=rdx & MASK, r10=r10 & MASK, fill=0x31 + index))
    def exchange(label, mask, nr=95):
        add(label, nr, mask, 0x1728394a5b6c7d8e, 0x1020304050607080, 0xa1b2c3d4e5f6071)
    if variant == 'a':
        exchange('bootstrap-query-with-same-mask', 0o022)
        add('identity-preserves-bootstrap-owner', 39)
        exchange('first-mask-change', 0o077)
        exchange('high-argument-repeat', (1 << 63) | (1 << 32) | 0o077)
        add('open-preserves-owner', 2, support.COPY + 32)
        add('close-preserves-owner', 3, 0)
        exchange('high-number-zero-mask', 0, HIGH | 95)
        add('x32-number-refused', 0x4000005f, 0o022)
        exchange('all-argument-bits', MASK)
        exchange('same-nine-bits', 0xffffffff)
        add('unknown-number-preserves-owner', 9999)
        exchange('high-word-only-normalizes-zero', 1 << 32)
        add('high-number-identity-preserves-owner', HIGH | 39)
        exchange('restore-default', 0o022)
        add('identity-after-restoration', 39)
        exchange('repeat-restored-default', 0o022)
    elif variant == 'b':
        exchange('bootstrap-high-number-mask-zero', 0x80000000, HIGH | 95)
        exchange('high-word-mask-one', (1 << 32) | 0x80000001)
        add('identity-after-one', 39)
        exchange('signed-positive-mask-normalizes', 0x7fffffff)
        exchange('sixteen-bits-same-mask', 0xffff)
        add('open-after-normalization', 2, support.COPY + 32)
        add('close-after-normalization', 3, 0)
        exchange('mask-seven', (1 << 32) | 0x10007)
        add('high-bit-low-word-is-not-umask', 0x8000005f, 0o022)
        exchange('full-width-high-syscall-number', MASK, (0xffffffff << 32) | 95)
        exchange('tenth-bit-only-zero', 512)
        add('x32-umask-refused', 0x4000005f, 0o777)
        exchange('restore-default-again', 0o022)
        add('identity-after-restore', HIGH | 39)
        exchange('repeat-high-default', (1 << 63) | 0o022)
        add('final-legacy-preservation', 39)
    else:
        raise ValueError(variant)
    assert len(rows) == 16
    if prefix is not None:
        assert type(prefix) is int and 1 <= prefix <= len(rows)
        rows = rows[:prefix]
    return rows


def fs_sequence(rows, *, connected=True):
    """Model the public operation and the documented private byte layout."""
    mask, revision, output = 0o022, 1, []
    retained = initial_fs() if connected else bytes(176)
    for index, call in enumerate(rows):
        before = retained
        selected = call['nr'] & 0xffffffff == 95
        old_mask, old_revision = mask, revision
        if selected and connected:
            mask = call['rdi'] & 0o777
            revision += mask != old_mask
            owner = words(OWNER_MAGIC, 1, 1, 1, revision, mask, 0, 0)
            header = words(1, 1, 1, revision)
            request = words(1, 95, 1, 1, old_revision, call['rdi'], 0, 0)
            reply = words(old_mask, revision)
            retained = owner + header + request + reply
            value = old_mask
        elif selected:
            value = (-38) & MASK
        else:
            value = None
        assert len(retained) == 176
        output.append(dict(index=index, selected=selected, result=value,
                           mask_before=old_mask, mask_after=mask,
                           revision_before=old_revision, revision_after=revision,
                           before=before, after=retained))
    return output


def user_program(output, frozen, variant, prefix=None):
    output=Path(output)
    result=support.user_program(output, frozen, variant, plan=plan(variant, prefix))
    result['syscall_plan']=support.identity(output/'syscall-plan.bin')
    result['completion']='user-owned pause loop observed externally; no kernel completion service'
    support.write_json(output/'program.json',result)
    return result


def expected(fixture, *, connected=True):
    program = fixture['program']
    rows = program['plan']
    assert rows == plan(program['variant'], len(rows))
    assert program['actual_syscall_goal'] == len(rows)
    payloads = []
    for name in ('/vfs/alpha.bin', '/vfs/beta.bin'):
        record = fixture['files'][name]
        raw = Path(record['payload_path']).read_bytes()
        assert len(raw) == record['size'] and sha(raw) == record['sha256']
        payloads.append(raw)
    model = support.host.imported_model(*payloads)
    state = support.host.canonical(model)
    namespace, packet, arena = support.host.namespace(), bytes(224), bytes(4192)
    private = bytes(136)
    history = fs_sequence(rows, connected=connected)
    expected_rows = []
    for index, (call, fs) in enumerate(zip(rows, history, strict=True)):
        registers = dict(support.raw.SEEDS, rax=call['nr'], rdi=call['rdi'], rsi=call['rsi'],
                         rdx=call['rdx'], r10=call['r10'], rcx=program['symbols']['user_return'],
                         r11=0x202, rsp=support.USER_RSP)
        frame = words(*(registers[name] for name in support.raw.RAW_ORDER),
                      program['symbols']['user_return'], 0x43, 0x202, support.USER_RSP, 0x3b)
        saved = words(*(registers[name] for name in support.raw.SAVED_ORDER))
        user = bytearray(words(support.call_fill_word(call)) * 512)
        user[32:40], user[64:72] = b'alpha\0\0\0', b'beta\0\0\0\0'
        if fs['selected'] and connected:
            value = fs['result']
            private = saved + bytes(8)
            adapter_request = bytes(16)
        else:
            value, packet, arena, state = support.unified.model_result(
                model, saved + namespace, bytes(user) + arena[4096:], state)
            user[:] = arena[:4096]
            adapter_request = words(1, value)
            if fs['selected']:
                assert value == fs['result'] == (-38) & MASK
        after = dict(registers, rax=value)
        returned = words(*(after[name] for name in support.raw.RAW_ORDER),
                         support.USER_RSP, 0x202, 0x43, 0x3b, 0x3b)
        expected_rows.append(dict(index=index, label=call['label'], number=call['nr'] & 0xffffffff,
            full_number=call['nr'], result=value, signed_result=support.host.signed(value),
            saved=saved, raw_after=frame[:112] + words(value) + frame[120:],
            user_registers=returned, user=bytes(user), private_request=private,
            fs=fs, packet=packet, arena=arena, state=state, adapter_request=adapter_request))
    last = expected_rows[-1]
    context = namespace + packet + arena + state + last['saved'] + last['adapter_request'] + bytes(32)
    assert len(context) == 13712
    image = Path(program['path']).read_bytes()
    data = bytearray(support.DATA_BYTES)
    data[:256] = image[4096:4352]
    data[256:304] = words(program['expected_hash'], support.USER_RSP, program['entry'],
                         support.CODE + 64, 0, program['token'])
    data[304:336] = words(1, support.STACK + 4032) + b'/bin/init\0' + bytes(6)
    for row in expected_rows:
        index = row['index']
        data[support.RESULT_OFFSET + index * 160:support.RESULT_OFFSET + (index + 1) * 160] = row['user_registers']
        at = support.HASH_OFFSET + index * 8
        data[at:at + 8] = words(support.page_digest(row['user'], index))
    data[support.SCRATCH_OFFSET:support.SCRATCH_OFFSET + 160] = last['user_registers']
    data[support.COUNTER_OFFSET:support.COUNTER_OFFSET + 8] = words(len(rows))
    data[support.DONE_OFFSET:support.DONE_OFFSET + 8] = words(program['token'])
    stack = bytearray(support.expected_stack(program['entry']))
    struct.pack_into('<Q', stack, 3896, 0x202)
    return dict(rows=expected_rows, fs=history[-1]['after'], private_request=private,
                state=state, context=context, data=bytes(data), stack=bytes(stack), code=image[:4096])


def model_checks():
    a = fs_sequence(plan('a'))
    assert [row['revision_after'] for row in a] == [1,1,2,2,2,2,3,3,4,4,4,5,5,6,6,6]
    assert [row['mask_after'] for row in a] == [18,18,63,63,63,63,0,0,511,511,511,0,0,18,18,18]
    assert [row['result'] for row in a if row['selected']] == [18,18,63,63,0,511,511,0,18]
    b = fs_sequence(plan('b'))
    assert [row['revision_after'] for row in b] == [2,3,3,4,4,4,4,5,5,6,7,7,8,8,8,8]
    assert [row['mask_after'] for row in b] == [0,1,1,511,511,511,511,7,7,511,0,0,18,18,18,18]
    for variant in ('a', 'b'):
        complete = fs_sequence(plan(variant))
        for count in range(1, 17):
            assert fs_sequence(plan(variant, count)) == complete[:count]
        controls = fs_sequence(plan(variant), connected=False)
        assert all(row['after'] == bytes(176) for row in controls)
        assert all(row['result'] == (-38) & MASK for row in controls if row['selected'])
        for row in complete:
            if not row['selected']: assert row['after'] == row['before']
    return dict(status='MODEL_PASS', complete_plans=2, prefix_plan_checks=32,
                source_independent_private_state_model=True, new_guest_executions=0,
                new_native_subject_calls=0, full_linux_acceptance='HOLD')
