#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Full original umask oracle with the prepared frame's explicit PID route."""
from __future__ import annotations
from pathlib import Path
import struct,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
from disk_init_umask_runtime109_guest_support_v1 import support,plan,words,sha,MASK,fs_sequence

def expected(fixture, *, connected=True):
    assert connected is True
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
        elif (call['nr'] & 0xffffffff) == 39:
            value = 1
            adapter_request = words(1, value)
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
