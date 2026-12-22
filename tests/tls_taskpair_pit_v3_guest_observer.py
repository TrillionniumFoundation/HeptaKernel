#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent complete-byte and CPU-trace replay for the fixed TLS PIT guest.

The original byte models supply ordinary state-machine semantics. Actual TLS,
CR3 and interrupt origin come from the guest observations and complete QEMU CPU
records, never from accepting an ordinary witness. No subject code runs here.
The three deliberate guest controls have separate expected-failure histories;
each must also fail the unchanged positive observer.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
if not __debug__:
    raise SystemExit('TLS PIT qualification requires assertions')

import test_tls_taskpair_v2 as prior
import default_task_tls_authority_pit_v3_oracle as authority
import tls_taskpair_transfer_pit_v3_oracle as transfer
from default_task_pit_guest_observer import cpu_events, REGISTERS, CANARIES
from virtio_blk_legacy_support import elf, section_bytes_at

MASK = (1 << 64) - 1
COUNT, ROW, HEADER, ALLOCATION = 16, 32768, 136, 9936
BEFORE, AFTER, RAW_BEFORE, RAW_AFTER = 512, 10448, 20384, 20544
RESTORED, OBSERVED, AFTER_WITNESS, RETURN_FRAME = 20704, 24288, 27872, 28000
PROBE, PROBE_BYTES = 28160, 152
UC, US, UD, UF, UG = prior.UC, prior.US, prior.UD, prior.UF, prior.UG
words, q, put = prior.words, prior.q, prior.put
get_root, set_root = prior.get_root, prior.set_root
CONTROLS = {'root-switch-control': 'PIT_BYPASS_CR3',
            'activation-control': 'PIT_SKIP_ACTIVATION',
            'frame-return-control': 'PIT_RETURN_ORIGINAL_FRAME'}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def cases(slot):
    result = list(prior.cases(slot))
    if slot == 1:
        result[-1] = (39, 0, 0, UF + 768, UG + 768, 22)
    return result


def user_row(symbols, slot, case):
    frame = bytearray(prior.common.frame_for(symbols, case))
    put(frame, 112, case[5])
    fs, gs = case[3:5]
    return bytes(frame[:120]) + words(US + 4096, 514,
        prior.marker(slot, fs) if fs else 0,
        prior.marker(slot, gs, True) if gs else 0, 0, 0, 0, 0, 0)


def subject_bytes(image):
    identity = image['elf']
    raw = Path(identity['path']).read_bytes()
    assert len(raw) == identity['bytes'] and sha(raw) == identity['sha256'], 'linked ELF identity'
    parsed = elf(raw)
    symbols = {key: row['value'] for key, row in parsed['symbols'].items()}
    assert symbols == image['symbols'], 'complete linked symbol addresses'
    subject = section_bytes_at(parsed, symbols['subject_text_begin'], image['subject_bytes'])
    assert symbols['subject_text_end'] - symbols['subject_text_begin'] == len(subject)
    assert sha(subject) == image['subject_sha256'], 'complete linked native subject'
    assert section_bytes_at(parsed, symbols['protected_config'], 4096) == prior.configuration(symbols)
    assert section_bytes_at(parsed, symbols['gs_descriptor'], 32) == words(
        symbols['syscall_callback'], symbols['syscall_top'], symbols['irq_callback'], symbols['pit_header'])
    return subject


def decode(raw, image):
    raw = bytes(raw)
    rounds = image['defines'].get('PIT_ROUNDS', 8)
    size = image['subject_bytes']
    assert type(rounds) is int and 2 <= rounds <= 32
    expected = HEADER + COUNT * ROW + 24576 + 4096 + 40960 + 8192 + 2 * size + 64 + (rounds + 1) * ROW + 8192 + 16384
    assert len(raw) == expected, ('whole guest publication extent', len(raw), expected)
    assert raw[:HEADER] == b'HTLPWRM3' + words(
        3, 16, ROW, ALLOCATION, 1408, 3584, 1280, size, 24576, 40960, 4096, 8192, UC, 7, 16, 8)
    at = HEADER

    def take(length):
        nonlocal at
        value = raw[at:at + length]
        assert len(value) == length
        at += length
        return value

    value = dict(warmup=[take(ROW) for _ in range(COUNT)], boot=take(24576),
                 config=take(4096), tables=take(40960), users=[take(4096), take(4096)],
                 subject_before=take(size), subject_after=take(size), pit_header=take(64),
                 irq=[take(ROW) for _ in range(rounds + 1)], stacks=take(8192), tls=take(16384))
    assert at == len(raw)
    value.update(snapshot_bytes=len(raw), snapshot_sha256=sha(raw), rounds=rounds)
    return value


def warmup_model(record, symbols):
    """Replay all sixteen actual SYSCALL records, including getpid's return."""
    s, cfg, boot = symbols, record['config'], record['boot']
    assert cfg == prior.configuration(s), 'entire protected configuration page'
    initial = prior.initial_allocation(s)
    current = prior.initialize_model(initial, s)
    assert boot[BEFORE:AFTER] == initial and boot[AFTER:RAW_BEFORE] == current
    assert q(boot, 0, 6) == [0] * 6 and 32 <= q(boot, 48)[0] <= 52
    prior.check_hardware(boot[128:256], s, (0, 0), 0, boot=True)
    prior.check_hardware(boot[256:384], s, (0, s['gs_descriptor']), 0, boot=True)
    assert q(boot, 384, 3) == [0x0030000800000000, 0x47700, prior.HIGH + s['native_syscall_capture']]
    assert boot[56:128] == bytes(72) and boot[408:512] == bytes(104)
    assert boot[RAW_BEFORE:] == bytes(24576 - RAW_BEFORE)
    sets = switches = 0
    rows = []
    for index, (slot, ordinal) in enumerate(prior.ORDER):
        case, row = cases(slot)[ordinal], record['warmup'][index]
        assert row[BEFORE:AFTER] == current, ('warmup complete roots before', index)
        expected = bytearray(current)
        a, owner = get_root(expected, s, 'authority'), get_root(expected, s, f'owner{slot}')
        assert q(a, 24)[0] == slot and q(a, 16)[0] == index + 1
        hardware = row[128:256]
        prior.check_hardware(hardware, s, tuple(q(owner, 336, 2)), slot)
        frame = prior.common.frame_for(s, case)
        assert row[RAW_BEFORE:RAW_AFTER] == frame, ('warmup all raw frame bytes', index)
        target = slot ^ 1 if case[0] == 24 else slot
        header = [index, slot, target, s['syscall_top'] - 160, s['syscall_top'] - 224,
                  *case[:3], 0, 0, 0, 0, 0, 0, 0, 0]
        witness = prior.default_witness(hardware, owner, cfg, s)
        set_root(expected, s, 'authority_witness', witness)
        status, after = authority.authority_prediction('capture', (frame, witness, a))
        assert status == 0
        set_root(expected, s, 'authority', after[2])
        if case[0] == 24:
            set_root(expected, s, 'transfer_witness', prior.transfer_witness(hardware, after[2], s))
            prior.transfer_call('observe', expected, s, slot)
            assert row[OBSERVED:AFTER_WITNESS] == get_root(expected, s, 'transfer_state')
        else:
            assert row[OBSERVED:AFTER_WITNESS] == bytes(3584)
        status, after = authority.authority_prediction('dispatch', (get_root(expected, s, 'authority'), bytes(4096)))
        assert status == 0 and after[1] == bytes(4096)
        set_root(expected, s, 'authority', after[0])
        raw_after = frame
        if case[0] == 24:
            switches += 1
            prior.restore_model(expected, s, slot, hardware)
            state = get_root(expected, s, 'transfer_state')
            assert row[RESTORED:OBSERVED] == state and q(state, 16)[0] == 6 and q(state, 56)[0] == 1
            incoming = get_root(expected, s, f'owner{target}')
            bases = tuple(q(incoming, 336, 2))
            prior.check_hardware(row[256:384], s, bases, slot)
            prior.check_hardware(row[384:512], s, bases, target)
            witness = prior.transfer_witness(row[384:512], get_root(expected, s, 'authority'), s)
            assert row[AFTER_WITNESS:RETURN_FRAME] == witness
            set_root(expected, s, 'transfer_witness', witness)
            prior.transfer_call('activate', expected, s, slot)
        elif case[0] == 158:
            sets += 1
            set_root(expected, s, 'binding_buffer', owner[:64])
            observed = [*q(hardware, 0, 2), s['gs_descriptor'], 0, 0]
            status, finished, following, applied = prior.common.frame_prediction(frame, owner[:64], owner, observed)
            assert status == 0 and applied and following[2:] == [s['gs_descriptor'], 0, 0]
            raw_after = finished[0]
            set_root(expected, s, 'binding_buffer', finished[1])
            set_root(expected, s, f'owner{slot}', finished[2])
            status, done = authority.authority_prediction('legacy_finish', (raw_after, get_root(expected, s, 'authority')), bridge=0)
            assert status == 0
            set_root(expected, s, 'authority', done[1])
            prior.check_hardware(row[256:384], s, tuple(following[:2]), slot)
            prior.check_hardware(row[384:512], s, tuple(following[:2]), slot)
        else:
            assert index == 15 and slot == 1 and case[0] == 39 and case[5] == 22
            assert q(get_root(expected, s, 'authority'), 320 + slot * 160 + 112)[0] == 22
            prior.check_hardware(row[256:384], s, tuple(q(owner, 336, 2)), slot)
            prior.check_hardware(row[384:512], s, tuple(q(owner, 336, 2)), slot)
        if case[0] != 24:
            assert row[RESTORED:OBSERVED] == bytes(3584)
            assert row[AFTER_WITNESS:RETURN_FRAME] == bytes(128)
        selected, unchanged = authority.authority_prediction('selected_frame', (
            get_root(expected, s, 'authority'), get_root(expected, s, 'transfer_state')))
        assert unchanged == (get_root(expected, s, 'authority'), get_root(expected, s, 'transfer_state'))
        assert selected == s['authority'] + 320 + target * 160
        header[15] = selected
        assert q(row, 0, 16) == header, ('warmup complete header and statuses', index)
        assert row[RAW_AFTER:RESTORED] == raw_after
        assert row[RETURN_FRAME:PROBE] == get_root(expected, s, 'authority')[320 + target * 160:480 + target * 160]
        assert row[AFTER:RAW_BEFORE] == expected, ('warmup complete roots after', index)
        assert row[PROBE:] == bytes(ROW - PROBE)
        for task in (0, 1):
            item = get_root(expected, s, f'owner{task}')
            assert q(item, 8, 4) == [11 if task == 0 else 22, 101 if task == 0 else 202, 0, 301 if task == 0 else 402]
            assert q(item, 40)[0] == q(item, 320)[0]
        rows.append(dict(index=index, slot=slot, number=case[0], selected=target,
                         complete_before_sha256=sha(current), complete_after_sha256=sha(expected)))
        current = bytes(expected)
    assert sets == 8 and switches == 7
    assert [q(get_root(current, s, f'owner{i}'), 40)[0] for i in (0, 1)] == [4, 4]
    assert q(get_root(current, s, 'authority'), 16, 2) == [17, 1]
    state = get_root(current, s, 'transfer_state')
    assert q(state, 16, 3) == [1, 8, 1] and q(state, 64)[0] == 16
    return current, dict(captured_syscalls=16, syscall_terminal_returns=16,
        applied_sets=8, cooperative_cr3_switches=7, typed_restore_calls=7,
        applied_restore_receipts=14, generation_advances=8, final_getpid_value=22,
        root_before_after_bytes=2 * ALLOCATION * 17, all_16_rows_compared=True,
        complete_boot_record_bytes=24576, physical_address_bits=q(boot, 48)[0], rows=rows)


def initial_user_observations(symbols):
    users = [bytearray(4096), bytearray(4096)]
    stacks = bytearray(8192)
    # Task zero's final cooperative yield is pending at the first IRQ. Task
    # one's getpid already returned; its eighth user observation is complete.
    for slot, completed in ((0, 7), (1, 8)):
        put(users[slot], 0, completed, slot)
        users[slot][512:896] = b''.join(words(*case) for case in cases(slot))
        for ordinal, case in enumerate(cases(slot)[:completed]):
            row = user_row(symbols, slot, case)
            assert len(row) == 192
            users[slot][1024 + ordinal * 192:1024 + (ordinal + 1) * 192] = row
        users[slot][128:320] = row
        put(stacks, slot * 4096 + 4096 - 8, 514)
    return users, stacks


def complete_pending_yield(users, symbols):
    assert q(users[0])[0] == 7
    row = user_row(symbols, 0, cases(0)[7])
    users[0][128:320] = row
    users[0][1024 + 7 * 192:1024 + 8 * 192] = row
    put(users[0], 0, 8)


def enter_probe(users, stacks, symbols, slot, registers, rsp, flags):
    assert len(registers) == 14
    fs, gs = (UF + 512, UG + 512) if slot == 0 else (UF + 768, UG + 768)
    spin = UC + symbols['user_irq_spin'] - symbols['user_page']
    live_flags, pushed_flags = flags & ~0x10000, flags & ~0x30000
    fs_value, gs_value = prior.marker(slot, fs), prior.marker(slot, gs, True)
    payload = words(*registers, fs_value, gs_value, rsp, pushed_flags, 1)
    assert len(payload) == PROBE_BYTES
    put(users[slot], 2992, spin)
    users[slot][3000:3152] = payload
    stack_at = slot * 4096 + rsp - US - 8
    assert slot * 4096 <= stack_at <= (slot + 1) * 4096 - 8
    put(stacks, stack_at, pushed_flags)
    return words(*registers, gs_value, spin, 67, live_flags | 0x10000, rsp, 59)


def check_cpu(event, expected_frame, symbols, slot, bases, index):
    assert (event['vector'], event['error'], event['software'], event['cpl'], event['cs']) == (32, 0, False, 3, 67), ('actual CPL3 PIT origin', index)
    assert tuple(event['registers'][name] for name in REGISTERS) == tuple(q(expected_frame, 0, 15)), ('all actual task GPRs', index)
    assert event['rip'] == q(expected_frame, 120)[0]
    assert event['registers']['rsp'] == q(expected_frame, 144)[0]
    assert event['rflags'] == (q(expected_frame, 136)[0] & ~0x10000), ('exact live flags', index)
    assert event['cr3'] == symbols[f'pml4{slot}'], ('actual source CR3', index)
    assert (event['cr0'], event['cr4'], event['efer']) == (0x80010011, 0x20, 0xd01), ('fixed CPU mode', index)
    assert event['segments']['cs'] == (67, 0) and event['segments']['ss'] == (59, 0)
    assert event['segments']['fs'] == (0, bases[0]) and event['segments']['gs'] == (0, bases[1]), ('actual nonzero user TLS bases', index)
    # The pinned emulator retains the available-TSS type in its hidden cache.
    assert event['tr'] == (32, symbols['tss'], 103, 0x8900)
    assert event['gdt'] == (symbols['gdt'], 71) and event['idt'] == (symbols['idt'], 4095)


def check_collector(raw, symbols, slot, bases):
    assert len(raw) == 128 and raw[112:] == bytes(16)
    fs, gs = bases
    flags = q(raw, 88)[0]
    assert flags & 0x600 == 0 and flags & 2 == 2 and not flags & ~0x8d7, 'collector live IF/DF and reserved flags'
    assert raw[:112] == words(1, 2, symbols[f'pml4{slot}'], symbols['irq_top'],
        symbols['fault_top'], 32, symbols['gs_descriptor'], gs, fs,
        symbols['irq_top'] - 160, symbols['irq_top'] - 168, flags, 0, 0), 'entire HIA hardware collector witness'
    return raw[:112]


def irq_transfer_witness(hardware, a):
    h = q(hardware, 0, 14)
    return words(2, 0, h[2], h[6], h[8], h[7], h[12], h[13], h[11],
                 h[3], h[4], h[5], h[9], h[10], q(a, 16)[0], q(a, 24)[0])


def transfer_call(operation, current, symbols, slot):
    before = (prior.configuration(symbols)[256:384], get_root(current, symbols, 'transfer_witness'),
              get_root(current, symbols, 'owner0'), get_root(current, symbols, 'owner1'),
              get_root(current, symbols, 'transfer_state'))
    status, after = transfer.prediction(operation, before, transfer.sizes(operation), slot)
    assert after[:4] == before[:4], 'ordinary IRQ transfer has only the state write root'
    set_root(current, symbols, 'transfer_state', after[4])
    return status


def tls_pages():
    raw = bytearray(16384)
    for slot in (0, 1):
        for offset in ((64, 512) if slot == 0 else (128, 768)):
            put(raw, slot * 4096 + offset, prior.marker(slot, UF + offset))
        for offset in ((96, 512) if slot == 0 else (256, 768)):
            put(raw, (2 + slot) * 4096 + offset, prior.marker(slot, UG + offset, True))
    return bytes(raw)


def _check(raw, trace, image, control=None):
    s, defines = image['symbols'], image['defines']
    assert all(type(value) is int for value in s.values()), 'flattened linked symbols required'
    record = decode(raw, image)
    rounds, flags = record['rounds'], defines.get('PIT_FLAGS', 0x202)
    assert type(flags) is int and flags & 0x202 == 0x202 and not flags & ~0xed7
    subject = subject_bytes(image)
    assert record['subject_before'] == record['subject_after'] == subject, 'all native subject bytes before and after execution'
    proof = prior.page_table_proof(record['tables'], s)
    for slot in (0, 1):
        table_at = prior.TABLES.index(f'user_pt{slot}') * 4096
        assert q(record['tables'], table_at)[0] & 0x60 == 0x20, 'actual readonly user instruction mapping'
        for leaf in (2, 4):
            assert q(record['tables'], table_at + leaf * 8)[0] & 0x60 == 0x60, 'actual private stack/data stores'
        for leaf in (5, 6):
            assert q(record['tables'], table_at + leaf * 8)[0] & 0x60 == 0x20, 'actual private TLS reads without user writes'
    assert record['tls'] == tls_pages(), 'all four complete immutable private TLS marker pages'
    current, warmup = warmup_model(record, s)
    users, stacks = initial_user_observations(s)
    live_frame = enter_probe(users, stacks, s, 1, tuple(value + 1 for value in CANARIES[:14]), US + 4096 - 13, flags)
    early = control in ('root-switch-control', 'activation-control')
    count = 1 if early else rounds + 1
    events = cpu_events(trace, s)
    hardware_events = re.findall(r'^Servicing hardware INT=0x20\s*$', trace, re.M)
    assert len(events) == len(hardware_events) == count, ('complete actual hardware IRQ history', len(events), len(hardware_events), count)
    assert s['pml40'] != s['pml41'] and s['pml40'] % 4096 == s['pml41'] % 4096 == 0
    frozen_owners = tuple(get_root(current, s, f'owner{slot}') for slot in (0, 1))
    irq_rows = []
    calls = dict(capture=0, observe=0, schedule=0, restore=0, activate=0, selected=0, collector=0, cr3_switch=0)
    error = 0
    last_root_slot = 1
    for index in range(count):
        row, event = record['irq'][index], events[index]
        slot = 1 ^ (index & 1)
        a = get_root(current, s, 'authority')
        owner = get_root(current, s, f'owner{slot}')
        bases = tuple(q(owner, 336, 2))
        assert q(a, 24)[0] == slot and q(a, 16)[0] == 17 + index
        check_cpu(event, live_frame, s, slot, bases, index)
        expected = bytearray(ROW)
        expected[BEFORE:AFTER] = current
        expected[RAW_BEFORE:RAW_AFTER] = live_frame
        expected[RAW_AFTER:RESTORED] = live_frame
        hardware = check_collector(row[128:256], s, slot, bases)
        calls['collector'] += 1
        expected[128:256] = row[128:256]
        assert q(hardware, 16)[0] == event['cr3']
        assert q(hardware, 40)[0] == event['tr'][0]
        expected[PROBE:PROBE + PROBE_BYTES] = users[slot][3000:3152]
        assert q(users[slot], 3144)[0] == 1, 'exactly one new user continuation since the previous capture'
        put(users[slot], 3144, 0)
        out = bytearray(current)
        header = [index, slot, slot, s['irq_top'] - 160, s['irq_top'] - 168, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]
        terminal = index == rounds
        selected_frame = None
        last_root_slot = slot
        if not terminal:
            witness = hardware + owner + record['config'][256:384]
            assert len(witness) == 1520 and authority.interrupt_hardware_valid(live_frame, witness, a)
            set_root(out, s, 'authority_witness', witness)
            status, after = authority.authority_prediction('pit_capture', (live_frame, witness, a))
            assert status == 0 and after[:2] == (live_frame, witness)
            set_root(out, s, 'authority', after[2])
            calls['capture'] += 1
            assert q(after[2], 232 + 64 * (slot ^ 1))[0] == 2
            set_root(out, s, 'transfer_witness', irq_transfer_witness(hardware, after[2]))
            status = transfer_call('observe_irq', out, s, slot)
            assert status == 0
            calls['observe'] += 1
            expected[OBSERVED:AFTER_WITNESS] = get_root(out, s, 'transfer_state')
            target, after = authority.authority_prediction('pit_schedule', (get_root(out, s, 'authority'),))
            assert target == slot ^ 1
            set_root(out, s, 'authority', after[0])
            calls['schedule'] += 1
            header[2] = header[7] = target
            # The original prepare/snapshot/receipt/finish model is unchanged.
            # Its snapshot input is bound to the actual collector before writes.
            h = q(hardware, 0, 14)
            snapshot_hardware = words(h[8], h[7], h[6], h[12], h[13])
            prior.restore_model(out, s, slot, snapshot_hardware)
            calls['restore'] += 1
            state = get_root(out, s, 'transfer_state')
            assert q(state, 16)[0] == 6 and q(state, 56)[0] == 1
            expected[RESTORED:OBSERVED] = state
            target_bases = tuple(q(get_root(out, s, f'owner{target}'), 336, 2))
            check_collector(row[256:384], s, slot, target_bases)
            expected[256:384] = row[256:384]
            last_root_slot = slot if control == 'root-switch-control' else target
            if control != 'root-switch-control':
                calls['cr3_switch'] += 1
            after_hardware = check_collector(row[384:512], s, last_root_slot, target_bases)
            expected[384:512] = row[384:512]
            calls['collector'] += 2
            witness = irq_transfer_witness(after_hardware, get_root(out, s, 'authority'))
            set_root(out, s, 'transfer_witness', witness)
            expected[AFTER_WITNESS:RETURN_FRAME] = witness
            if control != 'activation-control':
                status = transfer_call('activate_irq', out, s, slot)
                calls['activate'] += 1
                header[10] = status
                if control == 'root-switch-control':
                    assert status == (-116 & MASK)
                    error = status
                else:
                    assert status == 0
        if not error:
            selected, unchanged = authority.authority_prediction('selected_frame', (
                get_root(out, s, 'authority'), get_root(out, s, 'transfer_state')))
            assert unchanged == (get_root(out, s, 'authority'), get_root(out, s, 'transfer_state'))
            calls['selected'] += 1
            header[11] = selected
            if control == 'activation-control':
                assert selected == (-11 & MASK)
                error = selected
            else:
                target = slot if terminal else slot ^ 1
                assert selected == s['authority'] + 320 + target * 160
                selected_frame = get_root(out, s, 'authority')[320 + target * 160:480 + target * 160]
                expected[RETURN_FRAME:PROBE] = selected_frame
        expected[:128] = words(*header)
        expected[AFTER:RAW_BEFORE] = out
        assert row == expected, ('every IRQ record byte', index, next((i for i, pair in enumerate(zip(row, expected)) if pair[0] != pair[1]), None))
        assert tuple(get_root(out, s, f'owner{i}') for i in (0, 1)) == frozen_owners, 'complete owners remain unchanged throughout preemption'
        irq_rows.append(dict(index=index, interrupted_slot=slot, logical_selected=header[2],
            actual_cr3_after=s[f'pml4{last_root_slot}'], capture_serial=q(get_root(out, s, 'authority'), 16)[0],
            transfer_serial=q(get_root(out, s, 'transfer_state'), 24)[0],
            complete_record_sha256=sha(row), complete_before_sha256=sha(current), complete_after_sha256=sha(out)))
        current = bytes(out)
        if error:
            assert early and index == 0
            break
        if not terminal:
            target = slot ^ 1
            if index == 0 and control != 'frame-return-control':
                complete_pending_yield(users, s)
                registers = tuple(CANARIES[:14])
                next_rsp, next_flags = US + 4096 - 13, flags
            else:
                returned = live_frame if control == 'frame-return-control' else selected_frame
                assert q(returned, 120)[0] == UC + s['user_irq_spin'] - s['user_page']
                registers, next_rsp, next_flags = tuple(q(returned, 0, 14)), q(returned, 144)[0], q(returned, 136)[0]
            live_frame = enter_probe(users, stacks, s, target, registers, next_rsp, next_flags)
    assert all(row == bytes(ROW) for row in record['irq'][count:]), 'all unused control rows are zero'
    final_slot = q(get_root(current, s, 'authority'), 24)[0]
    assert record['pit_header'] == b'HTLPITV3' + words(rounds, 0 if early else 1, 0 if early else rounds,
        error, final_slot, s[f'pml4{last_root_slot}'], 0), 'complete terminal PIT metadata'
    assert record['users'] == [bytes(value) for value in users], 'both complete final user-data pages'
    assert record['stacks'] == stacks, 'both complete private user-stack pages'
    completed = [q(value)[0] for value in users]
    assert completed == ([8, 8] if control is None else [7, 8])
    if not early:
        assert q(get_root(current, s, 'authority'), 16)[0] == 17 + rounds
        state = get_root(current, s, 'transfer_state')
        assert q(state, 16, 3) == [1, 8 + rounds, 1 ^ (rounds & 1)]
        assert q(state, 64)[0] == 17 + rounds
    return dict(status='PASS', rounds=rounds, actual_hardware_irqs=count,
        selected_task_transfers=rounds if control is None else 0,
        native_irq_calls=calls, actual_pic_acknowledgements=count,
        warmup=warmup, completed_user_syscalls=sum(completed), completed_user_syscalls_per_task=completed,
        complete_irq_record_bytes=count * ROW, complete_raw_frame_bytes=count * 160,
        complete_selected_frame_bytes=(count if not early else 0) * 160,
        complete_root_before_after_bytes=(17 + count) * 2 * ALLOCATION,
        complete_user_probe_bytes=count * PROBE_BYTES, full_private_user_data_bytes=8192,
        full_private_user_stack_bytes=8192, full_private_tls_page_bytes=16384,
        complete_subject_comparisons=2, subject_bytes=len(subject), subject_sha256=sha(subject),
        page_tables=proof, snapshot_bytes=record['snapshot_bytes'], snapshot_sha256=record['snapshot_sha256'],
        exact_saved_irq_rf_rule=True, exact_pushfq_rf_vm_clear_rule=True, ignored_captured_rflags_bits=0,
        all_retained_owner_bytes_unchanged_during_irq=True,
        complete_reserved_guard_and_spare_bytes_compared=True,
        terminal_irq_has_no_pit_owner_call=not early, rows=irq_rows,
        control=control, expected_failure_code=error,
        default_runtime_connected=False, full_linux_acceptance='HOLD', new_subject_calls_in_observer=0)


def check(raw, trace, image):
    """Positive semantics do not change in response to control defines."""
    return _check(raw, trace, image)


def check_control(raw, trace, image):
    control = image['name']
    assert control in CONTROLS
    assert all(image['defines'].get(key, 0) == int(name == control)
               for name, key in CONTROLS.items()), 'one declared, fixed guest control'
    result = _check(raw, trace, image, control)
    try:
        check(raw, trace, image)
    except AssertionError as error:
        rejection = str(error)
    else:
        raise AssertionError('deliberate guest defect passed the unchanged positive observer')
    result.update(status='EXPECTED_FAILURE', positive_observer_rejected=True,
                  positive_observer_rejection=rejection,
                  positive_transfer_credit=0, actual_negative_control=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--snapshot', required=True, type=Path)
    parser.add_argument('--trace', required=True, type=Path)
    parser.add_argument('--image', required=True, type=Path)
    parser.add_argument('--control', action='store_true')
    args = parser.parse_args()
    checker = check_control if args.control else check
    result = checker(args.snapshot.read_bytes(), args.trace.read_text(), json.loads(args.image.read_bytes()))
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
