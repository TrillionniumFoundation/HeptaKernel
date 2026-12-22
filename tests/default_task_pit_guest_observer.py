#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent complete-memory and CPU-trace observer for the two-root PIT guest.

No guest code is executed here. The fixed transport's full rows are replayed
through the independently written authority model. Guest controls use this same
positive checker; their compile-time control flags do not select weaker checks.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import default_task_authority_pit_v2_oracle as authority_model

MASK = (1 << 64) - 1
USER_CODE, USER_TOP, USER_DATA = 0x40000000, 0x40003000, 0x40004000
GUARD = 0xa5a5a5a5a5a5a5a5
MAGIC = b'DPITV2\0\0'
FIXED_BYTES, ROW_BYTES = 55504, 2048
REGISTERS = ('r15', 'r14', 'r13', 'r12', 'r11', 'r10', 'r9', 'r8',
             'rbp', 'rdi', 'rsi', 'rdx', 'rcx', 'rbx', 'rax')
CANARIES = (0x1111000010101010, 0x2222000020202020, 0x3333000030303030,
            0x4444000040404040, 0x5555000050505050, 0x6666000060606060,
            0x7777000070707070, 0x8888000080808080, 0x9999000090909090,
            0xaaaa0000a0a0a0a0, 0xbbbb0000b0b0b0b0, 0xcccc0000c0c0c0c0,
            0xdddd0000d0d0d0d0, 0xeeee0000e0e0e0e0, 0x8877665544332211)
TABLE_NAMES = ('pml40', 'pml41', 'pdpt0', 'pdpt1', 'kernel_pd',
               'user_pd0', 'user_pd1', 'user_pt0', 'user_pt1')
word, words, put = authority_model.word, authority_model.words, authority_model.put


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw, rounds):
    raw = bytes(raw)
    assert 2 <= rounds <= 32
    expected = FIXED_BYTES + ROW_BYTES * (rounds + 1)
    assert len(raw) == expected and raw[:8] == MAGIC, ('guest record extent/magic', len(raw), expected, raw[:8])
    offset = 8

    def take(size):
        nonlocal offset
        result = raw[offset:offset + size]
        assert len(result) == size
        offset += size
        return result

    result = dict(metadata=struct.unpack('<8Q', take(64)), config=take(256), initial_frames=take(320),
                  authority=take(1408), descriptor=take(32), tss=take(104),
                  guards=struct.unpack('<8Q', take(64)), user_data=take(8192),
                  user_stacks=take(8192), page_tables=take(36864))
    rows = []
    for index in range(rounds + 1):
        row = take(ROW_BYTES)
        fields = struct.unpack_from('<8Q', row)
        rows.append(dict(index=fields[0], previous=fields[1], action=fields[2],
            selected_frame_address=fields[3], cr3_after=fields[4], entry_rsp=fields[5],
            pic_before=fields[6], pic_after=fields[7], raw=row[64:224],
            hardware=row[224:336], authority=row[336:1744], selected_frame=row[1744:1904],
            user_probe=row[1904:2048]))
    assert offset == len(raw)
    result.update(rows=rows, bytes=len(raw), sha256=digest(raw))
    return result


def configuration(symbols):
    s = symbols
    probe = USER_CODE + s['user_probe'] - s['user_page']
    return words(3544410161413375048, 1, 17, 0x100000001, 29, 0x8000000000000001,
        s['pml40'], s['pml41'], USER_TOP, USER_TOP, probe, probe,
        USER_DATA, USER_DATA + 256, USER_CODE, USER_CODE + 4096,
        s['authority'], s['context0'], s['context1'], s['gs_descriptor'],
        s['syscall_stack'], s['syscall_top'], s['irq_stack'], s['irq_top'],
        s['fault_stack'], s['fault_top'], s['tss'], 32, s['user_data0'], s['user_data0'], 1, 0)


def initial_frames(symbols, defines):
    flags = defines.get('PIT_FLAGS', 0x202)
    rsp = defines.get('PIT_USER_RSP', 0x40002ff3)
    probe = USER_CODE + symbols['user_probe'] - symbols['user_page']
    return b''.join(words(*(value + slot for value in CANARIES), probe, 0x43, flags, rsp, 0x3b)
                    for slot in (0, 1))


def _register(block, name):
    match = re.search(r'\b' + name + r'\s*=\s*([0-9a-f]+)', block, re.I)
    assert match, ('incomplete CPU observation', name)
    return int(match[1], 16)


def cpu_events(text, symbols):
    headers = list(re.finditer(
        r'^\s*\d+: v=([0-9a-f]+) e=([0-9a-f]+) i=([01]).*?cpl=(\d) IP=([0-9a-f]+):([0-9a-f]+)',
        text, re.M | re.I))
    result = []
    kernel_start, kernel_end = symbols['_start'], symbols['user_page'] + 4096
    for index, header in enumerate(headers):
        rip = int(header[6], 16)
        if not (kernel_start <= rip < kernel_end or USER_CODE <= rip < USER_CODE + 4096):
            continue
        end = headers[index + 1].start() if index + 1 < len(headers) else len(text)
        block = text[header.end():end]
        # Keep the event's first complete CPU snapshot, excluding any later SMM
        # diagnostic state that may be printed before the next numbered event.
        efer = re.search(r'\bEFER=([0-9a-f]+)[^\n]*(?:\n|$)', block, re.I)
        assert efer, 'missing EFER in complete interrupt CPU snapshot'
        block = block[:efer.end()]
        regs = {name: _register(block, name) for name in REGISTERS + ('rsp',)}
        segments = {}
        for name in ('CS', 'SS', 'FS', 'GS'):
            match = re.search(r'^\s*' + name + r'\s*=\s*([0-9a-f]+)\s+([0-9a-f]+)', block, re.M | re.I)
            assert match, ('missing segment observation', name)
            segments[name.lower()] = (int(match[1], 16), int(match[2], 16))
        tr = re.search(r'^\s*TR\s*=\s*([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)', block, re.M | re.I)
        assert tr, 'missing loaded TSS cache'
        descriptor_tables = {}
        for name in ('GDT', 'IDT'):
            match = re.search(r'\b' + name + r'=\s*([0-9a-f]+)\s+([0-9a-f]+)', block, re.I)
            assert match, ('missing descriptor table', name)
            descriptor_tables[name.lower()] = (int(match[1], 16), int(match[2], 16))
        result.append(dict(vector=int(header[1], 16), error=int(header[2], 16),
            software=bool(int(header[3])), cpl=int(header[4]), cs=int(header[5], 16),
            rip=rip, registers=regs, rflags=_register(block, 'RFL'),
            cr0=_register(block, 'CR0'), cr3=_register(block, 'CR3'), cr4=_register(block, 'CR4'),
            efer=int(efer[1], 16), segments=segments, tr=tuple(int(tr[n], 16) for n in range(1, 5)),
            **descriptor_tables))
    return result


def page_tables(raw, symbols):
    assert len(raw) == 9 * 4096
    expected = {name: bytearray(4096) for name in TABLE_NAMES}
    for slot in (0, 1):
        suffix = str(slot)
        put(expected['pml4' + suffix], 0, symbols['pdpt' + suffix] | 7)
        put(expected['pdpt' + suffix], 0, symbols['kernel_pd'] | 3)
        put(expected['pdpt' + suffix], 8, symbols['user_pd' + suffix] | 7)
        put(expected['user_pd' + suffix], 0, symbols['user_pt' + suffix] | 7)
        put(expected['user_pt' + suffix], 0, symbols['user_page'] | 5)
        put(expected['user_pt' + suffix], 16, symbols['user_stack' + suffix] | 7 | (1 << 63))
        put(expected['user_pt' + suffix], 32, symbols['user_data' + suffix] | 7 | (1 << 63))
    for index in range(512):
        put(expected['kernel_pd'], index * 8, index * 0x200000 | 0x83)
    accessed, dirty = {}, {}
    for index, name in enumerate(TABLE_NAMES):
        assert symbols[name] == symbols['page_tables'] + index * 4096, ('table layout', name)
        actual = raw[index * 4096:(index + 1) * 4096]
        leaf = name == 'kernel_pd' or name.startswith('user_pt')
        count_a = count_d = 0
        for at in range(0, 4096, 8):
            wanted, observed = word(expected[name], at), word(actual, at)
            hardware_mask = (0x60 if leaf else 0x20) if wanted & 1 else 0
            assert observed & ~hardware_mask == wanted, ('complete page table', name, at, hex(wanted), hex(observed))
            count_a += bool(observed & 0x20)
            count_d += bool(observed & 0x40)
        accessed[name], dirty[name] = count_a, count_d
    # Both contexts actually execute and write their own stack/data mappings.
    for slot in (0, 1):
        for name in ('pml4' + str(slot), 'pdpt' + str(slot), 'user_pd' + str(slot), 'user_pt' + str(slot)):
            assert accessed[name] > 0, ('unused task translation hierarchy', name)
    return dict(bytes=36864, entries=4608, accessed_entries=accessed, dirty_entries=dirty,
                exact_nonpresent_entries=True, only_present_leaf_accessed_dirty_and_upper_accessed_bits_vary=True,
                low_shared_kernel_supervisor_only=True, private_user_stack_and_data_pages=True,
                user_code_readonly_executable=True, user_stack_and_data_nx=True)


def check(raw, trace_text, image):
    """Check a complete positive observation and return JSON-safe counts."""
    defines = image['defines']
    symbols = image['symbols']
    assert all(isinstance(value, int) for value in symbols.values()), 'flattened ELF symbol addresses required'
    rounds = defines.get('PIT_ROUNDS', 8)
    flags = defines.get('PIT_FLAGS', 0x202)
    rsp = defines.get('PIT_USER_RSP', 0x40002ff3)
    assert isinstance(rounds, int) and isinstance(flags, int) and isinstance(rsp, int)
    record = decode(raw, rounds)
    final_slot = rounds & 1
    roots = (symbols['pml40'], symbols['pml41'])
    assert roots[0] != roots[1] and all(root % 4096 == 0 for root in roots)
    assert record['metadata'] == (1, rounds, rounds, 0, 0, final_slot, roots[final_slot], symbols['irq_top'] - 224), (
        'completed IRQ history metadata', record['metadata'])
    expected_config = configuration(symbols)
    expected_initial = initial_frames(symbols, defines)
    assert bytes.fromhex(image['expected_config']) == expected_config, 'independent configuration differs from image'
    assert bytes.fromhex(image['expected_initial_frames']) == expected_initial, 'independent initial frames differ from image'
    assert record['config'] == expected_config
    assert record['initial_frames'] == expected_initial
    assert record['descriptor'] == words(0, 0, symbols['irq_callback'], symbols['metadata'])
    expected_tss = bytearray(104)
    put(expected_tss, 4, symbols['irq_top'])
    put(expected_tss, 36, symbols['fault_top'])
    struct.pack_into('<H', expected_tss, 102, 104)
    assert record['tss'] == expected_tss, 'complete TSS backing'
    assert record['guards'] == (GUARD,) * 8
    table_checks = page_tables(record['page_tables'], symbols)

    events = cpu_events(trace_text, symbols)
    hardware_events = re.findall(r'^Servicing hardware INT=0x20\s*$', trace_text, re.M)
    assert len(events) == len(hardware_events) == rounds + 1, ('actual hardware events', len(events), len(hardware_events), rounds)
    spin = USER_CODE + symbols['user_spin'] - symbols['user_page']
    live_flags = flags & ~0x10000
    probe_flags = flags & ~0x30000
    initial_result, initial_after, _ = authority_model.predict('init', (expected_config, expected_initial, bytes(1408)))
    assert initial_result == 0
    expected_authority = initial_after[2]
    switches = 0
    for index, (row, event) in enumerate(zip(record['rows'], events, strict=True)):
        previous = index & 1
        assert row['index'] == index and row['previous'] == previous, ('row identity', index)
        assert (event['vector'], event['error'], event['software'], event['cpl'], event['cs']) == (32, 0, False, 3, 0x43), (
            'hardware IRQ provenance', index, event)
        assert event['rip'] == spin and event['rflags'] == live_flags, ('interrupted instruction/flags', index, event['rip'], event['rflags'])
        assert event['registers']['rsp'] == rsp
        canaries = tuple(value + previous for value in CANARIES)
        assert tuple(event['registers'][reg] for reg in REGISTERS) == canaries, ('all fifteen live task GPRs', index)
        assert event['cr3'] == roots[previous], ('live source CR3', index, event['cr3'], roots[previous])
        assert event['cr0'] & 0x80010001 == 0x80010001, ('paging/write protection', index)
        assert event['cr4'] & 0x20 and event['cr4'] & 0x21000 == 0, ('four-level PAE without PCID', index)
        assert event['efer'] & 0xd00 == 0xd00, ('long mode and NX enabled', index)
        assert event['segments']['cs'] == (0x43, 0) and event['segments']['ss'] == (0x3b, 0)
        assert event['segments']['fs'] == event['segments']['gs'] == (0, 0)
        # The pinned QEMU caches the available TSS descriptor before marking
        # its memory descriptor busy. This checks that actual hidden cache.
        assert event['tr'] == (32, symbols['tss'], 103, 0x8900), ('actual loaded TSS cache', index, event['tr'])
        assert event['gdt'] == (symbols['gdt'], 71) and event['idt'] == (symbols['idt'], 4095)
        expected_raw = words(*canaries, spin, 0x43, event['rflags'] | 0x10000, rsp, 0x3b)
        assert row['raw'] == expected_raw, ('all captured frame bytes', index)
        assert row['user_probe'] == words(*canaries, rsp, probe_flags, 1), ('actual user continuation probe', index)
        assert row['entry_rsp'] == symbols['irq_top'] - 168
        assert (row['pic_before'], row['pic_after']) == (1, 0), ('actual PIC acknowledgement', index)
        hardware = row['hardware']
        assert authority_model.interrupt_hardware_valid(row['raw'], hardware, expected_authority), ('native architectural witness', index)
        assert word(hardware, 16) == event['cr3']
        assert word(hardware, 40) == event['tr'][0]
        assert word(hardware, 24) == word(record['tss'], 4) and word(hardware, 32) == word(record['tss'], 36)
        assert word(hardware, 72) == symbols['irq_top'] - 160 and word(hardware, 80) == row['entry_rsp']
        assert word(hardware, 96) == event['segments']['fs'][0] and word(hardware, 104) == event['segments']['gs'][0]
        if index < rounds:
            action, after, effects = authority_model.predict('pit_capture', (row['raw'], hardware, expected_authority))
            assert action == previous ^ 1 and effects['pit_switch'] is True
            assert row['action'] == action, ('native selected slot', index)
            expected_authority = after[2]
            switches += 1
            destination = previous ^ 1
        else:
            assert row['action'] == MASK, 'terminal IRQ must perform no additional PIT owner call'
            destination = previous
        assert row['authority'] == expected_authority, ('complete authority after native call', index)
        wanted_address = symbols['authority'] + 320 + 160 * destination
        assert row['selected_frame_address'] == wanted_address, ('selected-frame provider address', index)
        assert row['selected_frame'] == expected_authority[320 + 160 * destination:480 + 160 * destination], ('whole selected frame', index)
        assert row['cr3_after'] == roots[destination], ('destination CR3 readback', index, row['cr3_after'], roots[destination])
    assert switches == rounds
    assert record['authority'] == expected_authority, 'final complete authority snapshot'
    assert word(expected_authority, 16) == rounds + 1

    # User instructions touch no GPR except through their original IRET state.
    # Their sole stack write is PUSHFQ; POP to the data page restores the same RSP.
    stack_offset = rsp - (USER_TOP - 4096) - 8
    assert 0 <= stack_offset <= 4096 - 8, 'the user probe requires room for PUSHFQ'
    wanted_data, wanted_stacks = bytearray(8192), bytearray(8192)
    for slot in (0, 1):
        data_offset = 4096 * slot
        put(wanted_data, data_offset, spin)
        payload = words(*(value + slot for value in CANARIES), rsp, probe_flags, 0)
        wanted_data[data_offset + 16:data_offset + 160] = payload
        put(wanted_stacks, data_offset + stack_offset, probe_flags)
    assert record['user_data'] == wanted_data, 'both complete private user-data pages'
    assert record['user_stacks'] == wanted_stacks, 'both complete private user stacks'
    return dict(status='PASS', rounds=rounds, actual_hardware_irqs=rounds + 1,
        native_init_calls=1, native_pit_calls=rounds, native_selected_frame_calls=rounds + 2,
        native_irq_observer_calls=rounds + 1, native_cr3_switch_calls=rounds,
        native_pic_eoi_calls=rounds + 1, native_pit_arm_calls=rounds + 1,
        selected_task_transfers=rounds, user_probe_observations=rounds + 1,
        terminal_irq_has_no_pit_owner_call=True, both_distinct_cr3_roots_observed=True,
        preserved_gpr_words=15 * (rounds + 1), complete_raw_frame_bytes=160 * (rounds + 1),
        complete_selected_frame_bytes=160 * (rounds + 1),
        complete_authority_bytes=1408 * (rounds + 2), complete_user_probe_bytes=144 * (rounds + 1),
        full_private_user_data_bytes=8192, full_private_user_stack_bytes=8192,
        full_tss_bytes=104, guard_words=8, page_tables=table_checks,
        exact_saved_irq_rf_rule=True, exact_pushfq_rf_vm_clear_rule=True,
        ignored_captured_rflags_bits=0, snapshot_bytes=record['bytes'], snapshot_sha256=record['sha256'],
        default_runtime_integrated=False, full_linux_acceptance='HOLD')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--snapshot', required=True, type=Path)
    parser.add_argument('--trace', required=True, type=Path)
    parser.add_argument('--image', required=True, type=Path)
    args = parser.parse_args()
    result = check(args.snapshot.read_bytes(), args.trace.read_text(), json.loads(args.image.read_bytes()))
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
