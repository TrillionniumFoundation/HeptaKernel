#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read retained CPU, IRQ and physical-state evidence for the owner caller.

This observer never runs HIA, a compiler or a guest.  Actual execution is a
separate driver operation; synthetic tests of this reader confer no execution
credit.  The fixed caller owns two permanent stacks on one BSP and never
releases its registration or held epoch.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import struct

from runtime103_qmp_binding import (bind_observations, read_journal,
                                   require, strict_json)

GPRS = ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp',
        'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15')
CPU_FIELDS = GPRS + ('rsp', 'rip', 'rfl', 'cr0', 'cr2', 'cr3', 'cr4', 'efer')
CONTROL_FIELDS = ('cr0', 'cr2', 'cr3', 'cr4', 'efer')
TRACE = re.compile(
    r'^Trace ([0-9]+): 0x[0-9a-f]+ '
    r'\[([0-9a-f]+)/([0-9a-f]+)/([0-9a-f]+)/([0-9a-f]+)\]'
    r'(?: ([A-Za-z_][A-Za-z0-9_]*))? ?$', re.M | re.I)
EVENT = re.compile(
    r'^\s*([0-9]+): v=([0-9a-f]+) e=([0-9a-f]+) i=([0-9]+) cpl=([0-9]+) '
    r'IP=([0-9a-f]+):([0-9a-f]+) pc=([0-9a-f]+) '
    r'SP=([0-9a-f]+):([0-9a-f]+)[^\r\n]*$', re.M | re.I)
STOPPED_TB = re.compile(
    r'^Stopped execution of TB chain before (0x[0-9a-f]+) \[([0-9a-f]+)\]'
    r'(?: ([A-Za-z_][A-Za-z0-9_]*))? ?$', re.M | re.I)
LAZY_FLAGS = re.compile(r'^CCS=[0-9a-f]{16} CCD=[0-9a-f]{16} CCO=[A-Z0-9]+$', re.M | re.I)
BOOT_CHAIN = ('initialize-enter', 'initialize-return', 'restore-enter')
CYCLE_CHAIN = ('irq-enter', 'irq-capture-flags', 'current-enter', 'current-return',
               'select-enter', 'select-return', 'eoi-enter', 'eoi-return',
               'irq-return', 'irq-selected-flags', 'irq-switch')
FIRST_CHAIN = (*CYCLE_CHAIN[:2], 'acquire-enter', 'acquire-return', *CYCLE_CHAIN[2:])
POINT_NAMES = set(BOOT_CHAIN) | set(FIRST_CHAIN) | {'quarantine', 'abort'}


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def match_identity(row):
    require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'},
            'Artifact identity field inventory differs')
    require(identity(row['path']) == row, 'Artifact identity changed: ' + row['path'])
    return Path(row['path']).read_bytes()


def cpu_state(text):
    """Reject missing or repeated fields instead of selecting a convenient hit."""
    require(type(text) is str, 'CPU state is not text')
    result = {}
    for name in CPU_FIELDS + ('cs', 'ss'):
        values = re.findall(r'\b' + name + r'\s*=([0-9a-f]+)', text, re.I)
        require(len(values) == 1, 'CPU field missing or repeated: ' + name)
        result[name] = int(values[0], 16)
    for name in ('cpl', 'smm', 'hlt'):
        values = re.findall(r'\b' + name + r'=([0-9]+)\b', text, re.I)
        require(len(values) == 1, 'CPU origin field missing or repeated: ' + name)
        result[name] = int(values[0])
    gs = re.findall(r'^GS\s*=[0-9a-f]+\s+([0-9a-f]+)\b', text, re.M | re.I)
    require(len(gs) == 1, 'CPU GS base missing or repeated')
    result['gs_base'] = int(gs[0], 16)
    return result


def canaries(task):
    require(type(task) is int and task in (0, 1), 'Unknown task')
    return {name: ((task + 1) << 20) + 1 + index * 273
            for index, name in enumerate(GPRS)}


def kernel_cpu(cpu, symbols, *, interrupts):
    require((cpu['cpl'], cpu['cs'], cpu['ss'], cpu['smm'], cpu['hlt']) == (0, 24, 16, 0, 0),
            'CPU is outside the fixed kernel execution contract')
    require(cpu['rfl'] & 0x200 == (0x200 if interrupts else 0) and not cpu['rfl'] & 0x400,
            'CPU live IF/DF state differs')
    require(cpu['cr0'] & 0x80010001 == 0x80010001 and cpu['cr2'] == 0 and
            cpu['cr3'] == symbols['pml4'] and cpu['cr4'] == 0x20 and cpu['efer'] == 0x500,
            'CPU paging/control state differs')
    require(cpu['gs_base'] == symbols['irq_dispatch_slot'], 'GS callback descriptor base differs')


def task_cpu(cpu, symbols, task, *, hardware_entry=False):
    kernel_cpu(cpu, symbols, interrupts=not hardware_entry)
    require(all(cpu[name] == value for name, value in canaries(task).items()),
            'Actual task GPR canary differs')
    require(cpu['rsp'] == symbols['task%d_stack_top' % task] - (40 if hardware_entry else 0),
            'Actual task stack pointer differs')
    if not hardware_entry:
        require(symbols['task%d_loop' % task] <= cpu['rip'] < symbols['task%d_end' % task],
                'Actual task instruction pointer differs')


def filter_spec(points):
    require(type(points) is dict and set(points) == POINT_NAMES,
            'Owner trace point inventory differs')
    require(all(type(value) is int and 0 < value < (1 << 32) for value in points.values()) and
            len(set(points.values())) == len(points), 'Owner trace points overlap or are invalid')
    return ','.join('0x%x+1' % points[name] for name in sorted(points))


def frame_bytes(cpu, saved_rflags):
    """Keep the actually loaded saved flags, including hardware-delivered RF."""
    require(type(saved_rflags) is int and saved_rflags == cpu['rfl'] | 0x10000 and
            saved_rflags & 2 and not saved_rflags & ~0x10ad7,
            'Authentic saved RFLAGS differs from the hardware IRQ contract')
    return struct.pack('<20Q', *(cpu[name] for name in reversed(GPRS)),
                       cpu['rip'], cpu['cs'], saved_rflags, cpu['rsp'], cpu['ss'])


def architectural_dump(text):
    """QEMU may materialize its internal lazy flags without changing RFLAGS."""
    lazy = list(LAZY_FLAGS.finditer(text))
    require(len(lazy) == 1, 'QEMU lazy-flags record missing or repeated')
    return (text[:lazy[0].start()] + text[lazy[0].end():]).strip(), lazy[0][0]


def execution(raw, points, symbols, final_cpu, expected_irqs):
    filter_spec(points)
    require(type(expected_irqs) is int and expected_irqs >= 8, 'Too few complete IRQs')
    text = raw.decode('utf-8') if isinstance(raw, bytes) else raw
    traces, interrupts = list(TRACE.finditer(text)), list(EVENT.finditer(text))
    require(len(traces) == len(re.findall(r'^[ \t]*Trace\b', text, re.M | re.I)),
            'Malformed filtered execution trace')
    boundaries = sorted([(match.start(), 'trace', match) for match in traces] +
                        [(match.start(), 'interrupt', match) for match in interrupts])
    by_address = {address: name for name, address in points.items()}
    observed, hardware, not_executed = [], [], []
    for index, (_, kind, match) in enumerate(boundaries):
        end = boundaries[index + 1][0] if index + 1 < len(boundaries) else len(text)
        block = text[match.end():end]
        if kind == 'trace':
            require(int(match[1]) == 0, 'Filtered trace came from another CPU')
            address = int(match[3], 16)
            require(address in by_address, 'Undeclared filtered native instruction')
            cpu = cpu_state(block)
            require(cpu['rip'] == address, 'Filtered trace RIP differs from CPU RIP')
            kernel_cpu(cpu, symbols, interrupts=False)
            stopped = list(STOPPED_TB.finditer(block))
            if stopped:
                require(len(stopped) == 1 and not block[stopped[0].end():].strip() and
                        stopped[0][1] == match[0].split()[2] and
                        int(stopped[0][2], 16) == address and index + 1 < len(boundaries),
                        'Unbound stopped-before-execution TB notification')
                _, next_kind, following = boundaries[index + 1]
                next_end = boundaries[index + 2][0] if index + 2 < len(boundaries) else len(text)
                next_block = text[following.end():next_end]
                next_markers = list(STOPPED_TB.finditer(next_block))
                next_cpu_text = next_block[:next_markers[0].start()] if next_markers else next_block
                before_arch, before_lazy = architectural_dump(block[:stopped[0].start()])
                after_arch, after_lazy = architectural_dump(next_cpu_text)
                require(next_kind == 'trace' and following[0].rstrip() == match[0].rstrip() and
                        before_arch == after_arch,
                        'Stopped TB was not retried with identical header and architectural CPU state')
                not_executed.append(dict(boundary=by_address[address], cpu=cpu,
                    log_offset=match.start(), marker=stopped[0][0], execution_credit=0,
                    qemu_internal_lazy_flags_before=before_lazy, qemu_internal_lazy_flags_after=after_lazy))
                continue
            observed.append(dict(boundary=by_address[address], cpu=cpu,
                                 log_offset=match.start(), symbol=match[6] or ''))
        else:
            ip = int(match[7], 16)
            if not symbols['__kernel_start'] <= ip < symbols['__kernel_end']:
                require(not hardware, 'Interrupt left the admitted guest image')
                continue
            require(tuple(int(match[n], 16 if n in (2, 3, 6, 9) else 10)
                          for n in (2, 3, 4, 5, 6, 9)) == (0x51, 0, 0, 0, 24, 16),
                    'Unexpected guest exception or software interrupt')
            cpu = cpu_state(block)
            task = len(hardware) & 1
            task_cpu(cpu, symbols, task)
            require((ip, int(match[8], 16), int(match[10], 16)) ==
                    (cpu['rip'], cpu['rip'], cpu['rsp']), 'Hardware IRQ header/state differs')
            hardware.append(dict(sequence=int(match[1]), task=task, cpu=cpu,
                                 log_offset=match.start()))
    require(len(not_executed) == len(re.findall(r'^Stopped execution of TB chain', text, re.M)),
            'Malformed or unattributed stopped TB notification')
    require(len(hardware) == expected_irqs, 'Actual hardware IRQ count differs')
    wanted = list(BOOT_CHAIN) + list(FIRST_CHAIN)
    wanted += list(CYCLE_CHAIN) * (expected_irqs - 1)
    require([row['boundary'] for row in observed] == wanted,
            'Native owner/IRQ boundary chain is incomplete, repeated or out of order')
    require(all({field: row['cpu'][field] for field in CONTROL_FIELDS} ==
                {field: final_cpu[field] for field in CONTROL_FIELDS}
                for row in [*observed, *hardware]), 'Control registers changed during the IRQ campaign')
    boot = dict(zip(BOOT_CHAIN, observed[:3], strict=True))
    init = boot['initialize-enter']['cpu']
    require((init['rdi'], init['rsi'], init['rdx'], init['rcx'], init['r8']) ==
            (symbols['owner_registration'], symbols['owner_epoch'], symbols['task0_frame'],
             symbols['task0_stack_top'], symbols['task1_stack_top']),
            'Native registration initialization arguments differ')
    require(boot['initialize-return']['cpu']['rax'] == 2, 'Native registration did not return free token2')
    require(boot['restore-enter']['cpu']['rdi'] == symbols['task0_stack_top'] - 160,
            'Initial native restore frame differs')
    cursor, cycles = 3, []
    for index, event in enumerate(hardware):
        names = FIRST_CHAIN if index == 0 else CYCLE_CHAIN
        rows = observed[cursor:cursor + len(names)]
        cursor += len(names)
        cycle = dict(zip(names, rows, strict=True))
        task, selected = index & 1, 1 - (index & 1)
        top, next_top = symbols['task%d_stack_top' % task], symbols['task%d_stack_top' % selected]
        current, chosen = top - 160, next_top - 160
        require(event['log_offset'] < rows[0]['log_offset'] and
                (index + 1 == len(hardware) or rows[-1]['log_offset'] < hardware[index + 1]['log_offset']),
                'Actual hardware event is not bound to its native IRQ cycle')
        task_cpu(cycle['irq-enter']['cpu'], symbols, task, hardware_entry=True)
        require(all(cycle['irq-enter']['cpu'][reg] == event['cpu'][reg] for reg in GPRS),
                'Raw native gate did not receive the authentic task GPRs')
        capture = cycle['irq-capture-flags']['cpu']
        require((capture['rax'], capture['rsp']) == (current, current),
                'RF pre-check frame pointer or stack differs')
        event.update(saved_rflags=capture['rdx'],
                     frame_hex=frame_bytes(event['cpu'], capture['rdx']).hex())
        if index == 0:
            acquire = cycle['acquire-enter']['cpu']
            require((acquire['rdi'], acquire['rsi'], acquire['rdx']) ==
                    (symbols['owner_registration'], 2, 0) and
                    cycle['acquire-return']['cpu']['rax'] == 3,
                    'Initial native acquisition differs')
        check, result = cycle['current-enter']['cpu'], cycle['current-return']['cpu']
        require((check['rdi'], check['rsi'], check['rdx'], check['rcx'], check['r8']) ==
                (current, top, symbols['task%d_loop' % task], symbols['task%d_end' % task], task),
                'Native current-frame arguments differ')
        require(result['rax'] == 1, 'Native current-frame predicate did not accept')
        switch, result = cycle['select-enter']['cpu'], cycle['select-return']['cpu']
        require((switch['rdi'], switch['rsi'], switch['rdx'], switch['rcx']) ==
                (symbols['owner_registration'], index, 3, current),
                'Native select/mutate arguments or full generation differ')
        require(result['rax'] == chosen, 'Native select/mutate result is not the selected physical frame')
        eoi = cycle['eoi-enter']['cpu']
        require(eoi['rdi'] == 0xfee00000 and eoi['rsi'] & ~0xfff == 0xfee00000 and
                eoi['rsi'] & 0xc00 == 0x800 and cycle['eoi-return']['cpu']['rax'] == 0,
                'Native timer EOI arguments or result differ')
        for name in ('current-enter', 'select-enter', 'eoi-enter', 'acquire-enter'):
            if name in cycle:
                require(cycle[name]['cpu']['rsp'] == current - 40,
                        'Callback/native call stack geometry differs: ' + name)
        for name in ('current-return', 'select-return', 'eoi-return', 'acquire-return'):
            if name in cycle:
                require(cycle[name]['cpu']['rsp'] == current - 32,
                        'Native return stack geometry differs: ' + name)
        for name in ('irq-return', 'irq-switch'):
            state = cycle[name]['cpu']
            require((state['rax'], state['rsp']) == (chosen, current),
                    'Raw IRQ callback result/terminal input differs')
        selected_flags = cycle['irq-selected-flags']['cpu']
        expected_flags = 0x202 if index == 0 else hardware[index - 1]['saved_rflags']
        require((selected_flags['rax'], selected_flags['rsp'], selected_flags['rdx']) ==
                (chosen, current, expected_flags),
                'Selected saved RFLAGS or physical frame differs from its authentic predecessor')
        later_irq = index + 1 < len(hardware)
        if later_irq:
            later = hardware[index + 1]
            require(later['task'] == selected and later['cpu']['rsp'] - 160 == chosen,
                    'Following actual IRQ did not recapture the previously selected frame')
        cycles.append(dict(index=index, task=task, selected_task=selected,
                           current_frame=current, selected_frame=chosen,
                           following_actual_irq_confirms_handoff=later_irq,
                           boundaries=rows))
    return dict(status='PASS', hardware=hardware, boot=list(boot.values()), cycles=cycles,
                unexecuted_tb_notifications=not_executed,
                actual_hardware_irqs=len(hardware), actual_owner_calls=2 + 2 * len(hardware),
                actual_native_eoi_calls=len(hardware), frame_bytes_from_actual_hardware=True,
                native_selected_frame_returns=len(hardware),
                handoffs_confirmed_by_subsequent_actual_irq=len(hardware) - 1,
                final_return_counted_as_later_irq_confirmation=False,
                actual_saved_rflags_loaded_before_and_after_callback=True,
                saved_rf_cleared_or_synthesized_by_observer=False,
                selected_terminal_is_not_a_release_witness=True)


def loaded_section_bytes(section, symbols):
    """Model the single data-descriptor accessed bit set by this fixed CPU run."""
    raw = bytearray.fromhex(section['hex'])
    require(len(raw) == section['bytes'], 'Loaded section length differs')
    if section['name'] == '.rodata':
        offset = symbols['gdt'] - section['address']
        require(symbols['gdt_end'] - symbols['gdt'] == 32 and
                0 <= offset and offset + 32 <= len(raw) and
                bytes(raw[offset:offset + 32]) == struct.pack('<4Q',
                    0, 0x00cf9a000000ffff, 0x00cf92000000ffff, 0x00af9a000000ffff),
                'Frozen GDT descriptor geometry differs')
        # SS=0x10 has been loaded. Retain all descriptor bits except its exact A bit.
        raw[offset + 21] = 0x93
    return bytes(raw)


def snapshot_state(snapshot, symbols, text_sections, *, hardware=None):
    cpu = cpu_state(snapshot['cpu_text'])
    require(cpu == snapshot['cpu'], 'Saved parsed CPU differs from its exact text')
    require([row['name'] for row in snapshot['dumps']] == ['image', 'bss'],
            'Snapshot physical dump inventory differs')
    dumps = {row['name']: (row, match_identity(row['file'])) for row in snapshot['dumps']}
    image_row, image = dumps['image']
    bss_row, bss = dumps['bss']
    require((image_row['address'], image_row['bytes']) ==
            (symbols['__kernel_start'], symbols['__bss_start'] - symbols['__kernel_start']) and
            (bss_row['address'], bss_row['bytes']) ==
            (symbols['__bss_start'], symbols['__bss_end'] - symbols['__bss_start']),
            'Snapshot physical extent differs')
    for section in text_sections:
        lo = section['address'] - image_row['address']
        require(0 <= lo and lo + section['bytes'] <= len(image) and
                image[lo:lo + section['bytes']] == loaded_section_bytes(section, symbols),
                'Complete loaded immutable section differs: ' + section['name'])
    def read(name, size=8):
        address = symbols[name] if isinstance(name, str) else name
        offset = address - bss_row['address']
        require(0 <= offset and offset + size <= len(bss), 'Read outside retained BSS')
        return bss[offset:offset + size]
    def word(name):
        return struct.unpack('<Q', read(name))[0]
    generation = word('active_task')
    require(generation >= 8, 'Snapshot has too few complete owner handoffs')
    require(all(word(name) == generation for name in
                ('interrupt_count', 'captured_frames', 'actual_switches', 'native_owner_publications')),
            'Owner callback/publication counters differ')
    task_cpu(cpu, symbols, generation & 1)
    require((word('owner_lease_phase'), word('owner_lease_failure_phase'), word('owner_epoch'),
             word('owner_lease_free_expected'), word('owner_lease_held')) == (3, 0, 3, 2, 3),
            'Registration phase, held lifetime or refusal state differs')
    require(word('owner_lease_prior') == generation - 1, 'Full owner successor differs')
    selected, old = generation & 1, 1 - (generation & 1)
    selected_frame = symbols['task%d_stack_top' % selected] - 160
    require(word('owner_lease_selected_cell') == symbols['task%d_frame' % selected] and
            word('owner_lease_selected_frame') == word('owner_lease_last_result') == selected_frame and
            word('task%d_frame' % selected) == 0 and
            word('task%d_frame' % old) == symbols['task%d_stack_top' % old] - 160,
            'Parked/consumed slot or selected frame relationship differs')
    expected_registration = struct.pack('<10Q', 3544411269800087368, 1, symbols['owner_epoch'],
        symbols['active_task'], symbols['task0_frame'], symbols['task1_frame'], 0, 1,
        symbols['task0_stack_top'], symbols['task1_stack_top'])
    require(read('owner_registration', 80) == expected_registration,
            'Complete permanent owner registration differs')
    for name, wanted in {'owner_registration_guard_lo': 0x31415926,
                         'owner_registration_guard_hi': 0x27182818,
                         'owner_epoch_guard_lo': 0x16180339,
                         'owner_epoch_guard_hi': 0x14142135}.items():
        require(word(name) == wanted, 'Registration/epoch guard differs: ' + name)
    require(word('eoi_status') == word('handler_bad') == 0, 'EOI or callback failure state is nonzero')
    require(word('irq_dispatch_slot') == symbols['irq_dispatch'], 'Actual GS callback slot differs')
    require(word('saved_apic_msr') & ~0xfff == 0xfee00000 and
            word('saved_apic_msr') & 0xc00 == 0x800, 'Saved APIC identity differs')
    for task in (0, 1):
        require(word('task%d_stack' % task) == 0x12345678 and
                word('task%d_stack_top' % task) == 0x23456789,
                'Fixed task stack guard differs')
        require(word('task%d_progress' % task) > 0, 'A selected task made no actual progress')
        frame = read(symbols['task%d_stack_top' % task] - 160, 160)
        values = struct.unpack('<20Q', frame)
        require(list(values[:15]) == list(reversed(list(canaries(task).values()))) and
                symbols['task%d_loop' % task] <= values[15] < symbols['task%d_end' % task] and
                values[16] == 24 and values[17] & 0x10202 == 0x10202 and not values[17] & ~0x10ad7 and
                (values[18], values[19]) == (symbols['task%d_stack_top' % task], 16),
                'Complete retained task frame differs')
        if hardware is not None:
            events = [event for event in hardware[:generation] if event['task'] == task]
            require(events and frame.hex() == events[-1]['frame_hex'],
                    'Physical current/parked frame is not the last authentic capture')
    expected_idt = bytearray(4096)
    for vector, handler in ((0x51, symbols['hia_irq_entry']), (6, symbols['frame_ud_handler'])):
        expected_idt[vector * 16:(vector + 1) * 16] = struct.pack(
            '<HHBBHII', handler & 0xffff, 24, 0, 0x8e, (handler >> 16) & 0xffff, handler >> 32, 0)
    require(read('idt', 4096) == expected_idt, 'Actual complete IDT differs')
    expected_tables = {
        'pml4': {0: symbols['pdpt'] | 3},
        'pdpt': {0: symbols['pd0'] | 3, 3: symbols['pd3'] | 3},
        'pd0': {index: index * 0x200000 | 0x83 for index in range(512)},
        'pd3': {503: 0xfee0009b}}
    for name, rows in expected_tables.items():
        for index, actual in enumerate(struct.unpack('<512Q', read(name, 4096))):
            expected = rows.get(index, 0)
            ignored = (0x60 if name in ('pd0', 'pd3') else 0x20) if expected else 0
            require(actual & ~ignored == expected, 'Actual page-table entry differs: ' + name)
    return dict(status='PASS', generation=generation, task=generation & 1,
                task_progress=[word('task0_progress'), word('task1_progress')],
                captured_frame_bytes=320, immutable_sections=len(text_sections),
                exact_registration_bytes=80, fixed_epoch_held=3,
                hardware_data_descriptor_accessed_bit=dict(address=symbols['gdt'] + 21,
                    linked_byte=0x92, loaded_byte=0x93),
                authentic_frame_binding=hardware is not None,
                release_or_reclamation_proved=False)


def qmp_binding(machine):
    journal = match_identity(machine['qmp_journal'])
    wire = match_identity(machine['qmp_wire'])
    rows = journal.decode('utf-8').splitlines()
    raw_rows = wire.decode('utf-8').splitlines()
    require(len(rows) == len(raw_rows), 'QMP wire/decoded journal length differs')
    for encoded, retained in zip(rows, raw_rows, strict=True):
        decoded, raw = strict_json(encoded), strict_json(retained)
        require(set(raw) == {'kind', 'monotonic_ns', 'raw'} and type(raw['raw']) is str and
                raw['raw'].endswith('\n') and
                decoded == dict(kind=raw['kind'], monotonic_ns=raw['monotonic_ns'],
                                value=strict_json(raw['raw'])),
                'QMP raw wire and decoded message differ')
    parsed = read_journal(journal, machine['started_monotonic_ns'], machine['finished_monotonic_ns'])
    result = bind_observations(parsed, machine['snapshots'],
                               allowed_physical_reads=machine['poll_commands'])
    return dict(**result, raw_wire_json_reparsed_strictly=True)
