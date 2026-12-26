#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind native terminal restore and permanent old CALL records without reclaiming storage."""
from __future__ import annotations
import hashlib
import struct
import x86_owner_current_frame_guest_evidence as irq
import x86_owner_terminal_evidence as v1
import x86_owner_terminal_release_evidence_v2 as v2
import x86_owner_terminal_teardown_evidence_v3 as v3
import x86_owner_terminal_teardown_evidence_v4 as v4
from runtime103_qmp_binding import require

TERMINAL_SYMBOLS = dict(v4.TERMINAL_SYMBOLS, **{
    'restore-call': 'owner_terminal_v5_restore_call',
    'restore-unexpected-return': 'owner_terminal_v5_unexpected_return'})
RESTORE_POINTS = {'restore-body-enter', 'restore-flags-check', 'restore-pivot', 'restore-private-return'}
INTERNAL_POINTS = v4.INTERNAL_POINTS | RESTORE_POINTS
REGISTERS = ('r15', 'r14', 'r13', 'r12', 'r11', 'r10', 'r9', 'r8',
             'rbp', 'rdi', 'rsi', 'rdx', 'rcx', 'rbx', 'rax')
CANARIES = {name: 0x510000 + 0x111 * (index + 1) for index, name in enumerate(REGISTERS)}


def filter_spec(points):
    require(type(points) is dict and set(points) == irq.POINT_NAMES | set(TERMINAL_SYMBOLS) | INTERNAL_POINTS and
            all(type(value) is int and 0 < value < 1 << 32 for value in points.values()) and
            len(points) == len(set(points.values())), 'Native restore point inventory differs')
    return ','.join('0x%x+1' % points[name] for name in sorted(points))


def restore_frame(symbols):
    return struct.pack('<20Q', *(CANARIES[name] for name in REGISTERS),
        symbols['owner_terminal_control_entry'], 24, 2, symbols['owner_terminal_control_stack_top'], 16)


def native_geometry(group, frame, frame_flags, symbols, final_cpu, text):
    require([row['boundary'] for row in group] ==
            ['restore-enter', 'restore-body-enter', 'restore-flags-check', 'restore-pivot'],
            'Native restore public/private instruction chain differs')
    public, body, flags, pivot = (row['cpu'] for row in group)
    reserved = public['rsp'] + 8
    for row in group:
        cpu = row['cpu']
        irq.kernel_cpu(cpu, symbols, interrupts=False)
        require(all(cpu[key] == final_cpu[key] for key in irq.CONTROL_FIELDS),
                'Native restore changed a control register')
        require(v4.idtr_state(text[row['log_offset']:row['raw_end']]) == dict(base=symbols['idt'], limit=4095),
                'Native restore changed the loaded IDTR')
    require(public['rdi'] == frame and reserved % 16 == 0,
            'Native restore public frame argument or ABI alignment differs')
    require(body['rsp'] == reserved - 104 and body['rbp'] == reserved - 16 and
            (body['rdi'], body['rsi']) == (reserved - 96, reserved - 80),
            'Native restore public-to-private banks or stack differ')
    for cpu in (flags, pivot):
        require(cpu['rsp'] == reserved - 720 and cpu['rbp'] == reserved - 112 and
                (cpu['rdi'], cpu['rsi'], cpu['rax']) == (reserved - 96, reserved - 80, frame),
                'Native restore private frame or selected pointer differs')
    require(flags['rfl'] == 0x46 and flags['rdx'] == 0 and pivot['rfl'] == 2 and pivot['rdx'] == frame_flags,
            'Native restore checked flags or PUSHFQ observation differ')
    require(not irq.EVENT.search(text[group[0]['log_offset']:group[-1]['raw_end']]),
            'An interrupt or exception interrupted native restore')
    return dict(reserved_rsp=reserved, public_rbp=public['rbp'], pushed_rflags=flags['rfl'],
                frame=frame, frame_flags=frame_flags, rows=group)


def execution(raw, points, symbols, final_cpu, layout):
    filter_spec(points)
    text, icount = v1.icount_retries(raw.decode(), points)
    observed, unexecuted, all_traces = v2.records(text, points)
    names = [row['boundary'] for row in observed]
    public_starts = [i for i, name in enumerate(names) if name == 'restore-enter']
    require(len(public_starts) == 2 and 'restore-unexpected-return' not in names and
            'restore-private-return' not in names, 'Native restore returned or public call count differs')
    require(all(names.count(name) == 2 for name in RESTORE_POINTS - {'restore-private-return'}) and
            names.count('restore-call') == 1, 'Native restore instruction count differs')
    boot_at, terminal_at = public_starts
    terminal_switches = [i for i, name in enumerate(names) if name == 'terminal-switch']
    require(len(terminal_switches) == 1 and boot_at < terminal_switches[0] and
            terminal_at == terminal_switches[0] + 2 and names[terminal_at - 1] == 'restore-call',
            'Terminal restore is not reached directly from the actual task handoff')
    boot = native_geometry(observed[boot_at:boot_at + 4], symbols['task0_stack_top'] - 160,
                           0x202, symbols, final_cpu, text)
    terminal = native_geometry(observed[terminal_at:terminal_at + 4], symbols['owner_terminal_v5_restore_frame'],
                               2, symbols, final_cpu, text)
    call, public = observed[terminal_at - 1]['cpu'], observed[terminal_at]['cpu']
    reserved = symbols['task0_stack_top'] - 512
    require(call['rsp'] == terminal['reserved_rsp'] == reserved and
            all(call[name] == public[name] for name in REGISTERS) and call['rfl'] == public['rfl'] and
            call['rbp'] == irq.canaries(0)['rbp'], 'Terminal CALL reservation or register transport differs')
    require(symbols['task0_stack'] + 8 <= reserved - 728 and reserved < symbols['task0_stack_top'] - 160,
            'Terminal CALL frames overlap guards or the last genuine IRQ frame')
    require(terminal_at + 4 < len(observed) and observed[terminal_at + 4]['boundary'] == 'terminal-control',
            'Native restore did not reach the control entry directly')
    control = observed[terminal_at + 4]['cpu']
    irq.kernel_cpu(control, symbols, interrupts=False)
    require(control['rsp'] == symbols['owner_terminal_control_stack_top'] and control['rfl'] == 2 and
            all(control[name] == value for name, value in CANARIES.items()),
            'Native IRET did not restore the complete independent terminal frame')
    require(all(control[key] == final_cpu[key] for key in irq.CONTROL_FIELDS) and
            v4.idtr_state(text[observed[terminal_at + 4]['log_offset']:observed[terminal_at + 4]['raw_end']]) ==
            dict(base=symbols['idt'], limit=4095), 'Native terminal IRET changed control state')
    partition_ranges = [v3.transaction_range(observed[boot_at + 1:boot_at + 4], all_traces, unexecuted),
                        v3.transaction_range(observed[terminal_at - 1:terminal_at + 4], all_traces, unexecuted)]
    partition = [row for row in all_traces if any(a <= row['log_offset'] < b for a, b in partition_ranges)]
    require(all(any(a <= row['log_offset'] < b for a, b in partition_ranges)
                for row in all_traces if row['boundary'] in RESTORE_POINTS | {'restore-call'}),
            'Unaccounted actual native restore record')
    retained = v2.without(text, [(row['log_offset'], row['raw_end']) for row in partition])
    old_points = {name: points[name] for name in irq.POINT_NAMES | set(v4.TERMINAL_SYMBOLS) | v4.INTERNAL_POINTS}
    previous = v4.execution(retained.encode(), old_points, symbols, final_cpu, layout)
    terminal.update(control_entry=observed[terminal_at + 4], caller=observed[terminal_at - 1],
        expected_old_stack_writes=old_stack_writes(terminal, layout['restore']),
        old_task_storage_remains_allocated=True, retained_call_return_records=2,
        complete_frame_bytes=160, control_flow_handoff_in_hia=True,
        direct_iret_tb_observation_claimed=False, physical_reclamation_claimed=False)
    return dict(previous, native_restore_boot=boot, native_restore_handoff=terminal,
        actual_terminal_native_restore_handoffs=1, actual_native_restore_exports=2,
        native_restore_partitioned_records=partition, native_restore_unexecuted_notifications=unexecuted,
        native_restore_unexecuted_icount_notifications=icount,
        native_restore_normalized_trace_sha256=hashlib.sha256(text.encode()).hexdigest(),
        retained_v4_trace_sha256=hashlib.sha256(retained.encode()).hexdigest(),
        native_restore_partition_credit='Actual native records validated here; every earlier v4 boundary is passed unchanged',
        old_task_storage_remains_allocated=True, physical_reclamation_claimed=False)


def old_stack_writes(handoff, layout):
    reserved = handoff['reserved_rsp']
    return [dict(address=reserved + offset, value=value, role=role) for offset, value, role in (
        (-8, layout['caller_call']['return_address'], 'permanent caller return address'),
        (-16, handoff['public_rbp'], 'permanent caller RBP'),
        (-96, handoff['frame'], 'public argument bank'),
        (-104, layout['private_return'], 'permanent native wrapper return address'),
        (-112, reserved - 16, 'private saved wrapper RBP'),
        (-120, reserved - 80, 'private return bank pointer'),
        (-144, handoff['frame'], 'private selected frame pointer'),
        (-728, handoff['pushed_rflags'], 'native PUSHFQ record'))]


def stack_effects(before, after, base, writes):
    require(len(before) == len(after) == 16392 and len(writes) == 8 and
            len({row['address'] for row in writes}) == 8, 'Permanent old stack inventory differs')
    expected = bytearray(before)
    for row in writes:
        offset = row['address'] - base
        require(type(row['value']) is int and 0 <= row['value'] < 1 << 64 and
                8 <= offset and offset + 8 <= 16384 - 160, 'Native restore write leaves its admitted old-stack range')
        struct.pack_into('<Q', expected, offset, row['value'])
    require(after == expected, 'Permanent old stack differs outside exact native CALL/PUSH/store effects')
    return dict(bytes=16392, before_sha256=hashlib.sha256(before).hexdigest(),
        after_sha256=hashlib.sha256(after).hexdigest(), exact_native_writes=writes,
        retained_call_return_records=2, allocation_released=False, physical_reclamation_claimed=False)


def physical(snapshot, binding, hardware, handoff):
    previous = v4.physical(snapshot, binding, hardware)
    symbols = binding['symbols']
    bss = next(row for row in snapshot['dumps'] if row['name'] == 'bss')
    raw = irq.match_identity(bss['file'])
    def read(name, count):
        at = symbols[name] - bss['address']
        require(0 <= at and at + count <= len(raw), 'Native handoff observation leaves complete BSS')
        return raw[at:at + count]
    reserved = struct.unpack('<Q', read('owner_terminal_v5_reserved_rsp', 8))[0]
    require(reserved == handoff['reserved_rsp'] == symbols['task0_stack_top'] - 512,
            'Observed permanent CALL reservation differs')
    writes = old_stack_writes(handoff, binding['internal_calls']['restore'])
    require(writes == handoff['expected_old_stack_writes'], 'Native CALL write receipt differs')
    effect = stack_effects(read('owner_terminal_v5_pre_call_stack', 16392), read('task0_stack', 16392),
                           symbols['task0_stack'], writes)
    require(binding['internal_calls']['restore']['complete_frame']['hex'] == restore_frame(symbols).hex(),
            'Independent native frame bytes differ')
    return dict(previous, native_restore_old_stack=effect, terminal_restore_frame_bytes=160,
        terminal_restore_frame_unchanged=True, hardware_page_write_protection_claimed=False,
        actual_terminal_native_restore_handoff=True, retained_call_return_records=2,
        old_task_storage_remains_allocated=True, physical_reclamation_claimed=False)
