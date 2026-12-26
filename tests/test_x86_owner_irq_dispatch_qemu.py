#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Boot and replay the composed HIA interrupt owner on both RF x86 boards."""
import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_irq_dispatch as dispatch
import test_x86_owner_quarantine_qemu as refused
from test_x86_owner_boot_memory_qemu import fresh, retired, stack, seeded, pmm
from runtime103_qmp_binding import require, strict_json

# Exact private call instructions in the pinned dispatch object.
SITES = {
    'route': (0x13e, 0x17f1e), 'acquire': (0x49f, 0x10fb8), 'observe': (0x597, 0x1b8af),
    'enter': (0x6e0, 0x18396), 'contract': (0x819, 0x1f50a),
    'top': (0x95e, 0x10e8), 'begin': (0x99b, 0x10e8),
    'end': (0x9d8, 0x10e8), 'task': (0xa15, 0x10e8), 'check': (0xa7c, 0x16874),
    'commit': (0xb7d, 0x19f33), 'prior': (0xcad, 0x1b815), 'held': (0xcea, 0x1b815),
    'select': (0xd43, 0x14489), 'record': (0xd8e, 0x1dc81), 'publish': (0xf18, 0x1cb4d),
    'eoi': (0xff2, 0x20a47), 'ack': (0x103d, 0x1e536), 'complete': (0x1096, 0x1a94a),
}


# Entry points shared by more than one direct call would include unrelated
# executions. Their individual post-CALL return addresses remain unique.
SHARED = {'acquire', 'check', 'prior', 'held', 'top', 'begin', 'end', 'task'}


def bind(output, mode='normal', *, provider=dispatch, profile='dispatch', providers=stack.DISPATCH_PROVIDERS,
         text=None, wrapper_offset=0x2103f):
    report = strict_json((output / 'build.json').read_bytes())
    require(report.get('mode', 'normal') == mode, 'wrong dispatch mode')
    for name, digest in report['sha256'].items():
        require(Path(name).name == name, 'invalid build filename')
        pmm.checked(output / name, digest)
    pmm.checked(output / 'dispatch-raw.o', provider.RAW)
    require(report['source_sha256'] == provider.ADMITTED and
            pmm.checked(output / 'dispatch.hepta', provider.ADMITTED) == provider.compose(), 'dispatch source')
    pmm.checked(pmm.ALLOCATOR, pmm.SOURCE_PIN)
    require((output / 'caller.S').read_text() == provider.caller(mode), 'dispatch caller')
    module = retired.deferred.private_module
    driver = module(ROOT / 'tests/test_x86_owner_current_frame_qemu.py')
    reader = module(ROOT / 'tools/x86_owner_current_frame_guest_evidence.py')
    retired.deferred.bind_irq_banners(reader)
    driver.protocol = retired.deferred.protocol
    driver.evidence = reader
    driver.elf = module(ROOT / 'tests/virtio_blk_legacy_support.py').elf
    reader.POINT_NAMES = set(reader.BOOT_CHAIN) | {
        'dispatch-enter', 'dispatch-return', 'irq-enter', 'irq-capture-flags', 'irq-return',
        'irq-selected-flags', 'irq-switch', 'quarantine', 'abort'}
    tools = {'objdump': {'path': shutil.which('objdump')}}
    guest, image = output / 'guest.elf', output / 'guest32.elf'
    objects = {key: {'object': driver.identity(output / (key + '.o'))} for key in providers}
    entries = dict(initialize='hia_owner_lease_initialize', restore='hia_restore_frame',
                   dispatch='hia_owner_irq_dispatch')
    data = seeded.image_binding(driver, guest, image, objects, ROOT, tools, profile=profile,
                                text=text or stack.DISPATCH_IMAGES[mode], providers=providers,
                                bss_size=90144, bss_end='owner_boot_end', layout=provider.layout, entries=entries)
    names, points = data['symbols'], data['points']
    require(points['dispatch-return'] == names['owner_dispatch_return'], 'callback return site')
    rows = driver.decoded_rows(guest, tools)
    start = names['hia_owner_irq_dispatch'] - wrapper_offset
    seen = {ip-start for ip, (_, op, _) in rows.items()
            if start <= ip < start+0x10e8 and op in ('call', 'callq')}
    require(seen == {offset for offset, _ in SITES.values()}, 'dispatch call inventory')
    for role, (offset, target) in SITES.items():
        ip = start + offset
        require(rows[ip][0] == b'\xe8' + struct.pack('<i', target-offset-5) and
                rows[ip+5][0] == bytes.fromhex('488b8550f8ffff') and ip+12 in rows,
                'private target or result load')
        if role not in SHARED:
            points[role+'-call'] = start+target
        points[role+'-result'] = ip+5
    reader.POINT_NAMES.update(points)
    reader.filter_spec(points)
    return driver, {'image': driver.identity(image), 'binding': data}


def command(driver, built, qemu, board, folder, fd):
    args = refused.command(driver, built, qemu, board, folder, fd)
    step = built['binding']['symbols']['hia_owner_lease_step']
    args[args.index('-dfilter') + 1] += f',{step:#x}+1'
    return args


def private_results(names, rows, index, current, chosen, *, wrapper=None):
    task = index & 1
    slots = names['task0_frame']
    msr = 0xfee00900
    start, end = rows['dispatch-enter'], rows['dispatch-return']
    if wrapper is None:
        fresh.check_arguments(start, (slots, current, msr, names['owner_frame_contracts']))
        bp = current-192
    else:
        bp = wrapper(names, rows, current, chosen)
    require((start['rsp'], end['rsp'], end['rax'], end['rdx']) ==
            (current-40, current-32, chosen, current-112), 'dispatch stack or public result')
    require(all(start[k] == end[k] for k in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')),
            'dispatch changed a callee-save register')
    expected = dict(route=3 if index else 1, acquire=3, observe=1, enter=index+1,
                    contract=names['owner_frame_contracts']+32*task,
                    top=current+160, begin=names[f'task{task}_loop'], end=names[f'task{task}_end'],
                    task=task, check=1, commit=slots+8*(1-task), prior=index, held=3,
                    select=chosen, record=chosen, publish=chosen, eoi=0, ack=0, complete=chosen)
    last_arg = dict(route=msr, observe=names['task1_stack_top']-160, enter=1 if index else 3,
                    contract=index+1, commit=1, select=current, record=chosen,
                    publish=names['task1_stack_top']-160, eoi=msr, ack=0, complete=chosen)
    for role in SITES:
        if role == ('acquire' if index else 'observe'):
            continue
        if role not in SHARED:
            entry = rows[role+'-call']
            require((entry['rsp'], entry['rbp'], entry['rdi'], entry['rsi'], entry['rax']) ==
                    (bp-2488, bp, bp-2480, bp-1968, last_arg[role]),
                    'private argument or result slot ' + role)
        result = rows[role+'-result']
        require((result['rsp'], result['rbp'], result['rdx'], result['rax']) ==
                (bp-2480, bp, bp-1968, expected[role]),
                'private return ' + role)


def check_cycles(reader, text, points, names, halted, n):
    require(n >= 9, 'too few completed IRQs')
    return checked_prefix(reader, text, points, names, halted, n)


def checked_prefix(reader, text, points, names, halted, n, *, before=(), suffix=(), wrapper=None):
    first = reader.TRACE.search(text)
    require(first is not None and not re.search(r'(?mi)^[ \t]*(Trace|Stopped)\b', text[:first.start()]),
            'unbound execution prefix')
    events = list(reader.EVENT.finditer(text, first.start()))
    require(len(events) == n and n >= 1, 'dispatch hardware count')
    initial = [points[k] for k in reader.BOOT_CHAIN]
    boot = refused.ordered(reader, text[first.start():events[0].start()], initial, halted, names)
    fresh.check_arguments(boot[0], (names['owner_registration'], names['owner_epoch'], names['task0_frame'],
                                   names['task0_stack_top'], names['task1_stack_top']))
    require(boot[1]['rax'] == 2 and boot[2]['rdi'] == names['task0_stack_top']-160,
            'initial free lease or restore frame')
    hardware, cycles = [], []
    for index, event in enumerate(events):
        task = index & 1
        current = names[f'task{task}_stack_top'] - 160
        chosen = names[f'task{1-task}_stack_top'] - 160
        end = len(text) if index+1 == n else events[index+1].start()
        row = reader.TRACE.search(text, event.end(), end)
        require(row is not None and tuple(int(event[k], 16) for k in (2, 3, 4, 5, 6, 9)) ==
                (0x51, 0, 0, 0, 24, 16), 'timer IRQ vector or source')
        state = text[event.end():row.start()]
        require(not re.search(r'(?mi)^[ \t]*(Trace|Stopped)\b', state), 'unexpected event trace')
        cpu = reader.cpu_state(state)
        reader.task_cpu(cpu, names, task)
        require((int(event[7], 16), int(event[8], 16), int(event[10], 16)) ==
                (cpu['rip'], cpu['rip'], cpu['rsp']) and
                all(cpu[k] == halted[k] for k in reader.CONTROL_FIELDS), 'hardware interrupt coordinates')
        chain = ['irq-enter', 'irq-capture-flags', 'dispatch-enter', *before]
        for role in SITES:
            if role == ('acquire' if index else 'observe'):
                continue
            if role not in SHARED:
                chain.append(role+'-call')
            chain.append(role+'-result')
        chain.extend((*suffix, 'dispatch-return', 'irq-return', 'irq-selected-flags', 'irq-switch'))
        states = refused.ordered(reader, text[row.start():end], [points[k] for k in chain], halted, names)
        dispatch_rows = dict(zip(chain, states, strict=True))
        entry = dispatch_rows['irq-enter']
        reader.task_cpu(entry, names, task, hardware_entry=True)
        capture = dispatch_rows['irq-capture-flags']
        require(all(entry[k] == cpu[k] for k in reader.GPRS) and
                (capture['rax'], capture['rsp']) == (current, current), 'raw frame capture')
        private_results(names, dispatch_rows, index, current, chosen, wrapper=wrapper)
        for key in ('irq-return', 'irq-selected-flags', 'irq-switch'):
            after = dispatch_rows[key]
            require((after['rax'], after['rsp']) == (chosen, current), 'RF handoff')
        flags = hardware[-1]['saved_rflags'] if index else 0x202
        require(dispatch_rows['irq-selected-flags']['rdx'] == flags, 'previously saved RFLAGS')
        if index:
            require(current == cycles[-1]['selected_frame'], 'following IRQ did not recapture the chosen frame')
        hardware.append(dict(cpu=cpu, saved_rflags=capture['rdx'],
                             frame_hex=reader.frame_bytes(cpu, capture['rdx']).hex()))
        cycles.append(dict(index=index, task=task, selected_task=1-task, selected_frame=chosen,
                           current_frame=current))
    return {'hardware': hardware, 'cycles': cycles}


def jobs(driver, built, raw, n, cpu, msr, ticks, word, read, *, cycles=check_cycles, run_fresh=fresh.jobs):
    names = built['binding']['symbols']
    require(msr == 0xfee00900 and word('old_svr') == 0x1ff and word('old_pic1') == 0x1000000008eb8 and
            word('old_timer_div') & ~(0x30 << 32) == 0, 'saved hardware state')
    require(word('resume_rsp') == names['stack64_top'] and word('schedule_guard_lo') == 0x76543210 and
            word('schedule_guard_hi') == 0x11223344, 'boot continuation stack or schedule guards')
    require(word('owner_refusal_sp') == word('owner_refusal_source') == 0 and
            word('owner_eoi_completed') == n and word('eoi_status') == 0, 'quarantine or EOI count')
    retired.deferred.check_irq_banners(driver.evidence, raw, n)
    refused.idt.physical(names, word, read)
    replay = refused.apic.prepare(driver, built, raw, cpu, msr)
    replay = refused.idt.prepare(driver, built, replay, cpu)
    replay = refused.boot.bootstrap(driver, built, replay, cpu)
    live = refused.idt.temporary
    trace = run_fresh(driver, built, replay, n, cpu, msr, ticks, word, read, close=True,
                      work=(live.WORK, live.check_work, live.previous.EARLY), check_cycles=cycles)
    first, second = names['owner_pmm_work'], names['owner_regs_page']
    state = struct.pack('<14Q', 3544385890552728392, 1, 1, 40, 105, 3552580688320940353,
                        2, first, 0, 2, 0, 0, 0, 0)
    require(read('owner_pmm_state', 112) == state and
            word('owner_pmm_phase') == word('owner_regs_phase') == word('owner_live_phase') == 8,
            'temporary stack, allocation state or stage')
    require(read('owner_pmm_alloc_reply', 48) == struct.pack('<3Q', 0, first, 0)*2 and
            read('owner_regs_alloc', 72) == struct.pack('<9Q', 0, second, 0, 5, 0, (1 << 64)-1, 0, second, 0),
            'allocation, exhaustion or release reply')
    require(read('owner_pmm_reserved', 12288) == bytes(12288), 'reserved or returned page is dirty')
    return trace


def campaign(output, qemu, compiler, core, verify):
    output, qemu = output.resolve(), qemu.resolve()
    if not verify:
        require(compiler is not None and core is not None, '--compiler and --core required')
        dispatch.build(compiler, core, output)
    driver, built = bind(output)
    result = {'clock': 'icount-shift-4', 'original_stack_reclamation': False,
              'image_sha256': built['image']['sha256'], 'boards': []}
    for board in ('pc', 'q35'):
        folder = output / board
        if not verify:
            retired.launch(driver, built, qemu, board, folder, command_fn=command, finish_phase=10)
        observed = retired.verify_machine(driver, built, qemu, board, folder, command_fn=command, jobs=jobs)
        n = observed['irq_publications']
        observed.update(hia_dispatches=n, private_returns=18*n, deferred_observations=n-1,
                        frame_checks=n, accepted_eois=n, lease_closures=3, temporary_stack_releases=2,
                        successful_page_releases=4)
        result['boards'].append(observed)
    path = output / 'dispatch-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved dispatch summary differs')
    else:
        driver.write_json(path, result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--core', type=Path)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    print(json.dumps(campaign(args.output, args.qemu, args.compiler, args.core, args.verify), indent=2))
