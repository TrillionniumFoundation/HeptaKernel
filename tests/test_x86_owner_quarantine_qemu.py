#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run tagged HIA quarantine from live IRQ, terminal and retained-job stacks."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_quarantine as quarantine
import test_x86_owner_irq_result_qemu as receipt
import test_x86_owner_apic_prepare_qemu as apic
import test_x86_owner_idt_publish_qemu as idt
import test_x86_owner_boot_context_qemu as boot
from test_x86_owner_boot_memory_qemu import fresh, retired, stack, pmm
from runtime103_qmp_binding import require, strict_json

# Tag, original phase, epoch, completed EOIs and hardware IRQ count.
EXPECTED = {
    'selection': (2, 2, 3, 0, 1),
    'eoi': (2, 3, 3, 0, 1),
    'recapture': (3, 3, 3, 1, 2),
    'release': (1, 5, 3, 9, 9),
    'job0': (4, 7, 5, 9, 9),
    'job1': (5, 9, 7, 9, 9),
}


def bind(output, mode):
    report = strict_json((output / 'build.json').read_bytes())
    require(report['mode'] == mode and report['source_sha256'] ==
            quarantine.hashlib.sha256(quarantine.SOURCE.read_bytes()).hexdigest(), 'mislabeled quarantine guest')
    for name, digest in report['sha256'].items():
        require(Path(name).name == name, 'invalid build filename')
        pmm.checked(output / name, digest)
    pmm.checked(output / 'quarantine-raw.o', quarantine.RAW)
    require((output / 'quarantine.hepta').read_bytes() == quarantine.SOURCE.read_bytes(), 'quarantine source')
    pmm.checked(pmm.ALLOCATOR, pmm.SOURCE_PIN)
    require((output / 'caller.S').read_text() == quarantine.caller(mode), 'quarantine caller')
    return receipt.bind(output, profile='quarantine', text=stack.REFUSAL_TEXT[mode],
                        providers=stack.QUARANTINE_PROVIDERS, layout=quarantine.layout,
                        extra_modules=('quarantine',))


def command(driver, built, qemu, board, folder, fd):
    args = receipt.contract.command(driver, built, qemu, board, folder, fd)
    names = built['binding']['symbols']
    keys = ('hia_owner_quarantine', 'owner_lease_quarantine_halt')
    args[args.index('-dfilter') + 1] += ''.join(f',{names[key]:#x}+1' for key in keys)
    return [*args, '-icount', 'shift=4,align=off,sleep=off']


def normal(driver, built, raw, n, cpu, msr, ticks, word, read):
    require(word('owner_refusal_sp') == word('owner_refusal_source') == 0, 'unexpected refusal')
    return receipt.jobs(driver, built, raw, n, cpu, msr, ticks, word, read)


HALT = ('owner_lease_quarantine', 'hia_owner_quarantine', 'owner_lease_quarantine_halt')


def ordered(reader, text, addresses, halted, names, *, leaving=False):
    rows = retired.completed_rows(reader, text)
    require(len(rows) == len(addresses), 'unexpected refusal trace length')
    states = []
    for i, ((row, block), ip) in enumerate(zip(rows, addresses, strict=True)):
        state = reader.cpu_state(block)
        require(row[1] == '0' and ip == state['rip'] == int(row[3], 16) and
                all(state[k] == halted[k] for k in reader.CONTROL_FIELDS), 'refusal execution identity')
        if leaving and i == 0:
            reader.task_cpu(state, names, 1)
        else:
            reader.kernel_cpu(state, names, interrupts=False)
        require(idt.idtr(block) == (names['idt'], 4095), 'lost IDT at refusal')
        states.append(state)
    return states


def partial_irq(driver, built, mode, raw, halted, read):
    reader = driver.evidence
    data = built['binding']
    names, points = data['symbols'], data['points']
    text = raw.decode()
    first = reader.TRACE.search(text)
    events = list(reader.EVENT.finditer(text, first.start()))
    require(len(events) == EXPECTED[mode][-1], 'wrong partial IRQ count')
    boot_ips = [points[k] for k in reader.BOOT_CHAIN]
    ordered(reader, text[first.start():events[0].start()], boot_ips, halted, names)
    final_step = {'selection': 'result-exit', 'eoi': 'complete-exit', 'recapture': 'observe-return'}[mode]
    for index, event in enumerate(events):
        stop = index+1 == len(events)
        end = len(text) if stop else events[index+1].start()
        row = reader.TRACE.search(text, event.end(), end)
        require(row is not None and tuple(int(event[k], 16) for k in (2, 3, 4, 5, 6, 9)) ==
                (0x51, 0, 0, 0, 24, 16), 'expected hardware timer IRQ')
        hardware = reader.cpu_state(text[event.end():row.start()])
        reader.task_cpu(hardware, names, index)
        require((int(event[7], 16), int(event[8], 16), int(event[10], 16)) ==
                (hardware['rip'], hardware['rip'], hardware['rsp']) and
                all(hardware[k] == halted[k] for k in reader.CONTROL_FIELDS), 'hardware event coordinates')
        chain = reader.CYCLE_CHAIN if index else reader.FIRST_CHAIN
        if stop:
            chain = chain[:chain.index(final_step)+1]
        addresses = [points[key] for key in chain]
        if stop:
            addresses.extend(names[key] for key in HALT)
        states = ordered(reader, text[row.start():end], addresses, halted, names)
        cycle = dict(zip(chain, states[:len(chain)], strict=True))
        frame = names[f'task{index}_stack_top']-160
        reader.task_cpu(cycle['irq-enter'], names, index, hardware_entry=True)
        capture = cycle['irq-capture-flags']
        require(all(cycle['irq-enter'][k] == hardware[k] for k in reader.GPRS) and
                (capture['rax'], capture['rsp']) == (frame, frame) and
                read(frame, 160) == reader.frame_bytes(hardware, capture['rdx']), 'raw interrupt frame')
        if index:
            # Only the second IRQ of the recapture case reaches this edge.
            fresh.check_arguments(cycle['observe-enter'], (names['owner_registration_guard_lo'],
                                  names['task0_frame'], 0, names['task0_stack_top']-160, frame))
            require(cycle['observe-return']['rax'] == 0, 'invalid recapture accepted')
        else:
            selected = names['task1_stack_top']-160
            fresh.check_arguments(cycle['acquire-enter'], (names['owner_registration'], 2, 0))
            fresh.check_arguments(cycle['select-enter'], (names['owner_registration'], 0, 3, frame))
            require(cycle['acquire-return']['rax'] == 3 and cycle['current-return']['rax'] == 1 and
                    cycle['select-return']['rax'] == selected, 'initial selection before refusal')
            expected = 0 if mode == 'selection' else selected
            fresh.check_arguments(cycle['result-entry'], (names['task0_frame'], frame, expected))
            require(cycle['result-exit']['rax'] == expected, 'raw selection diagnostic')
            if mode != 'selection':
                code = 9 if mode == 'eoi' else 0
                require(cycle['eoi-return']['rax'] == 0 and cycle['ack-exit']['rax'] == code and
                        cycle['complete-exit']['rax'] == (0 if code else selected), 'EOI refusal result')
                fresh.check_arguments(cycle['ack-entry'], (names['task0_frame'], selected, code))
                fresh.check_arguments(cycle['complete-entry'], (names['task0_frame'], code, 0xfee00900, selected))
                if not stop:
                    require(cycle['irq-switch']['rax'] == selected, 'first restore before recapture')
        if stop:
            return states[-3:]


def later_failure(driver, built, mode, raw, halted, word, read, *, check_cycles=None):
    reader = driver.evidence
    data = built['binding']
    names = data['symbols']
    text = raw.decode()
    def at(key):
        return next(row.start() for row in reader.TRACE.finditer(text)
                    if int(row[3], 16) == names[key])

    if mode == 'release':
        edge = at('owner_terminal_leave')
        if check_cycles is None:
            earlier = reader.execution(text[:edge], data['points'], names, halted, 9)
        else:
            earlier = check_cycles(reader, text[:edge], data['points'], names, halted, 9)
        require(len(earlier['cycles']) == 9, 'premature release test')
        keys = (*retired.SEQUENCE, 'hia_owner_release_close', 'owner_terminal_closed', *HALT)
        states = ordered(reader, text[edge:], [names[key] for key in keys], halted, names, leaving=True)
        rows = dict(zip(keys, states, strict=True))
        require(rows['owner_terminal_stopped']['rax'] == 0 and rows['owner_terminal_quiet']['rax'] == 1 and
                rows['owner_terminal_retired']['rax'] == 1 and rows['owner_terminal_released']['rax'] == 0 and
                rows['owner_terminal_closed']['rax'] == 0, 'terminal release refusal')
        for key in ('owner_terminal_release', 'hia_owner_lease_step'):
            fresh.check_arguments(rows[key], (names['owner_registration'], 1, 1))
        fresh.check_arguments(rows['hia_owner_release_close'], (names['task0_frame'], 3, 0))
        return states[-3:]

    edge = at('owner_reuse_begin')
    retired.terminal_trace(driver, built, text[:edge].encode(), 9, halted, 0xfee00900,
                           word('expected_count') & 0xffffffff, close=True, check_cycles=check_cycles)
    selector = ('hia_owner_job_contract', 'owner_job_contract_selected')
    first = (*fresh.JOB[:7], *selector)
    previous = ()
    live = idt.temporary
    if mode == 'job1':
        previous = (*first, *fresh.JOB[7:11], *live.previous.EARLY, *live.WORK,
                    *fresh.JOB[11:], 'hia_owner_release_close', 'owner_reuse_closed')
    keys = (*fresh.STALE, *previous, *first, *HALT)
    states = ordered(reader, text[edge:], [names[key] for key in keys], halted, names)
    require(states[0]['rax'] == 4 and states[3]['rax'] == 0, 'release replay before fresh work')
    if previous:
        job = states[len(fresh.STALE):len(fresh.STALE)+len(previous)]
        start = len(first)+4
        sp = names['task0_stack_top']-160
        fresh.check_arguments(job[7], (names['task0_frame'], sp, names['owner_frame_contracts'], 5))
        require(job[8]['rax'] == names['owner_frame_contracts'] and job[-1]['rax'] == 6, 'first work contract')
        live.check_work(job[start:start+len(live.previous.EARLY)+len(live.WORK)], names, 5, sp, word, read)
    bad = states[len(fresh.STALE)+len(previous):-3]
    task = int(mode == 'job1')
    sp = names[f'task{task}_stack_top']-160
    token = 5+2*task
    require(bad[2]['rax'] == token and bad[4]['rax'] == names['resume_frame'] and
            (bad[6]['rsi'], bad[6]['rsp'], bad[7]['rsp'], bad[8]['rsp']) == (token, sp, sp-8, sp) and
            bad[8]['rax'] == 0, 'retained job refusal')
    fresh.check_arguments(bad[7], (names['task0_frame'], sp, names['owner_frame_contracts'], 5 if task else 0))
    return states[-3:]


def physical(driver, built, mode, snapshot, raw, *, scenarios=EXPECTED, partial=partial_irq, check_cycles=None,
             later=later_failure, expected_held=None, expected_work=None):
    reader = driver.evidence
    names = built['binding']['symbols']
    tag, phase, epoch, eois, interrupts = scenarios[mode]
    cpu = reader.cpu_state(snapshot['cpu_text'])
    reader.kernel_cpu(dict(cpu, hlt=0), names, interrupts=False)
    slots = names['task0_frame']
    sp = slots - (0, 33112, 16776, 376, 16744, 344)[tag]
    require(idt.idtr(snapshot['cpu_text']) == (names['idt'], 4095), 'halt IDTR')
    require((cpu['rip'], cpu['rsp'], cpu['hlt'], cpu['rax']) ==
            (names['owner_quarantine_after_halt'], sp, 1, tag), 'quarantine halt state')
    image_row, bss_row, low_row = snapshot['dumps']
    low = driver.read(low_row['file'])
    require((low_row['name'], low_row['address'], low_row['bytes'], len(low)) ==
            ('low', 0, 1 << 20, 1 << 20), 'Multiboot physical dump')
    for row, label, lo, hi in ((image_row, 'image', '__kernel_start', '__bss_start'),
                               (bss_row, 'bss', '__bss_start', '__bss_end')):
        require((row['name'], row['address'], row['bytes']) ==
                (label, names[lo], names[hi] - names[lo]), 'unexpected physical range')
    image = driver.read(image_row['file'])
    bss = driver.read(bss_row['file'])
    require(len(image) == image_row['bytes'] and len(bss) == bss_row['bytes'], 'truncated physical dump')
    for section in built['binding']['immutable_sections']:
        at = section['address'] - names['__kernel_start']
        require(image[at:at+section['bytes']] == reader.loaded_section_bytes(section, names),
                'physical image mismatch')

    def read(key, length=8):
        if key == 'low' and low is not None and length == len(low):
            return low
        address = names[key] if isinstance(key, str) else key
        offset = address - names['__bss_start']
        require(0 <= offset <= len(bss) - length, 'BSS range')
        return bss[offset:offset+length]

    def word(key):
        return int.from_bytes(read(key), 'little')

    idt.physical(names, word, read)
    detached = interrupts == 9
    before_capture = phase == 1 or (phase == 2 and mode != 'selection')
    held = (0 if phase == 1 else epoch) if expected_held is None else expected_held
    generation = 0 if before_capture else (9 if detached else 1)
    published = 0 if mode == 'selection' else generation
    selected = names['task1_stack_top'] - 160 if published else 0
    prior_work = (4 if mode == 'job1' else 0) if expected_work is None else expected_work
    for key, value in {
        'owner_lease_phase': 4, 'owner_lease_failure_phase': phase, 'owner_refusal_sp': sp,
        'owner_refusal_source': tag, 'owner_epoch': epoch, 'owner_lease_held': held,
        'owner_eoi_completed': eois, 'eoi_status': 9 if mode == 'eoi' else 0,
        'interrupt_count': 0 if not held and not detached else max(1, generation), 'captured_frames': generation, 'active_task': generation,
        'actual_switches': published, 'native_owner_publications': published,
        'owner_lease_prior': max(0, generation-1),
        'owner_lease_selected_cell': 0 if before_capture else names['task1_frame'],
        'owner_lease_selected_frame': selected, 'owner_lease_last_result': epoch if before_capture else selected,
        'owner_pmm_phase': prior_work, 'owner_regs_phase': prior_work, 'owner_live_phase': prior_work,
        'task0_departures': int(detached), 'task1_departures': int(detached),
        'task0_frame': 0 if detached or before_capture else names['task0_stack_top']-160,
        'task1_frame': names['task1_stack_top']-160 if before_capture else 0,
        'owner_registration_guard_lo': 0x31415926, 'owner_registration_guard_hi': 0x27182818,
        'owner_epoch_guard_lo': 0x16180339, 'owner_epoch_guard_hi': 0x14142135,
        'saved_apic_msr': 0xfee00900, 'handler_bad': 0,
    }.items():
        require(word(key) == value, 'quarantine memory differs at ' + key)
    require(word('irq_dispatch_slot') == (0 if detached else names['irq_dispatch']), 'dispatch state')
    registration = (3544411269800087368, 1, names['owner_epoch'], names['active_task'],
                    names['task0_frame'], names['task1_frame'], 0, 1,
                    names['task0_stack_top'], names['task1_stack_top'])
    require(read('owner_registration', 80) == b''.join(k.to_bytes(8, 'little') for k in registration),
            'changed owner registration')
    for task in (0, 1):
        require(word(f'task{task}_stack') == 0x12345678 and word(f'task{task}_stack_top') == 0x23456789,
                'stack guard differs')
    retired.deferred.check_irq_banners(reader, raw, interrupts)
    replay = apic.prepare(driver, built, raw, cpu, 0xfee00900)
    replay = idt.prepare(driver, built, replay, cpu)
    replay = boot.bootstrap(driver, built, replay, cpu)
    if detached:
        states = later(driver, built, mode, replay, cpu, word, read, check_cycles=check_cycles)
    else:
        states = partial(driver, built, mode, replay, cpu, read)
    before, gate, halt = states
    fresh.check_arguments(gate, (slots, sp))
    require((before['rsp'], gate['rsp'], halt['rsp'], halt['rax']) == (sp, sp-8, sp, tag),
            'quarantine result or stack')
    require(all(before[k] == gate[k] == halt[k] == cpu[k] for k in
                ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')), 'quarantine callee-save')
    return {'mode': mode, 'source': tag, 'previous_phase': phase, 'held_epoch': held,
            'hardware_irqs': interrupts, 'completed_eois': eois, 'dispatch_detached': detached,
            'quarantined': True}


def verify_negative(driver, built, qemu, board, folder, mode, *, command_fn=command, check=physical):
    machine = strict_json((folder / 'machine.json').read_bytes())
    names = built['binding']['symbols']
    require(machine['board'] == board and machine['image'] == built['image'] and
            machine['returncode'] == 0 and machine['command'] ==
            command_fn(driver, built, qemu, board, folder, machine['fd']), 'machine identity')
    require(machine['poll_commands'] == [f"xp /1gx {names['owner_lease_phase']:#x}"] and
            all(not driver.read(machine[k]) for k in ('debug', 'stdout', 'stderr')), 'machine diagnostics')
    protocol = driver.evidence.qmp_binding(machine)
    snapshot, = machine['snapshots']
    summary = check(driver, built, mode, snapshot, driver.read(machine['hardware']))
    summary.update(board=board, qmp=protocol)
    return summary


def campaign(output, qemu, compiler, core, verify):
    output, qemu = output.resolve(), qemu.resolve()
    if not verify:
        require(compiler is not None and core is not None, '--compiler and --core required')
        quarantine.build(compiler, core, output)
    result = {'clock': 'icount-shift-4', 'original_stack_reclamation': False, 'images': {}}
    for mode in ('normal', *EXPECTED):
        image = output if mode == 'normal' else output / mode
        driver, built = bind(image, mode)
        observations = []
        for board in ('pc', 'q35'):
            folder = image / board
            if not verify:
                retired.launch(driver, built, qemu, board, folder, command_fn=command,
                               finish_phase=10 if mode == 'normal' else 4)
            if mode == 'normal':
                observed = retired.verify_machine(driver, built, qemu, board, folder, command_fn=command, jobs=normal)
            else:
                observed = verify_negative(driver, built, qemu, board, folder, mode)
            observations.append(observed)
        result['images'][mode] = {'image_sha256': built['image']['sha256'], 'boards': observations}
    path = output / 'quarantine-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved quarantine summary differs')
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
