#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe actual IRQ recapture, off-stack retirement and one terminal release."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_terminal_retire as terminal
import test_x86_owner_deferred_observe_qemu as deferred
import test_x86_owner_handoff_publish_qemu as publication
from runtime103_qmp_binding import require, strict_json, physical_words

SEQUENCE = ('owner_terminal_leave', 'owner_terminal_control', 'f5', 'owner_terminal_stopped',
            'hia_owner_terminal_quiet', 'owner_terminal_quiet', 'hia_owner_terminal_retire',
            'owner_terminal_retired', 'owner_terminal_release', 'hia_owner_lease_step',
            'owner_terminal_released')
TEXT = 'da8f1e96e185e47c7636601b80ec1a09f2db41ef65a14ce569cefdd67b43989b'


def bind(output, *, extra=(), expected_text=TEXT, image_binding=None):
    tools = {'objdump': {'path': shutil.which('objdump')}}
    driver, built = deferred.bind(output, tools, additional=('publish', 'terminal', *extra),
                                  image_binding=image_binding)
    binding = built['binding']
    section, = (s for s in binding['immutable_sections'] if s['name'] == '.text')
    require(hashlib.sha256(bytes.fromhex(section['hex'])).hexdigest() == expected_text,
            'unexpected terminal guest code')
    names = binding['symbols']
    terminal.layout(names)
    target = names['hia_owner_handoff_publish']
    calls = [at for at, (raw, op, _) in driver.decoded_rows(output / 'guest.elf', tools).items()
             if op in ('call', 'callq') and len(raw) == 5 and raw[0] == 0xe8 and
             at + 5 + int.from_bytes(raw[1:], 'little', signed=True) == target]
    require(len(calls) == 1 and binding['points']['select-return'] < calls[0] <
            binding['calls']['eoi']['address'], 'publication call site')
    pair = ('publish-enter', 'publish-return')
    reader = driver.evidence
    for name in ('FIRST_CHAIN', 'CYCLE_CHAIN'):
        chain = getattr(reader, name)
        at = chain.index('eoi-enter')
        require(chain[at - 1] == 'select-return', 'unrecognized publish chain')
        setattr(reader, name, (*chain[:at], *pair, *chain[at:]))
    reader.POINT_NAMES = reader.POINT_NAMES.union(pair)
    binding['points'].update(zip(pair, (target, calls[0] + 5)))
    return driver, built


def command(driver, built, qemu, board, folder, fd):
    binding = built['binding']
    cmd = driver.command(board, built['image']['path'], str(qemu), folder, binding['points'], fd)
    # The release enters the same f21 address sampled for initial acquisition.
    extra = [binding['symbols'][key] for key in SEQUENCE if key != 'hia_owner_lease_step']
    cmd[cmd.index('-dfilter') + 1] += ''.join(f',{point:#x}+1' for point in extra)
    return cmd


def launch(driver, built, qemu, board, folder, *, command_fn=command, finish_phase=6):
    folder.mkdir()
    names = built['binding']['symbols']
    parent, child = socket.socketpair()
    poll = f"xp /1gx {names['owner_lease_phase']:#x}"
    fd = child.fileno()
    cmd = command_fn(driver, built, qemu, board, folder, fd)
    machine = dict(board=board, image=built['image'], command=cmd, fd=fd,
                   started_monotonic_ns=time.monotonic_ns(), poll_commands=[poll], snapshots=[])
    monitor = process = None
    try:
        with (folder / 'stdout').open('wb') as stdout, (folder / 'stderr').open('wb') as stderr:
            process = subprocess.Popen(cmd, pass_fds=(fd,), stdout=stdout, stderr=stderr)
        child.close()
        monitor = driver.QMP(parent, folder / 'qmp.jsonl', folder / 'qmp-wire.jsonl')
        monitor.command('stop')
        monitor.command('cont')
        deadline = time.monotonic() + 30
        time.sleep(1)
        while True:
            require(process.poll() is None, 'early guest exit')
            phase, = physical_words(poll, monitor.human(poll))
            if phase == finish_phase:
                break
            require(phase != 4 and time.monotonic() < deadline, 'terminal quarantine or timeout')
            time.sleep(.05)
        time.sleep(.05)
        monitor.command('stop')
        cpu = monitor.human('info registers')
        status = monitor.command('query-status')
        require(status['running'] is False and status['status'] == 'paused', 'guest running')
        pic = monitor.human('info pic')
        snapshot = dict(cpu_text=cpu, pic_text=pic, stopped_monotonic_ns=time.monotonic_ns(), dumps=[])
        for key, lo, hi in [('image', '__kernel_start', '__bss_start'), ('bss', '__bss_start', '__bss_end')]:
            snapshot['dumps'].append(monitor.dump(names[lo], names[hi] - names[lo],
                                                  folder / (key + '.bin'), key))
        if 'owner_boot_root' in names:
            snapshot['dumps'].append(monitor.dump(0, 1 << 20, folder / 'low.bin', 'low'))
        machine['snapshots'].append(snapshot)
        monitor.command('quit')
        machine['returncode'] = process.wait(timeout=10)
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        if monitor is not None:
            monitor.close()
        parent.close()
        child.close()
        machine['finished_monotonic_ns'] = time.monotonic_ns()
        for key, name in [('qmp_journal', 'qmp.jsonl'), ('qmp_wire', 'qmp-wire.jsonl'),
                          ('hardware', 'hardware.log'), ('debug', 'debug.log'),
                          ('stdout', 'stdout'), ('stderr', 'stderr')]:
            if (folder / name).is_file():
                machine[key] = driver.identity(folder / name)
        driver.write_json(folder / 'machine.json', machine)


def completed_rows(reader, tail):
    """Give an unexecuted TB zero credit only after an identical immediate retry."""
    rows = list(reader.TRACE.finditer(tail))
    require(rows and rows[0].start() == 0 and
            len(rows) == len(re.findall(r'(?mi)^[ \t]*Trace\b', tail)) and
            not reader.EVENT.search(tail) and 'Servicing hardware' not in tail,
            'unexpected terminal interrupt or trace')
    result, pending, retries = [], None, 0
    for index, row in enumerate(rows):
        end = rows[index+1].start() if index+1 < len(rows) else len(tail)
        raw = tail[row.end():end]
        stopped = list(reader.STOPPED_TB.finditer(raw))
        block = raw[:stopped[0].start()] if stopped else raw
        if pending is not None or stopped:
            state = row[0].rstrip(), reader.architectural_dump(block)[0]
            require(pending is None or pending == state, 'terminal retry changed CPU state or header')
            pending = None
        if stopped:
            marker, = stopped
            require(marker[1] == row[0].split()[2] and int(marker[2], 16) == int(row[3], 16) and
                    marker[3] == row[6] and not raw[marker.end():].strip(), 'terminal stopped marker')
            pending = state
            retries += 1
        else:
            result.append((row, block))
    require(pending is None and retries == len(re.findall(r'(?mi)^[ \t]*Stopped\b', tail)),
            'missing retry or malformed stopped marker')
    return result


def terminal_trace(driver, built, raw, generation, halted, msr, ticks, *, close=False, check_cycles=None):
    sequence = SEQUENCE + (('hia_owner_release_close', 'owner_terminal_closed') if close else ())
    reader = driver.evidence
    data = built['binding']
    names = data['symbols']
    text = raw.decode()
    split = next((row.start() for row in reader.TRACE.finditer(text)
                  if int(row[3], 16) == names[SEQUENCE[0]]), None)
    require(split is not None, 'missing terminal control transfer')
    prefix, tail = text[:split], text[split:]
    deferred.check_irq_banners(reader, raw, generation)
    if check_cycles is not None:
        trace = check_cycles(reader, prefix, data['points'], names, halted, generation)
    else:
        trace = reader.execution(prefix, data['points'], names, halted, generation)
        for cycle in trace['cycles']:
            publication.check_publication(cycle, names)
            if cycle['index']:
                boundary = {r['boundary']: r['cpu'] for r in cycle['boundaries']}
                deferred.check_pair(boundary['observe-enter'], boundary['observe-return'],
                                    cycle['current_frame'], names)
    require(trace['cycles'][-1]['selected_task'] == 1 and
            names['owner_terminal_park'] <= trace['hardware'][-1]['cpu']['rip'] < names['task0_end'],
            'last hardware IRQ did not interrupt the retirement loop')
    rows = completed_rows(reader, tail)
    require(len(rows) == len(sequence), 'unexpected terminal sequence')
    states = {}
    for i, (key, (row, block)) in enumerate(zip(sequence, rows, strict=True)):
        cpu = reader.cpu_state(block)
        require(row[1] == '0' and int(row[3], 16) == names[key] == cpu['rip'] and
                all(cpu[k] == halted[k] for k in reader.CONTROL_FIELDS), 'terminal CPU boundary')
        if i == 0:
            reader.task_cpu(cpu, names, 1)
        else:
            reader.kernel_cpu(cpu, names, interrupts=False)
            debt = 8 if key in ('f5', 'hia_owner_terminal_quiet', 'hia_owner_terminal_retire',
                                'owner_terminal_release', 'hia_owner_lease_step',
                                'hia_owner_release_close') else 0
            require(cpu['rsp'] == names['stack64_top'] - debt, 'terminal control stack')
        states[key] = cpu
    require(all(states[SEQUENCE[0]][key] == states[SEQUENCE[1]][key] for key in reader.GPRS),
            'task registers changed across off-stack jump')
    args = ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9')
    for key, expected in {
        'f5': (0xfee00000, msr, ticks),
        'hia_owner_terminal_quiet': (msr,),
        'hia_owner_terminal_retire': (names['task0_frame'], names['irq_dispatch'],
                                      names['task0_stack_top'] - 160, names['task1_stack_top'] - 160,
                                      names['owner_terminal_park'], names['task0_end']),
        'owner_terminal_release': (names['owner_registration'], 3, 1),
        'hia_owner_lease_step': (names['owner_registration'], 3, 1),
    }.items():
        require(tuple(states[key][r] for r in args[:len(expected)]) == expected, 'bad arguments: ' + key)
    require(tuple(states['owner_terminal_' + key]['rax'] for key in
                  ('stopped', 'quiet', 'retired', 'released')) == (0, 1, 1, 4), 'terminal return values')
    if close:
        entry, result = states['hia_owner_release_close'], states['owner_terminal_closed']
        require((entry['rdi'], entry['rsi'], entry['rdx'], result['rax']) ==
                (names['task0_frame'], 3, 4, 4), 'terminal lease closure')
    return trace


def physical(driver, built, snapshot, raw, *, jobs=None):
    epoch, phase = (4, 6) if jobs is None else (8, 10)
    reader = driver.evidence
    names = built['binding']['symbols']
    cpu = reader.cpu_state(snapshot['cpu_text'])
    require((cpu['rip'], cpu['rsp'], cpu['hlt'], cpu['rax']) ==
            (names['owner_terminal_after_halt'], names['stack64_top'], 1, epoch), 'final halt state')
    require(cpu['rfl'] & 0x600 == 0 and cpu['cs'] == 24 and cpu['ss'] == 16 and
            cpu['cpl'] == cpu['smm'] == 0 and cpu['gs_base'] == names['irq_dispatch_slot'],
            'final control state')
    low = None
    if 'owner_boot_root' in names:
        image_row, bss_row, boot = snapshot['dumps']
        low = driver.read(boot['file'])
        require((boot['name'], boot['address'], boot['bytes'], len(low)) ==
                ('low', 0, 1 << 20, 1 << 20), 'Multiboot physical dump')
    else:
        image_row, bss_row = snapshot['dumps']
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

    n = word('active_task')
    require(9 <= n < 1 << 32 and n & 1 and all(word(key) == n for key in
            ('interrupt_count', 'actual_switches', 'captured_frames', 'native_owner_publications')),
            'terminal generation or counters')
    for key, value in {
        'owner_epoch': epoch, 'owner_lease_phase': phase, 'owner_lease_held': 0, 'owner_lease_failure_phase': 0,
        'task0_frame': 0, 'task1_frame': 0, 'irq_dispatch_slot': 0,
        'task0_departures': 1, 'task1_departures': 1, 'owner_lease_prior': n - 1,
        'owner_lease_selected_cell': names['task1_frame'], 'owner_lease_free_expected': 2,
        'owner_lease_selected_frame': names['task1_stack_top'] - 160,
        'owner_lease_last_result': names['task1_stack_top'] - 160,
        'owner_registration_guard_lo': 0x31415926, 'owner_registration_guard_hi': 0x27182818,
        'owner_epoch_guard_lo': 0x16180339, 'owner_epoch_guard_hi': 0x14142135,
        'eoi_status': 0, 'handler_bad': 0,
    }.items():
        require(word(key) == value, 'terminal BSS mismatch: ' + key)
    registration = struct.pack('<10Q', 3544411269800087368, 1, names['owner_epoch'],
                               names['active_task'], names['task0_frame'], names['task1_frame'],
                               0, 1, names['task0_stack_top'], names['task1_stack_top'])
    require(read('owner_registration', 80) == registration, 'registration changed')
    args = (driver, built, raw, n, cpu, word('saved_apic_msr'),
            int.from_bytes(read('expected_count', 4), 'little'))
    trace = terminal_trace(*args) if jobs is None else jobs(*args, word, read)
    for task in (0, 1):
        top = names[f'task{task}_stack_top']
        require(word(top) == 0x23456789 and word(f'task{task}_stack') == 0x12345678 and
                word(f'task{task}_progress') > 0, 'managed stack or task progress')
        require(read(top - 160, 160).hex() == trace['hardware'][-1-task]['frame_hex'],
                'managed stack differs from its last hardware capture')
    return n


def verify_machine(driver, built, qemu, board, folder, *, command_fn=command, jobs=None):
    machine = strict_json((folder / 'machine.json').read_bytes())
    names = built['binding']['symbols']
    require(machine['board'] == board and machine['image'] == built['image'] and
            machine['returncode'] == 0 and machine['command'] ==
            command_fn(driver, built, qemu, board, folder, machine['fd']), 'machine identity')
    require(machine['poll_commands'] == [f"xp /1gx {names['owner_lease_phase']:#x}"] and
            all(not driver.read(machine[k]) for k in ('debug', 'stdout', 'stderr')), 'machine diagnostics')
    protocol = driver.evidence.qmp_binding(machine)
    snapshot, = machine['snapshots']
    count = physical(driver, built, snapshot, driver.read(machine['hardware']), jobs=jobs)
    summary = {'board': board, 'irq_publications': count, 'subsequent_irq_recaptures': count - 1,
            'terminal_task': 1, 'control_stack_jump': True, 'dispatch_detached': True,
            'release_from_held': 3, 'released_epoch': 4, 'qmp': protocol}
    if jobs is not None:
        summary.update(fresh_jobs=2, later_released_epochs=[6, 8], stale_release_refusals=1)
    return summary


def campaign(output, qemu, compiler, verify):
    output, qemu = output.resolve(), qemu.resolve()
    if not verify:
        require(compiler is not None, '--compiler required for fresh builds')
        terminal.build(compiler, output)
    report = strict_json((output / 'build.json').read_bytes())
    for name, digest in report['sha256'].items():
        require(Path(name).name == name, 'invalid build filename')
        terminal.checked(output / name, digest)
    terminal.checked(output / 'raw.o', terminal.RAW)
    require((output / 'caller.S').read_text() == terminal.caller(), 'terminal caller differs')
    driver, built = bind(output)
    result = {'image_sha256': built['image']['sha256'], 'boards': [], 'stack_reclamation': False}
    for board in ('pc', 'q35'):
        folder = output / board
        if not verify:
            launch(driver, built, qemu, board, folder)
        result['boards'].append(verify_machine(driver, built, qemu, board, folder))
    path = output / 'terminal-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved terminal summary differs')
    else:
        driver.write_json(path, result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--verify', action='store_true')
    options = parser.parse_args()
    print(json.dumps(campaign(options.output, options.qemu, options.compiler, options.verify), indent=2))
