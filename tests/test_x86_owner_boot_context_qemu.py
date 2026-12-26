#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify native boot context construction before real owner IRQs and PMM work."""
import argparse
from functools import partial
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_boot_context as context
import test_x86_owner_boot_memory_qemu as previous
from test_x86_owner_boot_memory_qemu import fresh, retired, stack, transition, pmm, seeded
from runtime103_qmp_binding import require, strict_json

TEXT = '0208173f594e64cc4c1479d38f1327c419b965a9e65f03d0a8efcd91432673e4'
EXTRA = ('hia_owner_boot_prepare', 'owner_boot_prepared', 'hia_owner_boot_commit', 'owner_boot_committed')


def bind(output):
    binding = partial(seeded.image_binding, profile='context', text=TEXT, providers=stack.CONTEXT_PROVIDERS,
                      bss_size=86048, bss_end='owner_boot_end', layout=context.layout)
    return transition.bind(output, extra=('allocator', 'pagejob', *context.discovery.CORE, 'bootctx'),
                           text=TEXT, image_binding=binding)


def command(driver, built, qemu, board, folder, fd):
    args = previous.command(driver, built, qemu, board, folder, fd)
    names = built['binding']['symbols']
    args[args.index('-dfilter') + 1] += ''.join(f',{names[key]:#x}+1' for key in EXTRA)
    return args


def bootstrap(driver, built, raw, cpu):
    """Bind all seven actual boot records before the first hardware IRQ."""
    reader = driver.evidence
    data = built['binding']
    names = data['symbols']
    points = data['points']
    expected = (names[EXTRA[0]], names[EXTRA[1]], points['initialize-enter'], points['initialize-return'],
                names[EXTRA[2]], names[EXTRA[3]], points['restore-enter'])
    text = raw.decode()
    first = reader.TRACE.search(text)
    require(first is not None, 'missing boot calls')
    irq = reader.EVENT.search(text, first.start())
    require(irq is not None and irq[2] == '51', 'missing first IRQ after preparation')
    boot = text[first.start():irq.start()]
    rows = retired.completed_rows(reader, boot)
    require(len(rows) == len(expected), 'boot call inventory')
    top = names['stack64_top']
    states = []
    for index, ((row, block), ip) in enumerate(zip(rows, expected, strict=True)):
        state = reader.cpu_state(block)
        reader.kernel_cpu(state, names, interrupts=False)
        require(row[1] == '0' and int(row[3], 16) == state['rip'] == ip and
                all(state[k] == cpu[k] for k in reader.CONTROL_FIELDS), 'boot execution order or CPU')
        require(state['rsp'] == top - (0 if index & 1 else 8), 'boot call stack')
        states.append(state)
    slots = names['task0_frame']
    frame = names['task0_stack_top'] - 160
    fresh.check_arguments(states[0], (slots, top, names['task0_loop'], names['task1_loop'],
                                      names['task_done'], names['irq_dispatch']))
    fresh.check_arguments(states[2], (names['owner_registration'], names['owner_epoch'], slots,
                                      names['task0_stack_top'], names['task1_stack_top']))
    fresh.check_arguments(states[4], (slots, 2))
    fresh.check_arguments(states[6], (frame,))
    require([states[i]['rax'] for i in (1, 3, 5)] == [frame, 2, frame] and states[6]['r15'] == 0x5555,
            'boot frame, registration or initial restore')
    for i in (0, 2, 4):
        require(all(states[i][k] == states[i+1][k] for k in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')),
                'boot call clobbered a saved register')

    # Replay the three registration/restore records required by the
    # frozen reader after checking every record in the extended preamble.
    # The entire hardware IRQ and post-IRQ suffix stays byte-for-byte intact.
    original = ''.join(rows[i][0][0] + rows[i][1] for i in (2, 3, 6))
    return (text[:first.start()] + original + text[irq.start():]).encode()


def jobs(driver, built, raw, n, cpu, msr, ticks, word, read):
    names = built['binding']['symbols']
    require(word('resume_rsp') == names['stack64_top'] and word('schedule_guard_lo') == 0x76543210 and
            word('schedule_guard_hi') == 0x11223344, 'boot continuation stack or schedule guards')
    retired.deferred.check_irq_banners(driver.evidence, raw, n)
    replay = bootstrap(driver, built, raw, cpu)
    return previous.jobs(driver, built, replay, n, cpu, msr, ticks, word, read)


def counted_command(*args):
    return [*command(*args), '-icount', 'shift=4,align=off,sleep=off']


def campaign(output, qemu, compiler, core, verify, icount=False):
    output, qemu = output.resolve(), qemu.resolve()
    if not verify:
        require(compiler is not None and core is not None, '--compiler and --core required')
        context.build(compiler, core, output)
    report = strict_json((output / 'build.json').read_bytes())
    for name, digest in report['sha256'].items():
        require(Path(name).name == name, 'invalid build filename')
        pmm.checked(output / name, digest)
    pmm.checked(output / 'raw.o', context.RAW)
    require((output / 'caller.S').read_text() == context.caller(), 'boot context caller')
    driver, built = bind(output)
    selected = counted_command if icount else command
    result = {'image_sha256': built['image']['sha256'], 'boards': [], 'stack_reclamation': False,
              'clock': 'icount-shift-4' if icount else 'default-tcg'}
    for board in ('pc', 'q35'):
        folder = output / board
        if not verify:
            retired.launch(driver, built, qemu, board, folder, command_fn=selected, finish_phase=10)
        observed = retired.verify_machine(driver, built, qemu, board, folder, command_fn=selected, jobs=jobs)
        observed.update(initial_hia_frames=3, initial_hia_publications=1,
                        irq_transitions=4*observed['irq_publications'], lease_closures=3,
                        successful_page_allocations=2, successful_page_releases=2, unique_work_pages=1)
        state = (folder / 'bss.bin').read_bytes()
        names = built['binding']['symbols']
        pos = names['owner_boot_map_reply'] + 16 - names['__bss_start']
        observed.update(multiboot_rows=struct.unpack_from('<Q', state, pos)[0],
                        reserved_ranges=2, discovered_usable_pages=1)
        result['boards'].append(observed)
    path = output / 'context-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved initial context summary differs')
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
    parser.add_argument('--icount', action='store_true', help='use the separate instruction-count clock profile')
    options = parser.parse_args()
    print(json.dumps(campaign(options.output, options.qemu, options.compiler, options.core, options.verify, options.icount), indent=2))
