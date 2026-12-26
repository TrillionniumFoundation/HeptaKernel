#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify actual stack switches, IF, guard protocol and return of each temporary page."""
import argparse
from functools import partial
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_live_stack as temporary
import test_x86_owner_pt_regs_qemu as registers
import test_x86_owner_boot_memory_qemu as previous
from test_x86_owner_boot_memory_qemu import fresh, retired, stack, transition, pmm, seeded
from runtime103_qmp_binding import require, strict_json

TEXT = '5c924e1fc056cfdcad29d4a1257b9d9a998b680a660c6248f6c48a4b4f81ae48'
SWITCH = ('hia_owner_live_arm', 'owner_live_armed', 'hia_owner_live_check', 'owner_live_checked',
          'hia_owner_live_scrub', 'owner_live_scrubbed')
START = registers.WORK.index('owner_regs_built') + 1
WORK = (*registers.WORK[:START], *SWITCH, *registers.WORK[START:])


def bind(output):
    binding = partial(seeded.image_binding, profile='live', text=TEXT, providers=stack.LIVE_PROVIDERS,
                      bss_size=90144, bss_end='owner_boot_end', layout=temporary.layout)
    return transition.bind(output, extra=('allocator', 'pagejob', *temporary.registers.memory.CORE,
                                          'bootctx', 'regs', 'live'), text=TEXT, image_binding=binding)


def command(driver, built, qemu, board, folder, fd):
    args = registers.command(driver, built, qemu, board, folder, fd)
    names = built['binding']['symbols']
    args[args.index('-dfilter') + 1] += ''.join(f',{names[key]:#x}+1' for key in SWITCH)
    return args


def check_work(states, names, token, sp, word, read):
    task = (token-5)//2
    start = START + (len(previous.EARLY) if token == 5 else 0)
    active = states[start:start+len(SWITCH)]
    registers.check_work(states[:start] + states[start+len(SWITCH):], names, token, sp, word, read)
    state = names['owner_pmm_state']
    page, top = names['owner_regs_page'], names['owner_pmm_end']
    ip = word(sp + 120)
    require(names[f'task{task}_loop'] <= ip < names[f'task{task}_end'], 'captured RIP ownership')
    calls = (
        ((state, token, sp, active[0]['rfl'], page), sp, top),
        ((page, top, sp, active[2]['rfl']), top, ip),
        ((state, token, sp, active[4]['rfl'], ip, names['owner_live_checked']), sp, page),
    )
    for i, (args, pointer, result) in enumerate(calls):
        before, after = active[2*i:2*i+2]
        fresh.check_arguments(before, args)
        require((before['rsp'], after['rsp'], after['rax']) == (pointer-8, pointer, result),
                'temporary stack call or native result')
        require(before['rcx'] & 514 == 2 and before['r12'] == token and
                before['r14'] == word(f'task{task}_progress') and
                all(before[k] == after[k] for k in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')),
                'temporary stack flags or retained owner')
    require(all(s['rbp'] == sp for s in active[2:]) and
            word(names['owner_live_log'] + 8*task) == ip, 'saved RSP or captured IP')


def jobs(driver, built, raw, n, cpu, msr, ticks, word, read):
    trace = registers.jobs(driver, built, raw, n, cpu, msr, ticks, word, read,
                           work=(WORK, check_work, previous.EARLY))
    require(word('owner_live_phase') == 8, 'temporary page completion')
    return trace


def counted_command(*args):
    return [*command(*args), '-icount', 'shift=4,align=off,sleep=off']


def campaign(output, qemu, compiler, core, verify, icount=False):
    output, qemu = output.resolve(), qemu.resolve()
    if not verify:
        require(compiler is not None and core is not None, '--compiler and --core required')
        temporary.build(compiler, core, output)
    report = strict_json((output / 'build.json').read_bytes())
    for name, digest in report['sha256'].items():
        require(Path(name).name == name, 'invalid build filename')
        pmm.checked(output / name, digest)
    pmm.checked(output / 'live-raw.o', temporary.RAW)
    pmm.checked(pmm.ALLOCATOR, pmm.SOURCE_PIN)
    require((output / 'live.hepta').read_bytes() == temporary.SOURCE.read_bytes(), 'live source')
    require((output / 'caller.S').read_text() == temporary.caller(), 'temporary stack caller')
    driver, built = bind(output)
    selected = counted_command if icount else command
    result = {'image_sha256': built['image']['sha256'], 'boards': [], 'original_stack_reclamation': False,
              'clock': 'icount-shift-4' if icount else 'default-tcg'}
    for board in ('pc', 'q35'):
        folder = output / board
        if not verify:
            retired.launch(driver, built, qemu, board, folder, command_fn=selected, finish_phase=10)
        observed = retired.verify_machine(driver, built, qemu, board, folder, command_fn=selected, jobs=jobs)
        observed.update(initial_hia_frames=3, initial_hia_publications=1,
                        irq_transitions=4*observed['irq_publications'], lease_closures=3,
                        successful_page_allocations=4, successful_page_releases=4, unique_work_pages=2,
                        expected_allocation_refusals=2, converted_frames=2,
                        temporary_stack_entries=2, temporary_stack_exits=2, temporary_stack_releases=2)
        state = (folder / 'bss.bin').read_bytes()
        names = built['binding']['symbols']
        pos = names['owner_boot_map_reply'] + 16 - names['__bss_start']
        observed.update(multiboot_rows=struct.unpack_from('<Q', state, pos)[0],
                        reserved_ranges=2, discovered_usable_pages=2)
        result['boards'].append(observed)
    path = output / 'live-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved temporary stack summary differs')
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
