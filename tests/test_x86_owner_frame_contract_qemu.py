#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify HIA frame contract selection for hardware IRQs and retained jobs."""
import argparse
from functools import partial
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_frame_contract as contract
import test_x86_owner_apic_prepare_qemu as apic
from test_x86_owner_boot_memory_qemu import fresh, retired, stack, transition, pmm, seeded
from runtime103_qmp_binding import require, strict_json

TEXT = '81e0fd62258e1cf393558a3ebff6dcb7157de98d2b3d39369a859096723fd6bd'


def bind(output, *, profile='contract', text=TEXT, providers=stack.CONTRACT_PROVIDERS,
         layout=contract.layout, extra_modules=()):
    binding = partial(seeded.image_binding, profile=profile, text=text, providers=providers,
                      bss_size=90144, bss_end='owner_boot_end', layout=layout)
    extra = ('allocator', 'pagejob', *contract.apic.idt.temporary.registers.memory.CORE, 'bootctx',
             'regs', 'live', *contract.apic.idt.sources(), *contract.apic.sources(), 'contract', *extra_modules)
    driver, built = transition.bind(output, extra=extra, text=text, image_binding=binding)
    data = built['binding']
    names = data['symbols']
    reader = driver.evidence
    pair = ('contract-entry', 'contract-exit')
    for key in ('FIRST_CHAIN', 'CYCLE_CHAIN'):
        chain = getattr(reader, key)
        at = chain.index('current-enter')
        require(chain[at-1] == 'enter-exit', 'IRQ frame selection order')
        setattr(reader, key, (*chain[:at], *pair, *chain[at:]))
    reader.POINT_NAMES = reader.POINT_NAMES.union(pair)
    data['points'].update(zip(pair, (names['hia_owner_irq_contract'], names['owner_irq_contract_selected'])))
    reader.filter_spec(data['points'])
    return driver, built


def command(driver, built, qemu, board, folder, fd):
    args = apic.command(driver, built, qemu, board, folder, fd)
    names = built['binding']['symbols']
    keys = ('hia_owner_job_contract', 'owner_job_contract_selected')
    args[args.index('-dfilter') + 1] += ''.join(f',{names[key]:#x}+1' for key in keys)
    return args


def jobs(driver, built, raw, n, cpu, msr, ticks, word, read):
    trace = apic.jobs(driver, built, raw, n, cpu, msr, ticks, word, read)
    names = built['binding']['symbols']
    base = names['owner_frame_contracts']
    for cycle in trace['cycles']:
        index = cycle['index']
        task = index & 1
        frame = cycle['current_frame']
        rows = {row['boundary']: row['cpu'] for row in cycle['boundaries']}
        before, after = rows['contract-entry'], rows['contract-exit']
        fresh.check_arguments(before, (names['task0_frame'], frame, base, index+1))
        require((before['rsp'], before['rbp'], before['r12']) == (frame-40, frame, 0xfee00000) and
                (after['rsp'], after['rax']) == (frame-32, base+32*task), 'IRQ frame contract return')
        require(all(before[k] == after[k] for k in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')),
                'IRQ frame contract callee-save')
        fresh.check_arguments(rows['current-enter'], (frame, names[f'task{task}_stack_top'],
                              names[f'task{task}_loop'], names[f'task{task}_end'], task))
    return trace


def counted_command(*args):
    return [*command(*args), '-icount', 'shift=4,align=off,sleep=off']


def campaign(output, qemu, compiler, core, verify, icount=False):
    output, qemu = output.resolve(), qemu.resolve()
    if not verify:
        require(compiler is not None and core is not None, '--compiler and --core required')
        contract.build(compiler, core, output)
    report = strict_json((output / 'build.json').read_bytes())
    for name, digest in report['sha256'].items():
        require(Path(name).name == name, 'invalid build filename')
        pmm.checked(output / name, digest)
    pmm.checked(output / 'contract-raw.o', contract.RAW)
    require((output / 'contract.hepta').read_bytes() == contract.SOURCE.read_bytes(), 'frame contract source')
    pmm.checked(pmm.ALLOCATOR, pmm.SOURCE_PIN)
    require((output / 'caller.S').read_text() == contract.caller(), 'frame contract caller')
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
                        temporary_stack_entries=2, temporary_stack_exits=2, temporary_stack_releases=2,
                        native_idt_gates=2, native_idtr_loads=1, native_gs_publications=1,
                        native_timer_snapshots=1, native_pic_masks=1, native_apic_preparations=1,
                        irq_contracts=observed['irq_publications'], job_contracts=2)
        state = (folder / 'bss.bin').read_bytes()
        names = built['binding']['symbols']
        pos = names['owner_boot_map_reply'] + 16 - names['__bss_start']
        observed.update(multiboot_rows=struct.unpack_from('<Q', state, pos)[0],
                        reserved_ranges=2, discovered_usable_pages=2)
        result['boards'].append(observed)
    path = output / 'contract-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved contract summary differs')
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
