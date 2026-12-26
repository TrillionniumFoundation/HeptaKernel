#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify native PIC masking and APIC timer setup before PIT calibration."""
import argparse
from functools import partial
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_apic_prepare as apic
import test_x86_owner_idt_publish_qemu as idt
from test_x86_owner_boot_memory_qemu import fresh, retired, stack, transition, pmm, seeded
from runtime103_qmp_binding import require, strict_json

TEXT = 'e1e1c608ea727ba47c5639d2ec56a193a6d4e56d6e0263aeb07075dbbd3ee4e3'
SETUP = ('hia_owner_apic_snapshot', 'owner_apic_snapshotted', 'hia_owner_mask_pic',
         'owner_apic_masked', 'hia_owner_apic_prepare', 'owner_apic_prepared')


def bind(output):
    binding = partial(seeded.image_binding, profile='apic', text=TEXT, providers=stack.APIC_PROVIDERS,
                      bss_size=90144, bss_end='owner_boot_end', layout=apic.layout)
    extra = ('allocator', 'pagejob', *apic.idt.temporary.registers.memory.CORE, 'bootctx',
             'regs', 'live', *apic.idt.sources(), *apic.sources())
    return transition.bind(output, extra=extra, text=TEXT, image_binding=binding)


def command(driver, built, qemu, board, folder, fd):
    args = idt.command(driver, built, qemu, board, folder, fd)
    names = built['binding']['symbols']
    args[args.index('-dfilter') + 1] += ''.join(f',{names[key]:#x}+1' for key in SETUP)
    return args


def prepare(driver, built, raw, cpu, msr):
    reader = driver.evidence
    names = built['binding']['symbols']
    text = raw.decode()
    bounds = []
    for key in (SETUP[0], 'hia_owner_boot_prepare'):
        position = next((row.start() for row in reader.TRACE.finditer(text) if int(row[3], 16) == names[key]), None)
        require(position is not None, 'missing APIC setup')
        bounds.append(position)
    start, end = bounds
    preceding = [int(row[3], 16) for row in reader.TRACE.finditer(text[:start])]
    require(preceding and preceding[-1] == names['owner_idt_dispatched'], 'timer setup precedes GS publication')
    prefix = text[start:end]
    require(start < end and not reader.EVENT.search(prefix), 'interrupt during timer setup')
    rows = retired.completed_rows(reader, prefix)
    require(len(rows) == len(SETUP), 'APIC setup inventory')
    top = names['stack64_top']
    states = []
    for index, (key, (row, block)) in enumerate(zip(SETUP, rows, strict=True)):
        state = reader.cpu_state(block)
        reader.kernel_cpu(state, names, interrupts=False)
        require(idt.idtr(block) == (names['idt'], 4095), 'timer setup before IDT activation')
        require(row[1] == '0' and int(row[3], 16) == state['rip'] == names[key] and
                all(state[k] == cpu[k] for k in reader.CONTROL_FIELDS), 'timer setup CPU identity')
        require(state['rsp'] == top - (0 if index & 1 else 8), 'timer setup stack')
        states.append(state)
    saved = names['saved_apic_msr']
    expected = (((saved,), msr), ((), 0), ((saved, 0), 0xfee00000))
    for i, (args, result) in enumerate(expected):
        before, after = states[2*i:2*i+2]
        fresh.check_arguments(before, args)
        require(after['rax'] == result and all(before[k] == after[k] for k in
                ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')), 'timer setup return or callee-save')
    return (text[:start] + text[end:]).encode()


def jobs(driver, built, raw, n, cpu, msr, ticks, word, read):
    require(msr == word('saved_apic_msr') == 0xfee00900, 'BSP xAPIC mode or base')
    # SeaBIOS in the fixed PC and Q35 campaign starts with these masks.
    # Refresh and timer-output status at port 0x61 may change independently.
    require(word('old_svr') == 0x1ff and word('old_pic1') == 0x1000000008eb8 and
            word('old_timer_div') & ~(0x30 << 32) == 0, 'saved APIC, PIC or PIT state')
    replay = prepare(driver, built, raw, cpu, msr)
    return idt.jobs(driver, built, replay, n, cpu, msr, ticks, word, read)


def counted_command(*args):
    return [*command(*args), '-icount', 'shift=4,align=off,sleep=off']


def campaign(output, qemu, compiler, core, verify, icount=False):
    output, qemu = output.resolve(), qemu.resolve()
    if not verify:
        require(compiler is not None and core is not None, '--compiler and --core required')
        apic.build(compiler, core, output)
    report = strict_json((output / 'build.json').read_bytes())
    for name, digest in report['sha256'].items():
        require(Path(name).name == name, 'invalid build filename')
        pmm.checked(output / name, digest)
    for key, (source, pin, _) in apic.sources().items():
        pmm.checked(output / (key + '-raw.o'), pin)
        require((output / (key + '.hepta')).read_bytes() == source, 'APIC source differs: ' + key)
    pmm.checked(pmm.ALLOCATOR, pmm.SOURCE_PIN)
    require((output / 'caller.S').read_text() == apic.caller(), 'APIC caller')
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
                        native_timer_snapshots=1, native_pic_masks=1, native_apic_preparations=1)
        state = (folder / 'bss.bin').read_bytes()
        names = built['binding']['symbols']
        pos = names['owner_boot_map_reply'] + 16 - names['__bss_start']
        observed.update(multiboot_rows=struct.unpack_from('<Q', state, pos)[0],
                        reserved_ranges=2, discovered_usable_pages=2)
        result['boards'].append(observed)
    path = output / 'apic-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved APIC summary differs')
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
