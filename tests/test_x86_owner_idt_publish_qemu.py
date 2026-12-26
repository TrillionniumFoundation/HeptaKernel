#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prove native IDT setup, publication and activation before hardware owner IRQs."""
import argparse
from functools import partial
import json
from pathlib import Path
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_idt_publish as idt
import test_x86_owner_live_stack_qemu as temporary
from test_x86_owner_boot_memory_qemu import fresh, retired, stack, transition, pmm, seeded
from runtime103_qmp_binding import require, strict_json

TEXT = 'd56e73129d6a7bec48926908583204fa037c26e5162c0b3b5190c9ee136d3e78'
SETUP = ('hia_owner_idt_gate', 'owner_idt_irq', 'hia_owner_idt_gate', 'owner_idt_ud',
         'hia_owner_idt_publish', 'owner_idt_published', 'hia_owner_idt_load', 'owner_idt_loaded',
         'hia_owner_idt_gs', 'owner_idt_dispatched')


def bind(output):
    binding = partial(seeded.image_binding, profile='idt', text=TEXT, providers=stack.IDT_PROVIDERS,
                      bss_size=90144, bss_end='owner_boot_end', layout=idt.layout)
    extra = ('allocator', 'pagejob', *idt.temporary.registers.memory.CORE, 'bootctx', 'regs', 'live', *idt.sources())
    return transition.bind(output, extra=extra, text=TEXT, image_binding=binding)


def command(driver, built, qemu, board, folder, fd):
    args = temporary.command(driver, built, qemu, board, folder, fd)
    names = built['binding']['symbols']
    args[args.index('-dfilter') + 1] += ''.join(f',{names[key]:#x}+1' for key in sorted(set(SETUP)))
    return args


def gate(target):
    return struct.pack('<HHBBHII', target & 65535, 24, 0, 0x8e, (target >> 16) & 65535, target >> 32, 0)


def physical(names, word, read):
    table = bytearray(4096)
    for vector, target, reply in ((81, 'hia_irq_entry', 'owner_irq_reply'), (6, 'frame_ud_handler', 'owner_ud_reply')):
        descriptor = gate(names[target])
        table[vector*16:vector*16+16] = descriptor
        require(read(reply, 16) == bytes(8) + descriptor[:8], 'gate reply differs')
    require(read('idt', 4096) == bytes(table), 'physical IDT differs')
    require(read('owner_idtr', 16) == struct.pack('<HQ6x', 4095, names['idt']) and
            word('saved_gs_base') == 0, 'published IDTR or previous GS')


def idtr(block):
    rows = re.findall(r'^IDT\s*=\s*([0-9a-f]+)\s+([0-9a-f]+)\s*$', block, re.M | re.I)
    require(len(rows) == 1, 'missing or duplicate IDTR')
    return tuple(int(v, 16) for v in rows[0])


def prepare(driver, built, raw, cpu):
    reader = driver.evidence
    names = built['binding']['symbols']
    text = raw.decode()
    first = reader.TRACE.search(text)
    start = next((row.start() for row in reader.TRACE.finditer(text)
                  if int(row[3], 16) == names['hia_owner_boot_prepare']), None)
    require(first is not None and start is not None and first.start() < start, 'missing IDT setup')
    prefix = text[first.start():start]
    require(not reader.EVENT.search(prefix), 'interrupt during setup')
    rows = retired.completed_rows(reader, prefix)
    require(len(rows) == len(SETUP), 'IDT setup inventory')
    states = []
    incoming = idtr(rows[0][1])
    active = (names['idt'], 4095)
    require(incoming != active, 'IDT already active')
    top = names['stack64_top']
    for index, (key, (row, block)) in enumerate(zip(SETUP, rows, strict=True)):
        state = reader.cpu_state(block)
        # Prior to the last return GS still names the bootloader's null base.
        reader.kernel_cpu(state, names if index == 9 else dict(names, irq_dispatch_slot=0), interrupts=False)
        require(idtr(block) == (incoming if index < 7 else active), 'LIDT did not switch at the native boundary')
        require(row[1] == '0' and int(row[3], 16) == state['rip'] == names[key] and
                all(state[k] == cpu[k] for k in reader.CONTROL_FIELDS), 'IDT setup CPU identity')
        require(state['rsp'] == top - (0 if index & 1 else 8), 'IDT setup stack')
        states.append(state)
    expected = (
        ((names['owner_irq_request'], 40, names['owner_irq_reply'], 16, names['idt'], 4096), 0),
        ((names['owner_ud_request'], 40, names['owner_ud_reply'], 16, names['idt'], 4096), 0),
        ((names['idt'], names['hia_irq_entry'], names['frame_ud_handler'], names['irq_dispatch']), names['owner_idtr']),
        ((names['owner_idtr'],), 0),
        ((names['idt'], names['irq_dispatch'], 0), names['irq_dispatch_slot']),
    )
    for i, (args, result) in enumerate(expected):
        before, after = states[2*i:2*i+2]
        fresh.check_arguments(before, args)
        require(after['rax'] == result and all(before[k] == after[k] for k in
                ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')), 'IDT setup return or callee-save')
    # The existing reader consumes the whole previous boot and IRQ suffix.
    return (text[:first.start()] + text[start:]).encode()


def jobs(driver, built, raw, n, cpu, msr, ticks, word, read):
    physical(built['binding']['symbols'], word, read)
    replay = prepare(driver, built, raw, cpu)
    return temporary.jobs(driver, built, replay, n, cpu, msr, ticks, word, read)


def counted_command(*args):
    return [*command(*args), '-icount', 'shift=4,align=off,sleep=off']


def campaign(output, qemu, compiler, core, verify, icount=False):
    output, qemu = output.resolve(), qemu.resolve()
    if not verify:
        require(compiler is not None and core is not None, '--compiler and --core required')
        idt.build(compiler, core, output)
    report = strict_json((output / 'build.json').read_bytes())
    for name, digest in report['sha256'].items():
        require(Path(name).name == name, 'invalid build filename')
        pmm.checked(output / name, digest)
    for key, (source, pin, _) in idt.sources().items():
        pmm.checked(output / (key + '-raw.o'), pin)
        require((output / (key + '.hepta')).read_bytes() == source, 'IDT source differs: ' + key)
    pmm.checked(pmm.ALLOCATOR, pmm.SOURCE_PIN)
    require((output / 'caller.S').read_text() == idt.caller(), 'IDT caller')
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
                        native_idt_gates=2, native_idtr_loads=1, native_gs_publications=1)
        state = (folder / 'bss.bin').read_bytes()
        names = built['binding']['symbols']
        pos = names['owner_boot_map_reply'] + 16 - names['__bss_start']
        observed.update(multiboot_rows=struct.unpack_from('<Q', state, pos)[0],
                        reserved_ranges=2, discovered_usable_pages=2)
        result['boards'].append(observed)
    path = output / 'idt-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved IDT summary differs')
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
