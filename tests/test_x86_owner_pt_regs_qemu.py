#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the dual native allocation and Linux IDT register image against the original RF."""
import argparse
from functools import partial
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_pt_regs as registers
import test_x86_owner_boot_context_qemu as boot
import test_x86_owner_boot_memory_qemu as previous
from test_x86_owner_boot_memory_qemu import fresh, retired, stack, transition, pmm, seeded
from runtime103_qmp_binding import require, strict_json

TEXT = 'd0d74283ccda3d96570ef8a025db25e5bb0b85167441d24178305d9e43833e25'
PAIR = ('hia_owner_pmm_page', 'owner_regs_allocated', 'hia_owner_pmm_page', 'owner_regs_exhausted',
        'hia_owner_regs_build', 'owner_regs_built', 'hia_owner_regs_consume', 'owner_regs_consumed',
        'hia_owner_pmm_page', 'owner_regs_released', 'hia_owner_regs_finish', 'owner_regs_finished')
WORK = (*seeded.WORK[:6], *PAIR, *seeded.WORK[6:])
MAX = (1 << 64) - 1


def bind(output):
    binding = partial(seeded.image_binding, profile='registers', text=TEXT, providers=stack.REGISTER_PROVIDERS,
                      bss_size=90144, bss_end='owner_boot_end', layout=registers.layout)
    return transition.bind(output, extra=('allocator', 'pagejob', *registers.memory.CORE, 'bootctx', 'regs'),
                           text=TEXT, image_binding=binding)


def command(driver, built, qemu, board, folder, fd):
    args = boot.command(driver, built, qemu, board, folder, fd)
    names = built['binding']['symbols']
    args[args.index('-dfilter') + 1] += ''.join(f',{names[key]:#x}+1' for key in PAIR if key not in seeded.WORK)
    return args


def pt_regs(frame):
    # arch/x86/include/asm/ptrace.h, 64-bit IDT entry after vector extraction.
    words = struct.unpack('<20Q', frame)
    gprs = [words[i] for i in (0, 1, 2, 3, 8, 13, 4, 5, 6, 7, 14, 12, 11, 10, 9)]
    return struct.pack('<22Q', *gprs, MAX, *words[15:], 0x51)


def check_work(states, names, token, sp, word, read):
    task = (token-5)//2
    start = 6 + (len(previous.EARLY) if token == 5 else 0)
    pair = states[start:start+len(PAIR)]
    previous.check_work(states[:start] + states[start+len(PAIR):], names, token, sp, word, read, pages=2)
    state = names['owner_pmm_state']
    page = names['owner_regs_page']
    log = names['owner_regs_log'] + task*176
    expected = (
        ((names['owner_pmm_request'], 32, names['owner_regs_alloc'], 24, state, 105), 0),
        ((names['owner_pmm_request'], 32, names['owner_regs_full'], 24, state, 105), 5),
        ((state, token, 0, 5), page),
        ((state, token, page), log),
        ((names['owner_regs_release'], 32, names['owner_regs_freed'], 24, state, 105), 0),
        ((state, token, 0), page),
    )
    for i, (args, result) in enumerate(expected):
        before, after = pair[2*i:2*i+2]
        fresh.check_arguments(before, args)
        require((before['rsp'], after['rsp'], after['rax']) == (sp-8, sp, result), 'register page call return')
        require(before['r12'] == token and before['r14'] == word(f'task{task}_progress') and
                all(before[k] == after[k] for k in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')),
                'register page callee-save or retained owner')
    require(read(log, 176) == pt_regs(read(sp, 160)), 'IDT register image differs from hardware frame')


def jobs(driver, built, raw, n, cpu, msr, ticks, word, read, *,
         work=(WORK, check_work, previous.EARLY)):
    names = built['binding']['symbols']
    require(word('resume_rsp') == names['stack64_top'] and word('schedule_guard_lo') == 0x76543210 and
            word('schedule_guard_hi') == 0x11223344, 'boot continuation stack or schedule guards')
    retired.deferred.check_irq_banners(driver.evidence, raw, n)
    replay = boot.bootstrap(driver, built, raw, cpu)
    trace = transition.jobs(driver, built, replay, n, cpu, msr, ticks, word, read,
                            work=work)
    first, second = names['owner_pmm_work'], names['owner_regs_page']
    state = struct.pack('<14Q', 3544385890552728392, 1, 1, 40, 105, 3552580688320940353,
                        2, first, 0, 2, 0, 0, 0, 0)
    require(read('owner_pmm_state', 112) == state and word('owner_pmm_phase') == word('owner_regs_phase') == 8,
            'dual allocation state or stage')
    require(read('owner_pmm_alloc_reply', 48) == struct.pack('<3Q', 0, first, 0)*2 and
            read('owner_regs_alloc', 72) == struct.pack('<9Q', 0, second, 0, 5, 0, MAX, 0, second, 0),
            'allocation, exhaustion or release reply')
    require(read('owner_pmm_reserved', 12288) == bytes(12288), 'reserved or returned page is dirty')
    return trace


def counted_command(*args):
    return [*command(*args), '-icount', 'shift=4,align=off,sleep=off']


def campaign(output, qemu, compiler, core, verify, icount=False):
    output, qemu = output.resolve(), qemu.resolve()
    if not verify:
        require(compiler is not None and core is not None, '--compiler and --core required')
        registers.build(compiler, core, output)
    report = strict_json((output / 'build.json').read_bytes())
    for name, digest in report['sha256'].items():
        require(Path(name).name == name, 'invalid build filename')
        pmm.checked(output / name, digest)
    job, prepare = registers.sources()
    for key, content, pin in (('regs', registers.SOURCE.read_bytes(), registers.RAW),
                              ('pagejob', job, registers.JOB), ('bootmap', prepare, registers.MAP)):
        pmm.checked(output / (key + '-raw.o'), pin)
        require((output / (key + '.hepta')).read_bytes() == content, 'source differs: ' + key)
    pmm.checked(pmm.ALLOCATOR, pmm.SOURCE_PIN)
    require((output / 'caller.S').read_text() == registers.caller(), 'register caller')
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
                        successful_page_allocations=4, successful_page_releases=4, unique_work_pages=2,
                        expected_allocation_refusals=2, converted_frames=2)
        state = (folder / 'bss.bin').read_bytes()
        names = built['binding']['symbols']
        pos = names['owner_boot_map_reply'] + 16 - names['__bss_start']
        observed.update(multiboot_rows=struct.unpack_from('<Q', state, pos)[0],
                        reserved_ranges=2, discovered_usable_pages=2)
        result['boards'].append(observed)
    path = output / 'registers-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved register summary differs')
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
