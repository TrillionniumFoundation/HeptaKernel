#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind native raw selection results and EOI publication to actual hardware IRQs."""
import argparse
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_irq_result as result_gate
import test_x86_owner_frame_contract_qemu as contract
from test_x86_owner_boot_memory_qemu import fresh, retired, stack, pmm
from runtime103_qmp_binding import require, strict_json

TEXT = 'a80955dbfeddad5253dd5f83cbabacf7db0fa72e0e8a6e70c9b7c402d7f3e7d1'
RECORDS = (
    ('result', 'select-return', 'publish-enter', 'hia_owner_record_selected', 'owner_result_selected'),
    ('ack', 'eoi-return', 'complete-entry', 'hia_owner_record_eoi', 'owner_result_eoi'),
)


def bind(output, *, profile='result', text=TEXT, providers=stack.RESULT_PROVIDERS,
         layout=result_gate.layout, extra_modules=()):
    driver, built = contract.bind(output, profile=profile, text=text, providers=providers,
                                  layout=layout, extra_modules=('result', *extra_modules))
    data = built['binding']
    names = data['symbols']
    reader = driver.evidence
    for role, previous, following, begin, end in RECORDS:
        pair = (role + '-entry', role + '-exit')
        for key in ('FIRST_CHAIN', 'CYCLE_CHAIN'):
            chain = getattr(reader, key)
            at = chain.index(following)
            require(chain[at-1] == previous, 'unexpected result order')
            setattr(reader, key, (*chain[:at], *pair, *chain[at:]))
        reader.POINT_NAMES = reader.POINT_NAMES.union(pair)
        data['points'].update(zip(pair, (names[begin], names[end])))
    reader.filter_spec(data['points'])
    return driver, built


def jobs(driver, built, raw, n, cpu, msr, ticks, word, read):
    trace = contract.jobs(driver, built, raw, n, cpu, msr, ticks, word, read)
    slots = built['binding']['symbols']['task0_frame']
    for cycle in trace['cycles']:
        frame, selected = cycle['current_frame'], cycle['selected_frame']
        rows = {row['boundary']: row['cpu'] for row in cycle['boundaries']}
        for role, args, result in (
            ('result', (slots, frame, rows['select-return']['rax']), selected),
            ('ack', (slots, selected, rows['eoi-return']['rax']), 0),
        ):
            before, after = rows[role+'-entry'], rows[role+'-exit']
            fresh.check_arguments(before, args)
            require((before['rsp'], before['rbp'], before['r12']) == (frame-40, frame, 0xfee00000) and
                    (after['rsp'], after['rax']) == (frame-32, result), 'IRQ result return')
            require(all(before[k] == after[k] for k in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')),
                    'IRQ result callee-save')
        require(rows['ack-entry']['r13'] == selected and rows['complete-entry']['rsi'] == rows['ack-exit']['rax'],
                'EOI result handoff')
    require(word('owner_eoi_completed') == n and word('eoi_status') == 0, 'EOI status or count')
    return trace


def campaign(output, qemu, compiler, core, verify, icount=False):
    output, qemu = output.resolve(), qemu.resolve()
    if not verify:
        require(compiler is not None and core is not None, '--compiler and --core required')
        result_gate.build(compiler, core, output)
    report = strict_json((output / 'build.json').read_bytes())
    for name, digest in report['sha256'].items():
        require(Path(name).name == name, 'invalid build filename')
        pmm.checked(output / name, digest)
    pmm.checked(output / 'result-raw.o', result_gate.RAW)
    require((output / 'result.hepta').read_bytes() == result_gate.SOURCE.read_bytes(), 'IRQ result source')
    pmm.checked(pmm.ALLOCATOR, pmm.SOURCE_PIN)
    require((output / 'caller.S').read_text() == result_gate.caller(), 'IRQ result caller')
    driver, built = bind(output)
    selected = contract.counted_command if icount else contract.command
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
                        irq_contracts=observed['irq_publications'], job_contracts=2,
                        selected_results=observed['irq_publications'], accepted_eois=observed['irq_publications'])
        state = (folder / 'bss.bin').read_bytes()
        names = built['binding']['symbols']
        pos = names['owner_boot_map_reply'] + 16 - names['__bss_start']
        observed.update(multiboot_rows=struct.unpack_from('<Q', state, pos)[0],
                        reserved_ranges=2, discovered_usable_pages=2)
        result['boards'].append(observed)
    path = output / 'result-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved result summary differs')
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
