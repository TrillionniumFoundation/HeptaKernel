#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retired tasks use the standard HIA multi-arena allocator under the owner guest."""
import argparse
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_pmm_job as pmm
import check_x86_owner_composed_stack as stack
import test_x86_owner_lease_transition_qemu as transition
from test_x86_owner_lease_transition_qemu import fresh, retired
from runtime103_qmp_binding import require, strict_json

TEXT = '2ba40e6207e9897020b2fdb5e1bf0ef11a8774007f2faf8de8b23d5e8311f358'
WORK = ('hia_owner_pmm_begin', 'owner_pmm_begun', 'hia_owner_pmm_page', 'owner_pmm_allocated',
        'hia_owner_pmm_copy', 'owner_pmm_copied', 'hia_owner_pmm_consume', 'owner_pmm_consumed',
        'hia_owner_pmm_page', 'owner_pmm_released', 'hia_owner_pmm_finish', 'owner_pmm_finished')


def image_binding(driver, guest, image, objects, repository, tools, *, profile='pmm',
                  text=TEXT, providers=stack.PROVIDERS, bss_size=77824,
                  bss_end='owner_pmm_end', layout=pmm.layout, entries=None):
    # The PMM extends the original 66,280-byte BSS. Keep its prefix and
    # independently bind all caller relocations, both images and all native providers.
    proof = stack.prove(guest.parent)
    require(proof['profile'] == profile and proof['linked_text_sha256'] == text and
            proof['fresh_work']['task_peak_including_retained_frame'] == 10704, 'linked PMM stack')
    require(set(objects) == set(providers) and all(
        objects[key]['object'] == driver.identity(guest.parent / (key + '.o')) for key in objects),
        'provider inventory')
    base = stack.inspector.load_base(repository)
    images, names = stack.linked.image_binding(base, {'guest': driver.identity(guest),
                                                     'image': driver.identity(image)})
    sections = images[0]['sections']
    bss = sections['.bss']
    loads = [r for r in images[0]['segments'] if r['type'] == 1]
    names.update(__kernel_start=min(r['physical'] for r in loads),
                 __kernel_end=max(r['physical'] + r['memory_bytes'] for r in loads),
                 __bss_start=bss['address'], __bss_end=bss['address'] + bss['size'])
    require(names['__kernel_start'] == 0x100000 and
            names['__kernel_end'] == names['__bss_end'] == names[bss_end] and
            bss['size'] == bss_size and bss['address'] % 4096 == 0 and
            names['owner_lease_last_result'] + 8 == bss['address'] + 66280, 'extended BSS geometry')
    layout(names)
    abi = strict_json((repository / 'compatibility/x86-owner-current-frame-caller-v1-abi.json').read_bytes())
    require(all(names[k] - bss['address'] == v for k, v in abi['source_geometry']['relative_offsets'].items()),
            'owner prefix layout')
    immutable = [dict(name=k, address=sections[k]['address'], bytes=sections[k]['size'],
                      hex=sections[k]['data'].hex()) for k in ('.multiboot', '.text', '.rodata')]
    if entries is None:
        entries = dict(initialize='hia_owner_lease_initialize', acquire='hia_owner_lease_step',
                       current='hia_owner_current_frame', select='hia_owner_lease_select_mutate',
                       eoi='f4', restore='hia_restore_frame')
    rows = driver.decoded_rows(guest, tools)
    calls, points = {}, {}
    for role, key in entries.items():
        target = names[key]
        at, = [ip for ip, (raw, op, _) in rows.items() if op in ('call', 'callq') and
               len(raw) == 5 and raw[0] == 0xe8 and
               ip + 5 + int.from_bytes(raw[1:], 'little', signed=True) == target]
        require(names['_start'] <= at < names['hia_irq_entry'] and at + 5 in rows, 'direct call site')
        points[role + '-enter'] = target
        calls[role] = {'address': at}
        if role != 'restore':
            points[role + '-return'] = at + 5
    irq = names['hia_irq_entry']
    raw = stack.linked.bytes_at(images[0], irq, 562)
    require(raw[319:321] == b'\xff\xd0' and raw[-4:] == b'\x48\xcf\x0f\x0b' and
            all(raw[at-7:at+7] == bytes.fromhex('488b908800000048f7c228f5feff') for at in (216, 510)) and
            all(raw[at-4:at+7] == bytes.fromhex('74020f0b48f7c202000000') for at in (227, 521)),
            'RF saved flag landmarks')
    points.update({'irq-enter': irq, 'irq-return': irq + 321, 'irq-capture-flags': irq + 227,
                   'irq-selected-flags': irq + 521, 'irq-switch': irq + 532,
                   'quarantine': names['owner_lease_quarantine'], 'abort': names['abort']})
    driver.evidence.filter_spec(points)
    return {'symbols': names, 'points': points, 'immutable_sections': immutable, 'calls': calls}


def bind(output):
    return transition.bind(output, extra=('allocator', 'pagejob'), text=TEXT, image_binding=image_binding)


def command(driver, built, qemu, board, folder, fd):
    args = transition.command(driver, built, qemu, board, folder, fd)
    names = built['binding']['symbols']
    keys = sorted(set(WORK))
    args[args.index('-dfilter') + 1] += ''.join(f',{names[key]:#x}+1' for key in keys)
    return args


def check_work(states, names, token, sp, word, read):
    task = (token - 5) // 2
    state = names['owner_pmm_state']
    page = names['owner_pmm_work']
    ticks = word(f'task{task}_progress')
    rip = word(sp + 120)
    expected = (
        ((state, token), page),
        ((names['owner_pmm_request'], 32, names['owner_pmm_alloc_reply'], 24, state, 105), 0),
        ((state, token, ticks, sp, 0), page),
        ((state, token, ticks, sp), rip),
        ((names['owner_pmm_release'], 32, names['owner_pmm_free_reply'], 24, state, 105), 0),
        ((state, token, 0), page),
    )
    for index, (args, result) in enumerate(expected):
        before, after = states[2*index:2*index+2]
        fresh.check_arguments(before, args)
        require((before['rsp'], after['rsp'], after['rax']) == (sp-8, sp, result), 'PMM call return')
        require(before['r12'] == token and before['r14'] == ticks and
                all(before[k] == after[k] for k in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')),
                'PMM callee-save or retained owner')
    record = struct.pack('<5Q', token, ticks, page, rip, sp)
    require(read(names['owner_pmm_log'] + task*40, 40) == record, 'PMM copied context summary')


def jobs(driver, built, raw, n, cpu, msr, ticks, word, read):
    trace = transition.jobs(driver, built, raw, n, cpu, msr, ticks, word, read, work=(WORK, check_work))
    names = built['binding']['symbols']
    page = names['owner_pmm_work']
    reserved = names['owner_pmm_reserved']
    state = struct.pack('<14Q', 3544385890552728392, 1, 1, 40, 105, 3552580688320940353,
                        2, reserved, 1, 1, 0, 0, 0, 1)
    require(read('owner_pmm_state', 112) == state and word('owner_pmm_phase') == 8,
            'PMM final state or stage')
    require(read('owner_pmm_alloc_reply', 48) == struct.pack('<3Q', 0, page, 0)*2,
            'PMM allocate/release replies')
    require(read(reserved, 8192) == bytes(8192), 'reserved or returned page is dirty')
    return trace


def campaign(output, qemu, compiler, core, verify):
    output, qemu = output.resolve(), qemu.resolve()
    if not verify:
        require(compiler is not None and core is not None, '--compiler and --core required')
        pmm.build(compiler, core, output)
    report = strict_json((output / 'build.json').read_bytes())
    for name, digest in report['sha256'].items():
        require(Path(name).name == name, 'invalid build filename')
        pmm.checked(output / name, digest)
    pmm.checked(output / 'raw.o', pmm.RAW)
    pmm.checked(output / 'allocator-raw.o', pmm.ALLOCATOR_RAW)
    pmm.checked(pmm.ALLOCATOR, pmm.SOURCE_PIN)
    require((output / 'caller.S').read_text() == pmm.caller(), 'PMM caller')
    driver, built = bind(output)
    result = {'image_sha256': built['image']['sha256'], 'boards': [], 'stack_reclamation': False}
    for board in ('pc', 'q35'):
        folder = output / board
        if not verify:
            retired.launch(driver, built, qemu, board, folder, command_fn=command, finish_phase=10)
        observed = retired.verify_machine(driver, built, qemu, board, folder, command_fn=command, jobs=jobs)
        observed.update(irq_transitions=4*observed['irq_publications'], lease_closures=3,
                        successful_page_allocations=2, successful_page_releases=2, unique_work_pages=1)
        result['boards'].append(observed)
    path = output / 'pmm-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved PMM summary differs')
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
    options = parser.parse_args()
    print(json.dumps(campaign(options.output, options.qemu, options.compiler, options.core, options.verify), indent=2))
