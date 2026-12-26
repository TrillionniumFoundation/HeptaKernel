#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the native deferred observer inside the two-task RF IRQ guest."""
import argparse
import importlib.util
import json
import re
from pathlib import Path
from hashlib import sha256
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build_x86_owner_deferred_observe as observer
import runtime103_qmp_binding as protocol
from runtime103_qmp_binding import require


def private_module(path):
    """The extended trace grammar must not change the frozen runner's globals."""
    spec = importlib.util.spec_from_file_location('deferred_' + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def bind_irq_banners(evidence):
    """Attach the vector banner to its IRQ, including directly after a retried TB."""
    original = evidence.EVENT
    evidence.EVENT = re.compile(r'^(?:Servicing hardware INT=0x51\n)?' + original.pattern,
                                original.flags)


def check_irq_banners(evidence, raw, count):
    # QEMU also emits BIOS vector 8 banners before the first native trace.
    text = raw.decode()
    begin = evidence.TRACE.search(text)
    require(begin is not None, 'missing initial guest trace')
    events = list(evidence.EVENT.finditer(text, begin.start()))
    banners = list(re.finditer(r'(?mi)^[ \t]*Servicing hardware\b', text[begin.start():]))
    require(len(events) == len(banners) == count, 'IRQ banner count')
    for event, banner in zip(events, banners, strict=True):
        require(event.start() == begin.start() + banner.start() and
                event[0].startswith('Servicing hardware INT=0x51\n') and
                event[2] == '51', 'IRQ banner/header mismatch')


def bind(folder, tools, additional=(), *, image_binding=None):
    driver = private_module(ROOT / 'tests/test_x86_owner_current_frame_qemu.py')
    evidence = private_module(ROOT / 'tools/x86_owner_current_frame_guest_evidence.py')
    bind_irq_banners(evidence)
    driver.protocol = protocol
    driver.evidence = evidence
    driver.elf = private_module(ROOT / 'tests/virtio_blk_legacy_support.py').elf
    guest, image = folder / 'guest.elf', folder / 'guest32.elf'
    objects = {name: {'object': driver.identity(folder / (name + '.o'))}
               for name in ('schedule', 'restore', 'irq', 'owner', 'observe', *additional)}
    if image_binding is None:
        binding = driver.binding(guest, image, objects, ROOT, tools)
    else:
        binding = image_binding(driver, guest, image, objects, ROOT, tools)
    names = binding['symbols']
    observer.check_layout(names)
    target = names[observer.EXPORT]
    matches = [at for at, (raw, op, _) in driver.decoded_rows(guest, tools).items()
               if op in ('call', 'callq') and len(raw) == 5 and raw[0] == 0xe8 and
               at + 5 + int.from_bytes(raw[1:], 'little', signed=True) == target]
    require(len(matches) == 1 and names['owner_lease_observe_next_irq'] <= matches[0] <
            names['owner_lease_enter_held'], 'observer call location')
    # FIRST_CHAIN is already a separate tuple. Require exactly one extra
    # pair only on subsequent IRQs. The full raw trace stays intact.
    pair = ('observe-enter', 'observe-return')
    previous = evidence.CYCLE_CHAIN
    require(previous[2] == 'current-enter', 'RF chain format')
    evidence.CYCLE_CHAIN = (*previous[:2], *pair, *previous[2:])
    evidence.POINT_NAMES = evidence.POINT_NAMES.union(pair)
    binding['points'].update(zip(pair, (target, matches[0] + 5)))
    evidence.filter_spec(binding['points'])
    return driver, {'image': driver.identity(image), 'binding': binding}


def check_pair(before, after, current, names):
    expected = (names['owner_registration_guard_lo'], names['task0_frame'], current,
                names['task0_stack_top'] - 160, names['task1_stack_top'] - 160,
                current, current - 40)
    require(tuple(before[k] for k in ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'rbp', 'rsp')) == expected,
            'observer arguments or entry stack')
    require((after['rax'], after['rbp'], after['rsp']) == (1, current, current - 32),
            'observer return value or stack')
    require(all(before[k] == after[k] for k in ('rbx', 'r12', 'r13', 'r14', 'r15')),
            'observer callee-save register')


def read_machine(driver, machine, built, tools, *, check_cycle=None):
    # This replays both stopped dumps, strict QMP records and wire messages,
    # then every hardware event and every independently filtered boundary.
    result = driver.verify_machine(machine, built, tools)
    check_irq_banners(driver.evidence, driver.read(machine['hardware_log']),
                      result['execution']['actual_hardware_irqs'])
    trace = result['execution']
    if check_cycle:
        for cycle in trace['cycles']:
            check_cycle(cycle, built['binding']['symbols'])
    checked = 0
    for cycle in trace['cycles'][1:]:
        boundary = {r['boundary']: r['cpu'] for r in cycle['boundaries']}
        before, after = boundary['observe-enter'], boundary['observe-return']
        check_pair(before, after, cycle['current_frame'], built['binding']['symbols'])
        checked += 1
    require(checked == result['actual_later_irq_confirmations'] == trace['actual_hardware_irqs'] - 1,
            'observer callback inventory')
    return {'board': machine['machine'], 'hardware_irqs': trace['actual_hardware_irqs'],
            'observer_calls': checked, 'later_irq_confirmations': result['actual_later_irq_confirmations'],
            'generations': [s['generation'] for s in result['observations']],
            'qmp': result['qmp'], 'epoch_release_proved': False}


def campaign(output, qemu, compiler, verify):
    output = output.resolve()
    if not verify:
        require(compiler is not None, '--compiler is required to build')
        observer.build(compiler, output)
    report = protocol.strict_json((output / 'build.json').read_bytes())
    for name, digest in report['sha256'].items():
        require(Path(name).name == name, 'invalid build filename')
        observer.checked(output / name, digest)
    observer.checked(output / 'raw.o', '1668030844f6c802a015c1d176a55996265fa606bd1e85f607527cf31a293b3d')
    observer.checked(output / 'observe.bin', '87b1ab4a4ca4663e7dc541f5fd71b9d22ea2c6f5cd2d0e04c62d8e5b2711d67d')
    require((output / 'caller.S').read_text() == observer.replace_span(observer.frozen_caller()),
            'candidate source differs')
    tools = {'objdump': {'path': shutil.which('objdump')}, 'qemu': {'path': str(qemu.resolve())}}
    driver, built = bind(output, tools)
    section, = (row for row in built['binding']['immutable_sections'] if row['name'] == '.text')
    require(sha256(bytes.fromhex(section['hex'])).hexdigest() ==
            '9a766fa83f61eb93b426dc0ca78bd70c4be5edb888add37157f72a27589fb8e9',
            'unexpected linked code')
    observer_text = built['binding']['native']['observe']['text_sha256']
    require(observer_text == report['sha256']['observe.bin'], 'observer code not in image')
    result = {'image_sha256': built['image']['sha256'], 'observer_text_sha256': observer_text,
              'boards': []}
    for board in ('pc', 'q35'):
        folder = output / board
        if not verify:
            driver.run_guest(board, built, tools, folder, 60)
        record = protocol.strict_json((folder / 'machine.json').read_bytes())
        require(record['machine'] == board and Path(record['launch']['path']) == folder / 'launch.json',
                'retained board identity')
        result['boards'].append(read_machine(driver, record, built, tools))
    summary = output / 'irq-summary.json'
    if verify:
        require(protocol.strict_json(summary.read_bytes()) == result, 'saved IRQ summary differs')
    else:
        driver.write_json(summary, result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--verify', action='store_true', help='read retained state without executing QEMU')
    options = parser.parse_args()
    print(json.dumps(campaign(options.output, options.qemu, options.compiler, options.verify), indent=2))
