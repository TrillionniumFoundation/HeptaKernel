#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Trace the composed HIA deferred-observer and publication gates on every IRQ."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_handoff_publish as publish
import test_x86_owner_deferred_observe_qemu as deferred
from runtime103_qmp_binding import require, strict_json


def check_publication(cycle, names):
    rows = {row['boundary']: row['cpu'] for row in cycle['boundaries']}
    entry, result = rows['publish-enter'], rows['publish-return']
    current, chosen = cycle['current_frame'], cycle['selected_frame']
    require(tuple(entry[k] for k in ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'rbp', 'rsp')) ==
            (names['owner_registration_guard_lo'], names['task0_frame'], chosen,
             names['task0_stack_top'] - 160, names['task1_stack_top'] - 160,
             current, current - 40), 'publication input')
    require((result['rax'], result['rbp'], result['rsp']) == (chosen, current, current - 32),
            'publication result')
    require(all(entry[k] == result[k] for k in ('rbx', 'r12', 'r13', 'r14', 'r15')),
            'publication callee-save register')
    require(rows['eoi-enter']['r13'] == chosen, 'selected frame was not carried to EOI')


def bind(output, tools):
    driver, built = deferred.bind(output, tools, additional=('publish',))
    data = built['binding']
    section, = (s for s in data['immutable_sections'] if s['name'] == '.text')
    require(hashlib.sha256(bytes.fromhex(section['hex'])).hexdigest() ==
            '2ca94427f387096168631e508c3c6c6c54bcf2281cd17ae95734d6d7b33ae192',
            'unexpected composed guest text')
    require(data['native']['publish']['text_sha256'] == publish.TEXT, 'publication provider')
    names = data['symbols']
    publish.layout(names)
    target = names[publish.EXPORT]
    calls = [at for at, (raw, op, _) in driver.decoded_rows(output / 'guest.elf', tools).items()
             if op in ('call', 'callq') and len(raw) == 5 and raw[0] == 0xe8 and
             at + 5 + int.from_bytes(raw[1:], 'little', signed=True) == target]
    require(len(calls) == 1 and data['points']['select-return'] < calls[0] <
            data['calls']['eoi']['address'], 'publication call site')
    pair = ('publish-enter', 'publish-return')
    reader = driver.evidence
    for name in ('FIRST_CHAIN', 'CYCLE_CHAIN'):
        chain = getattr(reader, name)
        stop = chain.index('eoi-enter')
        require(chain[stop - 1] == 'select-return', 'unrecognized handoff grammar')
        setattr(reader, name, (*chain[:stop], *pair, *chain[stop:]))
    reader.POINT_NAMES = reader.POINT_NAMES.union(pair)
    data['points'].update(zip(pair, (target, calls[0] + 5)))
    reader.filter_spec(data['points'])
    return driver, built


def campaign(output, qemu, compiler, verify):
    output = output.resolve()
    if not verify:
        require(compiler is not None, '--compiler is required for a fresh build')
        publish.build(compiler, output)
    report = strict_json((output / 'build.json').read_bytes())
    for name, digest in report['sha256'].items():
        require(Path(name).name == name, 'invalid build filename')
        publish.checked(output / name, digest)
    publish.checked(output / 'raw.o', publish.RAW)
    publish.checked(output / 'publish.bin', publish.TEXT)
    require((output / 'caller.S').read_text() == publish.caller(), 'composed caller differs')
    tools = {'objdump': {'path': shutil.which('objdump')}, 'qemu': {'path': str(qemu.resolve())}}
    driver, built = bind(output, tools)
    result = {'image_sha256': built['image']['sha256'], 'publication_text_sha256': publish.TEXT,
              'boards': []}
    for board in ('pc', 'q35'):
        folder = output / board
        if not verify:
            driver.run_guest(board, built, tools, folder, 60)
        record = strict_json((folder / 'machine.json').read_bytes())
        require(record['machine'] == board and Path(record['launch']['path']) == folder / 'launch.json',
                'retained board identity')
        summary = deferred.read_machine(driver, record, built, tools, check_cycle=check_publication)
        summary['handoff_publications'] = summary['hardware_irqs']
        result['boards'].append(summary)
    path = output / 'irq-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved publication summary differs')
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
