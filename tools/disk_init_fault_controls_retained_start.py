# SPDX-License-Identifier: GPL-2.0-only
"""Close the two original start-coordinator catalogs without executing them."""
from __future__ import annotations
import gzip
import hashlib
from pathlib import Path
import struct
import disk_init_fault_controls_matrix_support as roles

require, read = roles.require, roles.read_receipt
MASK = (1 << 64) - 1


def plan(module):
    paging = Path(module.__file__).name == 'test_disk_init_paging_start.py'
    require(paging or Path(module.__file__).name == 'test_disk_init_anon_start.py',
            'Unsupported retained start observer')
    rows = []
    def add(name, *, label=None, lengths=None, configuration=None, provider=0,
            count=0, previous=MASK, fixture=None, control=False):
        rows.append(dict(name=name, seed_label=name if label is None else label,
            lengths=list(module.SIZES if lengths is None else lengths),
            configuration=None if configuration is None else list(configuration),
            provider_status_expected=provider, count=count, previous=previous,
            fixture=fixture, compiled_control=control))
    fixtures = module.original_cases() if paging else []
    if paging:
        require(len(fixtures) == 83, 'Original paging fixture inventory differs')
        for index, fixture in enumerate(fixtures):
            add('original-' + fixture['name'], provider=fixture['status'], fixture=fixture,
                count=module.COUNTS[index % 4], previous=(0, 0xfedcba9876543210)[(index // 4) % 2])
    for status in module.STATUSES:
        for count in module.COUNTS:
            for previous in (0, 0xfedcba9876543210):
                add(f'controlled-{status}-{count}-{previous}', count=count, previous=previous,
                    configuration=(status, status ^ count ^ 0x123456789abcdef0))
    shapes = []
    for index, size in enumerate(module.SIZES):
        for declared in (0, size - 1, size + 1, MASK):
            lengths = list(module.SIZES); lengths[index] = declared
            shapes.append(tuple(lengths))
    shapes.extend(((0, 0), (184241, 33) if paging else (65601, 17), (MASK, MASK)))
    require(len(shapes) == len(set(shapes)) == 11, 'Original start refusal catalog differs')
    for lengths in shapes:
        name = 'shape-' + '-'.join(map(str, lengths))
        if paging:
            add('original-' + name, lengths=lengths, fixture=fixtures[0], count=MASK,
                previous=0x1234567887654321)
        add(('controlled-' if paging else '') + name, lengths=lengths, count=MASK,
            previous=0x1234567887654321,
            configuration=(0x80000001 if paging else 0x8000000100000007, 0x5a5a5a5a5a5a5a5a))
    for label, _, _, lengths in module.controls():
        add(label, label='control-' + label, lengths=lengths, count=MASK,
            previous=0x1234567887654321, control=True,
            configuration=(0x80000001 if paging else 0x8000000100000007, 0x23456789abcdef01))
    require(len(rows) == len({row['name'] for row in rows}) == (218 if paging else 123),
            'Original start catalog count or names differ')
    return rows


def initial(module, seed, case):
    require(type(seed) is bytes and len(seed) == 32, 'Retained start seed extent differs')
    paging = Path(module.__file__).name == 'test_disk_init_paging_start.py'
    size = sum(module.SIZES) if paging else module.SIZES[0]
    raw = hashlib.shake_256(seed + case['seed_label'].encode()).digest(size)
    first = bytearray(raw[:module.SIZES[0]])
    second = bytearray(raw[module.SIZES[0]:]) if paging else bytearray(16)
    if paging:
        fixture = case['fixture']
        if fixture is None:
            first[module.TABLES] = 0x5a
        else:
            first[module.REQUEST:module.REQUEST + 320] = fixture['request']
            first[module.TABLES:module.TABLES + 24576] = fixture['tables']
            second[:] = fixture['receipt']
        struct.pack_into('<Q', first, 48, 0xa1a2a3a4a5a6a7a8)
        struct.pack_into('<Q', first, module.COUNT, case['count'])
        struct.pack_into('<Q', first, module.STATUS, case['previous'])
    else:
        first[0] = 0x5a
        struct.pack_into('<QQ', second, 0, case['count'], case['previous'])
    return [bytes(first), bytes(second)]


def check(module, report):
    paging = Path(module.__file__).name == 'test_disk_init_paging_start.py'
    cases = plan(module)
    production = [case for case in cases if not case['compiled_control']]
    controls = [case for case in cases if case['compiled_control']]
    require([row['name'] for row in report['cases']] == [case['name'] for case in production] and
            [row['name'] for row in report['compiled_controls']] == [case['name'] for case in controls],
            'Retained start report catalog is incomplete or repeated')
    seed = read(report['seed'])
    require(len(seed) == 32, 'Retained start seed extent differs')
    attempts = [roles.strict_json(line) for line in read(report['attempts']).splitlines()]
    require(len(attempts) == 2 * len(cases), 'Retained start call journal inventory differs')
    total = 0
    with gzip.open(report['trace']['path'], 'rt', encoding='utf-8') as stream:
        for index, (case, line) in enumerate(zip(cases, stream, strict=True)):
            row = roles.strict_json(line)
            require(all(row[key] == case[key] for key in ('name', 'lengths', 'configuration')) and
                    row['compiled_control'] is case['compiled_control'],
                    'Retained start trace case is missing, duplicated or reordered')
            before = initial(module, seed, case)
            guarded = [b'\x69' * 32 + raw + b'\xb7' * 32 for raw in before]
            require([bytes.fromhex(raw) for raw in row['before_guarded_hex']] == guarded,
                    'Retained start complete seeded input or guard differs')
            arguments = [before, case['lengths'], case['configuration'], row['addresses']]
            if paging:
                require(row['provider_status_expected'] == case['provider_status_expected'],
                        'Retained paging provider status role differs')
                arguments.append(case['provider_status_expected'])
            expected_status = module.prediction(*arguments)[0]
            attempt = dict(name=case['name'], lengths=case['lengths'], configuration=case['configuration'],
                expected_result=expected_status, compiled_control=case['compiled_control'])
            if paging:
                attempt['provider_status_expected'] = case['provider_status_expected']
                require(row['expected_result'] == expected_status, 'Retained paging expected result differs')
            after = [bytes.fromhex(raw) for raw in row['after_guarded_hex']]
            require(attempts[2 * index] == dict(attempt, stage='before_call') and
                    attempts[2 * index + 1] == dict(attempt, stage='returned', actual=row['actual'],
                        output_sha256=[hashlib.sha256(raw).hexdigest() for raw in after]),
                    'Retained start call and return journal differs')
            total += sum(map(len, guarded))
    return dict(ordered_calls_reread=len(cases), production_calls=len(production),
        compiled_control_calls=len(controls), journal_rows_reread=len(attempts),
        complete_seeded_guarded_input_bytes_replayed=total, extra_native_executions=0)
