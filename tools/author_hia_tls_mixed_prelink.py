#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a separate bounded HIA TLS mixed-contract prelink verifier.

Only HIA source is authored here. Provider ELF bytes are inert verifier
inputs, never executable host subjects. The independent original98 raw
reference must be established by the outer source/object custody checks.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import author_hia_scalar_prelink as scalar
import author_hia_view_prelink as views
from hia_link_scalar_overlay import once

ROLE_NAMES = ('caller', 'snapshot', 'set_commit', 'arch_prctl',
              'usercopy_plan', 'anon_ownership', 'raw_usercopy')
CONTRACTS = (9, 7, 8, 1, 1, 1)
METADATA = (('.hia.tcabi', b'HIATLC01'), ('.hia.kbuf', b'HIAKBF01'),
            ('.hia.ktls', b'HIAKTL01'), ('.hia.abi', b'HIALVW01'),
            ('.hia.abi', b'HIALVW01'), ('.hia.abi', b'HIALVW01'))
# kind, name, parameter codes, result, effects, declared call sites.
RECORDS = (
    ((2, 'native_disk_init_tls_owner_start', (7, 1), 1, 30, 0),
     (2, 'native_disk_init_tls_owner_enter', (7, 1), 1, 30, 0),
     (2, 'native_disk_init_tls_dispatch', (7, 7, 7), 1, 62, 0),
     (2, 'native_disk_init_tls_complete', (7, 7, 3), 1, 14, 0),
     (1, 'native_x86_tls_snapshot', (7,), 1, 28, 2),
     (1, 'native_x86_tls_set_commit', (6, 7, 3, 1), 1, 62, 1),
     (1, 'native_disk_init_arch_prctl_plan', (6, 6, 7), 1, 14, 1),
     (1, 'native_disk_init_arch_prctl_validate', (6, 6, 6), 1, 10, 1),
     (1, 'native_disk_init_usercopy_plan', (6, 6, 7), 1, 14, 1),
     (1, 'native_disk_init_usercopy', (6, 6, 7), 1, 30, 1)),
    ((2, 'native_x86_tls_snapshot', (7,), 1, 28, 0),),
    ((2, 'native_x86_tls_set_commit', (6, 7, 3, 1), 1, 62, 0),),
    ((2, 'native_disk_init_arch_prctl_plan', (6, 6, 7), 1, 14, 0),
     (2, 'native_disk_init_arch_prctl_validate', (6, 6, 6), 1, 10, 0)),
    ((2, 'native_disk_init_usercopy_plan', (6, 6, 7), 1, 14, 0),
     (1, 'native_disk_init_anon_ownership', (6, 6, 6), 1, 10, 1)),
    ((2, 'native_disk_init_anon_ownership', (6, 6, 6), 1, 10, 0),),
)
RAW_EXPORT = b'native_disk_init_usercopy'
COMPILE = r'''
def compile(s:readbuf, o:mutbuf, w:mutbuf) -> u32:
    if length(o) != 256 or length(w) != 65536:
        return 1
    if length(s) < 656 or length(s) > 16777216:
        return 2
    if uint(s, 0, 8) != INPUT_MAGIC or uint(s, 8, 8) != 1 or uint(s, 16, 8) != 7:
        return 2
    fill_range(w, 0, 65536, 0)
    put(w, 16, 7)
    result = admit_objects(s, w)
    if result != 0:
        return result
    result = resolve(s, w)
    if result != 0:
        return result
    result = topology(w)
    if result != 0:
        return result
    if get(w, 0) != 17 or get(w, 8) != 8 or get(w, 24) != 1:
        return 14
    fill_range(o, 0, 256, 0)
    put(o, 0, OUTPUT_MAGIC)
    put(o, 8, 1)
    put(o, 16, 7)
    put(o, 24, get(w, 0))
    put(o, 32, get(w, 8))
    put(o, 40, 1)
    put(o, 48, 7)
    i = 0
    while i < 7:
        put(o, 64 + i * 8, get(w, 42000 + i * 8))
        i = i + 1
    return 0

def admit_objects(s:readbuf, w:mutbuf) -> u64:
    i = 0
    cursor = 144
    start = 0
    size = 0
    result = 0
    while i < 7:
        start = uint(s, 32 + i * 16, 8)
        size = uint(s, 40 + i * 16, 8)
        if start != cursor or size < 64 or size > 1048576 or within(length(s), start, size) == 0:
            return 2
        if i < 6:
            result = object_header(s, w, 256 + i * 192, start, size)
            if result != 0:
                return result
        else:
            put(w, 1408, start)
            put(w, 1416, size)
        cursor = cursor + size
        i = i + 1
    size = uint(s, 24, 8)
    if size != get(w, 1416) or within(length(s), cursor, size) == 0:
        return 12
    if cursor + size != length(s):
        return 2
    put(w, 32, cursor)
    put(w, 40, size)
    return raw_object(s, w)
'''

RAW = r'''
def raw_object(s:readbuf, w:mutbuf) -> u64:
    start = get(w, 1408)
    size = get(w, 1416)
    reference = get(w, 32)
    i = 0
    while i < size:
        if byte(s, start + i) != byte(s, reference + i):
            return 12
        i = i + 1
    if uint(s, start, 8) != 282584257676671 or uint(s, start + 8, 8) != 0:
        return 13
    if uint(s, start + 16, 8) != 4299030529 or zeros(s, start + 24, 16) == 0:
        return 13
    if uint(s, start + 48, 8) != 274877906944 or uint(s, start + 56, 4) != 4194304:
        return 13
    count = uint(s, start + 60, 2)
    names = uint(s, start + 62, 2)
    table = uint(s, start + 40, 8)
    if count < 5 or count > 16 or names == 0 or names >= count:
        return 13
    if table < 64 or within(size, table, count * 64) == 0 or table + count * 64 != size:
        return 13
    table = start + table
    if zeros(s, table, 64) == 0:
        return 13
    names = table + names * 64
    if uint(s, names + 4, 4) != 3 or uint(s, names + 8, 8) != 0:
        return 13
    if uint(s, names + 32, 8) == 0 or within(size, uint(s, names + 24, 8), uint(s, names + 32, 8)) == 0:
        return 13
    put(w, 1512, table)
    put(w, 1520, count)
    put(w, 1528, start + uint(s, names + 24, 8))
    put(w, 1536, uint(s, names + 32, 8))
    if byte(s, get(w, 1528)) != 0:
        return 13
    result = raw_sections(s, w)
    if result != 0:
        return result
    result = raw_symbols(s, w)
    if result != 0:
        return result
    put(w, 24, 1)
    return 0

def raw_name_end(s:readbuf, at:u64, size:u64) -> u64:
    i = 0
    while i < size:
        if byte(s, at + i) == 0:
            return 1
        i = i + 1
    return 0

def raw_sections(s:readbuf, w:mutbuf) -> u64:
    i = 1
    at = 0
    name = 0
    kind = 0
    link = 0
    strings = 0
    size = 0
    while i < get(w, 1520):
        at = get(w, 1512) + i * 64
        name = uint(s, at, 4)
        kind = uint(s, at + 4, 4)
        size = uint(s, at + 32, 8)
        if name >= get(w, 1536) or uint(s, at + 16, 8) != 0:
            return 13
        if raw_name_end(s, get(w, 1528) + name, get(w, 1536) - name) == 0:
            return 13
        if within(get(w, 1536), name, 5) == 1:
            if uint(s, get(w, 1528) + name, 5) == HIA_PREFIX:
                return 13
        if kind == 8 or within(get(w, 1416), uint(s, at + 24, 8), size) == 0:
            return 13
        if (kind == 4 or kind == 9) and size != 0:
            return 13
        if kind == 11:
            return 13
        if kind == 2:
            if get(w, 1440) != 0 or uint(s, at + 56, 8) != 24 or uint(s, at + 8, 8) != 0:
                return 13
            if size < 48 or size > 4096:
                return 13
            link = uint(s, at + 40, 4)
            if link == 0 or link >= get(w, 1520):
                return 13
            strings = get(w, 1512) + link * 64
            if uint(s, strings + 4, 4) != 3 or uint(s, strings + 8, 8) != 0:
                return 13
            if uint(s, strings + 32, 8) == 0 or within(get(w, 1416), uint(s, strings + 24, 8), uint(s, strings + 32, 8)) == 0:
                return 13
            put(w, 1440, get(w, 1408) + uint(s, at + 24, 8))
            put(w, 1448, size)
            put(w, 1456, get(w, 1408) + uint(s, strings + 24, 8))
            put(w, 1464, uint(s, strings + 32, 8))
        i = i + 1
    if get(w, 1440) == 0 or byte(s, get(w, 1456)) != 0:
        return 13
    return 0

def raw_symbols(s:readbuf, w:mutbuf) -> u64:
    if zeros(s, get(w, 1440), 24) == 0:
        return 13
    cursor = 24
    symbol = 0
    info = 0
    section_index = 0
    exports = 0
    result = 0
    while cursor < get(w, 1448):
        if within(get(w, 1448), cursor, 24) == 0:
            return 13
        symbol = get(w, 1440) + cursor
        info = uint(s, symbol + 4, 1)
        section_index = uint(s, symbol + 6, 2)
        if uint(s, symbol + 5, 1) != 0 or section_index == 0 or section_index >= get(w, 1520):
            return 13
        if info == 3:
            if uint(s, symbol, 4) != 0 or zeros(s, symbol + 8, 16) == 0:
                return 13
        else:
            if info != 18 or exports != 0:
                return 13
            result = raw_export_symbol(s, w, symbol, section_index)
            if result != 0:
                return result
            exports = exports + 1
        cursor = cursor + 24
    if exports != 1:
        return 13
    return 0

def raw_export_symbol(s:readbuf, w:mutbuf, symbol:u64, section_index:u64) -> u64:
    name = uint(s, symbol, 4)
    if within(get(w, 1464), name, RAW_NAME_BYTES) == 0:
        return 13
    if raw_name(s, get(w, 1456) + name) == 0:
        return 13
    section_at = get(w, 1512) + section_index * 64
    if uint(s, section_at + 4, 4) != 1 or uint(s, section_at + 8, 8) != 6:
        return 13
    name = uint(s, section_at, 4)
    if within(get(w, 1536), name, 6) == 0 or uint(s, get(w, 1528) + name, 6) != TEXT_NAME:
        return 13
    if uint(s, symbol + 16, 8) == 0 or within(uint(s, section_at + 32, 8), uint(s, symbol + 8, 8), uint(s, symbol + 16, 8)) == 0:
        return 13
    put(w, 1424, get(w, 1408) + uint(s, section_at + 24, 8))
    put(w, 1432, uint(s, section_at + 32, 8))
    return 0
'''

RESOLVE = r'''
def add_edge(w:mutbuf, first:u64, second:u64) -> u64:
    i = 0
    j = 0
    found = 0
    while i < 7:
        if first == 256 + i * 192:
            j = 0
            while j < 7:
                if second == 256 + j * 192:
                    store(w, 40960 + i * 16 + j, 1)
                    found = found + 1
                j = j + 1
        i = i + 1
    if found != 1:
        return 10
    return 0

def resolve(s:readbuf, w:mutbuf) -> u64:
    i = 0
    j = 0
    first = 0
    second = 0
    found = 0
    result = 0
    while i < get(w, 0):
        first = get(w, 4096 + i * 32)
        found = 0
        j = 0
        while j < get(w, 0):
            second = get(w, 4096 + j * 32)
            if uint(s, second, 8) == 2 and same_name(s, first, second) == 1:
                if found != 0:
                    return 9
                found = j + 1
            j = j + 1
        if uint(s, first, 8) == 1:
            if raw_name(s, first + 168) == 1:
                if found != 0 or get(w, 24) != 1 or get(w, 4104 + i * 32) != 256:
                    return 12
                put(w, 4112 + i * 32, 18446744073709551615)
                result = add_edge(w, 256, 1408)
            else:
                if found == 0:
                    return 10
                second = get(w, 4096 + (found - 1) * 32)
                if same_signature(s, first, second) == 0:
                    return 8
                put(w, 4112 + i * 32, found)
                result = add_edge(w, get(w, 4104 + i * 32),
                                  get(w, 4104 + (found - 1) * 32))
            if result != 0:
                return result
        i = i + 1
    return 0
'''


def replace_function(text, name, replacement):
    pattern = re.compile(r'^def ' + re.escape(name) + r'\(.*?(?=^def |\Z)', re.M | re.S)
    assert len(pattern.findall(text)) == 1, name
    return pattern.sub(lambda match: replacement.strip() + '\n\n', text)


def chunks(raw, base):
    return [f'uint(s, {base} + {i}, {len(raw[i:i+8])}) == {int.from_bytes(raw[i:i+8], "little")}'
            for i in range(0, len(raw), 8)]


def lookup(name, values):
    lines = [f'def {name}(row:u64) -> u64:']
    for i, value in enumerate(values):
        lines += [f'    if row == {256 + i * 192}:', f'        return {value}']
    lines += ['    return 0', '']
    return '\n'.join(lines)


def exact_records():
    dispatch = ['def allowed_record(s:readbuf, row:u64, r:u64) -> u64:']
    helpers = []
    serial = 0
    for role, records in enumerate(RECORDS):
        for ordinal, (kind, name, parameters, result, effects, calls) in enumerate(records):
            helper = 'allowed_record_' + str(serial)
            dispatch += [f'    if row == {256 + role * 192} and uint(s, r + 296, 8) == {ordinal + 2}:',
                         f'        return {helper}(s, r)']
            raw = name.encode('ascii')
            tests = [f'uint(s, r, 8) == {kind}',
                     f'uint(s, r + 8, 8) == {len(raw)}',
                     f'uint(s, r + 16, 8) == {len(parameters)}',
                     f'uint(s, r + 24, 8) == {result}',
                     f'uint(s, r + 32, 8) == {effects}',
                     f'uint(s, r + 304, 8) == {calls}']
            tests += [f'uint(s, r + {40 + i*8}, 8) == {value}'
                      for i, value in enumerate(parameters)]
            tests += chunks(raw, 'r + 168')
            helpers += [f'def {helper}(s:readbuf, r:u64) -> u64:',
                        '    if ' + ' and '.join(tests) + ':',
                        '        return 1', '    return 0', '']
            serial += 1
    assert serial == 17
    dispatch += ['    return 0', '']
    return '\n'.join(dispatch + helpers)


def name_table(name):
    return b'\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0' + name.encode() + b'\0'


def exact_sections():
    lines = ['def section_names(s:readbuf, at:u64, row:u64) -> u64:']
    for i, (name, _) in enumerate(METADATA):
        tests = [f'row == {256 + i * 192}'] + chunks(name_table(name), 'at')
        lines += ['    if ' + ' and '.join(tests) + ':', '        return 1']
    lines += ['    return 0', '']
    return '\n'.join(lines)


def source():
    assert sum(map(len, RECORDS)) == 17
    assert sum(record[-1] for records in RECORDS for record in records) == 8
    text = replace_function(views.source(), 'compile', COMPILE)
    text = replace_function(text, 'resolve', RESOLVE)
    text = replace_function(text, 'section_names', exact_sections())
    old_magic = str(int.from_bytes(b'HIALVW01', 'little'))
    text = once(text, 'uint(s, get(w, row + 80), 8) != ' + old_magic,
                'uint(s, get(w, row + 80), 8) != metadata_magic(row)')
    text = once(text, 'get(w, row + 88) == 0 or get(w, row + 88) > 192 or get(w, row + 88) > 1024 - get(w, 0)',
                'get(w, row + 88) != record_count(row) or record_count(row) == 0 or get(w, row + 88) > 1024 - get(w, 0)')
    text = once(text, 'uint(s, r + 312, 8) != 1',
                'uint(s, r + 312, 8) != contract_code(row)')
    text = once(text, '18446744073709551601', '18446744073709551553')
    text = once(text, '    if loader_hook(s, r) != 0:\n        return 5',
                '    if loader_hook(s, r) != 0 or allowed_record(s, row, r) == 0:\n        return 5')
    match = re.search(r'^def object_sections\(.*?(?=^def |\Z)', text, re.M | re.S)
    assert match
    section_text = match.group().replace('69', 'names_size(row)')
    section_text = once(section_text, 'section_names(s, names)', 'section_names(s, names, row)')
    text = text[:match.start()] + section_text + text[match.end():]
    text += '\n' + RAW.strip() + '\n\n'
    text += lookup('metadata_magic', [int.from_bytes(magic, 'little') for _, magic in METADATA]) + '\n'
    text += lookup('contract_code', CONTRACTS) + '\n'
    text += lookup('record_count', list(map(len, RECORDS))) + '\n'
    text += lookup('names_size', [len(name_table(name)) for name, _ in METADATA]) + '\n'
    text += exact_records() + '\n'
    tests = chunks(RAW_EXPORT + b'\0', 'at')
    text += 'def raw_name(s:readbuf, at:u64) -> u64:\n    if ' + ' and '.join(tests) + ':\n        return 1\n    return 0\n'
    constants = dict(INPUT_MAGIC=b'HIATLM01', OUTPUT_MAGIC=b'HIATLO01',
                     HIA_PREFIX=b'.hia.', TEXT_NAME=b'.text\0')
    for name, raw in constants.items():
        text = text.replace(name, str(int.from_bytes(raw, 'little')))
    text = text.replace('RAW_NAME_BYTES', str(len(RAW_EXPORT) + 1))
    assert not re.search(r'\b(?:INPUT_MAGIC|OUTPUT_MAGIC|HIA_PREFIX|TEXT_NAME|RAW_NAME_BYTES)\b', text)
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.root.resolve()))
    from tools import generate_hia_selfhost as gen
    from hepta.hia_agent_assembly import render_assembly
    args.output.mkdir(parents=True, exist_ok=False)
    text = source()
    document, mapping = scalar.build_document(text, gen)
    wire = render_assembly(document).encode('utf-8')
    shape = dict(schema='heptakernel.tls-mixed-prelink-authoring.v1',
        status='AUTHORED_NOT_COMPILED',
        functions=len(document['functions']),
        blocks=sum(len(f['blocks']) for f in document['functions']),
        instructions=sum(len(b['ops']) for f in document['functions'] for b in f['blocks']),
        maximum_block_parameters=max(len(b['params']) for f in document['functions'] for b in f['blocks']),
        source_bytes=len(wire), source_sha256=hashlib.sha256(wire).hexdigest(),
        function_names=mapping, object_count=7, typed_record_count=17,
        external_relocations=8, raw_leaf_records_fabricated=0,
        original_raw_reference_provenance_established_by_gate=False,
        machine_code_authored_by_python=False, native_gate_executions=0,
        privileged_provider_executions=0, guest_executions=0,
        runtime_qualified=False, full_linux_acceptance='HOLD')
    rendered = wire.decode('utf-8')
    definitions = list(re.finditer(r'^fn ([A-Za-z_][A-Za-z_0-9]*)\(', rendered, re.M))
    assert len(definitions) == len(document['functions'])
    function_limits = []
    for index, (match, function) in enumerate(zip(definitions, document['functions'], strict=True)):
        end = definitions[index + 1].start() if index + 1 < len(definitions) else len(rendered)
        identifiers = set(re.findall(r'(?<![A-Za-z_0-9])([A-Za-z_][A-Za-z_0-9]*):[A-Za-z_][A-Za-z_0-9]*',
                                     rendered[match.start():end]))
        assert match[1] == function['name']
        function_limits.append(dict(name=match[1], blocks=len(function['blocks']),
            instructions=sum(len(block['ops']) for block in function['blocks']),
            distinct_ssa_names=len(identifiers)))
    shape['function_limits'] = function_limits
    shape['maximum_blocks_per_function'] = max(row['blocks'] for row in function_limits)
    shape['maximum_ssa_names_per_function'] = max(row['distinct_ssa_names'] for row in function_limits)
    (args.output / 'prelink.hepta').write_bytes(wire)
    (args.output / 'authoring-source.txt').write_bytes(text.encode('utf-8'))
    (args.output / 'authoring-report.json').write_text(json.dumps(shape, indent=2, sort_keys=True) + '\n')
    assert shape['functions'] <= 128 and shape['blocks'] <= 1536 and shape['instructions'] <= 8192, shape
    assert shape['maximum_block_parameters'] <= 16, shape
    assert shape['maximum_blocks_per_function'] <= 256, shape
    assert shape['maximum_ssa_names_per_function'] <= 2048, shape
    print(json.dumps(shape, sort_keys=True))


if __name__ == '__main__':
    main()
