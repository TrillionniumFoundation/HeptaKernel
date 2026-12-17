#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the fixed original outputs and independently parse both ELF objects.

No reviewed adapter/module is imported or executed. This program invokes no
compiler, assembler, linker, objdump, native entry, library or source model.
"""
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import stat
import struct

ROOT = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
ORIGINAL = ROOT / 'brk-data-original-compile-01'
REPORT_SHA = 'f255aef3d387f585739d8f28b190189eaf54ba8fc678b7d308b8190b0a8d89f2'
PRIOR_REVIEW_SHA = '6274386c76fa878194dded55c1e447aa03d7f561cf86307a5cbb04d4ae36f9a2'
ADAPTER_SHA = '85b89a193fe574f515cf28fc7df3a47af1a340f113913f543bc2926d32cdf7bd'
EXPECTED_OBJECTS = {
    'ordinary': ('d5d2bc873c051019d4a66261ae1205dcbeb369e1', 18360, 17247, b'HIALVW01', '.hia.abi', 1),
    'vm': ('bd0954740f63be5c23dab2ccdba4771d3fd6af10', 166520, 158989, b'HIAVMW01', '.hia.vabi', 3),
}
TYPE = {'u64': 1, 'u32': 3, 'readbuf': 6, 'mutbuf': 7}
EFFECT = {'read': 2, 'write': 4, 'trap': 8, 'privilege': 16}


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def source_records(source, abi, profile):
    text = source.decode('ascii')
    lines = text.splitlines()
    require(source.endswith(b'\n') and b'\r' not in source and all(lines), 'canonical source text')
    require(abi['source_sha256'] == identity(source)['sha256'], 'source ABI hash')
    match = re.fullmatch(r'exports\(([^)]*)\)', lines[1])
    require(match is not None, 'source exports header')
    exports = match[1].split(',')
    funcs = {}
    imports = {}
    for line in lines:
        m = re.fullmatch(r'fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\(\w+\)', line)
        if m:
            name, params, result, effects = m.groups()
            require(name not in funcs, 'duplicate function')
            funcs[name] = ([p.split(':')[1] for p in params.split(',')] if params else [], result, effects.split(','))
        m = re.fullmatch(r'import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)', line)
        if m:
            name, params, result, effects = m.groups()
            require(name not in imports, 'duplicate import')
            imports[name] = (params.split(',') if params else [], result, effects.split(','))
    calls = re.findall(r'\bcall\([^)]*\) \{"function":"(\w+)"\}', text)
    require(len(funcs) == abi['source_counts']['functions'] and len(calls) == abi['source_counts']['calls'],
            'authored source function/call counts')
    records = []
    for kind, names, signatures in ((2, exports, funcs), (1, list(imports), imports)):
        for name in names:
            params, result, effects = signatures[name]
            row = {'name': name, 'kind': kind, 'parameters': [TYPE[p] for p in params],
                   'result': TYPE[result], 'effects': sum(EFFECT[e] for e in effects),
                   'calls': calls.count(name) if kind == 1 else 0}
            require(len(effects) == len(set(effects)), 'duplicate effect')
            require(sum(2 if p in (6, 7) else 1 for p in row['parameters']) <= 6, 'register word admission')
            authored = abi['metadata']['export'] if profile == 'ordinary' else abi['metadata'][
                'exports' if kind == 2 else 'imports'][name]
            require(authored == {'parameters': row['parameters'], 'result': row['result'],
                    'effects': row['effects'], 'call_sites': row['calls']}, 'source/ABI signature equality')
            records.append(row)
    if profile == 'ordinary':
        require(exports == ['native_disk_init_brk_data_admission'] and not imports
                and records[0]['parameters'] == [6, 6] and records[0]['effects'] == 10
                and records[0]['result'] == 3 and 'buffer.store' not in text, 'closed readonly source')
    else:
        require(exports == abi['metadata']['source_export_order']
                and list(imports) == abi['metadata']['source_import_order']
                and len(exports) == 6 and len(imports) == 11, 'VM source order')
    return records


def inspect_object(raw, records, profile, observed):
    expected_blob, expected_size, expected_text, magic, metadata_name, contract = EXPECTED_OBJECTS[profile]
    require(identity(raw)['git_blob'] == expected_blob and len(raw) == expected_size, 'whole original object')
    eh = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    require(eh[0] == b'\x7fELF\x02\x01\x01' + bytes(9), 'complete ELF identification')
    require(eh[1:6] == (1, 62, 1, 0, 0) and eh[7:] == (0, 64, 0, 0, 64, 8, 4), 'ELF64 relocatable header')
    shoff = eh[6]
    require(shoff == len(raw) - 8 * 64, 'complete section table at EOF')
    sections = [struct.unpack_from('<IIQQQQIIQQ', raw, shoff + 64 * i) for i in range(8)]
    require(sections[0] == (0,) * 10, 'zero null section')
    table = raw[sections[4][4]:sections[4][4] + sections[4][5]]
    def string(data, start):
        require(0 <= start < len(data), 'string offset')
        end = data.find(b'\0', start)
        require(end >= start, 'string terminator')
        return data[start:end].decode('ascii')
    names = [string(table, row[0]) for row in sections]
    require(names == ['', '.text', '.symtab', '.strtab', '.shstrtab', '.note.GNU-stack', '.rela.text', metadata_name],
            'exact section name order')
    text = raw[sections[1][4]:sections[1][4] + sections[1][5]]
    require(len(text) == expected_text and sections[1] == (1, 1, 6, 0, 64, expected_text, 0, 0, 16, 0), 'full text section')
    cursor = (64 + len(text) + 7) & ~7
    require(raw[64 + len(text):cursor] == bytes(cursor - 64 - len(text)), 'text padding')
    sym_size = (2 + len(records)) * 24
    require(sections[2] == (7, 2, 0, 0, cursor, sym_size, 3, 2, 8, 24), 'complete symbol table section')
    symbols = [struct.unpack_from('<IBBHQQ', raw, cursor + 24 * i) for i in range(2 + len(records))]
    require(symbols[:2] == [(0, 0, 0, 0, 0, 0), (0, 3, 0, 1, 0, 0)], 'null/local symbols')
    cursor += sym_size
    strings = b'\0' + b''.join(row['name'].encode() + b'\0' for row in records)
    require(sections[3] == (15, 3, 0, 0, cursor, len(strings), 0, 0, 1, 0)
            and raw[cursor:cursor + len(strings)] == strings, 'complete symbol string table')
    cursor += len(strings)
    expected_names = b'\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0' + metadata_name.encode() + b'\0'
    require(table == expected_names and sections[4] == (23, 3, 0, 0, cursor, len(table), 0, 0, 1, 0), 'complete name table')
    cursor += len(table)
    require(sections[5] == (33, 1, 0, 0, cursor, 0, 0, 0, 1, 0), 'nonexecutable GNU-stack marker')
    aligned = (cursor + 7) & ~7
    require(raw[cursor:aligned] == bytes(aligned - cursor), 'name table alignment padding')
    cursor = aligned
    reloc_count = sum(row['calls'] for row in records if row['kind'] == 1)
    require(reloc_count == (0 if profile == 'ordinary' else 19), 'exact external call count')
    require(sections[6] == (49, 4, 0, 0, cursor, 24 * reloc_count, 2, 1, 8, 24), 'complete relocation section')
    relocations = []
    for index in range(reloc_count):
        at, info, addend = struct.unpack_from('<QQq', raw, cursor + 24 * index)
        symbol, kind = info >> 32, info & 0xffffffff
        require(kind == 4 and addend == -4 and 2 <= symbol < len(symbols), 'original PLT32 relocation shape')
        target = records[symbol - 2]
        require(target['kind'] == 1 and 1 <= at <= len(text) - 4, 'relocation targets declared import')
        require(text[at - 1:at + 4] == b'\xe8' + bytes(4), 'complete original external CALL instruction')
        relocations.append({'offset': at, 'target': target['name'], 'addend': addend})
    require(len({r['offset'] for r in relocations}) == reloc_count, 'unique external relocation offsets')
    require(Counter(r['target'] for r in relocations) == Counter({r['name']: r['calls'] for r in records if r['kind'] == 1}),
            'all import call counts match source')
    cursor += 24 * reloc_count
    metadata_size = 32 + 320 * len(records)
    require(sections[7] == (60, 1, 0, 0, cursor, metadata_size, 0, 0, 8, 0), 'complete metadata section')
    metadata = raw[cursor:cursor + metadata_size]
    require(metadata[:8] == magic and struct.unpack_from('<3Q', metadata, 8) == (1, len(records), 320), 'metadata header')
    require(cursor + metadata_size == shoff, 'no unaccounted body bytes')
    offset, exports = 1, []
    decoded_records = []
    for index, source in enumerate(records):
        block = metadata[32 + 320 * index:32 + 320 * (index + 1)]
        kind, name_bytes, param_count, result, effects = struct.unpack_from('<5Q', block)
        params = list(struct.unpack_from('<16Q', block, 40))
        name_raw = block[168:296]
        symbol_number, calls, actual_contract = struct.unpack_from('<3Q', block, 296)
        require((kind, name_bytes, param_count, result, effects) == (source['kind'], len(source['name']),
                len(source['parameters']), source['result'], source['effects']), 'complete metadata signature')
        require(params == source['parameters'] + [0] * (16 - len(source['parameters'])), 'parameter vector and zero tail')
        require(name_raw == source['name'].encode().ljust(128, b'\0'), 'complete metadata name and padding')
        require((symbol_number, calls, actual_contract) == (index + 2, source['calls'], contract), 'symbol/calls/contract')
        symbol = symbols[index + 2]
        require(symbol[:4] == (offset, 18, 0, 1 if kind == 2 else 0), 'metadata to exact symbol entry')
        if kind == 2:
            value, size = symbol[4:]
            require(size > 0 and value + size <= len(text), 'public wrapper span')
            exports.append({'name': source['name'], 'offset': value, 'bytes': size})
        else:
            require(symbol[4:] == (0, 0), 'undefined import value/size')
        offset += len(source['name']) + 1
        decoded_records.append({**source, 'symbol': symbol_number, 'contract': contract})
    ordered_exports = sorted(exports, key=lambda row: row['offset'])
    require(all(a['offset'] + a['bytes'] == b['offset'] for a, b in zip(ordered_exports, ordered_exports[1:])), 'contiguous emitted public wrappers')
    require(ordered_exports[-1]['offset'] + ordered_exports[-1]['bytes'] == len(text), 'public wrapper suffix ends at text end')
    require(observed['object'] == identity(raw) and observed['canonical_layout']['text'] == identity(text)
            and observed['canonical_layout']['metadata'] == identity(metadata)
            and observed['canonical_layout']['export_spans'] == ordered_exports, 'all full-byte observations equal original report')
    require(observed['expected_signatures'] == {
        'exports': {r['name']: [r['parameters'], r['result'], r['effects'], r['calls']] for r in records if r['kind'] == 2},
        'imports': {r['name']: [r['parameters'], r['result'], r['effects'], r['calls']] for r in records if r['kind'] == 1}},
        'all reported signatures equal independently derived source')
    if profile == 'vm':
        oracle = observed['original_profile_observer']
        require(oracle['relocations'] == relocations and oracle['text_sha256'] == identity(text)['sha256']
                and oracle['exact_privileged_imports_only'] is True and oracle['native_prelink_gate'] is False
                and oracle['physical_ownership_proved'] is False, 'original VM observer boundary')
    return {'object': identity(raw), 'text': identity(text), 'metadata': identity(metadata),
            'metadata_records': decoded_records, 'export_spans': ordered_exports, 'relocations': relocations,
            'complete_ELF_sections_symbols_strings_padding_and_EOF_checked': True,
            'complete_metadata_bytes_checked': True, 'whole_text_bound_without_execution': True,
            'instruction_value_semantics_proved': False, 'imports_linked_here': False}


def run():
    retained = {}
    def take(path, sha=None):
        require(path.is_file() and not path.is_symlink(), 'regular source/artifact')
        raw = path.read_bytes()
        value = identity(raw)
        if sha:
            require(value['sha256'] == sha, 'fixed source/artifact SHA')
        retained[str(path)] = (raw, value)
        return raw
    report_raw = take(ORIGINAL / 'report.json', REPORT_SHA)
    report = json.loads(report_raw)
    require(report['status'] == 'PASS' and report['actual_original_compiler_calls'] == 4, 'reported original build result')
    require(report['all_inputs_reread'] is True and report['original_command_streams_reread_unchanged'] is True
            and report['original_toolchain_files_reread'] == 598, 'original recorded closure')
    require(report['scope'] == {'full_linux_acceptance': 'HOLD', 'guest_executions': 0, 'library_loads': 0,
        'linker_calls': 0, 'native_prelink_entries': 0, 'provider_entries': 0, 'runtime_activation': False,
        'source_model_entries': 0, 'subject_entries': 0}, 'original compile-only scope')
    files = [p for p in ORIGINAL.rglob('*') if p.is_file()]
    require(not any(p.is_symlink() for p in ORIGINAL.rglob('*')), 'original output symlink')
    require(len(files) == 35 and sum(p.stat().st_size for p in files) == 3337907, 'all 35 original files')
    require({p.relative_to(ORIGINAL).as_posix() for p in files} == set(report['artifacts']) | {'report.json'}, 'complete original artifact set')
    original_inventory = {}
    for path in sorted(files):
        raw = take(path)
        rel = path.relative_to(ORIGINAL).as_posix()
        row = {**identity(raw), 'mode': stat.S_IMODE(path.stat().st_mode)}
        if rel != 'report.json':
            require(row == report['artifacts'][rel], 'original artifact full identity/mode')
        original_inventory[rel] = row
    prior_review = json.loads(take(ROOT / 'brk-admission-compile-review/review.json', PRIOR_REVIEW_SHA))
    require(prior_review['status'] == 'PASS' and prior_review['remaining_blocking_findings'] == [], 'prior independent adapter review')
    require(prior_review['reviewed_adapter']['sha256'] == ADAPTER_SHA, 'review to actual adapter binding')
    adapter = take(ORIGINAL / 'inputs/adapter.py', ADAPTER_SHA)
    ast.parse(adapter)
    for path, expected in report['inputs'].items():
        require(identity(take(Path(path))) == expected, 'all original report source inputs')
    catalog_raw = take(ORIGINAL / 'inputs/source-delivery.json')
    catalog = json.loads(catalog_raw)
    require(len(catalog['files']) == 14, 'authored catalog length')
    for item in catalog['files']:
        copied = take(ORIGINAL / 'inputs/authored' / item['repo_path'], item['sha256'])
        require(identity(copied) == {k: item[k] for k in ('bytes', 'sha256', 'git_blob')}, 'all exact authored copies')
    frozen_review = json.loads(take(ORIGINAL / 'inputs/source-review.json',
        'f98a47efc3e058ca8438aade17837fa6b9a4cfa23e7ccbb591feb5b51875ee66'))
    require(frozen_review['status'] == 'STATIC_SOURCE_REVIEW_PASS' and frozen_review['blocking_findings'] == [],
            'same frozen source review')

    commands = report['commands']
    require([c['label'] for c in commands] == ['ordinary-compile-1', 'ordinary-compile-2', 'vm-compile-1', 'vm-compile-2'],
            'four commands in actual original order')
    parsed = {}
    source_names = {'ordinary': ('disk_init_brk_data_admission.hepta', 'disk-init-brk-data-admission-abi.json'),
                    'vm': ('disk_init_brk_data_vm_frame.hepta', 'disk-init-brk-data-vm-frame-abi.json')}
    compiler_hashes = {'ordinary': '58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4',
                       'vm': 'e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b'}
    inventory_count = 0
    for profile, state in report['profiles'].items():
        require(profile in ('ordinary', 'vm') and state['complete_outputs_identical'] is True, 'profile record')
        source_name, abi_name = source_names[profile]
        source = take(ORIGINAL / 'inputs/authored/src' / source_name)
        abi_raw = take(ORIGINAL / 'inputs/authored/compatibility' / abi_name)
        require(state['source'] == identity(source) and state['source_abi'] == identity(abi_raw), 'exact compiler input pair')
        records = source_records(source, json.loads(abi_raw), profile)
        compiler = take(ORIGINAL / profile / 'inputs/original-compiler', compiler_hashes[profile])
        require(identity(compiler) == state['original_compiler'], 'actual copied producer bytes')
        raw = take(ORIGINAL / profile / 'original.o')
        for command in [c for c in commands if c['label'].startswith(profile + '-')]:
            folder = ORIGINAL / profile
            require(command['argv'] == [str(folder / 'inputs/original-compiler')] and command['cwd'] == str(folder),
                    'fixed compiler invocation target')
            require(command['environment'] == {'LC_ALL': 'C', 'PATH': ''} and command['timeout_seconds'] == 120
                    and command['started'] is True and command['exit_code'] == 0, 'successful original compiler command')
            stdout = take(folder / (command['label'] + '.stdout'))
            stderr = take(folder / (command['label'] + '.stderr'))
            require(stdout == raw and not stderr and command['stdout'] == identity(stdout)
                    and command['stderr'] == identity(stderr) and command['stdin'] == identity(source), 'whole command streams/input')
        parsed[profile] = inspect_object(raw, records, profile, state)
        expected_count = 43 if profile == 'ordinary' else 555
        require(len(state['original_toolchain_files']) == expected_count, 'original toolchain inventory count')
        for name, entry in state['original_toolchain_files'].items():
            old = prior_review['inputs'][str(Path(state['original_toolchain_root']) / name)]
            require(entry == old, 'original toolchain inventory equals independent pre-execution full readback')
        inventory_count += expected_count
    require(inventory_count == 598, 'original toolchain inventory closure')
    for path, (raw, value) in retained.items():
        actual = Path(path).read_bytes()
        require(actual == raw and identity(actual) == value, 'final complete reviewer byte reread')
    return {'schema': 'heptakernel.brk-data-original-outputs-independent-review.v1', 'status': 'PASS',
        'raw_original_report': identity(report_raw), 'actual_original_file_count': 35,
        'actual_original_total_bytes': 3337907, 'original_inventory': original_inventory,
        'original_objects': parsed, 'preserved_original_compiler_commands': commands,
        'prior_independent_adapter_review': identity((ROOT / 'brk-admission-compile-review/review.json').read_bytes()),
        'historical_toolchain_inventory_identities_matched_to_prior_full_readback': 598,
        'original_source_input_identities_reread': len(report['inputs']), 'authored_source_copies_checked': 14,
        'all_original_35_files_and_command_streams_compared_complete_bytes': True,
        'all_current_review_inputs_final_complete_bytes_reread': True, 'current_review_input_count': len(retained),
        'current_review_inputs': {path: value for path, (_, value) in retained.items()},
        'raw_original_JSON_reserialized': False, 'remaining_blocking_findings': [],
        'reviewer_compiler_calls': 0, 'reviewer_linker_calls': 0, 'reviewer_objdump_calls': 0,
        'reviewer_adapter_main_or_imports': 0, 'reviewer_subject_entries': 0, 'reviewer_provider_entries': 0,
        'reviewer_library_loads': 0, 'reviewer_source_model_calls': 0, 'reviewer_guest_executions': 0,
        'new_link_or_runtime_binding_qualified': False, 'physical_effects_qualified': False,
        'owner_authority_qualified': False, 'full_linux_acceptance': False,
        'scope': 'Independent static verification of the retained four original compile outputs; no replay of any producer or subject.'}


if __name__ == '__main__':
    result = run()
    path = Path(__file__).resolve().parent / 'review.json'
    require(not path.exists(), 'fresh review output')
    raw = (json.dumps(result, sort_keys=True, indent=2) + '\n').encode()
    path.write_bytes(raw)
    require(path.read_bytes() == raw, 'review complete byte readback')
    print(json.dumps({'status': result['status'], 'report': {'path': str(path), **identity(raw)},
                      'objects': {k: v['object'] for k, v in result['original_objects'].items()},
                      'reviewer_native_processes': 0}))
