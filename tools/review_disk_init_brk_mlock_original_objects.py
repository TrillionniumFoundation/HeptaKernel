#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independently reread the one original brk/mlock four-compiler result.

All ELF files are data. No project module, compiler, linker, HIA model, provider,
subject, native library, or guest is imported, loaded, or executed by this reader.
"""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import stat
import struct
import sys

BASE = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
RUN = BASE / 'brk-mlock-original-compile-01'
REPORT_BLOB = '484814fa858800e8ee7dd5393c52dfab418c4a69'
ADAPTER_BLOB = 'e21488d7a35afc779e9650af2af10509049b03be'
FRAME_HELPER_BLOB = '9db079c9cea596c818119c425f3d9ce5ee15a585'
OLD_READER_BLOB = '05374b0f2a2b72c5a9d01095cbf05cf3be831c2b'
ADAPTER_REVIEW_BLOB = '4a98ca6457909b3f354f4ee788c5f448ebbef9e8'
TRANSPORT_BLOB = '30a4ca0bb7af5abd8d08469657cf7b3f8e7323ba'
TYPE = {'u64': 1, 'u32': 3, 'readbuf': 6, 'mutbuf': 7}
EFFECT = {'read': 2, 'write': 4, 'trap': 8, 'privilege': 16}
SCOPE = {'full_linux_acceptance': 'HOLD', 'guest_executions': 0, 'library_loads': 0,
         'linker_calls': 0, 'native_prelink_entries': 0, 'provider_entries': 0,
         'runtime_activation': False, 'source_model_entries': 0, 'subject_entries': 0}
PROFILES = {
    'ordinary': {'object': 'f26060c7d55175f8a62b058f0108c8ca0849ddf9',
       'object_bytes': 29192, 'source': 'src/disk_init_brk_mlock_admission.hepta',
       'abi': 'compatibility/disk-init-brk-mlock-admission-abi.json',
       'source_blob': '9d3349e18edee9ef43a46003c986a101791727c8',
       'abi_blob': 'a58ee2ccc9232aa6cb6e69305cc8b8bb5e5710a5',
       'producer_sha256': '58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4',
       'producer_bytes': 810457, 'section': '.hia.abi', 'magic': b'HIALVW01',
       'contract': 1, 'imports': 0, 'exports': 1, 'external_calls': 0,
       'members': 43, 'functions': 19, 'blocks': 112, 'source_calls': 105, 'terminals': {}},
    'vm': {'object': '8266b3a44dd08f951439cd946f173add61cf01cd',
       'object_bytes': 200440, 'source': 'src/disk_init_brk_mlock_vm_frame.hepta',
       'abi': 'compatibility/disk-init-brk-mlock-vm-frame-abi.json',
       'source_blob': '7d84d40df49ba7067f5f4db8f2bf6dc773c30376',
       'abi_blob': '95e3df228c173790c1e42152a70cbd73fe48efd3',
       'producer_sha256': 'e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b',
       'producer_bytes': 885855, 'section': '.hia.vabi', 'magic': b'HIAVMW01',
       'contract': 3, 'imports': 11, 'exports': 7, 'external_calls': 19,
       'members': 555, 'functions': 92, 'blocks': 450, 'source_calls': 759,
       'terminals': {'native_disk_init_anon_publish': ([6, 7, 6], 1, 30),
                     'native_disk_init_anon_zero': ([6, 6, 6], 1, 30)}},
}

def need(value, message):
    if not value:
        raise ValueError(message)

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def source_metadata(raw, abi):
    text = raw.decode('ascii')
    exported = re.fullmatch(r'exports\(([^)]*)\)', text.splitlines()[1]).group(1).split(',')
    imports, functions, import_order = {}, {}, []
    for line in text.splitlines():
        m = re.fullmatch(r'import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)', line)
        if m:
            name, args, result, effects = m.groups()
            need(name not in imports, 'duplicate import')
            imports[name] = ([TYPE[x] for x in args.split(',')] if args else [], TYPE[result], sum(EFFECT[x] for x in effects.split(',')))
            import_order.append(name)
        m = re.fullmatch(r'fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\(\w+\)', line)
        if m:
            name, args, result, effects = m.groups()
            need(name not in functions, 'duplicate function')
            functions[name] = ([x.split(':')[1] for x in args.split(',')] if args else [], result, sum(EFFECT[x] for x in effects.split(',')) if effects else 0)
    calls = re.findall(r'\bcall\([^)]*\) \{"function":"(\w+)"\}', text)
    need(abi['source_sha256'] == identity(raw)['sha256'], 'source hash')
    need(abi['metadata']['source_export_order'] == exported and abi['metadata']['source_import_order'] == import_order, 'source order')
    result = []
    for kind, names, table in [(2, exported, functions), (1, import_order, imports)]:
        for name in names:
            params, ret, effects = table[name]
            if kind == 2:
                params, ret = [TYPE[x] for x in params], TYPE[ret]
            count = calls.count(name) if kind == 1 else 0
            row = {'parameters': params, 'result': ret, 'effects': effects, 'call_sites': count}
            need(row == abi['metadata']['exports' if kind == 2 else 'imports'][name], 'declared signature')
            result.append({'name': name, 'kind': kind, **row})
    return result

def object_structure(raw, expected, config):
    need(len(raw) >= 64, 'ELF header')
    h = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    need(h[0] == b'\x7fELF\x02\x01\x01' + bytes(9), 'ELF ident')
    need(h[1:6] == (1, 62, 1, 0, 0), 'ET_REL x86_64 no entry/program headers')
    need(h[7:] == (0, 64, 0, 0, 64, 8, 4), 'ELF fixed header fields')
    shoff = h[6]
    need(shoff >= 64 and shoff + 512 == len(raw), 'complete section table at EOF')
    rows = [struct.unpack_from('<IIQQQQIIQQ', raw, shoff + 64 * n) for n in range(8)]
    need(rows[0] == (0,) * 10, 'null section')
    for row in rows[1:]:
        need(row[3] == 0 and row[4] <= shoff and row[5] <= shoff - row[4], 'section extent/address')
    names_data = raw[rows[4][4]:rows[4][4] + rows[4][5]]
    expected_names = b'\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0' + config['section'].encode() + b'\0'
    need(names_data == expected_names, 'complete section-name table')
    names = []
    for row in rows:
        need(row[0] < len(names_data), 'section name offset')
        names.append(names_data[row[0]:].split(b'\0', 1)[0].decode('ascii'))
    need(names == ['', '.text', '.symtab', '.strtab', '.shstrtab', '.note.GNU-stack', '.rela.text', config['section']], 'exact section order')
    shape = [(1, 6, 0, 0, 16, 0), (2, 0, 3, 2, 8, 24), (3, 0, 0, 0, 1, 0),
             (3, 0, 0, 0, 1, 0), (1, 0, 0, 0, 1, 0), (4, 0, 2, 1, 8, 24), (1, 0, 0, 0, 8, 0)]
    for row, wanted in zip(rows[1:], shape):
        need((row[1], row[2], row[6], row[7], row[8], row[9]) == wanted, 'section attributes')
    need(rows[1][4] == 64 and rows[1][5] > 0, 'complete text starts after header')
    text = raw[rows[1][4]:rows[1][4] + rows[1][5]]
    cursor = 64 + len(text)
    for index in [2, 3, 4, 6, 7]:
        row = rows[index]
        if index in [2, 6]:
            aligned = (cursor + 7) & ~7
            need(raw[cursor:aligned] == bytes(aligned - cursor), 'alignment padding')
            cursor = aligned
        need(row[4] == cursor, 'canonical complete payload order')
        cursor += row[5]
    need(cursor == shoff and rows[5][4] == rows[4][4] + rows[4][5] and rows[5][5] == 0, 'no hidden/trailing payload')
    symbols = raw[rows[2][4]:rows[2][4] + rows[2][5]]
    need(len(symbols) == (len(expected) + 2) * 24, 'complete symbol count')
    symbol_rows = [struct.unpack_from('<IBBHQQ', symbols, n * 24) for n in range(len(expected) + 2)]
    need(symbol_rows[:2] == [(0, 0, 0, 0, 0, 0), (0, 3, 0, 1, 0, 0)], 'null/local symbols')
    strings = raw[rows[3][4]:rows[3][4] + rows[3][5]]
    need(strings == b'\0' + b''.join(x['name'].encode() + b'\0' for x in expected), 'complete public symbol strings')
    metadata = raw[rows[7][4]:rows[7][4] + rows[7][5]]
    need(len(metadata) == 32 + 320 * len(expected), 'complete metadata size')
    need(metadata[:8] == config['magic'] and struct.unpack_from('<3Q', metadata, 8) == (1, len(expected), 320), 'metadata header')
    name_offset, spans, observed = 1, [], []
    for n, want in enumerate(expected):
        at = 32 + 320 * n
        record = struct.unpack_from('<5Q', metadata, at)
        need(record == (want['kind'], len(want['name']), len(want['parameters']), want['result'], want['effects']), 'record kind/name/arity/result/effects')
        slots = list(struct.unpack_from('<16Q', metadata, at + 40))
        need(slots == want['parameters'] + [0] * (16 - len(want['parameters'])), 'all parameter slots')
        need(metadata[at + 168:at + 296] == want['name'].encode().ljust(128, b'\0'), 'complete metadata name')
        need(struct.unpack_from('<3Q', metadata, at + 296) == (n + 2, want['call_sites'], config['contract']), 'symbol/count/contract')
        words = sum(2 if x in (6, 7) else 1 for x in want['parameters'])
        need(words <= 6, 'foreign register-word limit')
        sym = symbol_rows[n + 2]
        need(sym[:4] == (name_offset, 18, 0, 1 if want['kind'] == 2 else 0), 'public symbol identity')
        if want['kind'] == 2:
            need(0 < sym[5] <= len(text) and sym[4] <= len(text) - sym[5], 'export bounds')
            spans.append({'name': want['name'], 'offset': sym[4], 'bytes': sym[5]})
        else:
            need(sym[4:] == (0, 0), 'undefined import value')
            if want['name'] in config['terminals']:
                need((want['parameters'], want['result'], want['effects']) == config['terminals'][want['name']], 'exact original privileged terminal signature')
            else:
                need(want['effects'] & 16 == 0, 'no extra privileged import')
        observed.append({'name': want['name'], 'kind': want['kind'], 'parameters': want['parameters'],
                         'result': want['result'], 'effects': want['effects'], 'calls': want['call_sites'],
                         'contract': config['contract'], 'symbol': n + 2, 'register_words': words})
        name_offset += len(want['name']) + 1
    spans.sort(key=lambda x: x['offset'])
    need(all(a['offset'] + a['bytes'] <= b['offset'] for a, b in zip(spans, spans[1:])), 'disjoint exports')
    rel = raw[rows[6][4]:rows[6][4] + rows[6][5]]
    need(len(rel) == config['external_calls'] * 24, 'relocation extent')
    relocations = []
    for at in range(0, len(rel), 24):
        off, info, addend = struct.unpack_from('<QQq', rel, at)
        symbol = info >> 32
        need((info & 0xffffffff) == 4 and addend == -4, 'R_X86_64_PLT32 with -4 addend')
        need(1 <= off <= len(text) - 4 and text[off - 1:off + 4] == b'\xe8\0\0\0\0', 'unresolved direct CALL bytes')
        need(2 <= symbol < len(expected) + 2 and expected[symbol - 2]['kind'] == 1, 'import relocation target')
        relocations.append({'offset': off, 'target': expected[symbol - 2]['name'], 'addend': addend})
    need(len({r['offset'] for r in relocations}) == len(relocations), 'unique relocation offsets')
    for row in expected:
        if row['kind'] == 1:
            need(sum(r['target'] == row['name'] for r in relocations) == row['call_sites'], 'each import site multiplicity')
    return {'object': identity(raw), 'text': identity(text), 'metadata': identity(metadata),
            'section_headers': [list(x) for x in rows], 'records': observed, 'relocations': relocations,
            'relocation_type': {'number': 4, 'name': 'R_X86_64_PLT32', 'addend': -4}, 'export_spans': spans,
            'complete_file_layout_and_metadata_checked': True, 'machine_instruction_semantics_proved': False}



def ordinary_observation(abi):
    need(abi['exports'] == ['native_disk_init_brk_mlock_admission'] and abi['imports'] == []
         and abi['root_bytes'] == [192, 40960] and abi['machine_argument_words'] == 5
         and abi['result'] == 'u32' and abi['effects'] == ['read', 'trap']
         and abi['stores'] == abi['loans'] == 0, 'original closed readonly interface')
    need(abi['metadata'] == {
        'magic': 'HIALVW01', 'version': 1, 'contract_word': 1, 'stride': 320,
        'records': 1, 'bytes': 352, 'kind': 2, 'arity': 3, 'result_type': 3,
        'effects': 10, 'parameter_types': [6, 6, 1], 'call_sites': 0},
        'complete authored closed metadata')
    need([row['type'] for row in abi['parameters']] == ['readbuf', 'readbuf', 'u64'],
         'authored closed argument order')
    return {'source_sha256': abi['source_sha256'], 'metadata': {
        'source_export_order': abi['exports'], 'source_import_order': [],
        'exports': {'native_disk_init_brk_mlock_admission': {
            'parameters': [6, 6, 1], 'result': 3, 'effects': 10, 'call_sites': 0}},
        'imports': {}}}


def declarations(raw):
    return {node.name: node for node in ast.parse(raw).body if isinstance(node, ast.FunctionDef)}


def check_tree(root, expected, read, with_mode=False):
    found = {}
    for path in sorted(root.rglob('*')):
        need(not path.is_symlink(), 'no symlink evidence entry')
        if path.is_dir():
            continue
        need(stat.S_ISREG(path.stat().st_mode), 'regular whole-inventory entry')
        name = path.relative_to(root).as_posix()
        row = identity(read(path))
        found[name] = {**row, 'mode': stat.S_IMODE(path.stat().st_mode)} if with_mode else row
    need(found == expected, 'complete unchanged directory inventory: ' + str(root))
    return found


def review(output):
    read_inputs = {}
    def read(path, blob=None):
        path = path.absolute()
        need(path.is_file() and not path.is_symlink()
             and all(not parent.is_symlink() for parent in path.parents), 'regular original input')
        raw = path.read_bytes()
        found = identity(raw)
        if blob is not None:
            need(found['git_blob'] == blob, 'fixed original Git blob: ' + str(path))
        need(str(path) not in read_inputs or read_inputs[str(path)] == found, 'input changed while reading')
        read_inputs[str(path)] = found
        return raw
    own = read(Path(__file__).absolute())
    prior_reader = read(BASE / 'shared-frame-compile-evidence-work/tools/review_shared_frame_objects.py',
                        OLD_READER_BLOB)
    current_defs, original_defs = declarations(own), declarations(prior_reader)
    reused = {}
    for name in ('need', 'identity', 'source_metadata', 'object_structure'):
        left = ast.dump(current_defs[name], include_attributes=False)
        right = ast.dump(original_defs[name], include_attributes=False)
        need(left == right, 'unchanged independent pure reader definition: ' + name)
        reused[name] = hashlib.sha256(left.encode()).hexdigest()
    prohibited = {'exec', 'eval', 'compile', '__import__', 'Popen', 'CDLL', 'PyDLL',
                  'system', 'call_export', 'parse_program', 'load_analyzer'}
    for node in ast.walk(ast.parse(own)):
        if isinstance(node, ast.Call):
            name = (node.func.id if isinstance(node.func, ast.Name) else
                    node.func.attr if isinstance(node.func, ast.Attribute) else '')
            need(name not in prohibited, 'no source/model/native execution path')
    report_raw = read(RUN / 'report.json', REPORT_BLOB)
    report = json.loads(report_raw)
    need(report['schema'] == 'heptakernel.brk-mlock-original-objects.v1'
         and report['status'] == 'PASS' and report['scope'] == SCOPE
         and report['actual_original_compiler_calls'] == 4
         and report['original_toolchain_files_reread'] == 598
         and report['original_command_streams_reread_unchanged'] is True
         and report['all_inputs_reread'] is True, 'actual original compile-only receipt')
    adapter_raw = read(RUN / 'inputs/adapter.py', ADAPTER_BLOB)
    helper_raw = read(RUN / 'inputs/frame-functions.py', FRAME_HELPER_BLOB)
    audit_raw = read(BASE / 'independent-brk-mlock-compile-review/review.json', ADAPTER_REVIEW_BLOB)
    audit = json.loads(audit_raw)
    need(audit['status'] == 'STATIC_REVIEW_PASS' and audit['blocking_findings'] == []
         and audit['input_count'] == 644, 'frozen independent adapter source review')
    need(len(report['inputs']) == 43, '43 complete fixed non-toolchain inputs')
    exclusions = {
        str(BASE / 'brk-admission-compile-review/review.json'),
        str(BASE / 'brk-admission-compile-work/tools/check_disk_init_brk_data_objects.py'),
        str(BASE / 'independent-brk-mlock-compile-review/review_mlock_compile_adapter.py'),
    }
    expected_inputs = {path: value for path, value in audit['inputs'].items()
                       if '/mm-policy-payload-compile-toolchain/link-views-compiler/' not in path
                       and '/restored-frame-toolchains-49924428696/retained/' not in path
                       and path not in exclusions}
    need(len(expected_inputs) == 43 and report['inputs'] == expected_inputs,
         'unchanged exact source/input set from independent source review')
    for path, wanted in expected_inputs.items():
        need(identity(read(Path(path))) == wanted, 'complete original input bytes')
    helper_defs = declarations(helper_raw)
    adapter_defs = declarations(adapter_raw)
    extract = adapter_defs['frame_functions']
    values = {}
    for node in extract.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in ('names', 'constants'):
                values[node.targets[0].id] = ast.literal_eval(node.value)
    need(values['names'] == {'need', 'identity', 'fixed', 'canonical', 'write_new',
         'verify_toolchain', 'pure_observer', 'source_signatures', 'canonical_object', 'compiler_call'}
         and values['constants'] == {'PROFILES', 'SCALAR_SHA', 'ELF_HEADER', 'SECTION',
         'SYMBOL', 'TYPE_IDS', 'EFFECT_BITS'}, 'exact ten fixed frame definitions/seven constants')
    subprocess_sites = [node for node in ast.walk(ast.parse(adapter_raw)) if isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == 'subprocess']
    need(not subprocess_sites, 'adapter has no added direct process site')
    process_sites = [node for node in ast.walk(helper_defs['compiler_call']) if isinstance(node, ast.Call)
                     and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                     and node.func.value.id == 'subprocess']
    need(len(process_sites) == 1 and process_sites[0].func.attr == 'Popen'
         and ast.unparse(process_sites[0].args[0]) == '[str(binary)]',
         'original helper starts only the bound original compiler')
    helper_ast = {name: hashlib.sha256(ast.dump(helper_defs[name], include_attributes=False).encode()).hexdigest()
                  for name in sorted(values['names'])}
    catalog_entries = {}
    for profile, expected_blob in [('ordinary', 'e9d577d918ff9a8736c91bf307bde9dfc1f24320'),
                                   ('vm', 'b4ea2899fe0e6219beee9fe74729ef19775e1c0e')]:
        catalog = json.loads(read(RUN / ('inputs/' + profile + '-source-delivery.json'), expected_blob))
        need(len(catalog['tree_entries']) == 12 and catalog['source_model_calls'] == 0
             and catalog['compiler_calls'] == catalog['linker_calls'] == 0, 'source-only frozen catalog')
        for row in catalog['tree_entries']:
            source = read(Path(row['local_path']), row['sha'])
            snap = read(RUN / 'inputs/authored' / profile / row['path'], row['sha'])
            need(source == snap and identity(source)['sha256'] == row['sha256']
                 and len(source) == row['bytes'], 'whole authored source snapshot binding')
        catalog_entries[profile] = 12
    for name, blob, schema, field in [
        ('ordinary', '4dd43b8b9b0c12ecf4cddd04912ae96c4834c243',
         'heptakernel.brk-mlock-admission-independent-source-review.v1', 'findings'),
        ('vm', 'cfa6587694ed1a574358da3ec6782fd5aa8ac229',
         'heptakernel.brk-mlock-vm-frame-independent-static-review.v1', 'blocking_findings')]:
        reviewed = json.loads(read(RUN / ('inputs/' + name + '-source-review.json'), blob))
        need(reviewed['schema'] == schema and reviewed['status'] == 'STATIC_SOURCE_REVIEW_PASS'
             and reviewed[field] == [], 'exact frozen independent source review')
    model_raw = read(RUN / 'inputs/closed-source-model.json', '14159d9a481ea2159941e28c411a50c05fd4384b')
    model = json.loads(model_raw)
    need(model['status'] == 'PASS' and model['completed_model_calls'] == 2474
         and model['VM_route_interpreted'] is False and model['native_subject_entries'] == 0,
         'original closed-only model receipt, not rerun')
    prior_views = json.loads(read(RUN / 'inputs/original-views-receipt.json',
                                 'd14416ff0c043df0a1601db5f5aefe31740ab074'))
    selection_raw = read(RUN / 'inputs/toolchain-selection.json',
                        '096d2c18d32a473114c599f6b8db9aa8730189ad')
    selection = json.loads(selection_raw)
    need(selection['source_commit'] == '255dbe3992576596bbbf57732f1fc01cb13714db'
         and selection['run_id'] == 49768412257 and selection['artifact_id'] == 17003328898,
         'original VM qualification source lineage')
    commands = report['commands']
    labels = ['ordinary-compile-1', 'ordinary-compile-2', 'vm-compile-1', 'vm-compile-2']
    need(len(commands) == 4 and [row['label'] for row in commands] == labels,
         'all four original command rows in order')
    objects, releases = {}, {}
    for profile, config in PROFILES.items():
        state = report['profiles'][profile]
        source = read(RUN / 'inputs/authored' / profile / config['source'], config['source_blob'])
        abi_raw = read(RUN / 'inputs/authored' / profile / config['abi'], config['abi_blob'])
        abi = json.loads(abi_raw)
        normalized = ordinary_observation(abi) if profile == 'ordinary' else abi
        expected = source_metadata(source, normalized)
        functions = re.findall(rb'(?m)^fn (\w+)\(', source)
        blocks = re.findall(rb'(?m)^block (\w+)\(', source)
        calls = re.findall(rb'\bcall\([^)]*\) \{"function":"(\w+)"\}', source)
        need((len(functions), len(blocks), len(calls)) ==
             (config['functions'], config['blocks'], config['source_calls']), 'complete frozen source counts')
        need(source.endswith(b'\n') and b'\r' not in source and all(source.splitlines()),
             'canonical unchanged source syntax bytes')
        need(len([row for row in expected if row['kind'] == 2]) == config['exports']
             and len([row for row in expected if row['kind'] == 1]) == config['imports'],
             'source import/export counts')
        signatures = {kind: {row['name']: [row['parameters'], row['result'], row['effects'], row['call_sites']]
                             for row in expected if row['kind'] == tag}
                      for kind, tag in [('exports', 2), ('imports', 1)]}
        need(state['expected_signatures'] == signatures and state['source'] == identity(source)
             and state['source_abi'] == identity(abi_raw) and state['source_argument_words'] == 5,
             'report source and complete ABI signatures independently derived')
        folder = RUN / profile
        raw = read(folder / 'original.o', config['object'])
        need(len(raw) == config['object_bytes'] and state['object'] == identity(raw)
             and state['complete_outputs_identical'] is True, 'original object identity')
        observed = object_structure(raw, expected, config)
        need(state['canonical_layout'] == {
            'complete_canonical_layout_checked': True, 'complete_metadata_checked': True,
            'metadata': observed['metadata'], 'text': observed['text'],
            'export_spans': observed['export_spans']}, 'all original canonical object observations')
        if profile == 'vm':
            old_observer = state['original_profile_observer']
            need(old_observer['records'] == observed['records']
                 and old_observer['object_sha256'] == identity(raw)['sha256']
                 and old_observer['exact_privileged_imports_only'] is True
                 and old_observer['physical_ownership_proved'] is False
                 and old_observer['native_prelink_gate'] is False, 'original VM observer and scope')
        else:
            need(state['original_profile_observer'] is None
                 and state['ordinary_metadata_complete_readback'] is True, 'closed canonical metadata path')
        compiler = read(folder / 'inputs/original-compiler')
        need(len(compiler) == config['producer_bytes']
             and identity(compiler)['sha256'] == config['producer_sha256']
             and identity(compiler) == state['original_compiler'], 'exact invoked original compiler copy')
        for number in (1, 2):
            label = profile + '-compile-' + str(number)
            command = commands[labels.index(label)]
            need(command['started'] is True and command['exit_code'] == 0
                 and command['argv'] == [str(folder / 'inputs/original-compiler')]
                 and command['cwd'] == str(folder) and command['environment'] == {'PATH': '', 'LC_ALL': 'C'}
                 and command['timeout_seconds'] == 120 and command['stdin'] == identity(source),
                 'actual fixed original compiler invocation')
            out, err = read(folder / (label + '.stdout')), read(folder / (label + '.stderr'))
            need(out == raw and err == b'' and command['stdout'] == identity(out)
                 and command['stderr'] == identity(err), 'complete original repeated output and streams')
        root = Path(state['original_toolchain_root'])
        expected_files = state['original_toolchain_files']
        need(len(expected_files) == config['members'], 'full original toolchain count')
        check_tree(root, expected_files, read)
        if profile == 'ordinary':
            prior_identities = {name: {key: row[key] for key in ('bytes', 'git_blob', 'sha256')}
                                for name, row in prior_views['compiler_inputs'].items()}
            need(expected_files == prior_identities, 'old 43-file views byte inventory unchanged')
            lock = json.loads(read(root / 'inputs/compatibility/hia-link-views-toolchain-lock.json',
                                   '7e6827c207e0cb5755d9f49c5389c14a1163dc3e'))
            release = json.loads(read(root / 'report.json', '8a68197413aa12d3412e3557c551a394bc571b14'))
            need(release['status'] == 'PASS' and release['native_successor_rebuilds'] == 3
                 and release['all_four_native_executables_byte_identical'] is True
                 and release['compiler_sha256'] == lock['compiler_sha256'] == config['producer_sha256']
                 and release['producer_sha256'] == lock['native_producer_sha256'],
                 'original views qualification and lock')
        else:
            chosen = [row for row in selection['profiles'] if row['profile'] == 'vm'][0]
            wanted = {row['path'][len(chosen['archive_prefix']):]: row for row in chosen['members']}
            need(set(expected_files) == set(wanted), 'complete original VM member names')
            for name, row in expected_files.items():
                need(row['sha256'] == wanted[name]['sha256'] and row['bytes'] == wanted[name]['bytes'],
                     'original selected VM file identity')
            release = json.loads(read(root / 'report.json', '4bbf7f20bed0df37246c6076c09c791be3f3cdd8'))
            lock = json.loads(read(root / 'candidate-lock.json', '765e65820585c25c1eb308ffc884d109d7d09671'))
            qualification = json.loads(read(root / 'qualification/report.json',
                                           'd1301dc97b34fd0df71b3f2820decb5e044065c1'))
            canonical = lambda value: json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
            need(release['status'] == 'PASS' and release['released'] is True
                 and release['qualification'] == qualification and qualification['status'] == 'PASS'
                 and release['qualification_sha256'] == lock['qualification_sha256'] ==
                     identity(canonical(lock['qualification']))['sha256']
                 and release['source_inputs_sha256'] == lock['source_inputs_sha256'] ==
                     identity(canonical(release['source_inputs']))['sha256'], 'original VM stable release projections')
            need(len(release['source_inputs']) == 48 and len(release['artifacts']) == 553
                 and len(release['stages']) == 4, 'original release source/artifact/stage counts')
            for name, digest in release['source_inputs'].items():
                need(expected_files['inputs/' + name]['sha256'] == digest, 'whole original release source binding')
            for name, row in release['artifacts'].items():
                need(row == {key: expected_files[name][key] for key in ('bytes', 'sha256')},
                     'whole original release artifact binding')
        for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'):
            need(read(root / name) == compiler, 'all four original compiler images equal invoked copy')
        objects[profile] = {**observed, 'source': identity(source), 'source_ABI': identity(abi_raw),
                            'source_counts': {'functions': len(functions), 'blocks': len(blocks),
                                              'call_sites': len(calls)},
                            'compiler': identity(compiler), 'repeated_full_outputs': 2}
        releases[profile] = {'members': config['members'], 'original_compiler': identity(compiler),
                             'release': identity(read(root / 'report.json')),
                             'complete_members': expected_files}
    actual = {p.relative_to(RUN).as_posix(): {**identity(read(p)), 'mode': stat.S_IMODE(p.stat().st_mode)}
              for p in sorted(RUN.rglob('*')) if p.is_file() and p != RUN / 'report.json'}
    need(actual == report['artifacts'] and len(actual) == 47, 'complete original 47 artifacts plus raw report')
    need(not any(p.is_symlink() for p in RUN.rglob('*')), 'no linked original output members')
    for name, row in actual.items():
        need(row['mode'] == (0o500 if name in ('ordinary/inputs/original-compiler',
                                             'vm/inputs/original-compiler') else 0o600),
             'only original compiler copies executable; other outputs data')
    failure_raw = read(Path(__file__).resolve().parent / 'history/local-dispatch-observation.json',
                       TRANSPORT_BLOB)
    failure = json.loads(failure_raw)
    need(failure['status'] == 'TRANSPORT_FAILED_NO_PROCESS_RESULT'
         and failure['process_id_returned'] is False and failure['compiler_exit_or_output_observed'] is False
         and failure['compiler_PASS_claimed'] is False
         and failure['actual_compiler_invocation_count_confirmed'] is None,
         'earlier tool transport absence is not a compiler result')
    for path, wanted in read_inputs.items():
        need(identity(Path(path).read_bytes()) == wanted, 'final complete independent readback')
    result = {
        'schema': 'heptakernel.brk-mlock-original-objects-independent-review.v1', 'status': 'PASS',
        'blocking_findings': [], 'original_report': identity(report_raw),
        'original_successful_local_pipeline_count': 1, 'confirmed_original_compiler_invocations': 4,
        'independently_checked_objects': objects, 'original_toolchains': releases,
        'exact_non_toolchain_inputs': 43, 'original_toolchain_members': 598,
        'original_output_artifacts_excluding_report': 47, 'original_output_files_including_report': 48,
        'authored_snapshot_entries': catalog_entries,
        'unchanged_independent_reader_definitions': reused,
        'original_frame_helper': identity(helper_raw), 'original_frame_helper_ASTs': helper_ast,
        'independent_adapter_source_review': identity(audit_raw),
        'earlier_transport_observation': identity(failure_raw),
        'earlier_transport_observation_adds_no_compiler_PASS': True,
        'read_input_count': len(read_inputs), 'inputs': read_inputs,
        'all_inputs_final_whole_byte_readback': True,
        'reviewer': identity(own),
        'reviewer_scope': {'project_modules_imported': 0, 'compiler_invocations': 0,
                          'linker_invocations': 0, 'HIA_evaluator_entries': 0,
                          'native_prelink_entries': 0, 'provider_entries': 0,
                          'subject_entries': 0, 'native_library_loads': 0, 'guest_entries': 0},
        'limitations': ['Independent saved-source/ELF/metadata/relocation/byte and inventory review only.',
                        'No machine semantic equivalence, composed transaction, stack, current owner or MM authority proof.',
                        'No runtime activation, boot/syscall/IRQ qualification, or full Linux qualification.',
                        'The earlier closed 2474 source-model report is preserved as historical input; it was not rerun.'],
        'runtime_activation': False, 'full_linux_acceptance': 'HOLD',
    }
    raw = (json.dumps(result, sort_keys=True, indent=2) + '\n').encode()
    destination = output / 'review.json'
    try:
        with destination.open('xb') as stream:
            stream.write(raw)
        destination.chmod(0o600)
        need(destination.read_bytes() == raw, 'complete independent review report readback')
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    return result, identity(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, 'Python -I -S -B static byte reviewer')
    need(not args.output.exists(), 'fresh independent review output')
    args.output.mkdir(parents=True, mode=0o700)
    try:
        result, ident = review(args.output)
    except BaseException as exc:
        path = args.output / 'review.json'
        path.unlink(missing_ok=True)
        failure = {'schema': 'heptakernel.brk-mlock-original-objects-independent-review.v1',
                   'status': 'FAILED', 'error_type': type(exc).__name__, 'error': str(exc),
                   'reviewer_compiler_linker_HIA_provider_subject_library_guest_entries': 0}
        raw = (json.dumps(failure, sort_keys=True, indent=2) + '\n').encode()
        try:
            with path.open('xb') as stream:
                stream.write(raw)
            path.chmod(0o600)
            if path.read_bytes() != raw:
                raise ValueError('FAILED report readback')
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        raise
    print(json.dumps({'status': 'PASS', 'report': ident,
                      'original_compiler_invocations_reviewed': 4,
                      'whole_original_inputs_read': result['read_input_count'],
                      'reviewer_native_or_compiler_invocations': 0}, sort_keys=True))


if __name__ == '__main__':
    main()
