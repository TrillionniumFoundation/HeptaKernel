#!/usr/bin/env python3
"""Read two exact ET_REL objects and their retained evidence; never execute them."""
from pathlib import Path
import hashlib
import json
import re
import stat
import struct

BASE = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
RUN = BASE / 'shared-frame-original-compile-01'
OUT = BASE / 'shared-frame-compile-evidence-work'
REPORT_BLOB = '866723fbdcf630e87631e64ac2ba2677780a19f8'
ADAPTER_BLOB = '9db079c9cea596c818119c425f3d9ce5ee15a585'
SELECTION_SHA = 'b9150506d5d096eccf5ddb9f812d71669b8c17729a1ef7c74bdc71d8492dafc9'
SOURCE_REVIEW_BLOB = 'd0fae753958bd921da69016fce3ac016049f0723'
TYPE = {'u64': 1, 'u32': 3, 'readbuf': 6, 'mutbuf': 7}
EFFECT = {'read': 2, 'write': 4, 'trap': 8, 'privilege': 16}
PROFILES = {
    'vm': {'object': 'c68c65e811b9103b52701257bf2d8b0de4a69211',
           'source': 'src/disk_init_shared_vm_frame.hepta',
           'abi': 'compatibility/disk-init-shared-vm-frame-abi.json',
           'source_blob': '975bce3a9f52088cfe7e2e9dbd2a0ec1503813f3',
           'abi_blob': '7616af57bb360954c3d83ebdf753fdbc236140f9',
           'producer_sha256': 'e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b',
           'section': '.hia.vabi', 'magic': b'HIAVMW01', 'contract': 3,
           'imports': 11, 'exports': 5, 'external_calls': 19, 'members': 555,
           'terminals': {'native_disk_init_anon_publish': ([6, 7, 6], 1, 30),
                         'native_disk_init_anon_zero': ([6, 6, 6], 1, 30)}},
    'user': {'object': '5afd419583bc720cd5202812ba993143eb041694',
             'source': 'src/disk_init_shared_usercopy_frame.hepta',
             'abi': 'compatibility/disk-init-shared-usercopy-frame-abi.json',
             'source_blob': '12819922a710da924a48b6136957bd754a074a7d',
             'abi_blob': 'ac1ced41e47b7f9586980c7269c13237af792fd9',
             'producer_sha256': '8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a',
             'section': '.hia.uabi', 'magic': b'HIAUVW01', 'contract': 4,
             'imports': 19, 'exports': 2, 'external_calls': 35, 'members': 527,
             'terminals': {'native_disk_init_usercopy': ([6, 6, 7], 1, 30),
                           'native_disk_init_vm_frame': ([7, 7, 7], 3, 30)}},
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


def main():
    retained = {}
    def read(p):
        need(p.is_file() and not p.is_symlink(), 'regular input ' + str(p))
        raw = p.read_bytes()
        if p in retained:
            need(retained[p] == raw, 'input changed during read')
        retained[p] = raw
        return raw
    script_raw = read(Path(__file__))
    report_raw = read(RUN / 'report.json')
    need(identity(report_raw)['git_blob'] == REPORT_BLOB, 'exact original report')
    report = json.loads(report_raw)
    need(report['status'] == 'PASS' and report['actual_original_compiler_calls'] == 4, 'retained successful compile report')
    need(all(report['scope'][x] == 0 for x in ['static_linker_calls', 'native_subject_entries', 'native_library_loads', 'native_prelink_entries', 'providers_executed', 'guest_executions', 'privileged_subject_execution']), 'compile-only scope')
    need(report['scope']['runtime_activation'] is False, 'inactive')
    paths = list(RUN.rglob('*'))
    need(not any(p.is_symlink() for p in paths), 'no artifact symlinks')
    actual_files = {p.relative_to(RUN).as_posix() for p in paths if p.is_file()}
    need(actual_files == set(report['artifacts']) | {'report.json'} and len(report['artifacts']) == 24, 'complete 25-file set')
    for rel, want in report['artifacts'].items():
        p = RUN / rel
        need({**identity(read(p)), 'mode': stat.S_IMODE(p.stat().st_mode)} == want, 'complete artifact identity/mode')
    need(identity(read(RUN / 'inputs/adapter.py'))['git_blob'] == ADAPTER_BLOB, 'executed adapter snapshot')
    need(identity(read(RUN / 'inputs/independent-source-review.json'))['git_blob'] == SOURCE_REVIEW_BLOB, 'source review snapshot')
    selection_raw = read(RUN / 'inputs/selection.json')
    need(identity(selection_raw)['sha256'] == SELECTION_SHA, 'fixed original selection')
    selection = json.loads(selection_raw)
    need((selection['source_commit'], selection['run_id'], selection['artifact_id']) == ('255dbe3992576596bbbf57732f1fc01cb13714db', 49768412257, 17003328898), 'original release lineage')
    for name, want in report['inputs'].items():
        p = RUN / 'inputs/source' / name if name.startswith(('src/', 'compatibility/')) else RUN / 'inputs' / name
        need(identity(read(p)) == want, 'saved compile input')
    need([c['label'] for c in report['commands']] == ['vm-compile-1', 'vm-compile-2', 'user-compile-1', 'user-compile-2'], 'four original processes order')
    objects = {}
    toolchains = {}
    for profile, config in PROFILES.items():
        state = report['profiles'][profile]
        folder = RUN / profile
        source = read(RUN / 'inputs/source' / config['source'])
        abi_raw = read(RUN / 'inputs/source' / config['abi'])
        need(identity(source)['git_blob'] == config['source_blob'] and identity(abi_raw)['git_blob'] == config['abi_blob'], 'frozen source/ABI')
        need(state['source'] == identity(source) and state['abi'] == identity(abi_raw), 'report source/ABI binding')
        expected = source_metadata(source, json.loads(abi_raw))
        need(sum(x['kind'] == 2 for x in expected) == config['exports'] and sum(x['kind'] == 1 for x in expected) == config['imports'], 'source metadata counts')
        compiler = read(folder / 'inputs/original-compiler')
        need(identity(compiler) == state['original_compiler'] and identity(compiler)['sha256'] == config['producer_sha256'], 'exact invoked original producer')
        raw = read(folder / 'original.o')
        need(identity(raw)['git_blob'] == config['object'], 'exact original object')
        for number in [1, 2]:
            label = profile + '-compile-' + str(number)
            row = next(x for x in report['commands'] if x['label'] == label)
            stdout, stderr = read(folder / (label + '.stdout')), read(folder / (label + '.stderr'))
            need(stdout == raw and stderr == b'', 'two complete original outputs, empty original stderr')
            need(row['stdout'] == identity(stdout) and row['stderr'] == identity(stderr) and row['stdin'] == identity(source), 'command stream identities')
            need(row['started'] is True and row['exit_code'] == 0 and row['timeout_seconds'] == 120, 'actual retained process outcome')
            need(row['argv'] == [str(folder / 'inputs/original-compiler')] and row['cwd'] == str(folder) and row['environment'] == {'PATH': '', 'LC_ALL': 'C'}, 'exact original executable/argv/environment')
        observed = object_structure(raw, expected, config)
        need(observed['object'] == state['object'], 'reported whole object')
        for key in ['text', 'metadata', 'export_spans']:
            need(observed[key] == state['canonical_layout'][key], 'reported whole field ' + key)
        note = state['original_profile_observation']
        need(observed['records'] == note['records'] and observed['relocations'] == note['relocations'], 'every original observer record/relocation')
        need(observed['text']['sha256'] == note['text_sha256'] and observed['text']['bytes'] == note['text_bytes'], 'complete text identity')
        need(note['native_prelink_gate'] is False and note['physical_ownership_proved'] is False and state['full_native_harness_imported'] is False, 'no execution/gate credit')
        selected = next(x for x in selection['profiles'] if x['profile'] == profile)
        root = Path(state['original_toolchain_root'])
        original_paths = list(root.rglob('*'))
        need(not any(p.is_symlink() for p in original_paths), 'original toolchain symlink')
        actual = {p.relative_to(root).as_posix() for p in original_paths if p.is_file()}
        rows = {x['path'][len(selected['archive_prefix']):]: x for x in selected['members']}
        need(actual == set(rows) == set(state['original_toolchain_files']) and len(rows) == config['members'], 'complete original 555/527 members')
        native_ids = {}
        for name, row in rows.items():
            entry = identity(read(root / name))
            need(entry['sha256'] == row['sha256'] and entry['bytes'] == row['bytes'] and entry == state['original_toolchain_files'][name], 'original toolchain member')
            native_ids[name] = entry
        release = json.loads(retained[root / 'report.json'])
        qualification = json.loads(retained[root / 'qualification/report.json'])
        lock = json.loads(retained[root / 'candidate-lock.json'])
        need(release['status'] == qualification['status'] == 'PASS' and release['released'] is True, 'original released qualification')
        need(release['qualification'] == qualification and release['compiler_sha256'] == lock['compiler_sha256'] == config['producer_sha256'], 'release compiler/qualification binding')
        need(all(native_ids[name]['sha256'] == config['producer_sha256'] for name in ['compiler', 'compiler-seed', 'compiler-rebuilt-1', 'compiler-rebuilt-2']), 'four original identical generations')
        need(state['original_toolchain_reread_unchanged'] is True, 'producer reread receipt')
        objects[profile] = observed
        toolchains[profile] = {'members': len(rows), 'all_member_bytes_reread_equal': True,
                               'release_report': identity(retained[root / 'report.json']),
                               'qualification_report': identity(retained[root / 'qualification/report.json']),
                               'candidate_lock': identity(retained[root / 'candidate-lock.json']),
                               'original_compiler': identity(compiler),
                               'complete_inventory_sha256': identity((json.dumps(native_ids, sort_keys=True, separators=(',', ':'))).encode())['sha256']}
    for path, raw in retained.items():
        need(path.read_bytes() == raw, 'final complete readback ' + str(path))
    need({p.relative_to(RUN).as_posix() for p in RUN.rglob('*') if p.is_file()} == actual_files, 'final original artifact set')
    result = {'schema': 'heptakernel.shared-frame-original-objects-independent-static-review.v1', 'status': 'PASS',
              'original_compile_report': {'path': str(RUN / 'report.json'), **identity(report_raw)},
              'review_script': identity(script_raw), 'original_artifact_files': 25,
              'original_artifacts_payload_bytes': sum(len(retained[RUN / p]) for p in actual_files),
              'objects': objects, 'original_toolchain_verification': toolchains,
              'input_files_reread_at_end': len(retained), 'all_inputs_and_original_outputs_reread_unchanged': True,
              'retained_actual_original_compiler_calls': 4, 'actual_compiler_outcomes_observed_by': 'root original run; independently bound here to all retained streams and receipts',
              'reviewer_operations': {'adapter_imports': 0, 'original_observer_imports_or_calls': 0,
                                     'compiler_calls': 0, 'linker_calls': 0, 'objdump_calls': 0,
                                     'native_subject_entries': 0, 'native_library_loads': 0,
                                     'native_prelink_entries': 0, 'provider_entries': 0, 'guest_executions': 0},
              'wording_correction': {'earlier_review': 'ef46ca9d611e29354d07ec8ecbf9cdb644d02c4b',
                                     'earlier_prose': 'PC32 kind/addend -4',
                                     'exact_checked_encoding': 'ELF x86_64 relocation type 4 is R_X86_64_PLT32; type 2 is R_X86_64_PC32. The original observer and adapter always checked numeric type 4 and addend -4.',
                                     'object_or_checker_bytes_changed': False},
              'limitations': ['Static original ET_REL structure, source/receipt custody and deterministic compile output only.',
                              'No instruction semantics proof, provider resolution, link, prelink gate, whole graph stack or execution qualification.',
                              'No physical ownership, current-task/MM authority or default runtime activation.',
                              'No independent outer stdout/stderr files were captured; parent observed outer exit 0 and a combined PASS JSON. No empty outer stream is invented.'],
              'runtime_activation': False, 'full_linux_acceptance': 'HOLD'}
    output = OUT / 'independent-object-review.json'
    raw = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
    with output.open('xb') as stream:
        stream.write(raw)
    need(output.read_bytes() == raw, 'final review readback')
    print(json.dumps({'path': str(output), **identity(raw), 'status': 'PASS', 'compiler_calls': 0}, sort_keys=True))


if __name__ == '__main__':
    main()
