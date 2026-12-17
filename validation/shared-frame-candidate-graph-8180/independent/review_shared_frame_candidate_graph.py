#!/usr/bin/env python3
"""Independently read exact saved candidate bytes; never execute the graph."""
from pathlib import Path
import ast
import hashlib
import json
import re
import struct
import zipfile

ROOT = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
CHECKER = ROOT / 'shared-frame-graph-work/tools/check_disk_init_shared_frame_graph.py'
REPORT = ROOT / 'shared-frame-candidate-graph-01/report.json'
OUTPUT = ROOT / 'independent-cross-reviews/shared-frame-graph-independent-review.json'
CHECKER_SHA = '20154e4d7fae1145cba643c66841f4fd75204919fcec68c9d61288046893cb8f'
REPORT_SHA = 'b636ec090cb009d9941ba49a98d6c35f820a2240c268c480f9a4df4ace472307'
RETIRED = {60, 61, 63, 69, 75, 76}
PROFILES = {'.hia.abi': (b'HIALVW01', 1), '.hia.vabi': (b'HIAVMW01', 3),
            '.hia.uabi': (b'HIAUVW01', 4), '.hia.aabi': (b'HIAACW01', 5)}
TERMINALS = {'native_disk_init_anon_publish': ([6, 7, 6], 1, 30),
             'native_disk_init_anon_zero': ([6, 6, 6], 1, 30),
             'native_disk_init_usercopy': ([6, 6, 7], 1, 30)}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def file_identity(path):
    require(path.is_file() and not path.is_symlink(), 'nonregular input: ' + str(path))
    size = path.stat().st_size
    h, g = hashlib.sha256(), hashlib.sha1(b'blob ' + str(size).encode() + b'\0')
    with path.open('rb') as stream:
        count = 0
        while chunk := stream.read(1024 * 1024):
            count += len(chunk)
            h.update(chunk)
            g.update(chunk)
    require(count == size, 'input size changed')
    return {'bytes': size, 'sha256': h.hexdigest(), 'git_blob': g.hexdigest()}


def decode_object(raw, original_native=False):
    """Independent struct-based ET_REL parser, not the checked tool's elf()."""
    require(len(raw) >= 64, 'short ELF')
    h = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    require(h[0] == b'\x7fELF\x02\x01\x01' + bytes(9), 'ELF identity')
    require(h[1:6] == (1, 62, 1, 0, 0) and h[7:12] == (0, 64, 0, 0, 64), 'ET_REL header')
    require(h[12] in ((7,) if original_native else (6, 8)) and 0 < h[13] < h[12]
            and h[6] + h[12] * 64 == len(raw), 'ELF section table')
    records = [struct.unpack_from('<IIQQQQIIQQ', raw, h[6] + i * 64) for i in range(h[12])]
    require(records[0] == (0,) * 10, 'null section')
    for row in records:
        require(row[4] <= len(raw) and row[5] <= len(raw) - row[4], 'section extent')
    shstr = records[h[13]]
    names = raw[shstr[4]:shstr[4] + shstr[5]]

    def string(table, at):
        require(0 <= at < len(table), 'string offset')
        end = table.find(b'\0', at)
        require(end >= at, 'unterminated string')
        return table[at:end].decode('ascii')

    sections = {}
    for i, row in enumerate(records):
        name = string(names, row[0])
        require(name not in sections, 'duplicate section name')
        sections[name] = {'index': i, 'type': row[1], 'flags': row[2], 'addr': row[3],
                          'offset': row[4], 'size': row[5], 'link': row[6], 'info': row[7],
                          'align': row[8], 'stride': row[9], 'data': raw[row[4]:row[4] + row[5]]}
    require({'.text', '.symtab', '.strtab', '.shstrtab'} <= set(sections), 'ELF tables')
    text, sym, st = sections['.text'], sections['.symtab'], sections['.strtab']
    require(text['index'] == 1 and text['type'] == 1 and text['flags'] == 6, 'text geometry')
    require(sym['type'] == 2 and sym['stride'] == 24 and sym['size'] % 24 == 0
            and sym['link'] == st['index'] and st['type'] == 3, 'symbol table geometry')
    symbols, named = [], {}
    for at in range(0, sym['size'], 24):
        n, info, other, section, value, size = struct.unpack_from('<IBBHQQ', sym['data'], at)
        name = string(st['data'], n)
        row = {'name': name, 'info': info, 'other': other, 'section': section, 'value': value, 'size': size}
        symbols.append(row)
        if name:
            require(name not in named, 'duplicate symbol name')
            named[name] = row
    require(symbols[0] == {'name': '', 'info': 0, 'other': 0, 'section': 0, 'value': 0, 'size': 0}, 'null symbol')
    exports = {n: s for n, s in named.items() if s['section'] != 0 and s['info'] >> 4 == 1}
    require(exports and all(s['section'] == 1 and s['info'] == 18 and s['other'] == 0
                           and 0 < s['size'] <= text['size'] - s['value'] for s in exports.values()), 'export extents')
    relocations = []
    for name, sec in sections.items():
        if sec['type'] not in (4, 9):
            continue
        require(name == '.rela.text' and sec['type'] == 4 and sec['stride'] == 24
                and sec['size'] % 24 == 0 and sec['link'] == sym['index'] and sec['info'] == 1, 'relocation section')
        for at in range(0, sec['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', sec['data'], at)
            symbol_index, kind = info >> 32, info & 0xffffffff
            require(kind == 4 and addend == -4 and 0 < symbol_index < len(symbols), 'R_X86_64_PLT32 identity')
            target = symbols[symbol_index]
            require(target['info'] == 18 and target['other'] == 0 and target['section'] == 0
                    and target['value'] == target['size'] == 0, 'relocation undefined function')
            require(1 <= offset <= text['size'] - 4 and text['data'][offset - 1] == 0xe8
                    and text['data'][offset:offset + 4] == bytes(4), 'original CALL operand')
            relocations.append({'offset': offset, 'name': target['name'], 'addend': addend})
    require(len({r['offset'] for r in relocations}) == len(relocations), 'duplicate relocation offsets')
    meta_names = [n for n in sections if n.startswith('.hia.')]
    require(len(meta_names) <= 1 and set(meta_names) <= set(PROFILES), 'metadata profile')
    imports, declared_exports = {}, {}
    if meta_names:
        section = meta_names[0]
        data = sections[section]['data']
        magic, tag = PROFILES[section]
        require(len(data) >= 32 and data[:8] == magic, 'metadata magic')
        version, count, stride = struct.unpack_from('<3Q', data, 8)
        require(version == 1 and stride == 320 and len(data) == 32 + 320 * count, 'complete metadata')
        for index in range(count):
            at = 32 + index * 320
            kind, n, arity, result, effects = struct.unpack_from('<5Q', data, at)
            params = list(struct.unpack_from('<16Q', data, at + 40))
            symbol_index, calls, contract = struct.unpack_from('<3Q', data, at + 296)
            require(kind in (1, 2) and 0 < n <= 127 and arity <= 16 and contract == tag, 'metadata record header')
            require(params[arity:] == [0] * (16 - arity) and set(params[:arity]) <= {1, 6, 7}
                    and result in (1, 3) and effects in (10, 14, 30)
                    and sum(2 if p in (6, 7) else 1 for p in params[:arity]) <= 6, 'metadata types/effects')
            name = data[at + 168:at + 168 + n].decode('ascii')
            require(re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', name) and data[at + 168 + n:at + 296] == bytes(128 - n), 'metadata name/padding')
            require(2 <= symbol_index < len(symbols) and name not in imports and name not in declared_exports, 'metadata index/uniqueness')
            symbol = symbols[symbol_index]
            require(symbol['name'] == name and symbol['info'] == 18 and symbol['other'] == 0, 'metadata symbol')
            if kind == 1:
                require(symbol['section'] == 0 and symbol['value'] == symbol['size'] == 0
                        and calls == sum(r['name'] == name for r in relocations), 'import call count')
                target = imports
            else:
                require(name in exports and calls == 0, 'export metadata')
                target = declared_exports
            target[name] = {'parameters': params[:arity], 'result': result, 'effects': effects,
                            'calls': calls, 'contract': contract, 'symbol': symbol_index}
        require(set(imports) == {n for n, s in named.items() if s['section'] == 0}
                and set(declared_exports) == set(exports), 'complete metadata names')
    else:
        require(not relocations and not any(s['section'] == 0 for s in named.values()), 'untyped imports')
    return {'identity': identity(raw), 'text': identity(text['data']), 'exports': exports,
            'metadata': {'section': meta_names[0] if meta_names else None, 'imports': imports,
                         'exports': declared_exports, 'relocations': relocations}}, text['data']


def main():
    require(not OUTPUT.exists(), 'fresh review output required')
    ledger = {}

    def read(path, expected=None):
        path = Path(path)
        raw = path.read_bytes()
        got = identity(raw)
        require(path.is_file() and not path.is_symlink(), 'nonregular file')
        if expected is not None:
            require(got == expected if isinstance(expected, dict) else got['sha256'] == expected, 'identity: ' + str(path))
        ledger[str(path)] = got
        return raw

    checker_raw, report_raw = read(CHECKER, CHECKER_SHA), read(REPORT, REPORT_SHA)
    reviewer_raw = read(Path(__file__))
    earlier_attempt = {'kind': 'independent reviewer parser refusal', 'exit_status': 1,
                       'reason': 'Reviewer initially applied the named candidate 6/8-section layout to the separately pinned original pre-rename 7-section objects. The corrected parser keeps the candidate limit and separately requires exactly 7 sections for those two originals.',
                       'candidate_object_or_compiler_failure': False, 'subject_entries': 0,
                       'files': {}}
    for suffix in ('py', 'stdout', 'stderr'):
        path = OUTPUT.parent / ('graph-review-attempt-01.' + suffix)
        earlier_attempt['files'][str(path)] = identity(read(path))
    checker_ast = ast.parse(checker_raw)
    imports = {n.names[0].name for n in checker_ast.body if isinstance(n, (ast.Import, ast.ImportFrom))}
    require(imports == {'Path', 'argparse', 'ast', 'hashlib', 'json', 're', 'struct', 'zipfile'}, 'checked tool imports changed')
    report = json.loads(report_raw)
    require(report['status'] == 'PASS' and report['schema'] == 'heptakernel.shared-frame-candidate-graph.v1', 'graph report')
    for path, expected in report['original_inputs'].items():
        require(file_identity(Path(path)) == expected, 'original input identity')
        ledger[path] = expected
    require(len(report['original_inputs']) == 118, 'input count')
    parsed, texts, rows = {}, {}, {}
    for row in report['candidate_objects'] + report['retired_original_objects']:
        require(row['label'] not in rows, 'duplicate object label')
        raw = read(row['original_path'], row['identity'])
        observed, text = decode_object(raw)
        require(observed == {k: row[k] for k in observed}, 'reported object structure: ' + row['label'])
        parsed[row['label']], texts[row['label']], rows[row['label']] = observed, text, row
    require(len(rows) == 99, '99 distinct old and added objects')
    candidate = report['candidate_objects']
    require(len(candidate) == 93 and len({r['identity']['sha256'] for r in candidate}) == 93, '93 unique objects')
    require({r['original_index'] for r in report['retired_original_objects']} == RETIRED, 'exact retired indices')
    require({r['original_index'] for r in candidate if r['origin'] == 'original90'} == set(range(90)) - RETIRED, '84 retained originals')
    for row in candidate:
        name = 'objects/' + row['label'] + '.o'
        require(report['object_artifacts'][name] == row['identity'], 'artifact mapping')
        require(read(REPORT.parent / name, row['identity']) == Path(row['original_path']).read_bytes(), 'sealed object bytes')
        require((REPORT.parent / name).stat().st_mode & 0o777 == 0o600, 'sealed object mode')
    require(set(report['object_artifacts']) == {'objects/' + r['label'] + '.o' for r in candidate}, 'complete artifact set')
    require({str(p.relative_to(REPORT.parent)) for p in REPORT.parent.rglob('*') if p.is_file()}
            == set(report['object_artifacts']) | {'report.json'}, 'complete output directory')

    selection_path = ROOT / 'original-runtime-objects-49931142947/selection.json'
    selection = json.loads(read(selection_path, report['original_inputs'][str(selection_path)]))
    archive_path = Path('/tmp/heptakernel-8180/runtime90-qualified-readback-49904942363.zip')
    with zipfile.ZipFile(archive_path) as archive:
        native_raw = archive.read('retained/disk-init-runtime/current/report.json')
    native_id = identity(native_raw)
    require(native_id['bytes'] == selection['source_build_report']['bytes']
            and native_id['sha256'] == selection['source_build_report']['sha256'], 'original runtime report binding')
    original_report = json.loads(native_raw)
    original_native = original_report['native']
    require(original_report['status'] == 'BUILT' and original_report['native_linked_object_count'] == 90, 'original runtime receipt')
    require(len(selection['members']) == len(original_native['object_paths']) == len(original_native['object_sha256']) == 90, 'original selection count')
    for index, member in enumerate(selection['members']):
        require(member['index'] == index
                and original_native['object_paths'][index] == selection['source_absolute_prefix'] + member['path']
                and original_native['object_sha256'][index] == member['sha256'], 'selection versus original runtime inventory')
        row = rows['original-' + str(index).zfill(2)]
        require(row['identity']['bytes'] == member['bytes'] and row['identity']['sha256'] == member['sha256'], 'restored original inventory')

    deduplications = []
    provider_path = ROOT / 'shared-vm-provider-original-readback-verified/readback.json'
    provider_receipt = json.loads(read(provider_path, report['original_inputs'][str(provider_path)]))
    require(provider_receipt['status'] == 'PASS' and provider_receipt['binary_execution_count'] == 0, 'provider receipt scope')
    for item in provider_receipt['provider_objects']:
        source = provider_path.parent / 'retained' / item['archive_member']
        raw = read(source, item['identity'])
        matches = [r for r in candidate if r['identity'] == item['identity']]
        require(len(matches) == 1 and parsed[matches[0]['label']]['text'] == item['text'], 'provider unique byte match')
        if item['identical_original90_index'] is not None:
            require(matches[0]['original_index'] == item['identical_original90_index'], 'provider original index')
            deduplications.append({'archive_member': item['archive_member'], 'retained_label': matches[0]['label']})
    require(deduplications == report['exact_provider_deduplications'] and len(deduplications) == 5, 'five exact provider deduplications')

    terminal_reviews = {}
    for key, prefix, export in [('heap', 'brk-publish-native', 'native_disk_init_anon_publish'),
                                ('transfer', 'shared-usercopy-transfer-native', 'native_disk_init_usercopy')]:
        component_root = ROOT / 'v2-provider-original-readback' / key
        receipt_path = component_root / 'readback.json'
        receipt = json.loads(read(receipt_path, report['original_inputs'][str(receipt_path)]))
        build_path = component_root / 'retained/build' / prefix / 'report.json'
        build_raw = read(build_path, report['original_inputs'][str(build_path)])
        require(identity(build_raw) == receipt['build_report'], 'component full report identity')
        caller = json.loads(build_raw)['caller']
        bound = receipt['bound_objects'][export]
        candidate_row = rows['shared-' + key]
        require(bound['identity'] == candidate_row['identity'] and bound['text'] == candidate_row['text'], 'terminal receipt object')
        original_path = component_root / 'retained' / caller['native']['path'].removeprefix('/__w/HeptaKernel/HeptaKernel/')
        original_raw = read(original_path)
        require(len(original_raw) == caller['native']['bytes'] and identity(original_raw)['sha256'] == caller['native']['sha256'], 'original terminal object identity')
        original, original_text = decode_object(original_raw, original_native=True)
        require(original_text == texts['shared-' + key], 'whole original terminal text')
        symbol = candidate_row['exports'][export]
        binding = caller['native_binding']
        require(binding['renamed_sha256'] == candidate_row['identity']['sha256']
                and binding['object_sha256'] == identity(original_raw)['sha256']
                and binding['text_sha256'] == candidate_row['text']['sha256']
                and binding['text_bytes'] == candidate_row['text']['bytes']
                and binding['entry_offset'] == symbol['value'] and binding['export'] == export
                and binding['relocations'] == 0, 'terminal rename/text/entry binding')
        expected = {'identity': candidate_row['identity'], 'text': candidate_row['text'],
                    'source': caller['source'], 'entry_offset': symbol['value'],
                    'binding_origin': str(build_path), 'original_text_reread': True}
        require(report['terminal_byte_bindings'][export] == expected, 'reported terminal binding')
        terminal_reviews[export] = {'object': candidate_row['identity'], 'original_object': identity(original_raw),
                                    'complete_text': candidate_row['text'], 'entry_offset': symbol['value'],
                                    'source_identity_provenance': 'fixed original build receipt; no source execution'}
    zero = original_native['anon_coordinator']['privileged']['standalone']['zero']
    zerorow = rows['original-62']
    require(zerorow['identity']['sha256'] == zero['object_sha256'] == zero['native_binding']['renamed_sha256']
            and zerorow['text']['sha256'] == zero['native_binding']['text_sha256']
            and zerorow['text']['bytes'] == zero['native_binding']['text_bytes']
            and zerorow['exports']['native_disk_init_anon_zero']['value'] == zero['native_binding']['entry_offset'], 'original zero binding')
    expected_zero = {'identity': zerorow['identity'], 'text': zerorow['text'], 'source': zero['source'],
                     'entry_offset': zero['native_binding']['entry_offset'], 'binding_origin': native_id,
                     'unchanged_original90_object': True, 'original_pre_rename_object_reread': False}
    require(report['terminal_byte_bindings']['native_disk_init_anon_zero'] == expected_zero, 'original zero report scope')
    terminal_reviews['native_disk_init_anon_zero'] = expected_zero
    del original_report, original_native, native_raw

    plan_root = ROOT / 'v2-provider-original-readback/plan'
    plan_receipt = json.loads(read(plan_root / 'readback.json', report['original_inputs'][str(plan_root / 'readback.json')]))
    ownership = plan_receipt['bound_objects']['ownership']
    ownership_raw = read(plan_root / 'retained' / ownership['archive_member'], ownership['identity'])
    require(ownership_raw == Path(rows['shared-provider-86']['original_path']).read_bytes(), 'same combined-owner object across provider components')
    definitions = {}
    for row in candidate:
        for name in row['exports']:
            require(name not in definitions, 'duplicate graph export')
            definitions[name] = row
    derived_bindings = []
    cross_profiles = []
    for row in candidate:
        for name, declaration in parsed[row['label']]['metadata']['imports'].items():
            require(name in definitions, 'undefined import')
            provider = definitions[name]
            provider_metadata = parsed[provider['label']]['metadata']
            signature = (declaration['parameters'], declaration['result'], declaration['effects'])
            if name in provider_metadata['exports']:
                exported = provider_metadata['exports'][name]
                require(signature == (exported['parameters'], exported['result'], exported['effects']), 'signature mismatch')
                kind = 'exact-metadata-signature'
                if declaration['contract'] != exported['contract']:
                    cross_profiles.append({'caller': row['label'], 'provider': provider['label'], 'name': name,
                                           'caller_contract': declaration['contract'], 'provider_contract': exported['contract']})
            else:
                require(name in TERMINALS and signature == TERMINALS[name]
                        and report['terminal_byte_bindings'][name]['identity'] == provider['identity'], 'terminal signature/object')
                kind = 'exact-original-terminal-object'
            sites = [r for r in parsed[row['label']]['metadata']['relocations'] if r['name'] == name]
            derived_bindings.append({'caller': row['label'], 'name': name, 'provider': provider['label'],
                                     'signature': declaration, 'binding': kind, 'actual_CALL_relocations': sites})
    key = lambda r: (r['caller'], r['name'])
    require(sorted(derived_bindings, key=key) == sorted(report['import_bindings'], key=key), 'all actual import bindings')
    calls = sum(len(r['actual_CALL_relocations']) for r in derived_bindings)
    require(len(definitions) == report['unique_exports'] == 102 and len(derived_bindings) == report['import_record_count'] == 93
            and calls == report['actual_external_CALL_relocations'] == 130, 'graph totals')
    require(report['duplicate_exports'] == report['undefined_imports'] == [], 'graph refusal lists')
    require(all(report[k] == 0 for k in ('compiler_calls', 'linker_calls', 'subject_entries', 'library_loads', 'guest_executions', 'native_prelink_executions')), 'execution scope')
    require(all(report[k] is False for k in ('assembly_object_included', 'whole_assembly_callsite_binding', 'runtime_activation',
                                           'full_integrated_stack_proved', 'current_task_authority_qualified', 'physical_transactions_qualified',
                                           'original_native_profile_gates_modified')) and report['full_linux_acceptance'] == 'HOLD', 'qualification scope')
    for path, expected in ledger.items():
        require(file_identity(Path(path)) == expected, 'final input readback: ' + path)
    out = {'schema': 'heptakernel.shared-frame-candidate-graph-independent-review.v1', 'status': 'PASS',
           'reviewed_checker': identity(checker_raw), 'reviewed_report': identity(report_raw),
           'reviewer_script': identity(reviewer_raw), 'source_code_imported_or_executed': False,
           'earlier_review_attempt': earlier_attempt,
           'source_code_review': {'all_checker_functions_read': True, 'pure_original_elf_AST_only': True,
                                  'saved_inputs_and_artifacts_exact_bytes_verified': True,
                                  'relocation_kind': 'R_X86_64_PLT32 (4), addend -4, E8 plus untouched zero operand',
                                  'signature_components': ['parameters', 'result', 'effects'],
                                  'contract_tags_remain_distinct': True},
           'independent_parser': 'new struct-based ELF/symbol/metadata/relocation parser; no checker or native-gate import',
           'original_runtime_report': native_id, 'original_runtime_selection': ledger[str(selection_path)],
           'actual_original_inputs_reread': len(report['original_inputs']), 'all_review_inputs': ledger,
           'review_input_count': len(ledger), 'all_review_inputs_reread': True,
           'objects_parsed': len(rows), 'original_objects': 90, 'retained_original_objects': 84,
           'retired_original_indices': sorted(RETIRED), 'candidate_objects': 93, 'new_or_v2_objects': 9,
           'unique_exports': len(definitions), 'import_records': len(derived_bindings), 'external_CALL_relocations': calls,
           'sealed_object_files': len(candidate), 'sealed_object_mode': '0600',
           'whole_output_directory_files': 94, 'exact_provider_deduplications': deduplications,
           'combined_owner_cross_component_byte_identity': True, 'terminal_bindings': terminal_reviews,
           'cross_profile_signature_bindings': cross_profiles, 'independent_bindings': derived_bindings,
           'limitations': [
               'Static complete-object/signature/relocation evidence only; not native prelink gate execution.',
               'Distinct profile tags may bind the same declared parameter/result/effect signature; this does not claim a unified profile gate.',
               'No assembly object, actual boot or callback relocation, caller stack debt, privileged operation, or return path is qualified.',
               'No seed, PID1 owner or actual source of live MM authority is added or activated by this 93-object graph.',
               'Original zero is bound to the unchanged qualified original90 object and its fixed runtime receipt; its pre-rename object is not independently reread here.',
               'Compiler correctness and machine semantics are not newly proved by structural ELF analysis.'
           ], 'findings': [], 'blocking_findings': [], 'compiler_calls': 0, 'linker_calls': 0,
           'graph_checker_executions': 0, 'native_prelink_executions': 0, 'subject_entries': 0,
           'library_loads': 0, 'guest_executions': 0, 'runtime_activation': False, 'full_linux_acceptance': 'HOLD'}
    raw = (json.dumps(out, indent=2, sort_keys=True) + '\n').encode()
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open('xb') as stream:
        stream.write(raw)
    OUTPUT.chmod(0o600)
    if OUTPUT.read_bytes() != raw:
        OUTPUT.unlink()
        raise ValueError('review output reread failed')
    print(json.dumps({'status': 'PASS', 'review': str(OUTPUT), 'identity': identity(raw),
                      'objects': 93, 'exports': 102, 'imports': 93, 'CALL_relocations': 130,
                      'subject_entries': 0}))


if __name__ == '__main__':
    main()
