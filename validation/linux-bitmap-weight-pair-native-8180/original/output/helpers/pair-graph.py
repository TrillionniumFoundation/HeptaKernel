#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Inspect the exact candidate HIA object graph without loading or entering it.

This is an offline byte/signature/relocation observation. It neither replaces
the native profile gates nor qualifies roots, physical operations or runtime.
"""
from pathlib import Path, PurePosixPath
import argparse
import ast
import hashlib
import json
import re
import struct
import zipfile

SELECTION_SHA = 'bc19edf8e170920ac5af961d9df29c7b2a0d4424b89e66fa4af996859c1d8ddd'
FRAME_REPORT_SHA = '75a773036d62ad7f44012320645599268e104e940422a1062f50e03af32bff32'
PROVIDER_READBACK_SHA = '60189dda31e584b2f894929060cd1100ddf12220cc5ee5002d3d39f9921137ad'
REFERENCE_ARCHIVE_SHA = '239451e223b19265ae78d7b2ce6d02ab33fb5dc0ef3f202443a4415743748ae4'
REFERENCE_REPORT_SHA = '437890afc70866b9ee660ef33b750562e561dbdd47f952d586b982715207edbd'
SCALAR_SHA = 'a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7'
REMOVED = {
    60: ['native_disk_init_anon_ownership'],
    61: ['native_disk_init_anon_publish'],
    63: ['native_disk_init_anon_init', 'native_disk_init_anon_syscall', 'native_disk_init_vm_frame'],
    69: ['native_disk_init_usercopy_plan'],
    75: ['native_disk_init_usercopy_frame'],
    76: ['native_disk_init_usercopy'],
}
COMPONENTS = {
    'heap': ('brk-publish-native', 'ebf6ecafde154f15e1fc4af61062147030347446a979a6aac42cf5eb351941e7'),
    'plan': ('shared-usercopy-host/native', 'ad4412b30ca2c90608e79b8a304cfa6dbd63fc7050360466e13bf7f89ecf36ba'),
    'transfer': ('shared-usercopy-transfer-native', 'bc985f5ed82a7d24896dcdd52ecbb11ab4fdd410a38239fe5b0549adc5f7a0db'),
}
PROFILE = {'.hia.abi': (b'HIALVW01', 1), '.hia.vabi': (b'HIAVMW01', 3),
           '.hia.uabi': (b'HIAUVW01', 4), '.hia.aabi': (b'HIAACW01', 5)}
TERMINALS = {
    'native_disk_init_anon_publish': ([6, 7, 6], 1, 30),
    'native_disk_init_anon_zero': ([6, 6, 6], 1, 30),
    'native_disk_init_usercopy': ([6, 6, 7], 1, 30),
}


def need(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def fixed(path, digest):
    need(path.is_file() and not path.is_symlink(), 'nonregular input: ' + str(path))
    raw = path.read_bytes()
    need(identity(raw)['sha256'] == digest, 'input differs: ' + str(path))
    return raw


def relative(name):
    path = PurePosixPath(name)
    need(name and not path.is_absolute() and '..' not in path.parts and '\\' not in name, 'unsafe path')
    return name


def save(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(0o600)
    need(path.read_bytes() == raw, 'output changed')


def metadata(obj):
    sections, symbols = obj['sections'], obj['symbols']
    names = [name for name in sections if name.startswith('.hia.')]
    need(len(names) <= 1 and all(name in PROFILE for name in names), 'metadata profile')
    imports, exports = {}, {}
    relocations = []
    text = sections['.text']['data']
    for name, section in sections.items():
        if section['type'] not in (4, 9):
            continue
        need(name == '.rela.text' and section['type'] == 4 and section['stride'] == 24
             and section['info'] == sections['.text']['index']
             and section['link'] == sections['.symtab']['index']
             and section['size'] % 24 == 0, 'relocation section')
        for at in range(0, section['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', section['data'], at)
            symbol_index, kind = info >> 32, info & 0xffffffff
            need(kind == 4 and addend == -4 and 0 < symbol_index < len(obj['records']), 'relocation identity')
            symbol = obj['records'][symbol_index]
            need(symbol['section'] == 0 and symbol['info'] == 18 and symbol['value'] == symbol['size'] == 0,
                 'relocation import symbol')
            need(1 <= offset <= len(text) - 4 and text[offset - 1] == 0xe8 and text[offset:offset + 4] == bytes(4),
                 'complete direct CALL relocation operand')
            relocations.append({'offset': offset, 'name': symbol['name'], 'addend': addend})
    need(len({row['offset'] for row in relocations}) == len(relocations), 'duplicate relocation')
    if names:
        name = names[0]
        raw = sections[name]['data']
        magic, contract = PROFILE[name]
        need(len(raw) >= 32 and raw[:8] == magic, 'metadata magic')
        version, count, stride = struct.unpack_from('<3Q', raw, 8)
        need(version == 1 and stride == 320 and len(raw) == 32 + count * 320, 'whole metadata extent')
        for i in range(count):
            at = 32 + i * 320
            kind, length, arity, result, effects = struct.unpack_from('<5Q', raw, at)
            params = list(struct.unpack_from('<16Q', raw, at + 40))
            symbol_index, calls, tag = struct.unpack_from('<3Q', raw, at + 296)
            need(kind in (1, 2) and 0 < length <= 127 and arity <= 16 and tag == contract, 'record header')
            need(params[arity:] == [0] * (16 - arity) and params[:arity] == [6, 6, 3]
                 and kind == 2 and effects == 10 and tag == 1
                 and ((raw[at + 168:at + 168 + length] in
                       (b'__bitmap_weight_and', b'__bitmap_weight_andnot') and result == 3)
                      or (raw[at + 168:at + 168 + length] in
                          (b'bitmap_weight_and', b'bitmap_weight_andnot') and result == 1)),
                 'record type/effect')
            need(sum(2 if p in (6, 7) else 1 for p in params[:arity]) <= 6, 'register word count')
            symbol_name = raw[at + 168:at + 168 + length].decode('ascii')
            need(re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', symbol_name)
                 and raw[at + 168 + length:at + 296] == bytes(128 - length), 'record name')
            need(2 <= symbol_index < len(obj['records']), 'record symbol index')
            symbol = obj['records'][symbol_index]
            need(symbol['name'] == symbol_name and symbol['info'] == 18 and symbol['other'] == 0, 'symbol binding')
            target = imports if kind == 1 else exports
            need(symbol_name not in imports and symbol_name not in exports, 'duplicate metadata name')
            if kind == 1:
                need(symbol['section'] == 0 and symbol['value'] == symbol['size'] == 0
                     and calls == sum(row['name'] == symbol_name for row in relocations), 'import CALL count')
            else:
                need(symbol['section'] == sections['.text']['index'] and calls == 0
                     and 0 < symbol['size'] <= len(text) - symbol['value'], 'export extent')
            target[symbol_name] = {'parameters': params[:arity], 'result': result, 'effects': effects,
                                   'calls': calls, 'contract': tag, 'symbol': symbol_index}
        need(set(imports) == {name for name, symbol in symbols.items() if symbol['section'] == 0}, 'all import metadata')
        need(set(exports) == {name for name, symbol in symbols.items() if symbol['section'] != 0 and symbol['info'] >> 4 == 1},
             'all export metadata')
    else:
        need(not relocations and not any(symbol['section'] == 0 for symbol in symbols.values()), 'untyped import')
    return {'section': names[0] if names else None, 'imports': imports, 'exports': exports, 'relocations': relocations}


def object_record(raw, elf, label, origin, path):
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    need(header[0] == b'\x7fELF\x02\x01\x01' + bytes(9) and header[1:4] == (1, 62, 1)
         and header[4:6] == (0, 0) and header[7:11] == (0, 64, 0, 0)
         and header[11] == 64 and header[12] in (6, 8)
         and header[6] + header[12] * 64 == len(raw), 'original ELF layout')
    obj = elf(raw)
    need(obj['sections']['.text']['flags'] == 6, 'text flags')
    need(all(section['offset'] <= len(raw) and section['size'] <= len(raw) - section['offset']
             for section in obj['sections'].values()), 'section extent')
    exports = {name: symbol for name, symbol in obj['symbols'].items() if symbol['section'] != 0 and symbol['info'] >> 4 == 1}
    need(exports and all(symbol['section'] == 1 and symbol['info'] == 18 for symbol in exports.values()), 'global definitions')
    return {'label': label, 'origin': origin, 'original_path': str(path), 'identity': identity(raw),
            'text': identity(obj['sections']['.text']['data']), 'exports': exports, 'metadata': metadata(obj)}


def signature(row):
    return row['parameters'], row['result'], row['effects']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('original-root', 'selection', 'providers-root', 'component-root', 'frames-root', 'scalar', 'reference-archive', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    need(__debug__ and not args.output.exists(), 'new output and enabled assertions required')
    original_inputs = {}

    def read(path, digest):
        raw = fixed(path, digest)
        original_inputs[str(path)] = identity(raw)
        return raw

    scalar = read(args.scalar, SCALAR_SHA)
    nodes = [node for node in ast.parse(scalar).body if isinstance(node, ast.FunctionDef) and node.name == 'elf']
    need(len(nodes) == 1, 'original pure reader')
    scope = {'struct': struct}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<original-pure-ELF-reader>', 'exec'), scope)
    elf = scope['elf']
    selection = json.loads(read(args.selection, SELECTION_SHA))
    need(len(selection['members']) == 90 and [row['index'] for row in selection['members']] == list(range(90)), 'original90 selection')
    originals, raws, retained, removed = [], {}, [], []

    def observe(raw, label, origin, path):
        row = object_record(raw, elf, label, origin, path)
        raws[label] = raw
        return row

    for item in selection['members']:
        path = args.original_root / relative(item['path'])
        raw = read(path, item['sha256'])
        need(len(raw) == item['bytes'], 'original object bytes')
        row = observe(raw, 'original-' + str(item['index']).zfill(2), 'original90', path)
        row['original_index'] = item['index']
        originals.append(row)
        if item['index'] in REMOVED:
            need(sorted(row['exports']) == sorted(REMOVED[item['index']]), 'retired provider role')
            removed.append(row)
        else:
            retained.append(row)
    need(len(removed) == 6 and len(retained) == 84, 'retained graph')
    frame_report = json.loads(read(args.frames_root / 'report.json', FRAME_REPORT_SHA))
    need(frame_report['status'] == 'PASS' and frame_report['actual_original_compiler_calls'] == 4, 'original frame compilation')
    for profile in ('vm', 'user'):
        path = args.frames_root / profile / 'original.o'
        row = frame_report['profiles'][profile]
        raw = read(path, row['object']['sha256'])
        need(identity(raw) == row['object'], 'compiled frame identity')
        retained.append(observe(raw, 'shared-' + profile + '-frame', 'new-original-compile', path))
    provider_readback = json.loads(read(args.providers_root / 'readback.json', PROVIDER_READBACK_SHA))
    need(provider_readback['status'] == 'PASS' and provider_readback['binary_execution_count'] == 0, 'provider readback')
    provider_dedup = []
    for item in provider_readback['provider_objects']:
        path = args.providers_root / 'retained' / relative(item['archive_member'])
        raw = read(path, item['identity']['sha256'])
        need(identity(raw) == item['identity'], 'provider bytes')
        matches = [row for row in retained if row['identity']['sha256'] == item['identity']['sha256']]
        if matches:
            need(len(matches) == 1 and item['identical_original90_index'] == matches[0]['original_index'], 'exact provider deduplication')
            provider_dedup.append({'archive_member': item['archive_member'], 'retained_label': matches[0]['label']})
        else:
            need(item['identical_original90_index'] is None, 'missing original provider')
            retained.append(observe(raw, 'shared-provider-' + str(len(retained)), 'original-v2-provider', path))
    terminals = {}
    component_reports = {}
    for key, (prefix, digest) in COMPONENTS.items():
        root = args.component_root / key
        readback = json.loads(read(root / 'readback.json', digest))
        report_path = root / 'retained/build' / prefix / 'report.json'
        report = json.loads(read(report_path, readback['build_report']['sha256']))
        component_reports[key] = report
        for name, item in readback['bound_objects'].items():
            path = root / 'retained' / relative(item['archive_member'])
            raw = read(path, item['identity']['sha256'])
            need(identity(raw) == item['identity'], 'component object bytes')
            duplicates = [row for row in retained if row['identity']['sha256'] == item['identity']['sha256']]
            if duplicates:
                need(key == 'plan' and len(duplicates) == 1 and list(duplicates[0]['exports']) == ['native_disk_init_combined_ownership'], 'component deduplication')
                continue
            observed = observe(raw, 'shared-' + key, 'original-v2-component', path)
            retained.append(observed)
            if key == 'plan':
                continue
            caller = report['caller']
            original_path = root / 'retained' / relative(caller['native']['path'].removeprefix('/__w/HeptaKernel/HeptaKernel/'))
            original = read(original_path, caller['native']['sha256'])
            need(elf(original)['sections']['.text']['data'] == elf(raw)['sections']['.text']['data'], 'whole original terminal text')
            symbol = observed['exports'][caller['export']]
            need(identity(elf(raw)['sections']['.text']['data'])['sha256'] == caller['native_binding']['text_sha256']
                 and symbol['value'] == caller['native_binding']['entry_offset'], 'terminal entry binding')
            terminals[caller['export']] = {'identity': observed['identity'], 'text': observed['text'],
                                         'source': caller['source'], 'entry_offset': symbol['value'],
                                         'binding_origin': str(report_path), 'original_text_reread': True}
    archive_raw = read(args.reference_archive, REFERENCE_ARCHIVE_SHA)
    with zipfile.ZipFile(args.reference_archive) as archive:
        original_report_raw = archive.read('retained/disk-init-runtime/current/report.json')
    need(identity(original_report_raw)['sha256'] == REFERENCE_REPORT_SHA, 'original report bytes')
    original_report = json.loads(original_report_raw)
    zero = original_report['native']['anon_coordinator']['privileged']['standalone']['zero']
    zerorow = originals[62]
    need(zerorow in retained and zerorow['identity']['sha256'] == zero['object_sha256']
         and zerorow['text']['sha256'] == zero['native_binding']['text_sha256']
         and zerorow['exports']['native_disk_init_anon_zero']['value'] == zero['native_binding']['entry_offset'], 'original zero exact binding')
    terminals['native_disk_init_anon_zero'] = {'identity': zerorow['identity'], 'text': zerorow['text'],
        'source': zero['source'], 'entry_offset': zero['native_binding']['entry_offset'],
        'binding_origin': identity(original_report_raw), 'unchanged_original90_object': True,
        'original_pre_rename_object_reread': False}
    need(len(retained) == 93 and len({row['identity']['sha256'] for row in retained}) == 93, 'candidate object count')
    definitions = {}
    for row in retained:
        for name in row['exports']:
            need(name not in definitions, 'duplicate export: ' + name)
            definitions[name] = row
    bindings, call_count = [], 0
    for caller in retained:
        for name, declaration in caller['metadata']['imports'].items():
            need(name in definitions, 'undefined import: ' + name)
            provider = definitions[name]
            sites = [row for row in caller['metadata']['relocations'] if row['name'] == name]
            if name in provider['metadata']['exports']:
                exported = provider['metadata']['exports'][name]
                need(signature(declaration) == signature(exported), 'signature mismatch: ' + name)
                kind = 'exact-metadata-signature'
            else:
                need(name in TERMINALS and name in terminals and signature(declaration) == TERMINALS[name]
                     and terminals[name]['identity'] == provider['identity'], 'terminal mismatch: ' + name)
                kind = 'exact-original-terminal-object'
            bindings.append({'caller': caller['label'], 'name': name, 'provider': provider['label'],
                             'signature': declaration, 'binding': kind, 'actual_CALL_relocations': sites})
            call_count += len(sites)
    need(len(definitions) == 102, 'complete export count')
    need(definitions['native_disk_init_vm_frame']['label'] == 'shared-vm-frame'
         and definitions['native_disk_init_anon_init']['label'] == 'shared-vm-frame'
         and definitions['native_disk_init_usercopy_frame']['label'] == 'shared-user-frame'
         and definitions['native_disk_init_shared_usercopy_frame']['label'] == 'shared-user-frame', 'unique stable frame role owners')
    need('native_disk_init_anon_ownership' not in definitions and 'native_disk_init_usercopy_plan' not in definitions
         and 'native_disk_init_anon_syscall' not in definitions, 'retired v1 role leaked')
    for path, expected in original_inputs.items():
        need(identity(Path(path).read_bytes()) == expected, 'input changed during observation')
    args.output.mkdir(parents=True)
    object_artifacts = {}
    for row in retained:
        name = 'objects/' + row['label'] + '.o'
        save(args.output / name, raws[row['label']])
        object_artifacts[name] = row['identity']
    report = {'schema': 'heptakernel.shared-frame-candidate-graph.v1', 'status': 'PASS',
        'scope': 'offline complete object, signature and CALL relocation observation',
        'original_inputs': original_inputs, 'original_objects': 90, 'retained_original_objects': 84,
        'retired_original_objects': removed, 'candidate_objects': retained, 'candidate_object_count': len(retained),
        'unique_exports': len(definitions), 'import_bindings': bindings, 'import_record_count': len(bindings),
        'actual_external_CALL_relocations': call_count, 'duplicate_exports': [], 'undefined_imports': [],
        'exact_provider_deduplications': provider_dedup, 'terminal_byte_bindings': terminals,
        'object_artifacts': object_artifacts, 'all_inputs_reread': True,
        'assembly_object_included': False, 'whole_assembly_callsite_binding': False,
        'original_native_profile_gates_modified': False, 'native_prelink_executions': 0,
        'compiler_calls': 0, 'linker_calls': 0, 'subject_entries': 0, 'library_loads': 0,
        'guest_executions': 0, 'runtime_activation': False, 'full_integrated_stack_proved': False,
        'current_task_authority_qualified': False, 'physical_transactions_qualified': False,
        'full_linux_acceptance': 'HOLD'}
    save(args.output / 'report.json', (json.dumps(report, indent=2, sort_keys=True) + '\n').encode())
    print(json.dumps({'status': 'PASS', 'candidate_objects': len(retained), 'unique_exports': len(definitions),
                      'import_records': len(bindings), 'CALL_relocations': call_count,
                      'subject_entries': 0, 'runtime_activation': False}))


if __name__ == '__main__':
    main()
