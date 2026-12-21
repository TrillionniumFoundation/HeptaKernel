"""Read existing provider evidence and bind the owned getcwd caller structurally."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned getcwd provider binding requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]

import disk_init_getcwd_owned_frame_build_support as candidate_owner
import disk_init_usercopy_providers_build_support as ordinary_owner
import disk_init_usercopy_runtime_build_support as runtime_owner
import disk_init_usercopy_transfer_build_support as transfer_owner
import disk_init_vm_frame_build_support as vm_owner
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records
from hia_object_snapshot import sealed_objects, verify_originals


SCHEMA = 'heptakernel.disk-init-getcwd-owned-provider-binding.v1'
REPORT_NAMES = ('candidate', 'ordinary', 'vm_frame', 'transfer')
CANDIDATE_SHA256 = {
    'source': 'f4d2179c48e6befbff4e7e921df829045b60e605c00fb7ce4af3ebd13cfc739e',
    'abi': 'be17a796254ae666630dafe9fceea4bc84e23289b73fe30ee0a13880d245a016',
    'object': '96e070400e34aee220d316183e8b1b95302361a19ac9b5abbe1e2832e77d0cf1',
}
FALSE_CLAIMS = (
    'runtime_qualified', 'guest_qualified', 'native_prelink_gate',
    'unified_mixed_profile_gate_claimed', 'default_runtime_integrated',
    'physical_ownership_proved', 'full_runtime_closure_verified',
    'linked_image_verified', 'rel32_displacement_ranges_verified',
)
ZERO_COUNTS = ('compiler_invocations', 'linker_invocations', 'native_calls',
               'actual_privileged_calls', 'guest_executions')
require = candidate_owner.require
digest = candidate_owner.digest
identity = candidate_owner.identity


def _candidate_identity(report):
    observed = {
        'source': identity(candidate_owner.SOURCE),
        'abi': identity(candidate_owner.ABI),
        'object': identity(report['compile']['object']['path']),
    }
    for name, item in observed.items():
        require(item['sha256'] == CANDIDATE_SHA256[name],
                'Exact owned getcwd ' + name + ' identity differs')
    require(report['binding']['source'] == observed['source'], 'Candidate source receipt differs')
    require(report['binding']['abi'] == observed['abi'], 'Candidate ABI receipt differs')
    require(report['compile']['object'] == observed['object'], 'Candidate object receipt differs')
    return observed


def _newfstatat_identity(report):
    source = ordinary_owner.PATH_METADATA['newfstatat']
    current = identity(source)
    leaf = report['path_metadata']
    require(leaf['original_sources']['newfstatat'] == current,
            'Stale newfstatat source identity in provider evidence')
    native = leaf['objects']['newfstatat']
    require(native['source_sha256'] == current['sha256'],
            'Stale newfstatat source-to-object binding')
    snapshot = Path(leaf['output']) / 'newfstatat.hepta'
    require(snapshot.read_bytes() == source.read_bytes(),
            'Captured newfstatat compiler input differs from current source')
    observed = identity(native['path'])
    require(observed['sha256'] == native['object_sha256'], 'Newfstatat object bytes differ')
    return dict(source=current, compiler_input=identity(snapshot), object=observed)


def _export_entry(parsed, name):
    require(name in parsed['symbols'], 'Provider symbol is missing: ' + name)
    symbol = parsed['symbols'][name]
    section = parsed['sections']['.text']
    require(symbol['info'] == 18 and symbol['other'] == 0 and
            symbol['section'] == section['index'], 'Provider symbol is not a text function: ' + name)
    require(0 <= symbol['value'] < symbol['value'] + symbol['size'] <= len(section['data']),
            'Provider symbol extent differs: ' + name)
    return dict(name=name, offset=symbol['value'], bytes=symbol['size'], section='.text')


def _ordinary_object(path, raw):
    parsed = elf(raw)
    require(struct.unpack_from('<HHI', raw, 16) == (1, 62, 1), 'Ordinary object ELF kind differs')
    sections = parsed['sections']
    require(set(sections) == {'', '.text', '.symtab', '.strtab', '.shstrtab',
                             '.note.GNU-stack', '.rela.text', '.hia.abi'},
            'Ordinary object section inventory differs')
    metadata = sections['.hia.abi']
    require((metadata['type'], metadata['flags'], metadata['alignment']) == (1, 0, 8),
            'Ordinary metadata section geometry differs')
    records = abi_records(path)
    data = metadata['data']
    require(len(data) == 32 + 320 * len(records), 'Ordinary metadata extent differs')
    require(len({record['name'] for record in records}) == len(records),
            'Duplicate ordinary metadata name')
    exports = [record for record in records if record['kind'] == 2]
    imports = [record for record in records if record['kind'] == 1]
    require(len(exports) == 1 and len(exports) + len(imports) == len(records),
            'Ordinary import/export inventory differs')
    require({name for name, symbol in parsed['symbols'].items() if symbol['info'] >> 4} ==
            {record['name'] for record in records}, 'Unbound ordinary global symbol')
    for index, record in enumerate(records):
        name = record['name']
        require(name in ordinary_owner.EXPECTED, 'Unexpected ordinary provider: ' + name)
        require(record['contract'] == 1 and record['effects'] & 16 == 0,
                'Ordinary provider privilege or contract differs: ' + name)
        require((record['parameters'], record['result'], record['effects']) ==
                ordinary_owner.EXPECTED[name], 'Ordinary provider signature differs: ' + name)
        require(record['register_words'] <= 6, 'Ordinary register word count differs')
        start = 32 + index * 320
        length, arity = struct.unpack_from('<2Q', data, start + 8)
        require(0 < length <= 128 and arity == len(record['parameters']) <= 6,
                'Ordinary metadata name or arity differs')
        require(not any(struct.unpack_from('<16Q', data, start + 40)[arity:]),
                'Ordinary metadata parameter padding differs')
        require(not any(data[start + 168 + length:start + 296]),
                'Ordinary metadata name padding differs')
        require(record['symbol'] < len(parsed['records']), 'Ordinary symbol index differs')
        symbol = parsed['records'][record['symbol']]
        require((symbol['name'], symbol['info'], symbol['other']) == (name, 18, 0),
                'Ordinary metadata symbol binding differs')
        if record['kind'] == 2:
            _export_entry(parsed, name)
            require(record['calls'] == 0, 'Ordinary export has import calls')
        else:
            require(symbol['section'] == symbol['value'] == symbol['size'] == 0,
                    'Ordinary import symbol is defined')
    text = sections['.text']['data']
    table = sections['.rela.text']
    require(table['type'] == 4 and table['stride'] == 24 and
            table['size'] == len(table['data']) == 24 * sum(record['calls'] for record in imports),
            'Ordinary relocation table differs')
    imported = {record['name']: record for record in imports}
    relocations = []
    for start in range(0, table['size'], 24):
        offset, information, addend = struct.unpack_from('<QQq', table['data'], start)
        require(information & 0xffffffff == 4 and addend == -4,
                'Ordinary relocation type or addend differs')
        require(1 <= offset and offset + 4 <= len(text) and
                text[offset - 1] == 0xe8 and text[offset:offset + 4] == bytes(4),
                'Ordinary call operand differs')
        symbol_index = information >> 32
        require(symbol_index < len(parsed['records']), 'Ordinary relocation symbol index differs')
        symbol = parsed['records'][symbol_index]
        require(symbol['name'] in imported and symbol['section'] == 0 and
                imported[symbol['name']]['symbol'] == symbol_index,
                'Ordinary relocation target differs')
        relocations.append(dict(offset=offset, target=symbol['name'], addend=addend))
    require(len({row['offset'] for row in relocations}) == len(relocations),
            'Duplicate ordinary relocation offset')
    require(Counter(row['target'] for row in relocations) ==
            Counter({name: row['calls'] for name, row in imported.items()}),
            'Ordinary relocation multiplicity differs')
    return dict(records=records, relocations=relocations, export=exports[0],
                symbol=_export_entry(parsed, exports[0]['name']), text_sha256=digest(text),
                text_bytes=len(text))


def _binding_projection(candidate, vm_frame, transfer, candidate_contract, vm_contract):
    frame = {'native': dict(path=candidate['compile']['object']['path'],
                            object_sha256=candidate['compile']['object']['sha256'],
                            contract=candidate_contract)}
    vm_native = dict(vm_frame['native'], contract=vm_contract)
    original = {'vm_frame': dict(vm_frame, native=vm_native)}
    return frame, original


def _bind_objects(candidate, ordinary, vm_frame, transfer):
    """Inspect sealed object bytes; callers must first verify all four provenance reports."""
    ordinary_paths = ordinary['graph']['object_paths']
    ordinary_hashes = ordinary['graph']['object_sha256']
    require(len(ordinary_paths) == len(ordinary_hashes) == 21, 'Expected 21 ordinary objects')
    copy_native = transfer['standalone']['usercopy_transfer']['native']
    paths = [candidate['compile']['object']['path'], *ordinary_paths,
             vm_frame['native']['path'], *transfer['object_paths'], copy_native['path']]
    hashes = [candidate['compile']['object']['sha256'], *ordinary_hashes,
              vm_frame['native']['object_sha256'], *transfer['object_sha256'], copy_native['sha256']]
    require(len(paths) == len(hashes) == 25 and
            len({str(Path(path).resolve()) for path in paths}) == 25,
            'Object input inventory or path uniqueness differs')
    with sealed_objects(paths, hashes) as snapshot:
        payloads, sealed_paths = snapshot['payloads'], snapshot['paths']
        caller = candidate_owner.inspect_object(payloads[0])
        require(caller == candidate['compile']['contract'], 'Candidate metadata receipt differs')
        vm_contract = vm_owner.contract.inspect_object(
            payloads[22], imports=vm_owner.IMPORTS, exports=vm_owner.EXPORTS)
        require(vm_contract == vm_frame['native']['contract'], 'VM-frame metadata receipt differs')
        copy_binding = transfer_owner.standalone.disk.native_binding(
            payloads[24], payloads[23], transfer_owner.EXPORT)
        require(copy_binding == transfer['standalone']['usercopy_transfer']['native_binding'],
                'Copy terminal native rename binding differs')
        original_entry = _export_entry(elf(payloads[24]), 'f0')
        named_entry = _export_entry(elf(payloads[23]), transfer_owner.EXPORT)
        require((original_entry['offset'], original_entry['bytes']) ==
                (named_entry['offset'], named_entry['bytes']), 'Copy terminal renamed entry differs')
        for raw in payloads[23:25]:
            parsed = elf(raw)
            require(not any(section['size'] for section in parsed['sections'].values()
                            if section['type'] in (4, 9)), 'Copy terminal contains relocations')
            require(not any(symbol['section'] == 0 for symbol in parsed['symbols'].values()
                            if symbol['info'] >> 4), 'Copy terminal contains unresolved symbols')
        closure = ordinary_owner.closure(sealed_paths[1:22])
        observed = [_ordinary_object(path, raw) for path, raw in
                    zip(sealed_paths[1:22], payloads[1:22], strict=True)]
        providers = {}
        for index, item in enumerate(observed, 1):
            name = item['export']['name']
            require(name not in providers, 'Duplicate ordinary provider export: ' + name)
            providers[name] = dict(path=paths[index], sha256=hashes[index], bytes=len(payloads[index]),
                                   contract=1, symbol=item['symbol'], record=item['export'],
                                   text_sha256=item['text_sha256'], text_bytes=item['text_bytes'])
        require(set(providers) == set(ordinary_owner.EXPORTS), 'Ordinary provider inventory differs')
        ordinary_relocations = []
        for index, item in enumerate(observed, 1):
            records = {row['name']: row for row in item['records'] if row['kind'] == 1}
            for relocation in item['relocations']:
                destination = providers[relocation['target']]
                source = records[relocation['target']]
                for field in ('parameters', 'result', 'effects', 'register_words'):
                    require(source[field] == destination['record'][field],
                            'Ordinary transitive provider signature differs')
                ordinary_relocations.append(dict(caller_path=paths[index], caller_sha256=hashes[index],
                    **relocation, provider_path=destination['path'], provider_sha256=destination['sha256'],
                    provider_symbol=destination['symbol']))
        require(len(ordinary_relocations) == 10, 'Ordinary relocation closure differs')
        frame, original = _binding_projection(candidate, vm_frame, transfer, caller, vm_contract)
        ordinary_bindings = runtime_owner._ordinary_bindings(frame, sealed_paths[1:22])
        privileged_bindings = runtime_owner._privileged_bindings(original, frame, transfer)
        require(len(ordinary_bindings) == 17 and len(privileged_bindings) == 2,
                'Expected 17 ordinary and two privileged bindings')
        vm_record = next(row for row in vm_contract['records']
                         if row['kind'] == 2 and row['name'] == vm_owner.EXPORT)
        providers[vm_owner.EXPORT] = dict(path=paths[22], sha256=hashes[22], bytes=len(payloads[22]),
            contract=3, symbol=_export_entry(elf(payloads[22]), vm_owner.EXPORT), record=vm_record,
            text_sha256=vm_contract['text_sha256'], text_bytes=vm_contract['text_bytes'])
        copy_import = next(row for row in caller['records'] if row['name'] == transfer_owner.EXPORT)
        providers[transfer_owner.EXPORT] = dict(path=paths[23], sha256=hashes[23], bytes=len(payloads[23]),
            profile=transfer['binding']['contract']['profile'],
            symbol=_export_entry(elf(payloads[23]), transfer_owner.EXPORT),
            record={field: copy_import[field] for field in ('parameters', 'result', 'effects', 'register_words')},
            text_sha256=copy_binding['text_sha256'], text_bytes=copy_binding['text_bytes'])
        actual_imports = {row['name']: row for row in caller['records'] if row['kind'] == 1}
        api_bindings = {row['name']: row for row in ordinary_bindings + privileged_bindings}
        require(set(api_bindings) == set(candidate_owner.IMPORTS) == set(actual_imports),
                'Candidate direct provider inventory differs')
        bindings = []
        for name in candidate_owner.IMPORTS:
            destination = providers[name]
            offsets = [row['offset'] for row in caller['relocations'] if row['target'] == name]
            require(len(offsets) == actual_imports[name]['calls'] == candidate_owner.IMPORTS[name][3],
                    'Candidate call count differs: ' + name)
            bindings.append(dict(name=name, abi_binding=api_bindings[name], provider=destination,
                                 call_sites=offsets, call_count=len(offsets)))
        relocations = [dict(**row, relocation_type=4, caller_sha256=hashes[0],
            provider_path=providers[row['target']]['path'], provider_sha256=providers[row['target']]['sha256'],
            provider_symbol=providers[row['target']]['symbol']) for row in caller['relocations']]
        require(len(bindings) == 19 and len(relocations) == 37, 'Candidate binding/relocation count differs')
        verify_originals(paths, payloads)
        return dict(bindings=bindings, candidate_relocations=relocations,
            ordinary_relocations=ordinary_relocations, ordinary_closure=closure,
            caller_metadata=caller, vm_frame_metadata=vm_contract, copy_native_binding=copy_binding,
            object_inputs=[dict(path=str(Path(path).resolve()), bytes=len(raw), sha256=expected)
                           for path, raw, expected in zip(paths, payloads, hashes, strict=True)],
            sealed_object_count=25, selected_object_count=24, seal_mask=snapshot['seals'],
            snapshot_lifetime='this structural readback only',
            complete_object_bytes_bound=True, original_object_bytes_unchanged=True,
            direct_import_count=19, ordinary_import_count=17, privileged_import_count=2,
            candidate_external_call_sites=37, ordinary_external_call_sites=10,
            vm_transitive_imports=[row['name'] for row in vm_contract['records'] if row['kind'] == 1],
            vm_transitive_runtime_bound=False)


def inspect_reports(candidate_report, ordinary_report, vm_frame_report, transfer_report):
    paths = dict(zip(REPORT_NAMES, map(Path, (candidate_report, ordinary_report,
                                             vm_frame_report, transfer_report)), strict=True))
    originals = {name: path.read_bytes() for name, path in paths.items()}
    reports = {name: json.loads(raw) for name, raw in originals.items()}
    for name, report in reports.items():
        require(report.get('status') == 'COMPILED', 'Incomplete input report: ' + name)
    candidate_identity = _candidate_identity(reports['candidate'])
    newfstatat_identity = _newfstatat_identity(reports['ordinary'])
    candidate_owner.verify(reports['candidate'])
    ordinary_owner.verify(reports['ordinary'])
    vm_owner.verify(reports['vm_frame'])
    transfer_owner.verify(reports['transfer'])
    result = _bind_objects(*(reports[name] for name in REPORT_NAMES))
    require(_candidate_identity(reports['candidate']) == candidate_identity,
            'Candidate identity changed during provider binding')
    require(_newfstatat_identity(reports['ordinary']) == newfstatat_identity,
            'Newfstatat identity changed during provider binding')
    require(all(path.read_bytes() == originals[name] for name, path in paths.items()),
            'Original provider report changed during binding')
    result.update(schema=SCHEMA, status='STRUCTURALLY_BOUND',
        scope='candidate direct imports and ordinary provider closure; no linked image or execution',
        reports={name: identity(path) for name, path in paths.items()},
        candidate_identity=candidate_identity, current_newfstatat_binding=newfstatat_identity,
        source_input_counts={name: len(report['source_inputs']) for name, report in reports.items()},
        source_manifest_sha256={name: digest(json.dumps(report['source_inputs'], sort_keys=True,
            separators=(',', ':')).encode()) for name, report in reports.items()},
        binding_apis={name: identity(module.__file__) for name, module in (
            ('candidate', candidate_owner), ('ordinary', ordinary_owner), ('runtime', runtime_owner),
            ('vm_frame', vm_owner), ('transfer', transfer_owner),
            ('userviews', candidate_owner.object_contract), ('vmviews', vm_owner.contract))},
        validator=identity(__file__), original_verifiers_reread=True,
        full_linux_acceptance='HOLD', **dict.fromkeys(FALSE_CLAIMS, False),
        **dict.fromkeys(ZERO_COUNTS, 0))
    return result


def verify(report):
    require(report.get('schema') == SCHEMA and report.get('status') == 'STRUCTURALLY_BOUND',
            'Expected an owned getcwd structural provider binding report')
    for name in FALSE_CLAIMS:
        require(report.get(name) is False, 'Unsupported provider qualification claim: ' + name)
    for name in ZERO_COUNTS:
        require(type(report.get(name)) is int and report[name] == 0,
                'Unsupported provider execution count: ' + name)
    require(report.get('full_linux_acceptance') == 'HOLD', 'Whole Linux acceptance differs')
    require(set(report['reports']) == set(REPORT_NAMES), 'Input report inventory differs')
    observed = inspect_reports(*(report['reports'][name]['path'] for name in REPORT_NAMES))
    require(report == observed, 'Provider binding readback differs')
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in REPORT_NAMES:
        parser.add_argument('--' + name.replace('_', '-') + '-report', type=Path)
    parser.add_argument('--verify-report', type=Path)
    args = parser.parse_args(argv)
    supplied = [getattr(args, name + '_report') for name in REPORT_NAMES]
    if args.verify_report is not None:
        if any(path is not None for path in supplied):
            parser.error('--verify-report cannot be combined with provider input reports')
        result = verify(json.loads(args.verify_report.read_bytes()))
    else:
        if any(path is None for path in supplied):
            parser.error('candidate, ordinary, vm-frame and transfer reports are required')
        result = inspect_reports(*supplied)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
