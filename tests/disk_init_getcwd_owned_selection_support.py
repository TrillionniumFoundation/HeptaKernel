"""Read-only owned-getcwd input selection, not mixed prelink or runtime qualification."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned getcwd selection requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]

import disk_init_getcwd_owned_provider_binding_support as provider_binding


runtime_owner = provider_binding.runtime_owner
original_owner = runtime_owner.base
require = provider_binding.require
digest = provider_binding.digest
SCHEMA = 'heptakernel.disk-init-getcwd-owned-selection.v1'
REPORT_NAMES = ('original', 'candidate', 'ordinary', 'transfer', 'vm_frame')
FALSE_CLAIMS = (*provider_binding.FALSE_CLAIMS, 'mixed_profile_prelink_claimed',
                'native_linked', 'native_loaded', 'native_executed')
ZERO_COUNTS = (*provider_binding.ZERO_COUNTS, 'prelinker_invocations',
               'native_loads', 'subprocess_invocations', 'assembly_frame_adapter_calls')
COUNTS = dict(preserved_object_count=64, added_object_count=13, selected_object_count=77,
              ordinary_provider_object_count=21, ordinary_added_object_count=11,
              shared_ordinary_object_count=10, candidate_object_count=1,
              transfer_object_count=1, direct_import_count=19, candidate_external_call_sites=37)
INTEGER_FIELDS = frozenset(('bytes', 'kind', 'symbol', 'offset', 'addend', 'contract',
    'effects', 'parameters', 'calls', 'register_words', 'index', 'exit_code', 'timeout_seconds',
    'code', 'objects', 'records', 'relocations', 'object_capacity', 'identical_native_compiles',
    'empty_path_identical_compiles', 'native_calls', 'actual_privileged_calls', 'guest_executions',
    'actual_guest_executions', 'assembly_frame_adapter_calls', 'root_bytes', 'root_alignments'))

# Boolean admission declarations with a ``_count`` suffix are scoped to their
# complete report schema and JSON path. The original owners still verify the
# complete source, compiler and native-prelink provenance below.
# Owners: build_hia_linux_vfs_dispatch.py (prelink selection),
# disk_init_memory_build_support.py (arena ABI), author_disk_init_usercopy_plan.py
# (preflight ABI), vfs_write_commit_support.py (write-cursor semantics),
# author_disk_init_getcwd_owned_frame.py (two-byte transfer), and
# disk_init_usercopy_frame_build_support.py (retained positional-I/O ABI).
_VM_PRELINK_PATHS = tuple(tuple(path.split('.')) for path in (
    'boot_graph.prelink', 'boot_policy.graph.prelink', 'frame_bridge.graph.prelink',
    'init_pages.graph.prelink', 'init_stack.graph.prelink', 'ordinary_graph.prelink',
    'pmm.graph.prelink', 'pmm_graph.prelink',
    'user_memory_claim.base_pmm.graph.prelink', 'user_memory_claim.graph.prelink'))
TRUE_BOOLEAN_COUNT_PATHS = {
    'heptakernel.disk-init-getcwd-owned-frame-native-build.v1': frozenset((
        ('binding', 'contract', 'getcwd', 'caller_capacity_never_used_as_transfer_count'),
        ('binding', 'contract', 'predecessor', 'all_contract_fields_retained',
         'positional_vectored', 'negative_offset_rejected_for_zero_count'),
        ('binding', 'predecessor', 'contract', 'positional_vectored',
         'negative_offset_rejected_for_zero_count'),
    )),
    'heptakernel.disk-init-vm-runtime-native-build.v1': frozenset(
        prefix + path + ('selected_by_object_count',)
        for prefix in ((), ('base_runtime_native',)) for path in _VM_PRELINK_PATHS
    ) | frozenset(
        ('anon_coordinator', owner, 'graph', 'prelink', 'selected_by_object_count')
        for owner in ('base_pmm', 'models', 'ownership')
    ) | frozenset(
        prefix + ('boot_policy', 'paging_binding', 'contract', 'user_memory_claim',
                  'each_arena_index_below_arena_count')
        for prefix in ((), ('base_runtime_native',))
    ),
    'heptakernel.disk-init-usercopy-providers-build.v1': frozenset(
        tuple(path.split('.')) + ('selected_by_object_count',) for path in (
            'graph.prelink', 'planner.base_ownership.graph.prelink',
            'planner.graph.prelink', 'vfs.prelink', 'vfs.read.prelink', 'vfs.write.prelink')
    ) | frozenset((
        ('planner', 'binding', 'contract', 'request', 'vfs_preflight_already_admitted_count'),
        ('vfs', 'write', 'source_binding', 'zero_prefix_sparse_hole_semantics',
         'cursor_advances_only_after_positive_written_count'),
    )),
}


def _json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def _same(left, right, message):
    require(_json_bytes(left) == _json_bytes(right), message)


def _pairs(items):
    result = {}
    for name, value in items:
        require(name not in result, 'Duplicate JSON field: ' + name)
        result[name] = value
    return result


def _invalid_constant(value):
    raise ValueError('Non-finite JSON value: ' + value)


def _read_json(raw):
    result = json.loads(raw, object_pairs_hook=_pairs, parse_constant=_invalid_constant)
    require(type(result) is dict, 'Expected a JSON report object')
    return result


def _receipt(path, raw):
    return dict(path=str(Path(path).resolve()), bytes=len(raw), sha256=digest(raw))


def _capture(path, captured, expected=None):
    path = Path(path).resolve()
    raw = path.read_bytes()
    name = str(path)
    require(name not in captured or captured[name] == raw, 'Input changed during capture: ' + name)
    receipt = _receipt(path, raw)
    if expected is not None:
        _same(receipt, expected, 'Input identity differs: ' + name)
    captured[name] = raw
    return receipt


def _integer(value, expected, name):
    require(type(value) is int and value == expected, 'Integer count differs: ' + name)


def _reject_boolean_integers(value, field='', *, schema=None, path=()):
    if path in TRUE_BOOLEAN_COUNT_PATHS.get(schema, ()):
        require(value is True, 'Boolean admission claim differs: ' + '.'.join(path))
    elif type(value) is bool:
        require(field not in INTEGER_FIELDS and not field.endswith('_count'),
                'Boolean cannot replace an integer: ' + field)
    elif type(value) is dict:
        for name, child in value.items():
            _reject_boolean_integers(child, name, schema=schema, path=path + (name,))
    elif type(value) is list:
        for index, child in enumerate(value):
            _reject_boolean_integers(child, field, schema=schema, path=path + (index,))


def _input_scope(report):
    for name in ('runtime_qualified', 'guest_qualified', 'default_runtime_integrated',
                 'unified_mixed_profile_gate_claimed', 'mixed_profile_prelink_claimed',
                 'privileged_success_executed_on_host'):
        if name in report:
            require(report[name] is False, 'Unsupported input qualification claim: ' + name)
    for name in ('native_calls', 'actual_privileged_calls', 'guest_executions', 'actual_guest_executions'):
        if name in report:
            _integer(report[name], 0, name)


def _sources(reports, captured):
    sources = {}
    for report in reports.values():
        require(type(report['source_inputs']) is dict, 'Source input manifest differs')
        for name, receipt in report['source_inputs'].items():
            source = Path(name)
            source = source if source.is_absolute() else ROOT / source
            require(source.resolve() == Path(receipt['path']).resolve(), 'Source manifest path differs')
            observed = _capture(source, captured, receipt)
            sources[observed['path']] = observed
            if 'output' in report:
                snapshot = Path(report['output']) / 'inputs' / source.resolve().relative_to(ROOT)
                copied = _capture(snapshot, captured)
                require((copied['bytes'], copied['sha256']) == (observed['bytes'], observed['sha256']),
                        'Captured source input differs: ' + name)
    return sources


_STOP_OBJECT_PATHS = frozenset(
    ('original',) + prefix + ('standalone', 'stop_report')
    for prefix in ((), ('activation',), ('base_runtime_native',),
                   ('base_runtime_native', 'activation')))


def _capture_stop_object(row, captured):
    """Capture the activation owner's native object, never a report receipt."""
    owner = original_owner.base.activation_owner
    relative, export, _ = owner.ENTRIES['stop_report']
    require(set(row) == {'adaptation', 'compiler', 'empty_path_identical_compiles',
        'export', 'native', 'native_binding', 'object_sha256', 'original_source',
        'original_source_relative', 'path', 'runtime_qualified', 'source',
        'source_body_unchanged'}, 'Native stop-report object record differs')
    require(row['export'] == export and row['original_source_relative'] == relative,
            'Native stop-report source or export differs')
    require(row['adaptation'] == 'public ELF symbol name only' and
            row['source_body_unchanged'] is True and row['runtime_qualified'] is False,
            'Native stop-report provenance claim differs')
    _integer(row['empty_path_identical_compiles'], 2, 'stop-report identical compiles')
    original_source = _capture(ROOT / relative, captured, row['original_source'])
    receipts = {name: _capture(row[name]['path'], captured, row[name])
                for name in ('source', 'native', 'compiler')}
    require(captured[receipts['source']['path']] == captured[original_source['path']],
            'Native stop-report source body differs')
    named = _capture(row['path'], captured)
    require(named['sha256'] == row['object_sha256'], 'Native stop-report object hash differs')
    binding = owner.standalone.disk.native_binding(
        captured[receipts['native']['path']], captured[named['path']], export)
    _same(binding, row['native_binding'], 'Native stop-report complete byte binding differs')


def _report_receipts(value, captured, *, path=(), original_schema=None):
    if type(value) is dict:
        for name, child in value.items():
            if name.endswith('_report') and type(child) is dict and 'path' in child:
                location = path + (name,)
                if location in _STOP_OBJECT_PATHS:
                    require(original_schema == 'heptakernel.disk-init-vm-runtime-native-build.v1',
                            'Native stop-report owner schema differs')
                    _capture_stop_object(child, captured)
                else:
                    require(set(child) == {'path', 'bytes', 'sha256'},
                            'Report receipt shape differs: ' + '.'.join(map(str, location)))
                    _capture(child['path'], captured, child)
            _report_receipts(child, captured, path=path + (name,), original_schema=original_schema)
    elif type(value) is list:
        for index, child in enumerate(value):
            _report_receipts(child, captured, path=path + (index,), original_schema=original_schema)


def _exports(raw):
    parsed = provider_binding.elf(raw)
    text_index = parsed['sections']['.text']['index']
    names = [row['name'] for row in parsed['records']
             if row['info'] == 18 and row['section'] == text_index]
    require(names and len(names) == len(set(names)), 'Missing or duplicate object export')
    require(set(names) == runtime_owner._object_exports(raw), 'Object export inventory differs')
    return set(names)


def _select(original, candidate, ordinary, transfer, bound):
    retained = original['object_paths']
    retained_hashes = original['object_sha256']
    graph = ordinary['graph']
    caller = candidate['compile']['object']
    copy_original = transfer['standalone']['usercopy_transfer']['native']
    require(len(retained) == len(retained_hashes) == 64, 'Expected the complete 64-object VM runtime')
    require(len(graph['object_paths']) == len(graph['object_sha256']) == 21, 'Expected 21 ordinary providers')
    require(len(transfer['object_paths']) == len(transfer['object_sha256']) == 1, 'Expected one renamed transfer')
    paths = [*retained, *graph['object_paths'], caller['path'], *transfer['object_paths'], copy_original['path']]
    hashes = [*retained_hashes, *graph['object_sha256'], caller['sha256'],
              *transfer['object_sha256'], copy_original['sha256']]
    require(all(type(path) is str and Path(path).is_absolute() for path in paths), 'Object path must be absolute')
    resolved = [str(Path(path).resolve()) for path in paths]
    require(len(paths) == len(hashes) == len(set(resolved)) == 88, 'Duplicate or colliding object input path')
    vm_native = original['vm_frame']['native']
    vm_path = str(Path(vm_native['path']).resolve())
    require(vm_path in resolved[:64], 'Original VM frame is not retained')
    vm_index = resolved.index(vm_path)
    require(hashes[vm_index] == vm_native['object_sha256'], 'Retained VM frame identity differs')
    with provider_binding.sealed_objects(paths, hashes) as snapshot:
        payloads = snapshot['payloads']
        sealed_paths = list(map(str, snapshot['paths']))
        export_sets = [_exports(raw) for raw in payloads]
        require(all(len(names) == 1 for names in export_sets[64:85]), 'Ordinary provider must have one unique export')
        require(export_sets[85] == set(provider_binding.candidate_owner.EXPORTS), 'Owned caller export differs')
        require(export_sets[86] == {provider_binding.transfer_owner.EXPORT}, 'Renamed transfer export differs')
        require(export_sets[87] == {'f0'}, 'Original transfer export differs')
        identities = [_receipt(path, raw) for path, raw in zip(paths, payloads, strict=True)]
        _same(bound['object_inputs'], [identities[85], *identities[64:85], identities[vm_index],
                                       identities[86], identities[87]], 'Provider binding object snapshot differs')
        frame = provider_binding._binding_projection(candidate, original['vm_frame'],
            transfer, bound['caller_metadata'], bound['vm_frame_metadata'])[0]
        _same(frame['native']['contract'], candidate['compile']['contract'], 'Owned caller contract differs')
        frame['native']['path'] = sealed_paths[85]
        projected_original = dict(original, object_paths=sealed_paths[:64])
        projected_ordinary = dict(ordinary, graph=dict(graph, object_paths=sealed_paths[64:85]))
        projected_transfer = dict(transfer, object_paths=[sealed_paths[86]])
        added, added_hashes, selected, shared = runtime_owner._selection(
            projected_original, projected_ordinary, frame, projected_transfer)
        names_by_snapshot = dict(zip(sealed_paths, paths, strict=True))
        added = [names_by_snapshot[path] for path in added]
        selected = [names_by_snapshot[path] for path in selected]
        shared = [dict(row, provider_path=names_by_snapshot[row['provider_path']],
                       retained_path=names_by_snapshot[row['retained_path']]) for row in shared]
        selected_paths = [*retained, *added]
        selected_hashes = [*retained_hashes, *added_hashes]
        require(len(added) == 13 and added[-2:] == [caller['path'], transfer['object_paths'][0]],
                'Owned additions differ')
        require(len(selected_paths) == len(set(selected_paths)) == 77, 'Selected input inventory differs')
        positions = {path: index for index, path in enumerate(paths)}
        selected_exports = set()
        for path, expected in zip(selected_paths, selected_hashes, strict=True):
            index = positions[path]
            require(hashes[index] == expected, 'Selected object hash differs')
            require(not export_sets[index] & selected_exports, 'Selected object exports collide')
            selected_exports.update(export_sets[index])
        provider_paths = dict(zip(graph['object_paths'], selected, strict=True))
        provider_paths[vm_native['path']] = retained[vm_index]
        provider_paths[transfer['object_paths'][0]] = transfer['object_paths'][0]
        bindings = []
        for binding in bound['bindings']:
            original_path = binding['provider']['path']
            selected_path = provider_paths[original_path]
            index = positions[selected_path]
            require(binding['name'] in export_sets[index] and
                    binding['provider']['sha256'] == hashes[index], 'Selected direct provider differs')
            expected_calls = provider_binding.candidate_owner.IMPORTS[binding['name']][3]
            _integer(binding['call_count'], expected_calls, binding['name'])
            require(len(binding['call_sites']) == expected_calls, 'Selected direct call sites differ')
            bindings.append(dict(name=binding['name'], original_provider_path=original_path,
                provider_path=selected_path, provider_sha256=hashes[index],
                call_count=binding['call_count'], call_sites=binding['call_sites']))
        require(len(bindings) == 19 and len({row['name'] for row in bindings}) == 19 and
                sum(row['call_count'] for row in bindings) == 37, 'Expected owned 19-import/37-call binding')
        provider_binding.verify_originals(paths, payloads)
        return dict(object_paths=selected_paths, object_sha256=selected_hashes,
            object_inputs=[identities[positions[path]] for path in selected_paths],
            preserved_vm_object_paths=retained, preserved_vm_object_sha256=retained_hashes,
            new_object_paths=added, new_object_sha256=added_hashes,
            selected_ordinary_provider_paths=selected, shared_ordinary_providers=shared,
            selected_candidate_providers=bindings, sealed_selection_input_count=len(paths),
            selection_input_identities=identities, seal_mask=snapshot['seals'],
            snapshot_lifetime='this read-only selection only; not linker input admission',
            existing_64_objects_unchanged=True, original_vm_frame_retained=True,
            complete_object_bytes_bound=True, original_object_bytes_unchanged=True,
            owned_to_frame_projection=True, **COUNTS)


def inspect_reports(original_report, candidate_report, ordinary_report, transfer_report, vm_frame_report=None):
    captured = {}
    supplied = (original_report, candidate_report, ordinary_report, transfer_report)
    receipts = {name: _capture(path, captured) for name, path in zip(REPORT_NAMES[:4], supplied, strict=True)}
    reports = {name: _read_json(captured[receipt['path']]) for name, receipt in receipts.items()}
    original = reports['original']
    embedded_vm = original['vm_frame_report']
    _capture(embedded_vm['path'], captured, embedded_vm)
    receipts['vm_frame'] = _capture(embedded_vm['path'] if vm_frame_report is None else vm_frame_report, captured)
    reports['vm_frame'] = _read_json(captured[receipts['vm_frame']['path']])
    require(len({receipt['path'] for receipt in receipts.values()}) == 5, 'Duplicate input report path')
    for name, report in reports.items():
        require(report.get('status') == 'COMPILED', 'Incomplete input report: ' + name)
        _reject_boolean_integers(report, schema=report.get('schema'))
        _input_scope(report)
    _same(reports['vm_frame'], original['vm_frame'], 'Explicit VM frame differs from the retained original')
    _integer(original['linked_object_count'], 64, 'original linked_object_count')
    sources = _sources(reports, captured)
    _report_receipts(reports, captured, original_schema=original.get('schema'))
    apis = {name: _capture(module.__file__, captured) for name, module in (
        ('provider_binding', provider_binding), ('selection', runtime_owner), ('original', original_owner))}
    validator = _capture(__file__, captured)
    original_owner.verify_build(original)
    bound = provider_binding.inspect_reports(*(receipts[name]['path'] for name in provider_binding.REPORT_NAMES))
    for name in provider_binding.REPORT_NAMES:
        _same(bound['reports'][name], receipts[name], 'Original provider report readback differs: ' + name)
    for group in ('candidate_identity', 'current_newfstatat_binding', 'binding_apis'):
        for receipt in bound[group].values():
            _capture(receipt['path'], captured, receipt)
    _capture(bound['validator']['path'], captured, bound['validator'])
    provider_binding.transfer_owner.verify(reports['transfer'], original)
    for name, qualification in reports['ordinary']['toolchains'].items():
        require(name in original['toolchains'], 'Ordinary compiler profile is absent from original runtime')
        _same(qualification, original['toolchains'][name], 'Ordinary compiler qualification differs: ' + name)
    _same(bound['caller_metadata'], reports['candidate']['compile']['contract'], 'Owned caller metadata differs')
    _same(bound['vm_frame_metadata'], reports['vm_frame']['native']['contract'], 'VM-frame metadata differs')
    result = _select(original, reports['candidate'], reports['ordinary'], reports['transfer'], bound)
    for name, raw in captured.items():
        require(Path(name).read_bytes() == raw, 'Original input changed during selection: ' + name)
    for name, report in reports.items():
        _same(report, _read_json(captured[receipts[name]['path']]), 'Verifier changed input report: ' + name)
    result.update(schema=SCHEMA, status='STRUCTURALLY_SELECTED',
        scope='64 retained VM objects plus 13 owned-getcwd inputs; no mixed prelink, link, load, execution or guest',
        reports=receipts, source_inputs=sources,
        source_manifests={name: report['source_inputs'] for name, report in reports.items()},
        original_input_identities={name: _receipt(name, raw) for name, raw in captured.items()},
        provider_binding=bound, binding_apis=apis, validator=validator,
        original_verifiers_reread=True, original_input_bytes_unchanged=True,
        full_linux_acceptance='HOLD', **dict.fromkeys(FALSE_CLAIMS, False), **dict.fromkeys(ZERO_COUNTS, 0))
    return result


def verify(report):
    require(report.get('schema') == SCHEMA and report.get('status') == 'STRUCTURALLY_SELECTED',
            'Expected an owned getcwd structural selection report')
    for name in FALSE_CLAIMS:
        require(report.get(name) is False, 'Unsupported selection qualification claim: ' + name)
    for name in ZERO_COUNTS:
        _integer(report.get(name), 0, name)
    for name, count in COUNTS.items():
        _integer(report.get(name), count, name)
    require(report.get('full_linux_acceptance') == 'HOLD', 'Whole Linux acceptance differs')
    require(set(report['reports']) == set(REPORT_NAMES), 'Input report inventory differs')
    observed = inspect_reports(*(report['reports'][name]['path'] for name in REPORT_NAMES))
    _same(report, observed, 'Selection canonical JSON byte readback differs')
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
            parser.error('--verify-report cannot be combined with input reports')
        raw = args.verify_report.read_bytes()
        result = verify(_read_json(raw))
        require(args.verify_report.read_bytes() == raw, 'Selection report changed during readback')
    else:
        if any(path is None for path in supplied[:4]):
            parser.error('original, candidate, ordinary and transfer reports are required')
        result = inspect_reports(*supplied)
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))


if __name__ == '__main__':
    main()
