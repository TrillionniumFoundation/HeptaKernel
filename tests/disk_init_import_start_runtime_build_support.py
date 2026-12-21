#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append a compact import-start owner while sharing both runtime101 providers.

Only the new caller is compiled. The original import-prepare and importer
objects retain their paths, bytes and compiler qualifications. Its ordinary
three-object gate is independent of the heterogeneous runtime inventory.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import struct
import sys
import time
from types import SimpleNamespace

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start runtime qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_callback_dispatch_runtime_build_support as base
import disk_init_import_start_build_support as component
import disk_init_bootcall_runtime_binding as bootcall
import ext2_vfs_disk_exec_build_support as importer_origin

sha, identity, image_elf, object_elf = base.sha, base.identity, base.image_elf, base.object_elf
write_json, sealed_objects, verify_originals = base.write_json, base.sealed_objects, base.verify_originals
_run, disk, unified = base._run, base.disk, base.unified
frame_owner, STACK_SOURCE = base.frame_owner, base.STACK_SOURCE
native_metadata_offset, timercall = base.native_metadata_offset, base.timercall
SOURCE, ABI, EXPORT = component.SOURCE, component.ABI, component.EXPORT
PREPARE, IMPORT = component.PREPARE, component.IMPORT
PROFILE = 'hepta.hia.program.compact.v1'
EXPORTS = {**base.EXPORTS, 'import_start': EXPORT}
SCHEMA = 'heptakernel.disk-init-import-start-runtime-native-build.v1'
COMPONENT_SCHEMA = 'heptakernel.disk-init-import-start-shared-native.v1'
INVENTORY_SCHEMA = 'heptakernel.disk-init-import-start-inventory-extension.v1'
PROVIDER_INDICES = {PREPARE: 96, IMPORT: 25}


def own_source_paths():
    return {Path(__file__).resolve(), ROOT / 'tests/test_disk_init_import_start_runtime_build.py'}


def source_paths():
    return sorted(set(base.source_paths()) | set(component.source_paths()) | own_source_paths())


def export_matches(original, name):
    """Find the actual exported provider before asserting its retained index."""
    paths, hashes = original['object_paths'], original['object_sha256']
    assert len(paths) == len(hashes) == len(set(paths)) == 101
    matches = []
    for index, (path, digest) in enumerate(zip(paths, hashes, strict=True)):
        raw = Path(path).read_bytes()
        assert path == str(Path(path).resolve()) and sha(raw) == digest
        parsed = object_elf(raw)
        text = parsed['sections']['.text']
        exports = {symbol: row for symbol, row in parsed['symbols'].items()
                   if row['info'] == 18 and row['section'] == text['index']}
        if name in exports:
            assert set(exports) == {name}
            matches.append((index, path, digest))
    assert len(matches) == 1, ('provider export must have one original owner', name, matches)
    return matches[0]


def read_importer_origin(original):
    """Read the retained disk-exec report which owns the original ordinary row.

    The 58-object memory owner retained this authenticated report instead of
    copying its ordinary table to every later runtime's top level.
    """
    receipt = original['baseline_report']
    path = Path(receipt['path']).resolve()
    assert receipt == identity(path)
    assert original['baseline_verifier'] == identity(Path(importer_origin.__file__))
    baseline = json.loads(path.read_bytes())
    assert baseline['schema'] == 'heptakernel.ext2-vfs-disk-exec-native-build.v1'
    assert baseline['status'] == 'COMPILED' and Path(baseline['output']).resolve() / 'report.json' == path
    row = baseline['ordinary']['importer']
    assert baseline['object_paths'].count(row['path']) == 1
    assert baseline['object_paths'].index(row['path']) == 25
    assert baseline['object_sha256'][25] == row['object_sha256']
    return baseline


def original_providers(original):
    assert original['schema'] == base.SCHEMA and original['status'] == 'COMPILED'
    assert original['linked_object_count'] == 101
    prepared = original['import_prepare']
    component.prepare.verify(prepared)
    receipt = original['import_prepare_report']
    assert receipt == identity(receipt['path'])
    assert Path(receipt['path']).resolve() == Path(prepared['output']) / 'report.json'
    assert json.loads(Path(receipt['path']).read_bytes()) == prepared
    for name in ('core', 'disjoint'):
        assert prepared['compilers'][name] == original['compiler_identities'][name]
    assert prepared['compiler_qualifications'] == {'disjoint': original['toolchains']['disjoint']}
    baseline = read_importer_origin(original)
    importer_origin.verify_build(baseline)
    providers = {PREPARE: prepared['caller'], IMPORT: baseline['ordinary']['importer']}
    for name, row in providers.items():
        index, path, digest = export_matches(original, name)
        assert (index, path, digest) == (PROVIDER_INDICES[name], row['path'], row['object_sha256'])
        source = ROOT / component.PROVIDER_PINS[name][0]
        compiler = original['compiler_identities']['disjoint' if name == PREPARE else 'subviews']['path']
        component.bind_object(row, name, source.read_bytes(), compiler)
    imported = providers[IMPORT]
    assert imported['original_source'] == 'src/ext2_vfs_import.hepta'
    assert imported['complete_source_unchanged'] is True
    return providers


def import_start_object(caller):
    raw = Path(caller['path']).read_bytes()
    assert sha(raw) == caller['object_sha256']
    parsed = object_elf(raw)
    sections = parsed['sections']
    assert set(sections) == {'', '.text', '.hia.abi', '.rela.text', '.symtab', '.strtab',
                             '.shstrtab', '.note.GNU-stack'}
    text, metadata, relocation = (sections[name] for name in ('.text', '.hia.abi', '.rela.text'))
    assert text['size'] == 1459 and metadata['size'] == 992
    assert (metadata['type'], metadata['flags'], metadata['alignment']) == (1, 0, 8)
    exports = {name: row for name, row in parsed['symbols'].items()
               if row['info'] == 18 and row['section'] == text['index']}
    assert set(exports) == {EXPORT}
    undefined = [row['name'] for row in parsed['records'] if row['name'] and row['section'] == 0]
    assert len(undefined) == 2 and set(undefined) == {PREPARE, IMPORT}
    assert relocation['type'] == 4 and relocation['size'] == 48
    assert all(not row['size'] or name == '.rela.text'
               for name, row in sections.items() if row['type'] in (4, 9))
    targets = []
    for at in range(0, 48, 24):
        offset, info, addend = struct.unpack_from('<QQq', relocation['data'], at)
        assert info & 0xffffffff == 4 and addend == -4 and 1 <= offset and offset + 4 <= text['size']
        assert text['data'][offset - 1] == 0xe8 and text['data'][offset:offset + 4] == bytes(4)
        targets.append(parsed['records'][info >> 32]['name'])
    assert targets == component.RELOCATION_TARGETS[EXPORT]
    records = component.abi_records(Path(caller['path']))
    assert records == caller['abi'] and len(records) == 3
    for record, (name, kind, calls) in zip(records, ((EXPORT, 2, 0), (PREPARE, 1, 1), (IMPORT, 1, 1)), strict=True):
        parameters, result, effects = component.SIGNATURES[name]
        assert {key: record[key] for key in ('name', 'kind', 'parameters', 'result', 'effects',
                'register_words', 'contract', 'calls')} == dict(name=name, kind=kind, parameters=parameters,
                    result=result, effects=effects, register_words=2 * len(parameters), contract=1, calls=calls)
    return parsed


def build_component(output, original, *, compact_compiler_dir, compact_source_root):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=COMPONENT_SCHEMA, status='FAIL', output=str(output), runtime_qualified=False,
                  native_entries=0, guest_executions=0, full_linux_acceptance='HOLD')
    try:
        binding = component.source_binding()
        providers = original_providers(original)
        sources = {str(path.relative_to(ROOT)): identity(path) for path in component.source_paths()}
        for name, row in sources.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        directory = Path(compact_compiler_dir).resolve()
        released = component.compact_source.snapshot(directory, compact_source_root, output / 'compact-release-source')
        qualification = component.compact_source.validate_compiler(directory, output / 'compact-release-source')
        compilers = {name: original['compiler_identities'][name] for name in ('core', 'disjoint', 'subviews')}
        compilers['compact'] = identity(directory / 'compiler-rebuilt-2')
        objects = output / 'objects'
        objects.mkdir()
        caller = unified.strict.compile_twice(directory / 'compiler-rebuilt-2', objects, 'import-start', SOURCE.read_bytes())
        import_start_object(caller)
        frames = component.compact_frames.inspect(Path(caller['path']).read_bytes(), SOURCE.read_bytes(), compact=True)
        assert frames['functions'][0]['frame_bytes'] == 320 and frames['exports'][EXPORT]['frame_bytes'] == 64
        rows = [caller, *providers.values()]
        paths, hashes = [row['path'] for row in rows], [row['object_sha256'] for row in rows]
        admission = output / 'admission'
        admission.mkdir()
        graph = unified.admit_and_link(Path(compilers['core']['path']), admission, list(map(Path, paths)),
                                       exported=EXPORT, expected_object_sha256=hashes)
        result.update(status='COMPILED', binding=binding, source_inputs=sources, caller=caller, providers=providers,
            original_prepare_report=original['import_prepare_report'],
            original_importer_report=original['baseline_report'], compilers=compilers,
            compiler_qualifications={name: original['toolchains'][name] for name in ('disjoint', 'subviews')},
            compact_compiler_qualification=qualification, compact_release_source=released,
            graph=dict(object_paths=paths, object_sha256=hashes, **graph),
            gate_files=component.gate_files(admission), shared_library=identity(graph['linked']['path']),
            compile_files={path.name: identity(path) for path in sorted(objects.iterdir())},
            native_object_count=3, ordinary_export_count=3, original_provider_count=2,
            original_provider_indices=PROVIDER_INDICES, providers_recompiled=False,
            caller_object_compiles=2, provider_object_compiles=0, native_gate_calls_with_subject_objects=1,
            compact_caller_frames=frames,
            native_text_binding=component.text_bindings({EXPORT: caller, **providers}, graph['linked']['path']),
            stack=component.measure_stack(graph['linked']['path']))
        verify_component(result, original)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', result)
    return result


def verify_component(part, original):
    assert part['schema'] == COMPONENT_SCHEMA and part['status'] == 'COMPILED'
    assert part['binding'] == component.source_binding()
    assert set(part['source_inputs']) == {str(path.relative_to(ROOT)) for path in component.source_paths()}
    for name, row in part['source_inputs'].items():
        assert identity(ROOT / name) == row
        raw = (Path(part['output']) / 'inputs' / name).read_bytes()
        assert (len(raw), sha(raw)) == (row['bytes'], row['sha256'])
    providers = original_providers(original)
    assert part['providers'] == providers and part['original_provider_indices'] == PROVIDER_INDICES
    assert part['original_prepare_report'] == original['import_prepare_report']
    assert part['original_importer_report'] == original['baseline_report']
    assert set(part['compilers']) == {'core', 'disjoint', 'subviews', 'compact'}
    for name, row in part['compilers'].items():
        assert identity(row['path']) == row
        if name != 'compact':
            assert row == original['compiler_identities'][name]
    assert part['compiler_qualifications'] == {name: original['toolchains'][name] for name in ('disjoint', 'subviews')}
    assert part['compiler_qualifications'] == dict(
        disjoint=component.disjoint.validate_compiler(Path(part['compilers']['disjoint']['path']).parent),
        subviews=component.subviews.validate_compiler(Path(part['compilers']['subviews']['path']).parent))
    directory = Path(part['compilers']['compact']['path']).parent
    retained = Path(part['output']) / 'compact-release-source'
    release = part['compact_release_source']
    assert release['retained'] == component.compact_source.inspect(directory, retained)
    assert release['origin'] == component.compact_source.inspect(directory, release['origin']['source_root'])
    assert part['compact_compiler_qualification'] == component.compact_source.validate_compiler(directory, retained)
    caller = part['caller']
    objects = Path(part['output']) / 'objects'
    expected_files = {'import-start.hepta', 'import-start.o',
                      *(f'import-start.compile-{index}.{stream}' for index in range(2) for stream in ('stdout', 'stderr'))}
    assert set(part['compile_files']) == expected_files
    assert {path.name for path in objects.iterdir()} == expected_files
    assert all(path.is_file() and not path.is_symlink() for path in objects.iterdir())
    assert part['compile_files'] == {path.name: identity(path) for path in sorted(objects.iterdir())}
    assert caller['path'] == str(objects / 'import-start.o')
    component.bind_object(caller, EXPORT, SOURCE.read_bytes(), part['compilers']['compact']['path'])
    import_start_object(caller)
    assert caller['path'] not in original['object_paths']
    assert caller['object_sha256'] not in original['object_sha256']
    rows = {EXPORT: caller, **providers}
    graph = part['graph']
    assert graph['object_paths'] == [row['path'] for row in rows.values()]
    assert graph['object_sha256'] == [row['object_sha256'] for row in rows.values()]
    component.verify_gate(graph, part['gate_files'], (3, 5, 2))
    assert part['shared_library'] == identity(graph['linked']['path'])
    assert part['shared_library']['sha256'] == graph['linked']['shared_sha256']
    assert part['native_text_binding'] == component.text_bindings(rows, graph['linked']['path'])
    assert part['compact_caller_frames'] == component.compact_frames.inspect(
        Path(caller['path']).read_bytes(), SOURCE.read_bytes(), compact=True)
    assert part['stack'] == component.measure_stack(graph['linked']['path'])
    stack = part['stack']
    assert stack['required_stack_bytes'] == 65440 and stack['fixed_stack_bytes'] == 65536
    assert stack['exports'][EXPORT]['with_one_call_return_bytes'] == 20448
    assert stack['exports'][EXPORT]['required_stack_bytes'] == 3 * 20448 + 4096
    assert stack['standalone_only'] is True and stack['full_runtime_stack_proof_required'] is True
    assert (part['native_object_count'], part['ordinary_export_count'], part['original_provider_count']) == (3, 3, 2)
    assert (part['caller_object_compiles'], part['provider_object_compiles'], part['native_gate_calls_with_subject_objects']) == (2, 0, 1)
    assert part['providers_recompiled'] is False and part['runtime_qualified'] is False
    assert part['native_entries'] == part['guest_executions'] == 0 and part['full_linux_acceptance'] == 'HOLD'
    return part


def component_sources(part):
    result = {}
    for name, row in part['source_inputs'].items():
        path = (ROOT / name).resolve()
        assert not Path(name).is_absolute() and path.is_relative_to(ROOT)
        assert name == str(path.relative_to(ROOT)) and row == identity(path)
        result[str(path)] = row
    return result


def merged_sources(original, part):
    result = dict(original['source_inputs'])
    for additions in (component_sources(part), {str(path): identity(path) for path in own_source_paths()}):
        for name, row in additions.items():
            assert name not in result or result[name] == row, ('conflicting source identity', name)
            result[name] = row
    return result


def read_preserved_runtime(built):
    assert built['schema'] == SCHEMA
    assert built['import_start_predecessor_storage'] == 'sha256-bound-json-report'
    assert 'preserved_callback_dispatch_runtime_native' not in built
    receipt = built['preserved_callback_dispatch_runtime_report']
    path = Path(receipt['path']).resolve()
    assert receipt == identity(path)
    original = json.loads(path.read_bytes())
    assert original['schema'] == base.SCHEMA and original['status'] == 'COMPILED'
    assert Path(original['output']).resolve() / 'report.json' == path
    assert original['linked_object_count'] == len(original['object_paths']) == len(original['object_sha256']) == 101
    return original


def bootcall_inputs(built):
    previous = base.bootcall_inputs(read_preserved_runtime(built))
    return bootcall.make_inputs(built['object_paths'], built['object_sha256'], previous['callers'])


def timercall_inputs(built):
    return base.timercall_inputs(read_preserved_runtime(built))


def require_prefix(original, built):
    caller = built['import_start']['caller']
    assert built['object_paths'] == original['object_paths'] + [caller['path']]
    assert built['object_sha256'] == original['object_sha256'] + [caller['object_sha256']]
    assert len(built['object_paths']) == len(set(built['object_paths'])) == built['linked_object_count'] == 102
    assert built['import_start']['providers'] == {
        PREPARE: original['import_prepare']['caller'], IMPORT: read_importer_origin(original)['ordinary']['importer']}
    for name, provider in built['import_start']['providers'].items():
        index = built['object_paths'].index(provider['path'])
        assert index == PROVIDER_INDICES[name]
        assert built['object_sha256'][index] == provider['object_sha256']
    return caller


def metadata_inventory(paths, section):
    chunks = [parsed['sections'][section]['data'] for path in paths
              if section in (parsed := object_elf(Path(path).read_bytes()))['sections']]
    return b''.join(chunks)


def inventory_extension(built):
    original = read_preserved_runtime(built)
    caller = require_prefix(original, built)
    providers = original_providers(original)
    parsed = import_start_object(caller)
    retained = {}
    for field in ('loader_alias_start_inventory_extension_file', 'callback_dispatch_inventory_extension_file'):
        receipt = original[field]
        assert built[field] == receipt == identity(receipt['path'])
        retained[field] = receipt
    callback_extension = json.loads(Path(retained['callback_dispatch_inventory_extension_file']['path']).read_bytes())
    assert callback_extension == base.inventory_extension(original)
    boot = bootcall.require_extension(base.bootcall_inputs(original), bootcall_inputs(built))
    assert len(boot['object_paths']) == 102 and len(boot['callers']) == 3
    assert boot['callers'] == base.bootcall_inputs(original)['callers']
    assert [row['path'] for row in boot['callers']] == built['object_paths'][91:94]
    timer = timercall_inputs(built)
    timercall.validate_inputs(timer)
    assert timer == base.timercall_inputs(original)
    assert timer['object_paths'] == original['object_paths'][:99]
    assert timer['object_sha256'] == original['object_sha256'][:99]
    for section, size in (('.hia.babi', 2656), ('.hia.tabi', 672)):
        previous = metadata_inventory(original['object_paths'], section)
        assert len(previous) == size and metadata_inventory(built['object_paths'], section) == previous
    prefix = {name: original[name] for name in ('object_paths', 'object_sha256')}
    current = {name: built[name] for name in ('object_paths', 'object_sha256')}
    fingerprint = lambda value: sha(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())
    for path, digest in zip(built['object_paths'], built['object_sha256'], strict=True):
        assert sha(Path(path).read_bytes()) == digest
    return dict(schema=INVENTORY_SCHEMA, certified_prefix_count=101, current_inventory_count=102,
        appended_object_index=101, appended_object=identity(caller['path']), appended_export=EXPORT,
        appended_sections=sorted(parsed['sections']), original_provider_indices=PROVIDER_INDICES,
        shared_provider_objects={name: identity(row['path']) for name, row in providers.items()},
        prefix_inventory_sha256=fingerprint(prefix), current_inventory_sha256=fingerprint(current),
        bootcall_input_sha256=fingerprint(boot), timercall_input_sha256=fingerprint(timer),
        bootcall_inventory_scope='current-102-object-inventory',
        timercall_inventory_scope='authenticated-99-object-prefix',
        preserved_inventory_extensions=retained, exact_prefix_order_and_digests_preserved=True,
        providers_reused_without_recompilation=True, appended_bootcall_metadata_absent=True,
        appended_timercall_metadata_absent=True, bootcall_metadata_bytes=2656, timercall_metadata_bytes=672,
        appended_ordinary_abi_records=3, closed_graph_abi_records=5, appended_external_imports=2,
        appended_relocations=2, ordinary_graphs_added=1, ordinary_graph_objects=3, ordinary_gate_capacity=24,
        fixed_timercall_validator_unchanged=True, mixed_native_prelink_gate_claimed=False,
        runtime_qualified=False, native_entries=0, guest_executions=0, full_linux_acceptance='HOLD')


def runtime_strategy_binding():
    """Bind the current predecessor separately from the historical ABI claim."""
    return dict(schema='heptakernel.disk-init-import-start-runtime-strategy.v1',
        predecessor_schema=base.SCHEMA, predecessor_objects=101,
        predecessor_boot_source=identity(base.boot_author.TARGET),
        predecessor_boot_derivation=base.boot_author.check(),
        component_contract=identity(ABI), provider_indices=PROVIDER_INDICES,
        exact_root_bytes=list(component.ROOT_BYTES),
        component_policy_scope='ordinary native graph with original providers',
        full_runtime_transport_required=True, full_runtime_stack_proof_required=True,
        physical_root_and_stack_exclusions_required=True,
        control_request_readonly_is_logical_borrow=True, control_request_hardware_readonly=False,
        historical_component_production_binding_reinterpreted=False,
        runtime_qualified=False, guest_executions=0)


def _build(output, args, predecessor_report=None):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output))
    try:
        if predecessor_report is None:
            original = base.build(output / 'callback-dispatch-runtime', args)
            predecessor_report = Path(original['output']) / 'report.json'
        else:
            predecessor_report = Path(predecessor_report).resolve()
            original = json.loads(predecessor_report.read_bytes())
        predecessor_id = identity(predecessor_report)
        assert Path(original['output']).resolve() / 'report.json' == Path(predecessor_report).resolve()
        base.verify_build(original)
        part = build_component(output / 'import-start', original,
            compact_compiler_dir=args.compact_compiler_dir, compact_source_root=args.compact_source_root)
        assert identity(predecessor_report) == predecessor_id
        caller = part['caller']
        sources = merged_sources(original, part)
        assert 'compact' not in original['compiler_identities'] and 'compact' not in original['toolchains']
        report = dict(original)
        report.update(schema=SCHEMA, status='COMPILED', output=str(output),
            import_start_predecessor_storage='sha256-bound-json-report',
            preserved_callback_dispatch_runtime_report=predecessor_id,
            import_start=part, import_start_report=identity(output / 'import-start/report.json'),
            import_start_runtime_strategy=runtime_strategy_binding(), source_inputs=sources, exports=EXPORTS,
            object_paths=original['object_paths'] + [caller['path']],
            object_sha256=original['object_sha256'] + [caller['object_sha256']],
            base_native_object_count=101, new_native_object_count=1, linked_object_count=102,
            new_object_paths=[caller['path']], new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=original['ordinary_graph_sizes'] + [3],
            compiler_identities={**original['compiler_identities'], 'compact': part['compilers']['compact']},
            toolchains={**original['toolchains'], 'compact': part['compact_compiler_qualification']},
            import_start_added_object_count=1, import_start_existing_objects_unchanged=101,
            import_start_owned_by_hia=True, import_start_compiler_profile=PROFILE,
            import_start_original_provider_count=2, import_start_provider_indices=PROVIDER_INDICES,
            import_start_original_providers_shared=True, import_start_providers_recompiled=False,
            import_start_bootcall_metadata_unchanged=True, import_start_bootcall_metadata_bytes=2656,
            import_start_timercall_metadata_unchanged=True, import_start_timercall_metadata_bytes=672,
            import_start_mixed_native_prelink_gate_claimed=False,
            import_start_runtime_transport_qualified=False, import_start_complete_runtime_stack_qualified=False,
            import_start_native_entries=0, import_start_guest_executions=0)
        extension = inventory_extension(report)
        write_json(output / 'inventory-extension.json', extension)
        report['import_start_inventory_extension_file'] = identity(output / 'inventory-extension.json')
        for name, row in sources.items():
            path = Path(name)
            assert path.is_relative_to(ROOT)
            target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = path.read_bytes()
            assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        verify_build(report)
        report['every_source_tool_and_object_reread'] = True
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def build(output, args):
    """Fresh runtime101 followed by one compact caller; never selected by default."""
    assert args.compact_source_root is not None
    return _build(output, args)


def build_from_predecessor(output, predecessor_report, *, compact_compiler_dir, compact_source_root):
    """Reuse an explicit verified runtime101 report without rebuilding its objects."""
    assert compact_source_root is not None
    args = SimpleNamespace(compact_compiler_dir=compact_compiler_dir, compact_source_root=compact_source_root)
    return _build(output, args, predecessor_report)


def verify_build(built):
    if isinstance(built, (str, Path)):
        built = json.loads(Path(built).read_bytes())
    assert built['schema'] == SCHEMA and built['status'] == 'COMPILED'
    original = read_preserved_runtime(built)
    base.verify_build(original)
    part = verify_component(built['import_start'], original)
    receipt = built['import_start_report']
    path = Path(built['output']) / 'import-start/report.json'
    assert receipt == identity(path) and json.loads(path.read_bytes()) == part
    assert Path(part['output']).resolve() == path.parent
    sources = merged_sources(original, part)
    assert built['source_inputs'] == sources
    for name, row in sources.items():
        assert identity(name) == row
        raw = (Path(built['output']) / 'inputs' / Path(name).relative_to(ROOT)).read_bytes()
        assert (len(raw), sha(raw)) == (row['bytes'], row['sha256'])
    caller = require_prefix(original, built)
    extension = inventory_extension(built)
    path = Path(built['output']) / 'inventory-extension.json'
    assert built['import_start_inventory_extension_file'] == identity(path)
    assert json.loads(path.read_bytes()) == extension
    assert built['exports'] == EXPORTS and built['ordinary_graph_sizes'] == original['ordinary_graph_sizes'] + [3]
    assert (built['base_native_object_count'], built['new_native_object_count']) == (101, 1)
    assert (built['import_start_existing_objects_unchanged'], built['import_start_added_object_count']) == (101, 1)
    assert built['new_object_paths'] == [caller['path']] and built['new_object_sha256'] == [caller['object_sha256']]
    assert built['compiler_identities'] == {**original['compiler_identities'], 'compact': part['compilers']['compact']}
    assert built['toolchains'] == {**original['toolchains'], 'compact': part['compact_compiler_qualification']}
    assert built['import_start_runtime_strategy'] == runtime_strategy_binding()
    assert built['import_start_compiler_profile'] == PROFILE
    assert built['import_start_original_provider_count'] == 2 and built['import_start_provider_indices'] == PROVIDER_INDICES
    for name in ('import_start_owned_by_hia', 'import_start_original_providers_shared',
                 'import_start_bootcall_metadata_unchanged', 'import_start_timercall_metadata_unchanged'):
        assert built[name] is True
    for name in ('import_start_providers_recompiled', 'import_start_mixed_native_prelink_gate_claimed',
                 'import_start_runtime_transport_qualified', 'import_start_complete_runtime_stack_qualified'):
        assert built[name] is False
    assert (built['import_start_bootcall_metadata_bytes'], built['import_start_timercall_metadata_bytes']) == (2656, 672)
    assert built['import_start_native_entries'] == built['import_start_guest_executions'] == 0
    timer_receipt = built['timercall_runtime_inputs_file']
    assert timer_receipt == original['timercall_runtime_inputs_file'] == identity(timer_receipt['path'])
    assert json.loads(Path(timer_receipt['path']).read_bytes()) == timercall_inputs(built)
    replaced = {'schema', 'output', 'source_inputs', 'exports', 'object_paths', 'object_sha256',
        'linked_object_count', 'ordinary_graph_sizes', 'base_native_object_count', 'new_native_object_count',
        'new_object_paths', 'new_object_sha256', 'compiler_identities', 'toolchains'}
    for name, value in original.items():
        if name not in replaced:
            assert built[name] == value, name
    return built


def complete_ordinary_metadata(built, final):
    """Bind every original aligned ABI block plus one exact 992-byte tail."""
    original = read_preserved_runtime(built)
    require_prefix(original, built)
    payload, blocks = bytearray(), []
    prefix_end = None
    for index, (path, digest) in enumerate(zip(built['object_paths'], built['object_sha256'], strict=True)):
        raw = Path(path).read_bytes()
        assert sha(raw) == digest
        metadata = object_elf(raw)['sections'].get('.hia.abi')
        if metadata is not None:
            alignment = metadata['alignment']
            assert metadata['type'] == 1 and metadata['flags'] == 0 and alignment == 8
            offset = (len(payload) + alignment - 1) & -alignment
            payload.extend(bytes(offset - len(payload)))
            payload.extend(metadata['data'])
            assert len(metadata['data']) == metadata['size']
            blocks.append(dict(object_index=index, path=path, object_sha256=digest, offset=offset,
                end=len(payload), bytes=metadata['size'], alignment=alignment, sha256=sha(metadata['data'])))
        if index == 100:
            prefix_end = len(payload)
    loaded = final['sections']['.hia.abi']
    assert (loaded['type'], loaded['flags'], loaded['alignment']) == (1, 0, 8)
    assert loaded['size'] == len(loaded['data']) == len(payload) and loaded['data'] == payload
    appended = blocks[-1]
    assert appended['object_index'] == 101 and appended['path'] == built['import_start']['caller']['path']
    assert appended['bytes'] == 992 and appended['offset'] == prefix_end
    assert appended['end'] == loaded['size'] == prefix_end + 992
    assert blocks[-2]['object_index'] == 100 and blocks[-2]['end'] == appended['offset']
    assert blocks[-2]['path'] == original['callback_dispatch']['caller']['path']
    return dict(schema='heptakernel.disk-init-import-start-complete-ordinary-metadata.v1',
        object_inventory_count=102, certified_prefix_count=101, metadata_section='.hia.abi',
        metadata_bytes=len(payload), metadata_sha256=sha(payload), blocks=blocks,
        original_prefix_bytes=prefix_end, original_prefix_sha256=sha(payload[:prefix_end]),
        appended_offset=appended['offset'], appended_bytes=992, appended_end=appended['end'],
        callback_dispatch_exact_end=blocks[-2]['end'], all_original_blocks_preserved_in_order=True)


def graph_text_binding(built, final, rows, call_targets, relocation_targets, record_counts):
    """Bind complete text, all relocations, exports, and each exact ABI range."""
    result, intervals = {}, []
    assert set(rows) == set(call_targets) == set(relocation_targets) == set(record_counts)
    for name, row in rows.items():
        raw = Path(row['path']).read_bytes()
        assert sha(raw) == row['object_sha256']
        parsed = object_elf(raw)
        section = parsed['sections']['.text']
        exports = {symbol: value for symbol, value in parsed['symbols'].items()
                   if value['info'] == 18 and value['section'] == section['index']}
        assert set(exports) == {name}
        symbol = final['symbols'][name]
        assert (symbol['info'], symbol['other'], symbol['size']) == (
            exports[name]['info'], exports[name]['other'], exports[name]['size'])
        assert symbol['section'] == final['sections']['.text']['index']
        address = symbol['value'] - exports[name]['value']
        wanted, calls = bytearray(section['data']), []
        relocation = parsed['sections'].get('.rela.text', dict(size=0, data=b''))
        assert relocation['size'] == 24 * len(call_targets[name])
        assert all(not value['size'] or key == '.rela.text'
                   for key, value in parsed['sections'].items() if value['type'] in (4, 9))
        for at in range(0, relocation['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', relocation['data'], at)
            assert info & 0xffffffff == 4 and addend == -4 and 1 <= offset and offset + 4 <= len(wanted)
            assert wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4)
            target = parsed['records'][info >> 32]['name']
            assert target in call_targets[name]
            target_symbol = final['symbols'][target]
            assert target_symbol['info'] == 18 and target_symbol['other'] == 0
            assert target_symbol['section'] == final['sections']['.text']['index']
            destination = target_symbol['value']
            displacement = destination + addend - address - offset
            assert -(1 << 31) <= displacement < (1 << 31)
            struct.pack_into('<i', wanted, offset, displacement)
            calls.append(dict(offset=offset, target=target, address=destination, displacement=displacement))
        assert [value['target'] for value in calls] == relocation_targets[name]
        assert disk.block.section_bytes_at(final, address, len(wanted)) == wanted
        intervals.append((address, address + len(wanted)))
        records = component.abi_records(Path(row['path']))
        assert records == row['abi'] and len(records) == record_counts[name]
        metadata, loaded = parsed['sections']['.hia.abi'], final['sections']['.hia.abi']
        offset = native_metadata_offset(built, row['path'])
        assert (loaded['type'], loaded['flags'], loaded['alignment']) == (1, 0, 8)
        assert offset + metadata['size'] <= loaded['size']
        assert loaded['data'][offset:offset + metadata['size']] == metadata['data']
        result[name] = dict(path=row['path'], object_sha256=row['object_sha256'], text_base=address,
            text_bytes=len(wanted), original_text_sha256=sha(section['data']), loaded_text_sha256=sha(wanted),
            exports={name: symbol['value']}, relocations=calls, metadata_section='.hia.abi',
            metadata_offset=offset, metadata_bytes=metadata['size'], metadata_sha256=sha(metadata['data']),
            abi_records=records)
    intervals.sort()
    assert all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:]))
    return result


def callback_prefix_binding(built, linked, image):
    """Reconstruct the complete 101 prefix under the explicit 102 ABI contract.

    The old 101 checker remains unchanged and keeps its terminal-block check.
    This layer applies the original 100 checker to the complete images, then
    binds the callback's exact end at the new caller's metadata offset. No
    image, report, or section is changed before passing it to a legacy checker.
    """
    original = read_preserved_runtime(built)
    older = base.read_preserved_runtime(original)
    previous = base.base.linked_binding(older, linked, image)
    part = original['callback_dispatch']
    rows = {base.EXPORT: part['caller'], **part['providers']}
    targets = base.component.CALL_TARGETS
    boot_inputs, extension = base.bootcall_inputs(original), base.inventory_extension(original)
    images, graphs, aggregates, metadata_proofs = [], [], [], []
    for path, retained in zip((linked, image), previous['images'], strict=True):
        final = image_elf(Path(path).read_bytes())
        assert final['bits'] == retained['bits'] and len(retained['native']) == 100
        metadata = complete_ordinary_metadata(built, final)
        graph = graph_text_binding(built, final, rows, targets, targets, {base.EXPORT: 2, base.PROVIDER: 1})
        row = graph[base.EXPORT]
        assert row['metadata_offset'] + row['metadata_bytes'] == metadata['appended_offset']
        assert graph[base.PROVIDER] == retained['native'][90]
        aggregate = bootcall.bind_image(boot_inputs, final)
        prior = previous['bootcall_aggregate']
        assert set(aggregate) == set(prior)
        assert all(aggregate[key] == prior[key] for key in prior if key not in ('object_inventory_count', 'input_sha256'))
        assert prior['object_inventory_count'] == 100 and aggregate['input_sha256'] != prior['input_sha256']
        assert (aggregate['object_inventory_count'], aggregate['contributing_objects'], aggregate['metadata_bytes'],
                aggregate['metadata_records'], aggregate['external_call_sites']) == (101, 3, 2656, 8, 5)
        assert [entry['object_index'] for entry in aggregate['metadata_blocks']] == [91, 92, 93]
        for old in retained['native']:
            assert row['text_base'] + row['text_bytes'] <= old['text_base'] or old['text_base'] + old['text_bytes'] <= row['text_base']
        graphs.append(graph)
        aggregates.append(aggregate)
        metadata_proofs.append(metadata)
        images.append({**retained, 'native': retained['native'] + [row]})
    assert [row['bits'] for row in images] == [64, 32] and all(len(row['native']) == 101 for row in images)
    assert graphs[0] == graphs[1] and aggregates[0] == aggregates[1] and metadata_proofs[0] == metadata_proofs[1]
    assert previous['timercall_aggregate']['object_inventory_count'] == 99
    assert previous['timercall_aggregate']['input_sha256'] == extension['timercall_input_sha256']
    # Keep the old 101 proof's exact field structure. The enclosing 102 result
    # identifies this new owner and its distinct full-section contract.
    prefix = dict(previous, images=images, base_native_object_count=100, new_native_object_count=1,
        total_native_object_count=101, callback_dispatch_existing_objects_unchanged=100,
        callback_dispatch_complete_added_native_text_bound=True, callback_dispatch_complete_added_metadata_bound=True,
        callback_dispatch_closed_graph_objects=2, callback_dispatch_original_provider_object_retained=True,
        callback_dispatch_provider_recompiled=False, callback_dispatch_graph_native_text=graphs[0],
        callback_dispatch_binding=part['binding'], callback_dispatch_bootcall_metadata_unchanged=True,
        callback_dispatch_timercall_metadata_unchanged=True, callback_dispatch_mixed_native_prelink_gate_claimed=False,
        callback_dispatch_inventory_extension=extension, bootcall_aggregate=aggregates[0])
    return prefix, metadata_proofs[0]


def linked_binding(built, linked, image):
    verify_build(built)
    previous, metadata = callback_prefix_binding(built, linked, image)
    part = built['import_start']
    rows = {EXPORT: part['caller'], **part['providers']}
    inputs, extension = bootcall_inputs(built), inventory_extension(built)
    images, graphs, aggregates = [], [], []
    for path, retained in zip((linked, image), previous['images'], strict=True):
        final = image_elf(Path(path).read_bytes())
        assert final['bits'] == retained['bits'] and len(retained['native']) == 101
        assert complete_ordinary_metadata(built, final) == metadata
        graph = graph_text_binding(built, final, rows, component.CALL_TARGETS,
            component.RELOCATION_TARGETS, {EXPORT: 3, PREPARE: 1, IMPORT: 1})
        caller = graph[EXPORT]
        assert caller['metadata_offset'] == metadata['appended_offset']
        assert caller['metadata_offset'] + caller['metadata_bytes'] == metadata['appended_end']
        for name, index in PROVIDER_INDICES.items():
            prior = retained['native'][index]
            assert {key: graph[name][key] for key in prior} == prior
        for old in retained['native']:
            assert caller['text_base'] + caller['text_bytes'] <= old['text_base'] or old['text_base'] + old['text_bytes'] <= caller['text_base']
        aggregate = bootcall.bind_image(inputs, final)
        prior = previous['bootcall_aggregate']
        assert set(aggregate) == set(prior)
        assert all(aggregate[key] == prior[key] for key in prior if key not in ('object_inventory_count', 'input_sha256'))
        assert prior['object_inventory_count'] == 101 and aggregate['input_sha256'] != prior['input_sha256']
        assert (aggregate['object_inventory_count'], aggregate['contributing_objects'], aggregate['metadata_bytes'],
                aggregate['metadata_records'], aggregate['external_call_sites']) == (102, 3, 2656, 8, 5)
        assert aggregate['input_sha256'] == extension['bootcall_input_sha256']
        graphs.append(graph)
        aggregates.append(aggregate)
        images.append({**retained, 'native': retained['native'] + [caller]})
    assert [row['bits'] for row in images] == [64, 32] and all(len(row['native']) == 102 for row in images)
    assert graphs[0] == graphs[1] and aggregates[0] == aggregates[1]
    assert previous['timercall_aggregate']['object_inventory_count'] == 99
    assert previous['timercall_aggregate']['metadata_bytes'] == 672
    assert previous['timercall_aggregate']['input_sha256'] == extension['timercall_input_sha256']
    return dict(previous, images=images, base_native_object_count=101, new_native_object_count=1,
        total_native_object_count=102, import_start_existing_objects_unchanged=101,
        import_start_complete_added_native_text_bound=True, import_start_complete_added_metadata_bound=True,
        import_start_graph_native_text=graphs[0], import_start_binding=part['binding'],
        import_start_closed_graph_objects=3, import_start_closed_graph_abi_records=5,
        import_start_closed_graph_relocations=2, import_start_gate_capacity=24,
        import_start_original_providers_shared=True, import_start_providers_recompiled=False,
        import_start_bootcall_metadata_unchanged=True, import_start_timercall_metadata_unchanged=True,
        import_start_mixed_native_prelink_gate_claimed=False,
        import_start_inventory_extension=extension, import_start_complete_ordinary_metadata=metadata,
        preserved_callback_dispatch_prefix_binding=previous,
        callback_dispatch_prefix_checker=identity(__file__),
        callback_dispatch_prefix_scope='ordered-original-101-objects-with-one-992-byte-ABI-tail',
        import_start_runtime_transport_qualified=False, import_start_complete_runtime_stack_qualified=False,
        bootcall_aggregate=aggregates[0])


def link_native(output, observer, linker, built):
    verify_build(built)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    observer, linker = Path(observer).resolve(), Path(linker).resolve()
    observer_id, linker_id = identity(observer), identity(linker)
    linked, image = output / 'guest.elf', output / 'guest32.elf'
    assert not linked.exists() and not image.exists()
    with sealed_objects([observer], [observer_id['sha256']]) as boot, \
            sealed_objects(built['object_paths'], built['object_sha256']) as objects:
        _run(output, 'link', [built['tools']['ld']['path'], '-nostdlib', '-z', 'noexecstack',
            '-z', 'max-page-size=0x1000', '-T', linker, '-o', linked, *boot['paths'], *objects['paths']],
            pass_fds=boot['descriptors'] + objects['descriptors'])
        verify_originals([observer], boot['payloads'])
        verify_originals(built['object_paths'], objects['payloads'])
        sealing = dict(objects=102, object_sha256=objects['sha256'], seals=objects['seals'], observer_seals=boot['seals'])
    assert not _run(output, 'undefined', [built['tools']['nm']['path'], '-u', linked]).strip()
    _run(output, 'convert', [built['tools']['objcopy']['path'], '-O', 'elf32-i386', linked, image])
    assert identity(observer) == observer_id and identity(linker) == linker_id
    proof = linked_binding(built, linked, image)
    result = dict(linked=identity(linked), image=identity(image), observer=observer_id, linker=linker_id,
        sealed_inputs=sealing, executable_binding=proof, image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output / 'link-report.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-only', type=Path)
    for name in ('predecessor-report', 'compact-compiler-dir', 'compact-source-root', 'output'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.verify_only:
        assert all(getattr(args, name) is None for name in ('predecessor_report', 'compact_compiler_dir', 'compact_source_root', 'output'))
        report = verify_build(args.verify_only)
    else:
        assert all(getattr(args, name) is not None for name in ('predecessor_report', 'compact_compiler_dir', 'compact_source_root', 'output'))
        report = build_from_predecessor(args.output, args.predecessor_report,
            compact_compiler_dir=args.compact_compiler_dir, compact_source_root=args.compact_source_root)
    print(json.dumps(dict(status=report['status'], native_objects=report['linked_object_count'],
        original_objects_preserved=101, caller_object_compiles=2, provider_object_compiles=0,
        required_stack_bytes=report['import_start']['stack']['required_stack_bytes'],
        native_entries=0, guest_executions=0, runtime_qualified=False), sort_keys=True))


if __name__ == '__main__':
    main()
