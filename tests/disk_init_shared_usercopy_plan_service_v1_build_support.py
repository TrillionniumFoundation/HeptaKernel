#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Close the shared usercopy public service and bind its matching transfer.

The unchanged ordinary gate sees two ordinary objects only. The real
kernel-tlb transfer is separately admitted and included in a nonexecuted
analysis link; no mixed-profile gate or privileged execution is claimed.
"""
from __future__ import annotations
import argparse
import ast
import json
from pathlib import Path
import shutil
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Shared usercopy service admission requires assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import author_disk_init_shared_usercopy_plan_service_v1 as author
import disk_init_shared_usercopy_plan_build_support as planner
import disk_init_shared_usercopy_transfer_build_support as transfer
import disk_init_anon_coordinator_build_support as coordinator
import disk_init_shared_config_v2_build_support as rx

common = planner.common
sha, identity, save = planner.sha, planner.identity, planner.write_json
EXPORT, PROVIDER = author.EXPORT, author.PROVIDER
SCHEMA = 'heptakernel.disk-init-shared-usercopy-plan-service-build.v1'
CONTROL_EDITS = {
    'owner-failure-returned-as-success': (
        b'uc_v106:u64 = const() {"value":18446744073709551611}',
        b'uc_v106:u64 = const() {"value":0}'),
    'truncated-shape-error': (
        b'uc_v104:u64 = const() {"value":18446744073709551594}',
        b'uc_v104:u64 = const() {"value":4294967274}'),
    'anonymous-epoch-in-shared-plan': (
        b'uc_v57:u64 = const() {"value":360}', b'uc_v57:u64 = const() {"value":272}'),
}


def source(variant):
    raw = author.SOURCE.read_bytes()
    if variant != 'correct':
        old, new = CONTROL_EDITS[variant]
        assert raw.count(old) == 1 and old != new
        raw = raw.replace(old, new)
    return raw


def binding():
    raw, abi = author.generated()
    assert author.SOURCE.read_bytes() == raw and author.ABI.read_bytes() == abi
    return dict(source=identity(author.SOURCE), abi=identity(author.ABI),
                contract=json.loads(abi), name_only_service_source_reproduced=True,
                shared_planner=planner.binding(), shared_transfer=transfer.source_binding())


def source_paths():
    paths = set(planner.source_paths()) | set(transfer.source_paths())
    paths.update((Path(__file__).resolve(), Path(author.__file__).resolve(),
                  Path(coordinator.__file__).resolve(), Path(rx.__file__).resolve(),
                  author.SOURCE, author.ABI,
                  ROOT / 'tests/test_disk_init_shared_usercopy_plan_service_v1.py',
                  ROOT / 'tests/test_disk_init_shared_usercopy_plan_service_v1_saved.py',
                  ROOT / 'docs/native-disk-init-shared-usercopy-plan-service-v1.md',
                  ROOT / 'tools/shared_usercopy.mk'))
    paths.update(ROOT / name for name in author.PINS)
    pending = [path for path in paths if path.suffix == '.py']
    seen = set()
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module, *(node.module + '.' + alias.name for alias in node.names)]
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT / suffix, ROOT / 'tests' / suffix, ROOT / 'tools' / suffix):
                    if candidate.is_file():
                        pending.append(candidate)
    return sorted(paths | seen)


def inspect_adapter(row, raw):
    assert row['source_sha256'] == sha(raw)
    assert Path(row['path']).with_suffix('.hepta').read_bytes() == raw
    obj = Path(row['path']).read_bytes()
    assert sha(obj) == row['object_sha256'] and row['empty_PATH_identical_compiles'] == 2
    records = common.view_support.abi_records(Path(row['path']))
    assert records == row['abi'] and len(records) == 2
    assert {record['name'] for record in records} == {EXPORT, author.OWNER}
    for record in records:
        expected_kind, calls = (2, 0) if record['name'] == EXPORT else (1, 1)
        params, effect = ([6, 6, 7], 14) if record['name'] == EXPORT else ([6, 6, 6], 10)
        assert (record['kind'], record['parameters'], record['result'], record['effects'],
                record['register_words'], record['calls'], record['contract']) == (
                    expected_kind, params, 1, effect, 6, calls, 1)
    parsed = common.object_support.elf(obj)
    assert parsed['sections']['.rela.text']['size'] == 24
    assert parsed['sections']['.text']['size'] == row['text_bytes']
    assert sha(parsed['sections']['.text']['data']) == row['text_sha256']
    return records


def closure(paths):
    records = [record for path in paths for record in common.view_support.abi_records(Path(path))]
    expected = {EXPORT: ([6, 6, 7], 14), planner.author.IMPORT: ([6, 6, 6], 10)}
    exports = [row for row in records if row['kind'] == 2]
    imports = [row for row in records if row['kind'] == 1]
    assert len(records) == 3 and len(exports) == 2 and len(imports) == 1
    assert {row['name'] for row in exports} == set(expected)
    assert [row['name'] for row in imports] == [planner.author.IMPORT]
    for row in records:
        params, effect = expected[row['name']]
        assert (row['parameters'], row['result'], row['effects'], row['register_words'], row['contract']) == (
            params, 1, effect, 6, 1)
        assert row['calls'] == (1 if row['kind'] == 1 else 0)
    return dict(objects=2, records=3, external_calls=1, exports=sorted(expected),
                imports=sorted(row['name'] for row in imports), contract=1, closed=True)


def text_bindings(paths, library):
    payloads = [Path(path).read_bytes() for path in paths]
    rows = coordinator.linked_object_bindings(payloads, library)
    final = Path(library).read_bytes()
    parsed = common.object_support.elf(final)
    section = parsed['sections']['.text']
    intervals = []
    for row in rows:
        offset = row['base'] - section['address']
        observed = rx.executable_bytes(final, row['base'], row['text_bytes'])
        assert observed == section['data'][offset:offset + row['text_bytes']]
        assert sha(observed) == row['linked_text_sha256']
        row['actual_RX_load_segment_bound'] = True
        intervals.append((row['base'], row['base'] + row['text_bytes']))
    intervals.sort()
    assert all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:]))
    metadata = b''.join(common.object_support.elf(raw)['sections'].get('.hia.abi', {'data': b''})['data']
                        for raw in payloads)
    assert parsed['sections']['.hia.abi']['data'] == metadata
    return rows


def measure_stack(library, exports):
    stack = transfer.stack
    before = identity(library)
    parsed = common.object_support.elf(Path(library).read_bytes())
    section = parsed['sections']['.text']
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    decoder = Path(shutil.which('objdump')).resolve(strict=True)
    decoder_id = identity(decoder)
    instructions = stack.decode(section['data'], section['address'], decoder)
    analyzer = stack.Analyzer(instructions,
        [(section['address'], section['address'] + section['size'])], symbols, -1, 65536)
    policy = stack.load_policy()
    result = {}
    for name in exports:
        row = analyzer.function(symbols[name])
        required = (row['bytes'] + 8) * policy['minimum_capacity_multiple'] + policy['additional_reserve_bytes']
        assert required <= 65536
        result[name] = dict(bytes=row['bytes'], one_call_return_bytes=8,
            required_bytes=required, fixed_capacity=65536, critical_chain=row['chain'])
    assert identity(library) == before and identity(decoder) == decoder_id
    return dict(exports=result, policy=identity(stack.POLICY), decoder=decoder_id,
        maximum_required_bytes=max(row['required_bytes'] for row in result.values()),
        standalone_exports_only=True, outer_runtime_stack_debt_included=False,
        actual_boot_or_syscall_stack_qualified=False)


def build(output, plan_report, transfer_report):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status='FAIL', output=str(output), modules={},
        service_native_calls=0, physical_transfer_calls=0, guest_executions=0,
        default_runtime_adopted=False, actual_runtime_graph=False,
        unified_mixed_profile_gate=False, full_linux_acceptance='HOLD')
    try:
        plan_report, transfer_report = Path(plan_report).resolve(strict=True), Path(transfer_report).resolve(strict=True)
        plan = planner.verify(json.loads(plan_report.read_bytes()))
        physical = transfer.verify(json.loads(transfer_report.read_bytes()))
        result.update(binding=binding(), plan_build_report=identity(plan_report),
                      transfer_build_report=identity(transfer_report))
        result['source_inputs'] = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in result['source_inputs'].items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        compiler = Path(plan['compiler_identities']['disjoint']['path'])
        core = Path(plan['compiler_identities']['core']['path'])
        result['compiler_identities'] = dict(plan['compiler_identities'])
        result['compiler_qualification'] = planner.disjoint.validate_compiler(compiler.parent)
        for variant in ('correct', *CONTROL_EDITS):
            directory = output / variant
            directory.mkdir()
            objects = directory / 'objects'
            objects.mkdir()
            raw = source(variant)
            adapter = common.unified.strict.compile_twice(compiler, objects, 'public-service', raw)
            adapter['compile_outputs'] = [identity(objects / ('public-service.compile-' + str(i) + '.stdout')) for i in range(2)]
            inspect_adapter(adapter, raw)
            paths = plan['base_ownership']['graph']['object_paths'] + [adapter['path']]
            hashes = plan['base_ownership']['graph']['object_sha256'] + [adapter['object_sha256']]
            if variant == 'correct':
                original = Path(plan['objects']['plan']['path']).read_bytes()
                derived = Path(adapter['path']).read_bytes()
                assert common.object_support.elf(original)['sections']['.text']['data'] == \
                    common.object_support.elf(derived)['sections']['.text']['data']
            admission = directory / 'admission'
            admission.mkdir()
            graph = common.unified.admit_and_link(core, admission, list(map(Path, paths)),
                exported=EXPORT, expected_object_sha256=hashes)
            gate = graph['prelink']
            assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (2, 3, 1, 24, 0)
            library = graph['linked']['path']
            result['modules'][variant] = dict(adapter=adapter, graph=graph,
                object_paths=paths, object_sha256=hashes, closure=closure(paths),
                shared_library=identity(library), text_bindings=text_bindings(paths, library),
                stack=measure_stack(library, (EXPORT, planner.author.IMPORT)),
                gate_files={name: identity(admission / name) for name in
                    ('bundle.bin', 'gate-output.bin', 'gate-workspace.bin')},
                compile_files={path.name: identity(path) for path in sorted(objects.iterdir()) if path.is_file()})
            save(output / 'report.json', result)
        correct = result['modules']['correct']
        paths = correct['object_paths'] + [physical['caller']['path']]
        hashes = correct['object_sha256'] + [physical['caller']['object_sha256']]
        library = output / 'shared-usercopy-analysis.so'
        native = transfer.native
        ld = Path(physical['tools']['ld']['path'])
        assert identity(ld) == physical['tools']['ld']
        with native.sealed_objects(paths, hashes) as snapshot:
            assert snapshot['sha256'] == hashes
            native._run(output, 'analysis-link', [ld, '-shared', '-Bsymbolic', '-z', 'noexecstack',
                '--build-id=none', '-o', library, *snapshot['paths']], pass_fds=snapshot['descriptors'])
            native.verify_originals(paths, snapshot['payloads'])
            sealed = dict(object_sha256=snapshot['sha256'], seal_mask=snapshot['seals'],
                          linker_consumed_same_sealed_objects=True)
        result['integration'] = dict(object_paths=paths, object_sha256=hashes,
            analysis_library=identity(library), text_bindings=text_bindings(paths, library),
            stack=measure_stack(library, (EXPORT, transfer.EXPORT)), sealed_inputs=sealed,
            replace_public_exports=[EXPORT, transfer.EXPORT],
            reuse_unique_combined_ownership_object=dict(path=paths[0], sha256=hashes[0]),
            ordinary_contract_one_objects=2, privileged_kernel_objects=1,
            unchanged_ordinary_gate_did_not_admit_privileged_object=True,
            analysis_library_loaded=False, physical_transfer_calls=0,
            shared_plan_version=2, shared_plan_magic='HKUCP002',
            global_epoch_publication_offset=360, global_epoch_plan_offset=56)
        result.update(status='COMPILED', service_source_compiler_invocations=8,
                      original_shared_planner_native_text_unchanged=True,
                      original_transfer_object_unchanged=True)
        verify(result)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        save(output / 'report.json', result)
    return result


def verify(result):
    assert result['schema'] == SCHEMA and result['status'] == 'COMPILED'
    assert result['actual_runtime_graph'] is False
    assert result['default_runtime_adopted'] is False
    assert result['unified_mixed_profile_gate'] is False
    assert result['full_linux_acceptance'] == 'HOLD'
    assert result['service_native_calls'] == result['physical_transfer_calls'] == result['guest_executions'] == 0
    assert result['original_shared_planner_native_text_unchanged'] is True
    assert result['original_transfer_object_unchanged'] is True
    integration = result['integration']
    assert integration['shared_plan_version'] == 2
    assert integration['shared_plan_magic'] == 'HKUCP002'
    assert integration['global_epoch_publication_offset'] == 360
    assert integration['global_epoch_plan_offset'] == 56
    assert integration['ordinary_contract_one_objects'] == 2
    assert integration['privileged_kernel_objects'] == 1
    assert integration['unchanged_ordinary_gate_did_not_admit_privileged_object'] is True
    assert integration['analysis_library_loaded'] is False
    assert integration['physical_transfer_calls'] == 0
    assert integration['replace_public_exports'] == [EXPORT, transfer.EXPORT]
    assert integration['sealed_inputs']['linker_consumed_same_sealed_objects'] is True
    assert integration['sealed_inputs']['seal_mask'] == 15
    assert result['binding'] == binding()
    plan_pin, transfer_pin = result['plan_build_report'], result['transfer_build_report']
    assert identity(plan_pin['path']) == plan_pin and identity(transfer_pin['path']) == transfer_pin
    plan = planner.verify(json.loads(Path(plan_pin['path']).read_bytes()))
    physical = transfer.verify(json.loads(Path(transfer_pin['path']).read_bytes()))
    assert result['compiler_identities'] == plan['compiler_identities']
    compiler = Path(result['compiler_identities']['disjoint']['path'])
    assert result['compiler_qualification'] == planner.disjoint.validate_compiler(compiler.parent)
    assert set(result['source_inputs']) == {str(path.relative_to(ROOT)) for path in source_paths()}
    output = Path(result['output'])
    for name, pin in result['source_inputs'].items():
        assert identity(ROOT / name) == pin
        assert sha((output / 'inputs' / name).read_bytes()) == pin['sha256']
    assert set(result['modules']) == {'correct', *CONTROL_EDITS}
    for variant, module in result['modules'].items():
        row = module['adapter']
        inspect_adapter(row, source(variant))
        assert row['compiler_sha256'] == result['compiler_identities']['disjoint']['sha256']
        assert module['object_paths'] == plan['base_ownership']['graph']['object_paths'] + [row['path']]
        assert module['object_sha256'] == plan['base_ownership']['graph']['object_sha256'] + [row['object_sha256']]
        if variant == 'correct':
            original = common.object_support.elf(Path(plan['objects']['plan']['path']).read_bytes())
            derived = common.object_support.elf(Path(row['path']).read_bytes())
            assert original['sections']['.text']['data'] == derived['sections']['.text']['data']
        for pin in module['compile_files'].values():
            assert identity(pin['path']) == pin
        for pin in row['compile_outputs']:
            assert identity(pin['path']) == pin and sha(Path(pin['path']).read_bytes()) == row['object_sha256']
        assert module['closure'] == closure(module['object_paths'])
        gate = module['graph']['prelink']
        assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (2, 3, 1, 24, 0)
        assert gate['admitted_object_sha256'] == module['object_sha256']
        assert gate['immutable_link_inputs'] and gate['complete_readonly_input_unchanged']
        for name, field in (('bundle.bin', 'input_sha256'), ('gate-output.bin', 'output_sha256'),
                            ('gate-workspace.bin', 'workspace_sha256')):
            pin = module['gate_files'][name]
            assert identity(pin['path']) == pin and pin['sha256'] == gate[field]
        library = module['shared_library']
        assert identity(library['path']) == library
        assert library['path'] == module['graph']['linked']['path']
        assert library['sha256'] == module['graph']['linked']['shared_sha256']
        assert module['text_bindings'] == text_bindings(module['object_paths'], library['path'])
        assert module['stack'] == measure_stack(library['path'], (EXPORT, planner.author.IMPORT))
    integration = result['integration']
    correct = result['modules']['correct']
    assert integration['object_paths'] == correct['object_paths'] + [physical['caller']['path']]
    assert integration['object_sha256'] == correct['object_sha256'] + [physical['caller']['object_sha256']]
    assert integration['reuse_unique_combined_ownership_object'] == dict(
        path=correct['object_paths'][0], sha256=correct['object_sha256'][0])
    library = integration['analysis_library']
    assert identity(library['path']) == library
    assert integration['text_bindings'] == text_bindings(integration['object_paths'], library['path'])
    assert integration['stack'] == measure_stack(library['path'], (EXPORT, transfer.EXPORT))
    assert integration['sealed_inputs']['object_sha256'] == integration['object_sha256']
    assert integration['analysis_library_loaded'] is False and integration['physical_transfer_calls'] == 0
    assert result['service_source_compiler_invocations'] == 8
    assert result['service_native_calls'] == result['physical_transfer_calls'] == result['guest_executions'] == 0
    assert result['default_runtime_adopted'] is False and result['unified_mixed_profile_gate'] is False
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan-build-report', type=Path, required=True)
    parser.add_argument('--transfer-build-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = build(args.output, args.plan_build_report, args.transfer_build_report)
    print(json.dumps(dict(status=result['status'], service_source_compiles=result['service_source_compiler_invocations'],
        ordinary_gate_graph=result['modules']['correct']['closure'],
        stack=result['integration']['stack'], service_native_calls=0, physical_transfer_calls=0), sort_keys=True))


if __name__ == '__main__':
    main()
