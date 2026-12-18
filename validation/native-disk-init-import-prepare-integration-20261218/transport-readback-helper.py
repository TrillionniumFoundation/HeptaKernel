#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure readback of completed import-preparation host transport observations."""


def verify_import_transport_artifacts(root, transport, component):
    """Authenticate and replay saved data; never launch a native process.

    The caller separately binds the returned source/native/transport invariants
    to its full runtime image and rereads every returned identity at the end of
    qualification.  This function grants no kernel, privileged, or physical
    memory execution credit.  In particular it does not call native.verify(),
    measure_stack(), the transport main(), or any recorded command.
    """
    import gzip
    import hashlib
    import json
    import runpy
    import sys
    from pathlib import Path

    if sys.flags.optimize or not __debug__:
        raise RuntimeError('Saved transport readback requires assertions')
    root = Path(root).resolve()
    assert root.is_dir()
    identities = {}

    def digest(raw):
        return hashlib.sha256(raw).hexdigest()

    def file_identity(path):
        path = Path(path).resolve()
        total = 0
        hasher = hashlib.sha256()
        with path.open('rb') as stream:
            while chunk := stream.read(1024 * 1024):
                total += len(chunk)
                hasher.update(chunk)
        return dict(path=str(path), bytes=total, sha256=hasher.hexdigest())

    def retain(expected):
        assert isinstance(expected, dict)
        assert {'path', 'bytes', 'sha256'} <= set(expected)
        wanted = {key: expected[key] for key in ('path', 'bytes', 'sha256')}
        path = Path(wanted['path'])
        assert path.is_absolute() and str(path.resolve()) == wanted['path']
        assert type(wanted['bytes']) is int and wanted['bytes'] >= 0
        assert isinstance(wanted['sha256'], str) and len(wanted['sha256']) == 64
        if wanted['path'] in identities:
            assert identities[wanted['path']] == wanted
        else:
            assert file_identity(path) == wanted, wanted['path']
            identities[wanted['path']] = wanted
        return wanted

    def collect_receipts(value):
        if isinstance(value, dict):
            if {'path', 'bytes', 'sha256'} <= set(value):
                retain(value)
            for nested in value.values():
                collect_receipts(nested)
        elif isinstance(value, list):
            for nested in value:
                collect_receipts(nested)

    def read_receipt(expected):
        wanted = retain(expected)
        raw = Path(wanted['path']).read_bytes()
        assert len(raw) == wanted['bytes'] and digest(raw) == wanted['sha256']
        return raw

    def relative_name(name):
        assert isinstance(name, str)
        path = Path(name)
        assert not path.is_absolute() and path.parts
        assert all(part not in ('.', '..') for part in path.parts)
        assert path.as_posix() == name
        return path

    assert transport['schema'] == 'heptakernel.disk-init-import-prepare-transport.v1'
    assert transport['status'] == 'PASS'
    assert component['schema'] == 'heptakernel.disk-init-import-prepare-native.v1'
    assert component['status'] == 'COMPILED'
    output = Path(transport['output']).resolve()
    component_output = Path(component['output']).resolve()
    assert output.is_relative_to(root) and component_output.is_relative_to(root)
    report_receipt = file_identity(output / 'report.json')
    assert json.loads(read_receipt(report_receipt)) == transport
    component_raw = read_receipt(transport['native_report'])
    assert json.loads(component_raw) == component
    assert Path(transport['native_report']['path']) == component_output / 'report.json'
    assert read_receipt(transport['native_report_snapshot']) == component_raw
    assert transport['native_object'] == component['caller']

    # Authenticate original source files and both independently retained copies
    # before importing any project readback helpers.
    source_inputs = transport['source_inputs']
    assert isinstance(source_inputs, dict) and source_inputs
    assert set(component['source_inputs']) <= set(source_inputs)
    for report, capture_output in ((component, component_output), (transport, output)):
        for name, expected in sorted(report['source_inputs'].items()):
            relative = relative_name(name)
            assert Path(expected['path']) == root / relative
            assert source_inputs[name] == expected
            original = read_receipt(expected)
            capture_path = capture_output / 'inputs' / relative
            captured = file_identity(capture_path)
            assert (captured['bytes'], captured['sha256']) == (expected['bytes'], expected['sha256'])
            assert read_receipt(captured) == original

    # Every exact receipt in the reports is reread, including tools, sealed-link
    # source objects, compile logs, the executable and all saved data products.
    collect_receipts(component)
    collect_receipts(transport)
    manifest = json.loads(read_receipt(transport['artifact_manifest']))
    assert isinstance(manifest, dict) and manifest
    for name, expected in sorted(manifest.items()):
        relative = relative_name(name)
        assert Path(expected['path']) == output / relative
        retain(expected)
    manifest_name = Path(transport['artifact_manifest']['path']).relative_to(output).as_posix()
    assert manifest_name == 'artifacts.json'
    actual_artifacts = {path.relative_to(output).as_posix()
                        for path in output.rglob('*') if path.is_file()}
    assert actual_artifacts == set(manifest) | {'report.json', manifest_name}
    assert 'report.json' not in manifest and manifest_name not in manifest

    test_relative = 'tests/test_disk_init_import_prepare_transport.py'
    test_path = root / test_relative
    assert test_relative in source_inputs
    assert file_identity(test_path) == source_inputs[test_relative]
    old_path = sys.path[:]
    old_bytecode = sys.dont_write_bytecode
    try:
        # run_name deliberately differs from __main__; importing only defines
        # the producer's pure ELF/source/input/observation readback routines.
        sys.dont_write_bytecode = True
        module = runpy.run_path(str(test_path), run_name='heptakernel_import_transport_saved_readback')
    finally:
        sys.path[:] = old_path
        sys.dont_write_bytecode = old_bytecode
    assert module['ROOT'] == root
    native = module['native']
    assert Path(native.__file__).resolve() == root / 'tests/disk_init_import_prepare_build_support.py'
    assert {str(path.relative_to(root)) for path in module['source_paths']()} == set(source_inputs)
    export = native.EXPORT
    assert export == 'native_disk_init_import_prepare'

    assembly = read_receipt(source_inputs['arch/x86_64/disk_init_boot.S'])
    fragment = module['production_fragment'](assembly)
    assert read_receipt(transport['production_fragment']) == fragment.encode('utf-8')
    assert read_receipt(transport['host_wrapper_assembly']) == module['assembly_fixture'](fragment).encode('utf-8')

    host_binding = transport['production_transport_binding']
    executable_path = Path(host_binding['executable']['path'])
    retain(host_binding['executable'])
    assert module['bind_transport'](executable_path) == host_binding
    assert (host_binding['native_export'], host_binding['root_bytes'],
            host_binding['machine_argument_words'], host_binding['status_bits']) == (export, [512], 2, 64)
    assert host_binding['snapshot_status_bits'] == 64
    assert host_binding['site'] - host_binding['start'] == 9
    assert host_binding['call_site'] - host_binding['site'] == 12
    assert host_binding['call_return'] - host_binding['call_site'] == 5
    assert host_binding['successor'] - host_binding['call_return'] == 9
    expected_transport = bytes.fromhex(host_binding['transport_bytes_hex'])
    assert len(expected_transport) == host_binding['transport_bytes'] == 35
    assert expected_transport == b''.join(bytes.fromhex(host_binding[key]) for key in
        ('snapshot_status_guard_bytes_hex', 'argument_bytes_hex', 'call_bytes_hex', 'status_guard_bytes_hex'))
    assert bytes.fromhex(host_binding['owner_transport_bytes_hex']) == expected_transport[9:]
    assert host_binding['owner_transport_bytes'] == 26
    assert host_binding['pie'] is True
    assert host_binding['production_snapshot_invoked'] is False
    assert host_binding['production_import_invoked'] is False
    for key in ('snapshot_status_from_saved_input', 'import_successor_returns_before_argument_setup',
                'sole_native_call_on_zero_upstream_path', 'nonzero_upstream_path_has_no_native_call'):
        assert host_binding[key] is True

    caller = component['caller']
    caller_receipt = file_identity(caller['path'])
    assert caller_receipt['sha256'] == caller['object_sha256']
    caller_raw = read_receipt(caller_receipt)
    object_image = module['elf'](caller_raw)
    native_text = object_image['sections']['.text']['data']
    export_offset = object_image['symbols'][export]['value']
    assert len(native_text) == caller['text_bytes'] == transport['native_text_binding'][export]['text_bytes']
    assert digest(native_text) == caller['text_sha256']
    assert 0 <= export_offset < len(native_text)
    host_text = native.text_bindings({export: caller}, executable_path)
    assert host_text == transport['native_text_binding']
    assert native.text_bindings({export: caller}, component['shared_library']['path']) == component['native_text_binding']
    host_row = host_text[export]
    component_row = component['native_text_binding'][export]
    for key in ('object_sha256', 'original_text_sha256', 'loaded_text_sha256', 'text_bytes', 'relocations'):
        assert host_row[key] == component_row[key]
    assert host_row['object_sha256'] == caller['object_sha256']
    assert host_row['original_text_sha256'] == host_row['loaded_text_sha256'] == digest(native_text)
    assert host_row['relocations'] == []
    assert host_binding['native_address'] == host_row['text_base'] + export_offset

    sealed = transport['immutable_link_inputs']
    assert len(sealed['object_identities']) == len(sealed['sha256']) == 3
    assert sealed['sha256'] == [row['sha256'] for row in sealed['object_identities']]
    assert sealed['object_identities'][-1] == caller_receipt
    assert len(transport['commands']) == 4
    assert all(row['returncode'] == 0 for row in transport['commands'])
    invocation = transport['commands'][-1]
    assert invocation['argv'] == [str(executable_path)]
    assert invocation['stdin'] == transport['input']
    assert invocation['stdout'] == transport['observations']

    seed = read_receipt(transport['seed'])
    assert len(seed) == 32
    cases = module['planned_cases'](seed)
    saved_input = module['parse_input'](read_receipt(transport['input']), native_text, export_offset, expected_transport)
    assert saved_input == [{key: row[key] for key in ('reuse', 'upstream_status', 'runtime')} for row in cases]
    saved_output = module['parse_output'](read_receipt(transport['observations']))
    assert len(cases) == len(saved_input) == len(saved_output) == module['ATTEMPT_COUNT']
    inventory = [dict(name=row['name'], counter=row['counter'], dirty_seed=row['dirty_seed'],
                      sequence_index=row['sequence_index'], reuse=row['reuse'], upstream_status=row['upstream_status'],
                      runtime_sha256=digest(row['runtime'])) for row in cases]
    assert json.loads(read_receipt(transport['case_inventory'])) == inventory

    counts = dict(transport_attempts=0, native_entries=0, import_admissions=0, upstream_refusals=0,
                  native_refusals=0, repeated_root_attempts=0, repeated_native_entries=0,
                  upstream_high_word_refusals=0, upstream_high_only_refusals=0)
    summaries = []
    previous = None
    trace_path = Path(transport['trace']['path'])
    retain(transport['trace'])
    with gzip.open(trace_path, 'rt', encoding='utf-8') as trace:
        for index, (case, before, after) in enumerate(zip(cases, saved_input, saved_output, strict=True)):
            module['validate_observation'](before, after, previous)
            previous = after
            expected_trace = {name: after[name] for name in module['SCALARS']}
            expected_trace.update(index=index, name=case['name'], counter=case['counter'], dirty_seed=case['dirty_seed'],
                sequence_index=case['sequence_index'], runtime_before_hex=before['runtime'].hex(),
                runtime_after_guarded_hex=after['runtime_guarded'].hex())
            line = trace.readline()
            assert line and json.loads(line) == expected_trace
            summaries.append(dict(index=index, name=case['name'], reuse=after['reuse'], result=after['result'],
                upstream_status=after['upstream_status'], import_admitted=after['import_admitted'],
                fatal_calls=after['fatal_calls'], fatal_status=after['fatal_status'],
                entry_rsp=after['entry_rsp'], call_rsp=after['call_rsp'], return_rsp=after['return_rsp'], exit_rsp=after['exit_rsp'],
                runtime_sha256=digest(after['runtime_guarded'][32:-32])))
            entered = int(before['upstream_status'] == 0)
            counts['transport_attempts'] += 1
            counts['native_entries'] += entered
            counts['import_admissions'] += after['import_admitted']
            counts['upstream_refusals'] += after['fatal_calls']
            counts['repeated_root_attempts'] += before['reuse']
            counts['repeated_native_entries'] += before['reuse'] * entered
            counts['upstream_high_word_refusals'] += int(before['upstream_status'] >> 32 != 0)
            counts['upstream_high_only_refusals'] += int(before['upstream_status'] != 0 and before['upstream_status'] & 0xffffffff == 0)
        assert trace.readline() == ''
    assert summaries == transport['cases']
    assert counts == module['replay_trace'](trace_path, cases) == transport['independent_trace_readback']
    assert all(transport[key] == value for key, value in counts.items())
    assert counts['native_entries'] == counts['import_admissions']
    assert counts['transport_attempts'] == counts['native_entries'] + counts['upstream_refusals']
    assert counts['native_refusals'] == 0
    assert transport['actual_coordinator_calls'] == transport['total_native_coordinator_calls'] == transport['successful_calls'] == counts['native_entries']
    assert transport['counter_boundary_values'] == len(module['COUNTERS'])
    assert transport['dirty_seeds_per_counter'] == module['DIRTY_SEEDS']
    assert transport['upstream_status_sequence'] == list(module['UPSTREAM_STATUSES'])
    assert transport['root_sequences'] == len(module['COUNTERS']) * module['DIRTY_SEEDS']
    assert transport['complete_root_bytes_compared'] == 512 * counts['transport_attempts']
    assert transport['runtime_guard_bytes_compared'] == 64 * counts['transport_attempts']
    assert transport['complete_root_bytes_per_attempt'] == 512
    assert transport['runtime_guard_bytes_per_attempt'] == 64
    assert transport['preserved_runtime_bytes_per_native_entry'] == 496
    assert transport['loaded_production_transport_bytes'] == 35 and transport['loaded_owner_transport_bytes'] == 26
    assert transport['call_rsp_alignment'] == 16 and transport['actual_rsp_restored'] is True
    assert transport['native_entry_count_basis'] == 'bound sole native CALL on each zero-upstream path reaching the import marker'
    for key in ('roots_reused_without_reset', 'previous_actual_roots_matched_next_input',
                'complete_runtime_root_compared', 'runtime_guards_unchanged',
                'upstream_refusals_preserve_complete_root', 'upstream_refusals_skip_native_owner',
                'call_rsp_is_host_prelude_capture', 'loaded_native_text_unchanged',
                'original_loaded_native_text_checked_before_and_after_every_attempt',
                'loaded_production_transport_checked_before_and_after_every_attempt',
                'production_fragment_copied_verbatim', 'original_snapshot_full_u64_guard_copied',
                'ordinary_pie_process', 'ordinary_owned_data_root',
                'import_admission_is_host_successor_marker', 'upstream_statuses_are_saved_scalars',
                'nonzero_snapshot_status_execution_tested',
                'all_sources_tools_objects_loaded_text_and_saved_roots_reread',
                'full_runtime_physical_binding_and_boot_stack_qualification_pending'):
        assert transport[key] is True
    for key in ('compiled_control_calls', 'synthetic_coordinator_calls', 'controlled_import_calls',
                'production_snapshot_calls', 'production_import_calls', 'synthetic_snapshot_provider_calls',
                'privileged_operations', 'device_io_operations', 'guest_executions', 'deliberate_host_faults'):
        assert transport[key] == 0
    for key in ('runtime_qualified', 'physical_memory_access', 'host_physical_authority_claimed',
                'fixed_address_mapping_used', 'nonzero_native_owner_status_execution_tested',
                'intermediate_publication_order_observed'):
        assert transport[key] is False

    receipts = [identities[path] for path in sorted(identities)]
    assert all(file_identity(row['path']) == row for row in receipts)
    return dict(status='PASS', **counts, native_executions=0,
        source_inputs_checked=len(source_inputs), artifact_files_checked=len(manifest),
        retained_identities=len(receipts), identities=receipts,
        complete_root_bytes_compared=512 * counts['transport_attempts'],
        runtime_guard_bytes_compared=64 * counts['transport_attempts'],
        loaded_production_transport_bytes=35, loaded_owner_transport_bytes=26,
        native_text_bytes=len(native_text), saved_input_output_trace_bound=True,
        native_report_snapshot_exact=True, production_fragment_and_host_elf_rederived=True,
        runtime_qualified=False, full_image_binding_claimed=False,
        privileged_operations=0, guest_executions=0, physical_memory_access=False)

