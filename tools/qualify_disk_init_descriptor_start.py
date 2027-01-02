#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind descriptor, device, or import campaigns to one exact runtime100/101."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native runtime campaign qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/disk_init_descriptor_start.hepta'
NAMES = ('host', 'transport', 'binding', 'paging-activate-binding',
         'activation-binding', 'stop-binding', 'paging-binding', 'pages-binding',
         'cr3-refusal', 'boot-stack', 'fault-stack', 'exit-stack', 'callback-stack',
         'stop-paths', 'normal', 'process', 'readonly', 'timer', 'provider',
         'aggregate-controls', 'activation-observer')
RUNTIME_NATIVE_OBJECT_COUNTS = {
    'heptakernel.disk-init-loader-alias-start-runtime-native-build.v1': 100,
    'heptakernel.disk-init-callback-dispatch-runtime-native-build.v1': 101,
}


def identity(path):
    path = Path(path).resolve()
    before = path.stat()
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(65536), b''):
            digest.update(block)
    after = path.stat()
    assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) == (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns), path
    return dict(path=str(path), bytes=before.st_size, sha256=digest.hexdigest())


def authenticated(receipt):
    path = Path(receipt['path']).resolve()
    raw = path.read_bytes()
    assert receipt == dict(path=str(path), bytes=len(raw),
                           sha256=hashlib.sha256(raw).hexdigest()), path
    return json.loads(raw)


def runtime_object_count(built):
    native = built['native']
    count = RUNTIME_NATIVE_OBJECT_COUNTS[native['schema']]
    assert built['status'] == 'BUILT' and native['status'] == 'COMPILED'
    assert type(built['native_linked_object_count']) is int
    assert type(native['linked_object_count']) is int
    assert built['native_linked_object_count'] == native['linked_object_count'] == count
    assert len(native['object_paths']) == len(native['object_sha256']) == count
    assert len(built['native_call_binding']) == 25
    return count


def check_count_inventory(expected, reports, scope='descriptor-start', *, built=None):
    schema = 'heptakernel.' + scope + '-ci-counts.'
    assert expected['schema'] in (schema + 'v1', schema + 'v2')
    assert set(expected['campaigns']) == {'host', 'transport', 'binding'}
    runtime_count = None
    if expected['schema'] == schema + 'v2':
        # Component and execution counts stay fixed. Only the containing runtime
        # has two qualified shapes, selected by the verified build schema rather
        # than by a self-reported count or a range of acceptable integers.
        counts = expected['campaigns']['binding']['current_runtime_native_object_count']
        assert isinstance(counts, dict) and counts == RUNTIME_NATIVE_OBJECT_COUNTS
        assert all(type(value) is int for value in counts.values())
        assert built is not None, 'version 2 count inventory requires the runtime build'
        runtime_count = runtime_object_count(built)
        assert counts[built['native']['schema']] == runtime_count
    elif built is not None:
        assert expected['campaigns']['binding']['current_runtime_native_object_count'] == runtime_object_count(built)
    for name, fields in expected['campaigns'].items():
        assert isinstance(fields, dict) and fields, name
        for key, count in fields.items():
            if runtime_count is not None and (name, key) == ('binding', 'current_runtime_native_object_count'):
                count = runtime_count
            assert isinstance(count, int) and not isinstance(count, bool) and count >= 0
            actual = reports[name]['report'][key]
            assert type(actual) is int and actual == count, (name, key, count, actual)
    assert any(value > 0 for value in expected['campaigns']['host'].values())
    assert any(value > 0 for value in expected['campaigns']['transport'].values())
    assert expected['campaigns']['binding']['rejected_controls'] > 0


def check_compiler_profiles(native, previous, *, timer_activate=False):
    roles = {'core', 'kernel', 'views', 'subviews', 'disjoint', 'capture',
             'frame', 'vm_views', 'user_views', 'anoncall', 'bootcall'}
    current_roles = roles | {'timercall'} if timer_activate else roles
    assert set(native['compiler_identities']) == current_roles
    assert {key: native['compiler_identities'][key] for key in roles} == previous['compiler_identities']
    assert set(native['toolchains']) == current_roles - {'core'}
    assert {key: native['toolchains'][key] for key in roles - {'core'}} == previous['toolchains']
    for field in ('compilers', 'compiler_qualifications'):
        assert set(native['timer'][field]) == {'kernel', 'irq'}
        assert native['timer'][field] == previous['timer'][field]
    assert native['timer']['compilers']['kernel'] == native['compiler_identities']['kernel']
    assert native['timer']['compiler_qualifications']['kernel'] == native['toolchains']['kernel']
    profiles = {**native['compiler_identities'], 'irq': native['timer']['compilers']['irq']}
    assert len(profiles) == (13 if timer_activate else 12)
    for receipt in profiles.values():
        assert identity(receipt['path']) == receipt
    irq_lock_identity = identity(ROOT / 'compatibility/hia-irq-user-toolchain-lock.json')
    irq_lock = authenticated(irq_lock_identity)
    irq_qualification = native['timer']['compiler_qualifications']['irq']
    assert set(irq_qualification) == {'lock_sha256', 'commit', 'profile', 'artifacts',
                                     'qualification_report_sha256', 'overlay_sha256'}
    assert irq_qualification['profile'] == irq_lock['profile'] == 'hia-asm.v1 hepta.hia.program.irq-user.v1 selfhost_elf'
    assert irq_qualification['lock_sha256'] == irq_lock_identity['sha256']
    for key in ('commit', 'overlay_sha256'):
        assert irq_qualification[key] == irq_lock[key], key
    assert irq_qualification['artifacts']['compiler-rebuilt-2'] == profiles['irq']['sha256'] == irq_lock['compiler_sha256']
    irq_report_identity = identity(Path(profiles['irq']['path']).parent / 'report.json')
    assert irq_qualification['qualification_report_sha256'] == irq_report_identity['sha256']
    supporting = [irq_lock_identity, irq_report_identity]
    if timer_activate:
        # The new top-level profile is additional; historical component profiles stay at twelve.
        tool_root = str(ROOT / 'tools')
        if tool_root not in sys.path:
            sys.path.insert(0, tool_root)
        from bootstrap_hia_timercall import validate_compiler
        directory = Path(profiles['timercall']['path']).resolve().parent
        assert validate_compiler(directory) == native['toolchains']['timercall']
        part = authenticated(native['timer_activate_report'])
        assert part == native['timer_activate']
        assert part['compilers'] == {key: native['compiler_identities'][key] for key in ('kernel', 'timercall')}
        assert part['compiler_qualifications'] == {key: native['toolchains'][key] for key in ('kernel', 'timercall')}
        supporting.extend([identity(ROOT / 'compatibility/hia-timercall/toolchain-lock.json'),
                           identity(directory / 'report.json')])
    return dict(top_level_compiler_identity_count=len(current_roles), compiler_profile_count=len(profiles),
                compiler_identities=profiles,
                timer_compiler_qualifications=native['timer']['compiler_qualifications'],
                timercall_compiler_qualification=native['toolchains'].get('timercall') if timer_activate else None,
                supporting_identities=supporting)


def check_device_component(built):
    current = built['native']
    native = authenticated(current['preserved_device_prepare_runtime_report'])
    assert native['linked_object_count'] == 96
    assert current['object_paths'][:96] == native['object_paths']
    assert current['object_sha256'][:96] == native['object_sha256']
    assert current['device_prepare_report'] == native['device_prepare_report']
    assert current['device_prepare'] == native['device_prepare']
    assert native['device_prepare_predecessor_storage'] == 'sha256-bound-json-report'
    previous_receipt = native['preserved_descriptor_start_runtime_report']
    previous = authenticated(previous_receipt)
    assert previous['linked_object_count'] == 95
    assert native['object_paths'][:95] == previous['object_paths']
    assert native['object_sha256'][:95] == previous['object_sha256']
    assert native['compiler_identities'] == previous['compiler_identities']
    assert native['toolchains'] == previous['toolchains']
    check_compiler_profiles(native, previous)
    assert native['ordinary_graph_sizes'] == previous['ordinary_graph_sizes'] + [1]
    assert native['device_prepare_existing_objects_unchanged'] == 95
    assert native['device_prepare_added_object_count'] == 1
    assert native['device_prepare_compiler_profile'] == 'hepta.hia.program.disjoint.v1'
    for key in ('device_preparation_owned_by_hia', 'device_prepare_new_closed_ordinary_graph',
                'device_prepare_bootcall_metadata_unchanged'):
        assert native[key] is True, key
    for key in ('assembly_device_context_zeroing', 'assembly_device_prepare_publications',
                'device_prepare_mixed_native_prelink_gate_claimed'):
        assert native[key] is False, key
    assert (native['device_prepare_closed_graph_objects'], native['device_prepare_closed_graph_abi_records'],
            native['device_prepare_closed_graph_relocations'], native['device_prepare_gate_capacity'],
            native['device_prepare_external_provider_count']) == (1, 1, 0, 24, 0)
    assert (native['device_prepare_bootcall_metadata_blocks'],
            native['device_prepare_bootcall_metadata_bytes']) == (3, 2656)
    part = authenticated(native['device_prepare_report'])
    assert part == native['device_prepare'] and part['status'] == 'COMPILED'
    assert (part['native_object_count'], part['external_provider_count']) == (1, 0)
    assert part['providers'] == {}
    assert part['binding']['source'] == identity(ROOT / 'src/disk_init_device_prepare.hepta')
    contract = authenticated(part['binding']['abi'])
    assert part['binding']['contract'] == contract
    assert contract['exact_root_bytes'] == [512, 256] and contract['machine_argument_words'] == 4
    assert contract['runtime_fields'] == dict(phase=16, snapshot_count=48, device_admitted=144)
    assert contract['device_admitted_value'] == 1 and contract['device_phase'] == 3
    assert contract['device_bytes_zeroed'] == 256 and contract['preserved_runtime_bytes'] == 488
    assert contract['status_bits'] == contract['counter_bits'] == 64
    assert contract['imports'] == [] and contract['counter_wrap'] is True
    assert contract['source_sha256'] == part['binding']['source']['sha256']
    assert native['object_paths'][95:] == [part['caller']['path']]
    assert native['object_sha256'][95:] == [part['caller']['object_sha256']]
    assert identity(part['caller']['path'])['sha256'] == part['caller']['object_sha256']
    gate = part['graph']['prelink']
    assert (gate['objects'], gate['records'], gate['relocations'],
            gate['object_capacity'], gate['code']) == (1, 1, 0, 24, 0)
    assert gate['admitted_object_sha256'] == [part['caller']['object_sha256']]
    assert part['graph']['object_paths'] == [part['caller']['path']]
    assert part['graph']['object_sha256'] == [part['caller']['object_sha256']]
    assert part['privileged_operations'] == part['guest_executions'] == 0
    assert part['runtime_qualified'] is False and part['host_physical_authority_claimed'] is False
    assert native['descriptor_start_report'] == previous['descriptor_start_report']
    assert native['descriptor_start'] == previous['descriptor_start']
    executable = built['executable']['executable_binding']
    assert executable['device_prepare_complete_added_native_text_bound'] is True
    assert executable['device_prepare_existing_objects_unchanged'] == 95
    assert executable['device_prepare_external_provider_count'] == 0
    assert executable['device_prepare_bootcall_metadata_unchanged'] is True
    assert executable['device_prepare_mixed_native_prelink_gate_claimed'] is False
    text = executable['device_prepare_native_text']
    assert text['path'] == part['caller']['path']
    assert text['object_sha256'] == part['caller']['object_sha256']
    assert text['original_text_sha256'] == text['loaded_text_sha256']
    assert text['text_bytes'] > 0 and text['relocations'] == []
    assert all(row['native'][95] == text for row in executable['images'])
    physical = built['physical_binding']
    symbols = physical['symbols']
    device = physical['native_device_prepare_containment']
    runtime_address = symbols['runtime_state']
    assert runtime_address == symbols['exec_fetch_context']
    assert symbols['exec_fetch_context_end'] == runtime_address + 512
    assert symbols['CTX'] == 0x5f0000
    views = [
        dict(name='runtime', address=runtime_address, bytes=512, readonly=False, external_reservation=False),
        dict(name='device', address=0x5f0000, bytes=256, readonly=False, external_reservation=True)]
    assert physical['native_device_prepare_views'] == device['views'] == views
    assert device['root_bytes'] == [512, 256]
    assert device['runtime_resident_root'] == dict(name='exec_fetch_context', start=runtime_address,
        end=runtime_address + 512, bytes=512, kind='mutable')
    assert device['device_external_reservation'] == dict(name='device-context', start=0x5ef000, end=0x5f1000)
    assert (device['device_address'], device['device_bytes']) == (0x5f0000, 256)
    assert device['runtime_fields'] == contract['runtime_fields']
    assert device['runtime_preserved_regions'] == contract['runtime_preserved_regions']
    assert device['preserved_runtime_bytes'] == 488
    for key in ('pairwise_disjoint', 'all_four_active_stacks_excluded', 'existing_external_reservation_reused',
                'device_view_outside_every_elf_load', 'device_view_outside_every_elf_resident_root',
                'device_is_ordinary_ram', 'device_zeroing_is_not_elf_zero_fill',
                'requires_actual_native_memory_admission', 'actual_mapping_requires_guest_observation',
                'no_device_or_dma_io_in_component'):
        assert device[key] is True, key
    assert device['new_allocations'] == device['new_elf_resident_roots'] == 0
    assert device['compiler_proves_physical_authority'] is False
    assert device['atomic_multiword_publication_claimed'] is False
    assert device['memory_admission_contract'] == identity(ROOT / 'compatibility/disk-boot-memory-abi.json')
    assert device['memory_receipt_context_offsets'] == [96, 104]
    assert device['mapping'] == dict(identity=True, supervisor=True, writable=True,
        identity_pde_index=2, global_table_word_index=1026, expected_entry_without_hardware_ad=0x400083,
        hardware_ad_mask=0x60, unchanged_by_page_publication=True,
        unaffected_identity_exclusive_maximum=0x600000)
    transport = built['native_device_prepare_binding']
    assert transport['native_export'] == 'native_disk_init_device_prepare'
    assert transport['root_bytes'] == [512, 256] and transport['machine_argument_words'] == 4
    assert transport['status_bits'] == 64
    assert [len(bytes.fromhex(transport[key])) for key in
            ('argument_bytes_hex', 'call_bytes_hex', 'status_guard_bytes_hex')] == [22, 5, 9]
    assert len(bytes.fromhex(transport['snapshot_argument_bytes_hex'])) == 23
    assert len(bytes.fromhex(transport['snapshot_call_bytes_hex'])) == 5
    assert transport['runtime_fields'] == contract['runtime_fields']
    assert transport['publication_order'] == contract['publication_order']
    assert transport['device_context_address'] == 0x5f0000 and transport['device_context_bytes'] == 256
    assert transport['device_prepare_arguments_site'] == symbols['paging_activate_guard_return']
    assert transport['device_prepare_call_site'] == transport['device_prepare_arguments_site'] + 22
    assert transport['device_prepare_call_return'] == transport['device_prepare_call_site'] + 5
    assert transport['device_prepare_guard_return'] == transport['device_prepare_call_return'] + 9
    assert transport['snapshot_arguments_site'] == transport['device_prepare_guard_return']
    for key in ('only_after_paging_activate_zero', 'snapshot_only_after_device_prepare_zero',
                'device_preparation_owned_by_hia', 'original_snapshot_arguments_preserved',
                'original_snapshot_provider_unchanged', 'no_privileged_or_device_operations_in_component'):
        assert transport[key] is True, key
    assert transport['assembly_device_context_zeroing'] is False
    assert transport['assembly_device_prepare_publications'] is False
    assert transport['external_component_imports'] == 0
    assert identity(previous_receipt['path']) == previous_receipt
    return part, previous_receipt


def verify_device_transport_artifacts(root, transport, component):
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

    assert transport['schema'] == 'heptakernel.disk-init-device-prepare-transport.v1'
    assert transport['status'] == 'PASS'
    assert component['schema'] == 'heptakernel.disk-init-device-prepare-native.v1'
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

    test_relative = 'tests/test_disk_init_device_prepare_transport.py'
    test_path = root / test_relative
    assert test_relative in source_inputs
    assert file_identity(test_path) == source_inputs[test_relative]
    old_path = sys.path[:]
    old_bytecode = sys.dont_write_bytecode
    try:
        # run_name deliberately differs from __main__; importing only defines
        # the producer's pure ELF/source/input/observation readback routines.
        sys.dont_write_bytecode = True
        module = runpy.run_path(str(test_path), run_name='heptakernel_device_transport_saved_readback')
    finally:
        sys.path[:] = old_path
        sys.dont_write_bytecode = old_bytecode
    assert module['ROOT'] == root
    native = module['native']
    assert Path(native.__file__).resolve() == root / 'tests/disk_init_device_prepare_build_support.py'
    assert {str(path.relative_to(root)) for path in module['source_paths']()} == set(source_inputs)
    export = native.EXPORT
    assert export == 'native_disk_init_device_prepare'

    assembly = read_receipt(source_inputs['arch/x86_64/disk_init_boot.S'])
    fragment = module['production_fragment'](assembly)
    assert read_receipt(transport['production_fragment']) == fragment.encode('utf-8')
    assert read_receipt(transport['host_wrapper_assembly']) == module['assembly_fixture'](fragment).encode('utf-8')

    host_binding = transport['production_transport_binding']
    executable_path = Path(host_binding['executable']['path'])
    retain(host_binding['executable'])
    assert module['bind_transport'](executable_path) == host_binding
    assert (host_binding['native_export'], host_binding['root_bytes'],
            host_binding['machine_argument_words'], host_binding['status_bits']) == (export, [512, 256], 4, 64)
    assert host_binding['device_address'] == 0x5f0000
    assert host_binding['call_site'] - host_binding['site'] == 22
    assert host_binding['call_return'] - host_binding['call_site'] == 5
    assert host_binding['successor'] - host_binding['call_return'] == 9
    expected_transport = bytes.fromhex(host_binding['transport_bytes_hex'])
    assert len(expected_transport) == host_binding['transport_bytes'] == 36
    assert expected_transport == b''.join(bytes.fromhex(host_binding[key]) for key in
        ('argument_bytes_hex', 'call_bytes_hex', 'status_guard_bytes_hex'))
    assert host_binding['pie'] is True
    assert host_binding['production_snapshot_invoked'] is False
    assert host_binding['snapshot_successor_returns_before_argument_setup'] is True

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
    assert saved_input == [{key: row[key] for key in ('reuse', 'runtime', 'reservation')} for row in cases]
    saved_output = module['parse_output'](read_receipt(transport['observations']))
    assert len(cases) == len(saved_input) == len(saved_output) == 256
    inventory = [dict(name=row['name'], counter=row['counter'], dirty_seed=row['dirty_seed'], reuse=row['reuse'],
                      runtime_sha256=digest(row['runtime']), reservation_sha256=digest(row['reservation']))
                 for row in cases]
    assert json.loads(read_receipt(transport['case_inventory'])) == inventory

    counts = dict(native_entries=0, snapshot_admissions=0, refusal_calls=0, repeated_root_calls=0)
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
                runtime_before_hex=before['runtime'].hex(), reservation_before_hex=before['reservation'].hex(),
                runtime_after_guarded_hex=after['runtime_guarded'].hex(), reservation_after_hex=after['reservation'].hex())
            line = trace.readline()
            assert line and json.loads(line) == expected_trace
            summaries.append(dict(index=index, name=case['name'], reuse=after['reuse'], result=after['result'],
                snapshot_admitted=after['snapshot_admitted'], fatal_calls=after['fatal_calls'],
                entry_rsp=after['entry_rsp'], call_rsp=after['call_rsp'], return_rsp=after['return_rsp'], exit_rsp=after['exit_rsp'],
                runtime_sha256=digest(after['runtime_guarded'][32:-32]), reservation_sha256=digest(after['reservation'])))
            counts['native_entries'] += 1
            counts['snapshot_admissions'] += after['snapshot_admitted']
            counts['refusal_calls'] += after['fatal_calls']
            counts['repeated_root_calls'] += before['reuse']
        assert trace.readline() == ''
    assert summaries == transport['cases']
    expected_counts = dict(native_entries=256, snapshot_admissions=256, refusal_calls=0, repeated_root_calls=128)
    assert counts == module['replay_trace'](trace_path) == transport['independent_trace_readback'] == expected_counts
    assert all(transport[key] == value for key, value in counts.items())
    assert transport['actual_coordinator_calls'] == transport['total_native_coordinator_calls'] == transport['successful_calls'] == 256
    assert transport['counter_boundary_values'] == 16 and transport['dirty_seeds_per_counter'] == 8
    assert transport['complete_root_bytes_compared'] == 8704 * 256
    assert transport['runtime_guard_bytes_compared'] == 64 * 256
    assert transport['call_rsp_alignment'] == 16 and transport['actual_rsp_restored'] is True
    assert transport['reservation'] == dict(base=0x5ef000, bytes=8192)
    assert transport['device_view'] == dict(base=0x5f0000, bytes=256)
    assert transport['fixed_mapping_mode'] == 'MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE'
    assert transport['snapshot_admission_is_host_successor_marker'] is True
    for key in ('compiled_control_calls', 'synthetic_coordinator_calls', 'controlled_import_calls',
                'production_snapshot_calls', 'privileged_operations', 'device_io_operations', 'guest_executions'):
        assert transport[key] == 0
    for key in ('runtime_qualified', 'physical_memory_access', 'host_physical_authority_claimed',
                'nonzero_status_execution_tested', 'intermediate_publication_order_observed'):
        assert transport[key] is False

    # No observed artifact may change during readback.  Return the complete
    # identity set so the integrating qualifier can repeat this at its end.
    receipts = [identities[path] for path in sorted(identities)]
    assert all(file_identity(row['path']) == row for row in receipts)
    return dict(status='PASS', native_entries=256, native_executions=0,
        snapshot_admissions=256, refusal_calls=0, repeated_root_calls=128,
        source_inputs_checked=len(source_inputs), artifact_files_checked=len(manifest),
        retained_identities=len(receipts), identities=receipts,
        complete_root_bytes_compared=8704 * 256, runtime_guard_bytes_compared=64 * 256,
        loaded_production_transport_bytes=36, native_text_bytes=len(native_text),
        saved_input_output_trace_bound=True, native_report_snapshot_exact=True,
        production_fragment_and_host_elf_rederived=True,
        runtime_qualified=False, full_image_binding_claimed=False,
        privileged_operations=0, guest_executions=0, physical_memory_access=False)


def check_device_reports(built, component, reports, runtime_identity):
    native = built['native']
    for name in ('host', 'transport', 'binding'):
        assert reports[name]['report']['native_report'] == native['device_prepare_report'], name
    host = reports['host']['report']
    assert host['schema'] == 'heptakernel.disk-init-device-prepare-host.v1'
    assert host['total_native_coordinator_calls'] == host['actual_coordinator_calls'] == 429
    assert host['successful_calls'] + host['shape_refusal_calls'] == 429
    assert host['device_byte_calls'] == host['device_bytes_zeroed_per_success'] == 256
    assert host['complete_root_bytes_compared'] == host['actual_coordinator_calls'] * 768
    assert host['guard_bytes_compared'] == host['actual_coordinator_calls'] * 128
    assert host['status_bits'] == host['counter_bits'] == 64
    assert host['all_sources_objects_loaded_text_and_saved_roots_reread'] is True
    assert host['original_component_only'] is True
    assert host['intermediate_publication_order_observed'] is False
    assert host['host_physical_authority_claimed'] is False
    assert host['runtime_qualified'] is False
    assert host['compiled_control_calls'] == host['deliberate_host_faults'] == 0
    assert host['privileged_operations'] == host['device_io_operations'] == host['guest_executions'] == 0
    transport = reports['transport']['report']
    assert transport['schema'] == 'heptakernel.disk-init-device-prepare-transport.v1'
    assert transport['native_object'] == component['caller']
    assert transport['native_entries'] == transport['actual_coordinator_calls'] == 256
    assert transport['total_native_coordinator_calls'] == transport['snapshot_admissions'] == 256
    assert transport['successful_calls'] == 256
    assert transport['refusal_calls'] == 0 and transport['repeated_root_calls'] == 128
    assert transport['counter_boundary_values'] == 16 and transport['dirty_seeds_per_counter'] == 8
    assert transport['complete_root_bytes_per_call'] == 512 + 8192
    assert transport['complete_root_bytes_compared'] == 256 * (512 + 8192)
    assert transport['runtime_guard_bytes_per_call'] == 64
    assert transport['runtime_guard_bytes_compared'] == 256 * 64
    assert transport['preserved_runtime_bytes_per_call'] == 488
    assert transport['preserved_reservation_bytes_per_call'] == 8192 - 256
    assert transport['loaded_production_transport_bytes'] == 36
    for key in ('loaded_native_text_unchanged', 'production_fragment_copied_verbatim',
                'loaded_production_transport_checked_before_and_after_every_call',
                'complete_runtime_root_compared', 'complete_reservation_compared', 'runtime_guards_unchanged',
                'roots_reused_without_reset', 'previous_actual_roots_matched_next_input',
                'user_space_only_fixed_mapping', 'fresh_anonymous_userspace_reservation',
                'mapping_does_not_replace_existing_regions', 'ordinary_pie_process',
                'original_loaded_native_text_checked_before_and_after_every_call',
                'all_sources_tools_objects_loaded_text_and_saved_roots_reread',
                'full_runtime_and_reservation_compared', 'actual_rsp_restored',
                'snapshot_admission_is_host_successor_marker'):
        assert transport[key] is True, key
    for key in ('runtime_qualified', 'physical_memory_access', 'host_physical_authority_claimed',
                'nonzero_status_execution_tested', 'intermediate_publication_order_observed'):
        assert transport[key] is False, key
    assert transport['privileged_operations'] == transport['device_io_operations'] == transport['guest_executions'] == 0
    assert transport['synthetic_coordinator_calls'] == transport['compiled_control_calls'] == 0
    assert transport['controlled_import_calls'] == transport['production_snapshot_calls'] == 0
    assert transport['call_rsp_alignment'] == 16
    assert transport['fixed_mapping_mode'] == 'MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE'
    assert transport['reservation'] == dict(base=0x5ef000, bytes=8192)
    assert transport['device_view'] == dict(base=0x5f0000, bytes=256)
    host_binding = transport['production_transport_binding']
    image_binding = built['native_device_prepare_binding']
    for key in ('native_export', 'root_bytes', 'machine_argument_words', 'status_bits'):
        assert host_binding[key] == image_binding[key], key
    assert host_binding['device_address'] == image_binding['device_context_address'] == 0x5f0000
    assert host_binding['transport_bytes'] == 36
    assert [len(bytes.fromhex(host_binding[key])) for key in
            ('argument_bytes_hex', 'call_bytes_hex', 'status_guard_bytes_hex')] == [22, 5, 9]
    assert host_binding['transport_bytes_hex'] == ''.join(host_binding[key] for key in
        ('argument_bytes_hex', 'call_bytes_hex', 'status_guard_bytes_hex'))
    assert host_binding['call_site'] == host_binding['site'] + 22
    assert host_binding['call_return'] == host_binding['call_site'] + 5
    assert host_binding['successor'] == host_binding['call_return'] + 9
    assert host_binding['host_outer_stack_adjustment_bytes'] == 8
    assert host_binding['pie'] is True
    assert host_binding['production_snapshot_invoked'] is False
    assert host_binding['snapshot_successor_returns_before_argument_setup'] is True
    host_text = transport['native_text_binding']['native_disk_init_device_prepare']
    image_text = built['executable']['executable_binding']['device_prepare_native_text']
    for key in ('object_sha256', 'original_text_sha256', 'loaded_text_sha256', 'text_bytes', 'relocations'):
        assert host_text[key] == image_text[key], key
    for relative in ('arch/x86_64/disk_init_boot.S', 'src/disk_init_device_prepare.hepta',
                     'compatibility/disk-init-device-prepare-abi.json',
                     'tests/disk_init_device_prepare_build_support.py'):
        assert transport['source_inputs'][relative] == built['source_inputs'][relative], relative
    for relative in set(transport['source_inputs']) & set(built['source_inputs']):
        assert transport['source_inputs'][relative] == built['source_inputs'][relative], relative
    readback = verify_device_transport_artifacts(ROOT, transport, component)
    binding = reports['binding']['report']
    assert binding['schema'] == 'heptakernel.disk-init-device-prepare-runtime-binding.v1'
    assert binding['runtime_report'] == runtime_identity
    assert binding['native_object_count'] == 96 and binding['current_runtime_native_object_count'] == runtime_object_count(built)
    assert binding['preserved_predecessor_objects'] == 95 and binding['assembly_call_sites'] == 25
    assert binding['native_executions'] == binding['guest_executions'] == 0
    assert binding['changed_images_created'] == binding['changed_image_executions'] == 0
    assert binding['control_groups'] == dict(custody=6, physical=12)
    assert binding['transport'] == built['native_device_prepare_binding']
    assert binding['physical'] == built['physical_binding']['native_device_prepare_containment']
    assert binding['native_text'] == built['executable']['executable_binding']['device_prepare_native_text']
    assert binding['bootcall_aggregate'] == built['executable']['executable_binding']['bootcall_aggregate']
    assert binding['image_consistency_checks'] == len(binding['image_checks']) == 2
    assert [row['bits'] for row in binding['image_checks']] == [64, 32]
    for key, row in zip(('linked', 'image'), binding['image_checks'], strict=True):
        assert row['image'] == built['executable'][key]
        assert row['complete_added_text_bound'] is True and row['complete_metadata_bound'] is True
        assert row['executed'] is False
    assert binding['original_images_and_sources_preserved'] is True
    assert binding['all_twelve_compiler_identities_preserved'] is True
    assert binding['top_level_compiler_identity_count'] == 11
    assert binding['compiler_profile_count'] == 12
    assert len(binding['controls']) == len({row['name'] for row in binding['controls']}) == binding['rejected_controls'] > 0
    assert all(row['status'] == 'REJECT' and row['executed'] is False for row in binding['controls'])
    return readback


def check_loader_alias_start_predecessor(current):
    if current['schema'] == 'heptakernel.disk-init-loader-alias-start-runtime-native-build.v1':
        assert current['status'] == 'COMPILED' and current['linked_object_count'] == 100
        assert not any(key in current for key in (
            'callback_dispatch', 'callback_dispatch_report', 'original_runtime_build',
            'callback_dispatch_predecessor_storage', 'preserved_loader_alias_start_runtime_report',
            'callback_dispatch_inventory_extension_file'))
        return current
    assert current['schema'] == 'heptakernel.disk-init-callback-dispatch-runtime-native-build.v1'
    assert current['status'] == 'COMPILED' and current['linked_object_count'] == 101
    assert current['callback_dispatch_predecessor_storage'] == 'sha256-bound-json-report'
    assert 'original_runtime_build' not in current
    assert 'preserved_loader_alias_start_runtime_native' not in current
    receipt = current['preserved_loader_alias_start_runtime_report']
    assert Path(receipt['path']).resolve() == (Path(current['output']) / 'loader-alias-start-runtime/report.json').resolve()
    previous = authenticated(receipt)
    assert previous['schema'] == 'heptakernel.disk-init-loader-alias-start-runtime-native-build.v1'
    assert type(previous['linked_object_count']) is int
    assert previous['status'] == 'COMPILED' and previous['linked_object_count'] == 100
    assert Path(previous['output']).resolve() == Path(receipt['path']).resolve().parent
    assert len(previous['object_paths']) == len(previous['object_sha256']) == 100
    assert len(current['object_paths']) == len(current['object_sha256']) == 101
    part_receipt = current['callback_dispatch_report']
    assert Path(part_receipt['path']).resolve() == (Path(current['output']) / 'callback-dispatch/report.json').resolve()
    part = authenticated(part_receipt)
    assert part == current['callback_dispatch'] and part['status'] == 'COMPILED'
    assert part['schema'] == 'heptakernel.disk-init-callback-dispatch-native.v1'
    assert Path(part['output']).resolve() == Path(part_receipt['path']).resolve().parent
    assert part['original_provider_build'] == previous['callback_finish']
    assert part['original_provider_report'] == previous['callback_finish_report']
    assert authenticated(part['original_provider_report']) == part['original_provider_build']
    caller = part['caller']
    original_provider = previous['callback_finish']['caller']
    assert part['providers'] == {'native_disk_init_callback_finish': original_provider}
    shared_provider = part['providers']['native_disk_init_callback_finish']
    assert shared_provider == original_provider
    assert current['object_paths'] == previous['object_paths'] + [caller['path']]
    assert current['object_sha256'] == previous['object_sha256'] + [caller['object_sha256']]
    assert current['new_object_paths'] == [caller['path']]
    assert current['new_object_sha256'] == [caller['object_sha256']]
    assert len(current['object_paths']) == len(set(current['object_paths'])) == 101
    assert [str(Path(path).resolve()) for path in current['object_paths']] == current['object_paths']
    assert current['object_paths'].count(original_provider['path']) == 1
    assert current['object_paths'].count(shared_provider['path']) == 1
    assert current['object_sha256'].count(original_provider['object_sha256']) == 1
    assert caller['object_sha256'] not in previous['object_sha256']
    assert all(type(current[key]) is int for key in (
        'linked_object_count', 'base_native_object_count', 'new_native_object_count'))
    assert current['base_native_object_count'] == 100 and current['new_native_object_count'] == 1
    assert current['ordinary_graph_sizes'] == previous['ordinary_graph_sizes'] + [2]
    assert current['compiler_identities'] == previous['compiler_identities']
    assert current['toolchains'] == previous['toolchains']
    assert part['compilers'] == previous['callback_finish']['compilers']
    assert part['compiler_qualification'] == previous['callback_finish']['compiler_qualification']
    assert type(part['native_object_count']) is type(part['original_provider_count']) is int
    assert (part['native_object_count'], part['original_provider_count']) == (2, 1)
    assert part['provider_object_shared_without_recompilation'] is True
    gate = part['graph']['prelink']
    assert all(type(gate[key]) is int for key in ('objects', 'records', 'relocations', 'object_capacity', 'code'))
    assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (2, 3, 1, 24, 0)
    assert part['graph']['object_paths'] == [caller['path'], shared_provider['path']]
    assert part['graph']['object_sha256'] == [caller['object_sha256'], shared_provider['object_sha256']]
    assert gate['admitted_object_sha256'] == part['graph']['object_sha256']
    for path, digest in zip(current['object_paths'], current['object_sha256'], strict=True):
        assert identity(path)['sha256'] == digest
    for key in ('loader_alias_start_report', 'loader_alias_start', 'loader_alias_start_inventory_extension_file',
                'preserved_timer_activate_runtime_report', 'timer_activate_report', 'timer_activate',
                'preserved_syscall_start_runtime_report', 'syscall_start_report', 'syscall_start',
                'callback_finish_report', 'callback_finish', 'timercall_runtime_inputs_file'):
        assert current[key] == previous[key], key
    tests_root = str(ROOT / 'tests')
    if tests_root not in sys.path:
        sys.path.insert(0, tests_root)
    import disk_init_callback_dispatch_build_support as dispatch_component
    import disk_init_callback_dispatch_runtime_build_support as dispatch_runtime
    dispatch_component.verify(part)
    assert dispatch_runtime.read_preserved_runtime(current) == previous
    extension_receipt = current['callback_dispatch_inventory_extension_file']
    assert Path(extension_receipt['path']).resolve() == (Path(current['output']) / 'inventory-extension.json').resolve()
    extension = authenticated(extension_receipt)
    assert extension == dispatch_runtime.inventory_extension(current)
    assert extension['schema'] == 'heptakernel.disk-init-callback-dispatch-inventory-extension.v1'
    assert all(type(extension[key]) is int for key in (
        'certified_prefix_count', 'current_inventory_count', 'appended_object_index', 'guest_executions'))
    assert (extension['certified_prefix_count'], extension['current_inventory_count'],
            extension['appended_object_index']) == (100, 101, 100)
    assert extension['appended_object'] == identity(caller['path'])
    assert extension['appended_export'] == 'native_disk_init_callback_dispatch'
    assert extension['timercall_inventory_scope'] == 'authenticated-99-object-prefix'
    assert extension['bootcall_inventory_scope'] == 'current-101-object-inventory'
    assert extension['timercall_input_sha256'] == authenticated(previous['loader_alias_start_inventory_extension_file'])['timercall_input_sha256']
    for key in ('exact_prefix_order_and_digests_preserved', 'appended_bootcall_metadata_absent',
                'appended_timercall_metadata_absent', 'fixed_timercall_validator_unchanged'):
        assert extension[key] is True, key
    assert extension['runtime_qualified'] is False
    assert extension['guest_executions'] == 0
    return previous


def check_runtime_consumer(built, *, expected_count=None):
    count = runtime_object_count(built)
    if expected_count is not None:
        assert type(expected_count) is int and count == expected_count
    native = built['native']
    previous = check_loader_alias_start_predecessor(native)
    check_timer_activate_predecessor(previous)
    assert built['closed_ordinary_graphs'] == native['ordinary_graph_sizes']
    executable = built['executable']['executable_binding']
    assert all(type(executable[key]) is int for key in (
        'total_native_object_count', 'base_native_object_count', 'new_native_object_count'))
    assert executable['total_native_object_count'] == count
    assert executable['base_native_object_count'] == count - 1
    assert executable['new_native_object_count'] == 1
    assert [row['bits'] for row in executable['images']] == [64, 32]
    assert all(len(row['native']) == count for row in executable['images'])
    extension = authenticated(native['loader_alias_start_inventory_extension_file'])
    assert executable['loader_alias_start_inventory_extension'] == extension
    assert executable['timercall_aggregate']['object_inventory_count'] == 99
    assert executable['timercall_aggregate']['input_sha256'] == extension['timercall_input_sha256']
    aggregate = executable['bootcall_aggregate']
    assert aggregate['schema'] == 'heptakernel.disk-init-bootcall-runtime-aggregate.v1'
    assert all(type(aggregate[key]) is int for key in (
        'metadata_bytes', 'metadata_records', 'external_call_sites', 'contributing_objects', 'object_inventory_count'))
    assert (aggregate['metadata_bytes'], aggregate['metadata_records'],
            aggregate['external_call_sites'], aggregate['contributing_objects'],
            aggregate['object_inventory_count']) == (2656, 8, 5, 3, count)
    if count == 101:
        targets = [row['target_symbol'] for row in built['native_call_binding'].values()]
        assert targets.count('native_disk_init_callback_dispatch') == 1
        assert 'native_disk_init_callback_finish' not in targets
        assert executable['callback_dispatch_inventory_extension'] == authenticated(native['callback_dispatch_inventory_extension_file'])
        proof = built['callback_finish_stack_proof']
        assert proof['schema'] == 'heptakernel.disk-init-callback-dispatch-stack-proof.v1'
        assert proof['status'] == 'PASS'
        assert proof['callback_dispatch_transport_bound'] is True and proof['original_finish_provider_shared'] is True
        syscall_proof = built['syscall_exit_stack_proof']
        assert syscall_proof['schema'] == 'heptakernel.disk-init-syscall-exit-stack-proof.v3'
        assert syscall_proof['status'] == 'PASS'
        assert syscall_proof['actual_dispatch_kind'] == syscall_proof['expected_dispatch_kind'] == 'hia-callback-dispatch-v1'
        assert syscall_proof['dispatch_peak_stack_bytes'] == syscall_proof['component_bounds']['callback_dispatch'] == 224 + 8 + syscall_proof['dispatch_transitive_bound_bytes']
    return count


def check_timer_activate_predecessor(current):
    assert current['schema'] == 'heptakernel.disk-init-loader-alias-start-runtime-native-build.v1'
    assert current['status'] == 'COMPILED' and current['linked_object_count'] == 100
    assert current['loader_alias_start_predecessor_storage'] == 'sha256-bound-json-report'
    assert 'preserved_timer_activate_runtime_native' not in current
    receipt = current['preserved_timer_activate_runtime_report']
    assert Path(receipt['path']).resolve() == (Path(current['output']) / 'timer-activate-runtime/report.json').resolve()
    previous = authenticated(receipt)
    assert previous['schema'] == 'heptakernel.disk-init-timer-activate-runtime-native-build.v1'
    assert previous['status'] == 'COMPILED' and previous['linked_object_count'] == 99
    assert Path(previous['output']).resolve() == Path(receipt['path']).resolve().parent
    assert len(previous['object_paths']) == len(previous['object_sha256']) == 99
    assert len(current['object_paths']) == len(current['object_sha256']) == 100
    part_receipt = current['loader_alias_start_report']
    assert Path(part_receipt['path']).resolve() == (Path(current['output']) / 'loader-alias-start/report.json').resolve()
    part = authenticated(part_receipt)
    assert part == current['loader_alias_start'] and part['status'] == 'COMPILED'
    assert Path(part['output']).resolve() == Path(part_receipt['path']).resolve().parent
    caller = part['caller']
    assert current['object_paths'] == previous['object_paths'] + [caller['path']]
    assert current['object_sha256'] == previous['object_sha256'] + [caller['object_sha256']]
    assert identity(caller['path'])['sha256'] == caller['object_sha256']
    assert current['base_native_object_count'] == 99 and current['new_native_object_count'] == 1
    assert current['ordinary_graph_sizes'] == previous['ordinary_graph_sizes']
    assert current['compiler_identities'] == previous['compiler_identities']
    assert current['toolchains'] == previous['toolchains']
    for key in ('timer_activate_report', 'timer_activate', 'preserved_syscall_start_runtime_report',
                'syscall_start_report', 'syscall_start', 'import_prepare_report', 'import_prepare',
                'preserved_import_prepare_runtime_report', 'timercall_runtime_inputs_file'):
        assert current[key] == previous[key], key
    extension_receipt = current['loader_alias_start_inventory_extension_file']
    assert Path(extension_receipt['path']).resolve() == (Path(current['output']) / 'inventory-extension.json').resolve()
    extension = authenticated(extension_receipt)
    # Reread the original 99 objects and the appended closed object independently.
    tests_root = str(ROOT / 'tests')
    if tests_root not in sys.path:
        sys.path.insert(0, tests_root)
    import disk_init_loader_alias_start_runtime_build_support as loader_runtime
    assert loader_runtime.read_preserved_runtime(current) == previous
    loader_runtime.verify_component(part, previous)
    assert loader_runtime.inventory_extension(current) == extension
    assert extension['schema'] == 'heptakernel.disk-init-loader-alias-start-inventory-extension.v1'
    assert (extension['certified_prefix_count'], extension['current_inventory_count'],
            extension['appended_object_index']) == (99, 100, 99)
    assert extension['appended_object'] == identity(caller['path'])
    assert extension['appended_export'] == loader_runtime.EXPORT
    assert extension['timercall_inventory_scope'] == 'authenticated-99-object-prefix'
    assert extension['bootcall_inventory_scope'] == 'current-100-object-inventory'
    for key in ('exact_prefix_order_and_digests_preserved', 'appended_bootcall_metadata_absent',
                'appended_timercall_metadata_absent', 'appended_other_abi_metadata_absent',
                'fixed_timercall_validator_unchanged'):
        assert extension[key] is True, key
    for key in ('appended_external_imports', 'appended_relocations', 'ordinary_graphs_added', 'guest_executions'):
        assert extension[key] == 0, key
    assert extension['mixed_native_prelink_gate_claimed'] is False
    assert extension['runtime_qualified'] is False
    return previous


def check_syscall_start_predecessor(current):
    current = check_timer_activate_predecessor(check_loader_alias_start_predecessor(current))
    assert current['schema'] == 'heptakernel.disk-init-timer-activate-runtime-native-build.v1'
    assert current['status'] == 'COMPILED' and current['linked_object_count'] == 99
    assert current['timer_activate_predecessor_storage'] == 'sha256-bound-json-report'
    assert 'preserved_syscall_start_runtime_native' not in current
    receipt = current['preserved_syscall_start_runtime_report']
    assert Path(receipt['path']).resolve() == (Path(current['output']) / 'syscall-start-runtime/report.json').resolve()
    previous = authenticated(receipt)
    assert previous['schema'] == 'heptakernel.disk-init-syscall-start-runtime-native-build.v1'
    assert previous['status'] == 'COMPILED' and previous['linked_object_count'] == 98
    assert Path(previous['output']).resolve() == Path(receipt['path']).resolve().parent
    assert len(previous['object_paths']) == len(previous['object_sha256']) == 98
    assert len(current['object_paths']) == len(current['object_sha256']) == 99
    part = authenticated(current['timer_activate_report'])
    assert part == current['timer_activate'] and part['status'] == 'COMPILED'
    caller = part['caller']
    assert current['object_paths'] == previous['object_paths'] + [caller['path']]
    assert current['object_sha256'] == previous['object_sha256'] + [caller['object_sha256']]
    assert identity(caller['path'])['sha256'] == caller['object_sha256']
    assert current['base_native_object_count'] == 98 and current['new_native_object_count'] == 1
    assert current['ordinary_graph_sizes'] == previous['ordinary_graph_sizes']
    assert {key: value for key, value in current['compiler_identities'].items() if key != 'timercall'} == previous['compiler_identities']
    assert {key: value for key, value in current['toolchains'].items() if key != 'timercall'} == previous['toolchains']
    for key in ('syscall_start_report', 'syscall_start', 'import_prepare_report', 'import_prepare',
                'preserved_import_prepare_runtime_report'):
        assert current[key] == previous[key], key
    return previous


def check_import_component(built):
    current = check_syscall_start_predecessor(built['native'])
    assert current['schema'] == 'heptakernel.disk-init-syscall-start-runtime-native-build.v1'
    assert current['linked_object_count'] == 98
    assert current['syscall_start_predecessor_storage'] == 'sha256-bound-json-report'
    assert 'preserved_import_prepare_runtime_native' not in current
    receipt = current['preserved_import_prepare_runtime_report']
    assert Path(receipt['path']).resolve() == (Path(current['output']) / 'import-prepare-runtime/report.json').resolve()
    native = authenticated(receipt)
    assert native['schema'] == 'heptakernel.disk-init-import-prepare-runtime-native-build.v1'
    assert native['status'] == 'COMPILED' and native['linked_object_count'] == 97
    assert Path(native['output']).resolve() == Path(receipt['path']).resolve().parent
    assert len(native['object_paths']) == len(native['object_sha256']) == 97
    caller = current['syscall_start']['caller']
    assert current['object_paths'] == native['object_paths'] + [caller['path']]
    assert current['object_sha256'] == native['object_sha256'] + [caller['object_sha256']]
    assert current['import_prepare_report'] == native['import_prepare_report']
    assert current['import_prepare'] == native['import_prepare']
    assert native['import_prepare_predecessor_storage'] == 'sha256-bound-json-report'
    previous_receipt = native['preserved_device_prepare_runtime_report']
    previous = authenticated(previous_receipt)
    assert previous['linked_object_count'] == 96
    assert native['object_paths'][:96] == previous['object_paths']
    assert native['object_sha256'][:96] == previous['object_sha256']
    check_compiler_profiles(native, previous)
    assert native['ordinary_graph_sizes'] == previous['ordinary_graph_sizes'] + [1]
    assert native['import_prepare_existing_objects_unchanged'] == 96
    assert native['import_prepare_added_object_count'] == 1
    assert native['import_prepare_compiler_profile'] == 'hepta.hia.program.disjoint.v1'
    for key in ('import_preparation_owned_by_hia', 'import_prepare_new_closed_ordinary_graph',
                'import_prepare_bootcall_metadata_unchanged'):
        assert native[key] is True, key
    for key in ('assembly_import_prepare_publications', 'import_prepare_mixed_native_prelink_gate_claimed'):
        assert native[key] is False, key
    assert (native['import_prepare_closed_graph_objects'], native['import_prepare_closed_graph_abi_records'],
            native['import_prepare_closed_graph_relocations'], native['import_prepare_gate_capacity'],
            native['import_prepare_external_provider_count']) == (1, 1, 0, 24, 0)
    assert (native['import_prepare_bootcall_metadata_blocks'], native['import_prepare_bootcall_metadata_bytes']) == (3, 2656)
    part = authenticated(native['import_prepare_report'])
    assert part == native['import_prepare'] and part['status'] == 'COMPILED'
    assert (part['native_object_count'], part['external_provider_count']) == (1, 0)
    assert part['providers'] == {}
    assert part['binding']['source'] == identity(ROOT / 'src/disk_init_import_prepare.hepta')
    contract = authenticated(part['binding']['abi'])
    assert part['binding']['contract'] == contract
    assert contract['exact_root_bytes'] == [512] and contract['machine_argument_words'] == 2
    assert contract['runtime_fields'] == dict(phase=16, import_count=56)
    assert contract['import_phase'] == 4 and contract['preserved_runtime_bytes'] == 496
    assert contract['status_bits'] == contract['counter_bits'] == contract['length_bits'] == 64
    assert contract['imports'] == [] and contract['counter_wrap'] is True
    assert contract['source_sha256'] == part['binding']['source']['sha256']
    assert contract['requires_phase3'] is False and contract['requires_zero_import_count'] is False
    assert contract['snapshot_called_by_component'] is False and contract['import_called_by_component'] is False
    assert contract['atomic_multiword_publication'] is False
    assert native['object_paths'][96:] == [part['caller']['path']]
    assert native['object_sha256'][96:] == [part['caller']['object_sha256']]
    assert identity(part['caller']['path'])['sha256'] == part['caller']['object_sha256']
    gate = part['graph']['prelink']
    assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (1, 1, 0, 24, 0)
    assert gate['admitted_object_sha256'] == [part['caller']['object_sha256']]
    assert part['graph']['object_paths'] == [part['caller']['path']]
    assert part['graph']['object_sha256'] == [part['caller']['object_sha256']]
    assert part['privileged_operations'] == part['guest_executions'] == 0
    assert part['runtime_qualified'] is False and part['host_physical_authority_claimed'] is False
    assert native['device_prepare_report'] == previous['device_prepare_report']
    assert native['device_prepare'] == previous['device_prepare']
    executable = built['executable']['executable_binding']
    assert executable['import_prepare_complete_added_native_text_bound'] is True
    assert executable['import_prepare_existing_objects_unchanged'] == 96
    assert executable['import_prepare_external_provider_count'] == 0
    assert executable['import_prepare_bootcall_metadata_unchanged'] is True
    assert executable['import_prepare_mixed_native_prelink_gate_claimed'] is False
    text = executable['import_prepare_native_text']
    assert text['path'] == part['caller']['path']
    assert text['object_sha256'] == part['caller']['object_sha256']
    assert text['original_text_sha256'] == text['loaded_text_sha256']
    assert text['text_bytes'] > 0 and text['relocations'] == []
    assert all(row['native'][96] == text for row in executable['images'])
    physical = built['physical_binding']
    symbols = physical['symbols']
    owned = physical['native_import_prepare_containment']
    runtime_address = symbols['runtime_state']
    assert runtime_address == symbols['exec_fetch_context']
    assert symbols['exec_fetch_context_end'] == runtime_address + 512
    assert owned['views'] == physical['native_import_prepare_views'] == [
        dict(name='runtime', address=runtime_address, bytes=512, readonly=False)]
    assert owned['root_bytes'] == [512]
    assert owned['runtime_resident_root'] == dict(name='exec_fetch_context', start=runtime_address,
        end=runtime_address + 512, bytes=512, kind='mutable')
    assert owned['runtime_pt_load_flags'] == 6
    assert owned['runtime_fields'] == contract['runtime_fields']
    assert owned['modified_regions'] == dict(phase=[16, 8], import_count=[56, 8])
    assert owned['preserved_regions'] == contract['runtime_preserved_regions'] == [[0, 16], [24, 32], [64, 448]]
    assert owned['preserved_bytes'] == 496
    assert owned['publication_order'] == contract['publication_order'] == ['publish_phase4', 'wrapped_import_count']
    for key in ('existing_runtime_root_only', 'all_four_active_stacks_excluded',
                'original_import_regions_pairwise_disjoint', 'runtime_excluded_from_import_provider_views',
                'original_resident_root_names_and_sizes_unchanged'):
        assert owned[key] is True, key
    assert owned['new_allocations'] == owned['new_elf_resident_roots'] == 0
    assert owned['compiler_proves_physical_authority'] is False
    assert owned['readonly_request_pt_load_flags'] == 5
    assert owned['original_import_provider_regions'] == [
        dict(name='disk', address=0x800000, bytes=4194304, readonly=True),
        dict(name='request', address=symbols['import_request'], bytes=107, readonly=True),
        dict(name='state', address=symbols['state'], bytes=9024, readonly=False)]
    assert symbols['import_request_end'] - symbols['import_request'] == 107
    binding = built['native_import_prepare_binding']
    assert binding['native_export'] == 'native_disk_init_import_prepare'
    assert binding['root_bytes'] == [512] and binding['machine_argument_words'] == 2
    assert binding['status_bits'] == 64
    for key, length in (('argument_bytes_hex', 12), ('call_bytes_hex', 5), ('status_guard_bytes_hex', 9),
                        ('snapshot_argument_bytes_hex', 23), ('snapshot_call_bytes_hex', 5),
                        ('snapshot_status_guard_bytes_hex', 9), ('import_argument_bytes_hex', 35),
                        ('import_call_bytes_hex', 5), ('import_status_guard_bytes_hex', 9)):
        assert len(bytes.fromhex(binding[key])) == length, key
    assert binding['runtime_fields'] == contract['runtime_fields']
    assert binding['publication_order'] == contract['publication_order']
    assert binding['preserved_runtime_bytes'] == 496
    assert binding['snapshot_export'] == 'native_vfs_snapshot'
    assert binding['import_export'] == 'ext2_vfs_import'
    assert binding['snapshot_guard_return'] == symbols['snapshot_call_return'] + 9
    assert binding['import_prepare_arguments_site'] == binding['snapshot_guard_return'] == symbols['snapshot_guard_return']
    assert binding['import_prepare_call_site'] == binding['import_prepare_arguments_site'] + 12
    assert binding['import_prepare_call_return'] == binding['import_prepare_call_site'] + 5
    assert binding['import_prepare_guard_return'] == binding['import_prepare_call_return'] + 9
    assert binding['import_arguments_site'] == binding['import_prepare_guard_return']
    assert binding['import_guard_return'] == symbols['exec_start_arguments_site']
    assert binding['import_guard_return'] == binding['import_arguments_site'] + 35 + 5 + 9
    for key in ('only_after_snapshot_zero', 'import_only_after_import_prepare_zero',
                'snapshot_refusal_preserves_import_fields', 'import_refusal_keeps_published_fields',
                'original_snapshot_arguments_preserved', 'original_snapshot_provider_unchanged',
                'original_import_arguments_preserved', 'original_import_provider_unchanged',
                'import_preparation_owned_by_hia', 'no_privileged_or_device_operations_in_component'):
        assert binding[key] is True, key
    assert binding['assembly_import_prepare_publications'] is False
    assert binding['external_component_imports'] == 0
    assert identity(previous_receipt['path']) == previous_receipt
    return part, previous_receipt


def check_import_host_and_binding(built, component, reports, runtime_identity):
    native = built['native']
    for name in ('host', 'transport', 'binding'):
        assert reports[name]['report']['native_report'] == native['import_prepare_report'], name
    host = reports['host']['report']
    assert host['schema'] == 'heptakernel.disk-init-import-prepare-host.v1'
    assert host['native_object'] == component['caller']
    assert host['actual_coordinator_calls'] == host['total_native_coordinator_calls'] == 616
    assert host['successful_calls'] == 608 and host['shape_refusal_calls'] == 8
    assert host['boundary_calls'] == 40 and host['preserved_byte_calls'] == 496
    assert host['counter_carry_calls'] == 64 and host['repeated_root_calls'] == 8
    assert host['high_word_length_refusal_calls'] == 3
    assert host['complete_root_bytes_compared'] == 616 * 512
    assert host['guard_bytes_compared'] == 616 * 64
    assert host['status_bits'] == host['counter_bits'] == host['length_bits'] == 64
    assert host['preserved_runtime_bytes_per_success'] == 496
    assert host['original_component_only'] is True
    assert host['all_sources_objects_loaded_text_and_saved_roots_reread'] is True
    assert host['loaded_native_text_checked_before_and_after_every_call'] is True
    assert host['original_snapshot_calls'] == host['original_import_calls'] == 0
    assert host['intermediate_publication_order_observed'] is False
    assert host['host_physical_authority_claimed'] is False and host['runtime_qualified'] is False
    for key in ('compiled_control_calls', 'synthetic_coordinator_calls', 'controlled_import_calls',
                'deliberate_host_faults', 'privileged_operations', 'device_io_operations', 'guest_executions'):
        assert host[key] == 0, key
    binding = reports['binding']['report']
    assert binding['schema'] == 'heptakernel.disk-init-import-prepare-runtime-binding.v1'
    assert binding['runtime_report'] == runtime_identity
    assert binding['native_object_count'] == 97 and binding['current_runtime_native_object_count'] == runtime_object_count(built)
    assert binding['preserved_predecessor_objects'] == 96 and binding['assembly_call_sites'] == 25
    assert binding['native_executions'] == binding['guest_executions'] == 0
    assert binding['changed_images_created'] == binding['changed_image_executions'] == 0
    assert binding['control_groups'] == dict(custody=6, physical=12)
    assert binding['transport'] == built['native_import_prepare_binding']
    assert binding['physical'] == built['physical_binding']['native_import_prepare_containment']
    assert binding['native_text'] == built['executable']['executable_binding']['import_prepare_native_text']
    assert binding['bootcall_aggregate'] == built['executable']['executable_binding']['bootcall_aggregate']
    assert binding['image_consistency_checks'] == len(binding['image_checks']) == 2
    assert [row['bits'] for row in binding['image_checks']] == [64, 32]
    for key, row in zip(('linked', 'image'), binding['image_checks'], strict=True):
        assert row['image'] == built['executable'][key]
        assert row['complete_added_text_bound'] is True and row['complete_metadata_bound'] is True
        assert row['executed'] is False
    assert binding['original_images_and_sources_preserved'] is True
    assert binding['all_twelve_compiler_identities_preserved'] is True
    assert binding['top_level_compiler_identity_count'] == 11 and binding['compiler_profile_count'] == 12
    assert len(binding['controls']) == len({row['name'] for row in binding['controls']}) == binding['rejected_controls'] > 0
    assert all(row['status'] == 'REJECT' and row['executed'] is False for row in binding['controls'])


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


def check_import_transport_reports(built, component, reports):
    transport = reports['transport']['report']
    assert transport['schema'] == 'heptakernel.disk-init-import-prepare-transport.v1'
    assert transport['native_object'] == component['caller']
    assert transport['native_report'] == built['native']['import_prepare_report']
    assert transport['transport_attempts'] == 576
    assert transport['native_entries'] == transport['actual_coordinator_calls'] == 128
    assert transport['total_native_coordinator_calls'] == transport['import_admissions'] == 128
    assert transport['successful_calls'] == 128 and transport['upstream_refusals'] == 448
    assert transport['native_refusals'] == 0
    assert transport['repeated_root_attempts'] == 512
    # Every admitted native entry follows an earlier attempt on the same root;
    # the first attempt in each sequence is an unchanged-root upstream refusal.
    assert transport['repeated_native_entries'] == 128
    assert transport['upstream_high_word_refusals'] == 320
    assert transport['upstream_high_only_refusals'] == 192
    assert transport['root_sequences'] == 64
    assert transport['counter_boundary_values'] == 16 and transport['dirty_seeds_per_counter'] == 4
    assert transport['upstream_status_sequence'] == [
        1 << 32, 0, 1, 0xffffffff, 1 << 48, 1 << 63, (1 << 64) - 22, (1 << 64) - 1, 0]
    assert transport['complete_root_bytes_per_attempt'] == 512
    assert transport['runtime_guard_bytes_per_attempt'] == 64
    assert transport['complete_root_bytes_compared'] == 576 * 512
    assert transport['runtime_guard_bytes_compared'] == 576 * 64
    assert transport['preserved_runtime_bytes_per_native_entry'] == 496
    assert transport['loaded_production_transport_bytes'] == 35
    assert transport['loaded_owner_transport_bytes'] == 26
    assert transport['call_rsp_alignment'] == 16
    for key in ('roots_reused_without_reset', 'previous_actual_roots_matched_next_input',
                'complete_runtime_root_compared', 'runtime_guards_unchanged',
                'upstream_refusals_preserve_complete_root', 'upstream_refusals_skip_native_owner',
                'actual_rsp_restored', 'call_rsp_is_host_prelude_capture',
                'loaded_native_text_unchanged',
                'original_loaded_native_text_checked_before_and_after_every_attempt',
                'loaded_production_transport_checked_before_and_after_every_attempt',
                'production_fragment_copied_verbatim', 'original_snapshot_full_u64_guard_copied',
                'ordinary_pie_process', 'ordinary_owned_data_root',
                'import_admission_is_host_successor_marker', 'upstream_statuses_are_saved_scalars',
                'nonzero_snapshot_status_execution_tested',
                'all_sources_tools_objects_loaded_text_and_saved_roots_reread'):
        assert transport[key] is True, key
    for key in ('runtime_qualified', 'physical_memory_access', 'host_physical_authority_claimed',
                'fixed_address_mapping_used', 'nonzero_native_owner_status_execution_tested',
                'intermediate_publication_order_observed'):
        assert transport[key] is False, key
    for key in ('compiled_control_calls', 'synthetic_coordinator_calls', 'controlled_import_calls',
                'production_snapshot_calls', 'production_import_calls', 'synthetic_snapshot_provider_calls',
                'privileged_operations', 'device_io_operations', 'guest_executions', 'deliberate_host_faults'):
        assert transport[key] == 0, key
    host_binding = transport['production_transport_binding']
    image_binding = built['native_import_prepare_binding']
    for key in ('native_export', 'root_bytes', 'machine_argument_words', 'status_bits'):
        assert host_binding[key] == image_binding[key], key
    assert host_binding['snapshot_status_bits'] == 64
    assert host_binding['transport_bytes'] == 35 and host_binding['owner_transport_bytes'] == 26
    assert [len(bytes.fromhex(host_binding[key])) for key in
            ('snapshot_status_guard_bytes_hex', 'argument_bytes_hex', 'call_bytes_hex', 'status_guard_bytes_hex')] == [9, 12, 5, 9]
    assert host_binding['transport_bytes_hex'] == ''.join(host_binding[key] for key in
        ('snapshot_status_guard_bytes_hex', 'argument_bytes_hex', 'call_bytes_hex', 'status_guard_bytes_hex'))
    assert host_binding['owner_transport_bytes_hex'] == ''.join(host_binding[key] for key in
        ('argument_bytes_hex', 'call_bytes_hex', 'status_guard_bytes_hex'))
    assert host_binding['snapshot_call_return'] == host_binding['start']
    assert host_binding['snapshot_guard_return'] == host_binding['site'] == host_binding['start'] + 9
    assert host_binding['call_site'] == host_binding['site'] + 12
    assert host_binding['call_return'] == host_binding['call_site'] + 5
    assert host_binding['successor'] == host_binding['call_return'] + 9
    assert host_binding['import_prepare_arguments_site'] == host_binding['site']
    assert host_binding['import_prepare_call_site'] == host_binding['call_site']
    assert host_binding['import_prepare_call_return'] == host_binding['call_return']
    assert host_binding['import_prepare_guard_return'] == host_binding['import_arguments_site'] == host_binding['successor']
    assert host_binding['host_outer_stack_adjustment_bytes'] == 8 and host_binding['pie'] is True
    assert host_binding['production_snapshot_invoked'] is False and host_binding['production_import_invoked'] is False
    for key in ('snapshot_status_from_saved_input', 'import_successor_returns_before_argument_setup',
                'sole_native_call_on_zero_upstream_path', 'nonzero_upstream_path_has_no_native_call'):
        assert host_binding[key] is True, key
    host_text = transport['native_text_binding']['native_disk_init_import_prepare']
    image_text = built['executable']['executable_binding']['import_prepare_native_text']
    for key in ('object_sha256', 'original_text_sha256', 'loaded_text_sha256', 'text_bytes', 'relocations'):
        assert host_text[key] == image_text[key], key
    for relative in ('arch/x86_64/disk_init_boot.S', 'src/disk_init_import_prepare.hepta',
                     'compatibility/disk-init-import-prepare-abi.json',
                     'tests/disk_init_import_prepare_build_support.py',
                     'tests/test_disk_init_import_prepare_transport.py',
                     'tests/fixtures/disk_init_import_prepare_transport.c'):
        assert transport['source_inputs'][relative] == built['source_inputs'][relative], relative
    for relative in set(transport['source_inputs']) & set(built['source_inputs']):
        assert transport['source_inputs'][relative] == built['source_inputs'][relative], relative
    readback = verify_import_transport_artifacts(ROOT, transport, component)
    assert readback['status'] == 'PASS' and readback['native_executions'] == 0
    assert readback['transport_attempts'] == 576 and readback['native_entries'] == 128
    assert readback['import_admissions'] == 128 and readback['upstream_refusals'] == 448
    assert readback['guest_executions'] == readback['privileged_operations'] == 0
    assert readback['physical_memory_access'] is False
    return readback


def main(*, device_prepare=False, import_prepare=False):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--report-prefix', type=Path, required=True)
    parser.add_argument('--expected-counts', type=Path, required=True)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    assert not (device_prepare and import_prepare)
    extended_prepare = device_prepare or import_prepare
    scope = 'import-prepare' if import_prepare else 'device-prepare' if device_prepare else 'descriptor-start'
    workflow = ROOT / ('.github/workflows/native-disk-init-' + scope + '.yml')
    assert Path.cwd().resolve() == ROOT
    assert re.fullmatch('[0-9a-f]{40}', args.source_commit)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    assert commit == args.source_commit
    subprocess.run(['git', 'diff', '--exit-code'], check=True)
    subprocess.run(['git', 'diff', '--cached', '--exit-code'], check=True)
    runtime_identity = identity(args.runtime_report)
    built = authenticated(runtime_identity)
    native = built['native']
    runtime_count = check_runtime_consumer(built)
    assert built['status'] == 'BUILT'
    assert built['native_linked_object_count'] == native['linked_object_count'] == runtime_count
    assert len(built['native_call_binding']) == 25
    assert native['descriptor_start_existing_objects_unchanged'] == 94
    assert native['descriptor_start_added_object_count'] == 1
    assert native['descriptor_start_compiler_profile'] == 'hepta.hia.program.disjoint.v1'
    assert native['descriptor_start_new_closed_ordinary_graph'] is True
    assert native['descriptor_start_closed_graph_objects'] == 2
    assert native['descriptor_observations_owned_by_hia'] is True
    assert native['assembly_descriptor_observation_publications'] is False
    assert native['descriptor_start_predecessor_storage'] == 'sha256-bound-json-report'
    previous_receipt = native['preserved_paging_activate_runtime_report']
    previous = authenticated(previous_receipt)
    assert previous['linked_object_count'] == 94
    assert native['object_paths'][:94] == previous['object_paths']
    assert native['object_sha256'][:94] == previous['object_sha256']
    assert {key: value for key, value in native['compiler_identities'].items() if key != 'timercall'} == previous['compiler_identities']
    assert {key: value for key, value in native['toolchains'].items() if key != 'timercall'} == previous['toolchains']
    compiler_profiles = check_compiler_profiles(native, previous, timer_activate=True)
    assert native['ordinary_graph_sizes'] == previous['ordinary_graph_sizes'] + [2, 1, 1] + ([2] if runtime_count == 101 else [])
    assert built['closed_ordinary_graphs'] == native['ordinary_graph_sizes']
    import_component, import_predecessor_receipt = check_import_component(built)
    device_component, device_predecessor_receipt = check_device_component(built)
    component = authenticated(native['descriptor_start_report'])
    assert component == native['descriptor_start']
    for key in ('paging_activate_report', 'activation_start_report', 'stop_start_report'):
        assert native[key] == previous[key]
        assert authenticated(native[key]) == native[key.removesuffix('_report')]
    source_identity = identity(SOURCE)
    assert any(row == source_identity for row in component['source_inputs'].values())
    transport_binding = built['native_descriptor_start_binding']
    assert transport_binding['root_bytes'] == [2128, 4216, 72]
    assert transport_binding['provider_root_bytes'] == [2128, 4200, 72]
    assert transport_binding['coordinator_status_bits'] == 64
    assert transport_binding['provider_status_bits'] == 32
    assert transport_binding['counter_offset'] == 4200
    assert transport_binding['status_offset'] == 4208
    assert transport_binding['assembly_count_or_status_publications'] is False
    physical = built['physical_binding']
    symbols = physical['symbols']
    assert symbols['descriptor_state'] == symbols['idt'] + 4200
    assert symbols['descriptor_state'] % 8 == 0
    assert symbols['tss'] == symbols['idt'] + 4096
    views = physical['native_descriptor_start_views']
    expected_views = [(symbols['descriptor_request'], 2128, True),
                      (symbols['idt'], 4216, False), (symbols['gdt'], 72, False)]
    assert sorted((v['address'], v['bytes'], v['readonly']) for v in views) == sorted(expected_views)
    intervals = sorted((address, address + size) for address, size, _ in expected_views)
    assert all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:]))
    table_start, table_end = symbols['idt'], symbols['idt'] + 4216
    roots = physical['resident_roots']
    table_roots = [r for r in roots if r['start'] < table_end and table_start < r['end']]
    assert [(r['name'], r['start'], r['bytes']) for r in table_roots] == [
        ('idt', table_start, 4200), ('descriptor_state', table_start + 4200, 16)]
    old_slot = symbols['user_context'] + 1200
    assert symbols['stop_report_state'] + 16 == old_slot
    assert symbols['elf_pages_state'] == old_slot + 16
    assert not any(r['start'] < old_slot + 16 and old_slot < r['end'] for r in roots)
    for name, capacity in (('boot', 65536), ('fault', 16384), ('syscall', 262144), ('irq', 262144)):
        first, last = symbols[name + '_stack'], symbols[name + '_top']
        assert last - first == capacity
        assert all(end <= first or last <= start for start, end in intervals)
    assert built['native_call_binding']['descriptors']['target_symbol'] == 'native_disk_init_descriptor_start'
    executable = built['executable']['executable_binding']
    assert executable['total_native_object_count'] == runtime_count
    assert executable['base_native_object_count'] == runtime_count - 1
    assert executable['new_native_object_count'] == 1
    assert [row['bits'] for row in executable['images']] == [64, 32]
    assert all(len(row['native']) == runtime_count for row in executable['images'])
    extension = authenticated(native['loader_alias_start_inventory_extension_file'])
    assert executable['loader_alias_start_inventory_extension'] == extension
    assert executable['timercall_aggregate']['object_inventory_count'] == 99
    assert executable['timercall_aggregate']['input_sha256'] == extension['timercall_input_sha256']
    aggregate = executable['bootcall_aggregate']
    assert aggregate['schema'] == 'heptakernel.disk-init-bootcall-runtime-aggregate.v1'
    assert aggregate['metadata_section'] == '.hia.babi'
    assert aggregate['metadata_magic'] == 'HIABCW01' and aggregate['contract'] == 6
    assert (aggregate['metadata_bytes'], aggregate['metadata_records'],
            aggregate['external_call_sites'], aggregate['contributing_objects'],
            aggregate['object_inventory_count']) == (2656, 8, 5, 3, runtime_count)
    blocks = aggregate['metadata_blocks']
    assert [(r['object_index'], r['offset'], r['end'], r['bytes'],
             r['records'], r['external_call_sites']) for r in blocks] == [
        (91, 0, 672, 672, 2, 1), (92, 672, 1664, 992, 3, 2),
        (93, 1664, 2656, 992, 3, 2)]
    for row in blocks:
        assert row['path'] == native['object_paths'][row['object_index']]
        assert row['object_sha256'] == native['object_sha256'][row['object_index']]
        assert row['magic'] == 'HIABCW01'
        assert (row['version'], row['record_bytes'], row['contract']) == (1, 320, 6)
    for key in ('exact_input_inventory_order_bound', 'metadata_contributor_link_order_bound',
                'complete_metadata_section_bound', 'all_metadata_ranges_contiguous',
                'no_unaccounted_metadata_bytes', 'complete_caller_texts_bound',
                'only_declared_calls_relocated', 'original_metadata_headers_preserved',
                'every_original_object_reread', 'ordinary_abi_not_substituted'):
        assert aggregate[key] is True, key
    assert aggregate['mixed_profile_native_prelink_gate_claimed'] is False
    assert aggregate['runtime_qualified'] is False
    assert aggregate['guest_executions'] == aggregate['privileged_host_executions'] == 0
    capacities = dict(boot=65536, fault=16384, syscall_exit=262144, callback_finish=262144)
    for name, capacity in capacities.items():
        proof = built[name + '_stack_proof']
        assert proof['status'] == 'PASS'
        assert proof['minimum_capacity_multiple'] == 3 and proof['additional_reserve_bytes'] == 4096
        assert proof['required_stack_bytes'] == 3 * proof['maximum_stack_bytes'] + 4096 <= capacity
        assert proof['configured_stack_bytes'] == capacity
    assert built['boot_stack_proof']['candidate_only'] is False
    reports, all_reports, device_reports, import_reports = {}, {}, {}, {}
    for name in NAMES:
        stored_name = 'descriptor-' + name if extended_prepare and name in ('host', 'transport', 'binding') else name
        receipt = identity(str(args.report_prefix) + '-' + stored_name + '/report.json')
        value = authenticated(receipt)
        assert value['status'] == 'PASS' and value['full_linux_acceptance'] == 'HOLD', stored_name
        reports[name] = all_reports[stored_name] = dict(receipt=receipt, report=value)
    if extended_prepare:
        for name in ('host', 'transport', 'binding'):
            stored_name = 'device-' + name if import_prepare else name
            receipt = identity(str(args.report_prefix) + '-' + stored_name + '/report.json')
            value = authenticated(receipt)
            assert value['status'] == 'PASS' and value['full_linux_acceptance'] == 'HOLD', stored_name
            device_reports[name] = all_reports[stored_name] = dict(receipt=receipt, report=value)
    if import_prepare:
        for name in ('host', 'transport', 'binding'):
            receipt = identity(str(args.report_prefix) + '-' + name + '/report.json')
            value = authenticated(receipt)
            assert value['status'] == 'PASS' and value['full_linux_acceptance'] == 'HOLD', name
            import_reports[name] = all_reports[name] = dict(receipt=receipt, report=value)
    assert len(all_reports) == (27 if import_prepare else 24 if device_prepare else 21)
    for name in set(NAMES) - {'host', 'transport', 'aggregate-controls', 'activation-observer'}:
        assert reports[name]['report']['runtime_report'] == runtime_identity, name
    for name in ('host', 'transport', 'binding'):
        assert reports[name]['report']['native_report'] == native['descriptor_start_report'], name
    counts_identity = identity(args.expected_counts)
    expected_counts = authenticated(counts_identity)
    device_transport_readback = import_transport_readback = None
    device_counts_identity = None
    if extended_prepare:
        descriptor_counts_identity = identity(ROOT / 'compatibility/disk-init-descriptor-start-ci-counts.json')
        descriptor_counts = authenticated(descriptor_counts_identity)
        check_count_inventory(descriptor_counts, reports, built=built)
        device_counts_identity = identity(ROOT / 'compatibility/disk-init-device-prepare-ci-counts.json') if import_prepare else counts_identity
        device_counts = authenticated(device_counts_identity)
        check_count_inventory(device_counts, device_reports, scope='device-prepare', built=built)
        device_transport_readback = check_device_reports(built, device_component, device_reports, runtime_identity)
    else:
        descriptor_counts_identity = counts_identity
        check_count_inventory(expected_counts, reports, built=built)
    if import_prepare:
        check_count_inventory(expected_counts, import_reports, scope='import-prepare', built=built)
        check_import_host_and_binding(built, import_component, import_reports, runtime_identity)
        import_transport_readback = check_import_transport_reports(built, import_component, import_reports)
    transport = reports['transport']['report']
    assert transport['native_object'] == component['caller']
    assert transport['provider_status_bits'] == 32 and transport['coordinator_status_bits'] == 64
    for name in ('production_transport_copied_verbatim', 'provider_upper_32_bits_deliberately_nonzero',
                 'provider_effects_preserved_on_refusal', 'previous_status_visible_until_provider_return',
                 'activation_admission_only_after_zero', 'all_root_guards_preserved',
                 'original_loaded_native_text_unchanged'):
        assert transport[name] is True, name
    assert transport['original_provider_object_linked'] is False
    assert transport['descriptor_activation_executed'] is False
    assert transport['runtime_qualified'] is False
    for name in ('root_bytes', 'provider_root_bytes', 'coordinator_status_bits',
                 'provider_status_bits', 'counter_offset', 'status_offset',
                 'assembly_count_or_status_publications'):
        assert transport['production_transport_binding'][name] == transport_binding[name], name
    binding = reports['binding']['report']
    assert binding['native_object_count'] == 95 and binding['preserved_predecessor_objects'] == 94
    assert binding['current_runtime_native_object_count'] == runtime_count
    assert binding['assembly_call_sites'] == 25
    assert len(binding['controls']) == binding['rejected_controls']
    assert len({row['name'] for row in binding['controls']}) == len(binding['controls'])
    assert all(row['status'] == 'REJECT' and row['executed'] is False for row in binding['controls'])
    for name, objects, preserved, rejected, component_key in (
            ('paging-activate-binding', 94, 93, 98, 'paging_activate_report'),
            ('activation-binding', 93, 92, 81, 'activation_start_report'),
            ('stop-binding', 92, 91, 68, 'stop_start_report')):
        value = reports[name]['report']
        assert value['native_object_count'] == objects
        assert value['preserved_predecessor_objects'] == preserved
        assert value['current_runtime_native_object_count'] == runtime_count
        assert value['assembly_call_sites'] == 25 and value['rejected_controls'] == rejected
        assert value['native_report'] == native[component_key]
    for name, objects, preserved in (('paging-binding', 87, 86), ('pages-binding', 85, 84)):
        value = reports[name]['report']
        assert value['native_object_count'] == objects and value['preserved_predecessor_objects'] == preserved
        assert value['rejected_controls'] == 62 and value['qemu_boots'] == 0
        assert value['original_images_and_sources_preserved'] is True
        assert value['boot_stack_proof'] == built['boot_stack_proof']
    assert reports['paging-binding']['report']['current_runtime_native_object_count'] == runtime_count
    for name, proof_name in (('boot-stack', 'boot'), ('fault-stack', 'fault'),
                             ('exit-stack', 'syscall_exit'), ('callback-stack', 'callback_finish')):
        checked = authenticated(reports[name]['report']['proof'])
        if name == 'boot-stack':
            assert checked['candidate_only'] is True and checked['evaluated_stack_bytes'] == 65536
            assert {**checked, 'candidate_only': False} == built['boot_stack_proof']
        else:
            assert checked == built[proof_name + '_stack_proof'], name
    control = reports['aggregate-controls']['report']
    assert control['component_reports'] == dict(stop=native['stop_start_report'],
        activation=native['activation_start_report'], paging=native['paging_activate_report'])
    assert (control['rejected_controls'], control['changed_elf_controls'],
            control['implicit_extension_rejections'], control['inventory_rejections']) == (105, 88, 4, 13)
    assert control['bounded_object_inventory_count'] == 8
    assert control['complete_runtime_checked'] is False
    assert control['native_executions'] == control['guest_executions'] == control['privileged_host_executions'] == 0
    for key in ('same_binding_in_elf64_and_elf32', 'historical_two_caller_default_preserved',
                'historical_extension_requires_explicit_complete_inputs',
                'original_object_files_unchanged', 'all_input_identities_reread'):
        assert control[key] is True, key
    rejected = authenticated(control['controls'])
    assert len(rejected) == len({row['name'] for row in rejected}) == 105
    assert all(row['status'] == 'REJECT' for row in rejected)
    cr3 = reports['cr3-refusal']['report']
    assert cr3['original_image'] == built['executable']['image']
    assert cr3['actual_guest_executions'] == cr3['native_cr3_refusals'] == len(cr3['results']) == 4
    assert all(row['status'] == 'PASS' for row in cr3['results'])
    assert cr3['unchanged_native_object_count'] == runtime_count
    assert cr3['actual_syscalls'] == cr3['device_initialization_calls'] == 0
    assert cr3['original_runtime_reverified'] is True and cr3['all_sources_tools_and_images_reread'] is True
    for name in ('stop-paths', 'normal', 'process', 'readonly', 'timer'):
        assert reports[name]['report']['runtime_image'] == built['executable']['image'], name
    stop = reports['stop-paths']['report']
    assert stop['actual_guest_executions'] == stop['delivered_exceptions'] == stop['native_stop_report_calls'] == 4
    assert len(stop['results']) == 4 and all(row['status'] == 'PASS' for row in stop['results'])
    assert stop['bounded_cpl3_fail_stop_qualified'] is True
    assert stop['unchanged_native_object_count'] == runtime_count and stop['exact_debug_bytes_compared'] == 264
    assert stop['actual_syscalls'] == 0
    for name, count, qualification in (('normal', 12, 'runtime_qualified'),
                                       ('process', 6, 'process_runtime_qualified'),
                                       ('readonly', 12, 'runtime_qualified')):
        guest = reports[name]['report']
        assert guest['boots'] == len(guest['results']) == count and guest[qualification] is True, name
        assert all(row['status'] == 'PASS' for row in guest['results']), name
    assert reports['normal']['report']['readonly_media'] is False
    assert reports['readonly']['report']['readonly_media'] is True
    timer = reports['timer']['report']
    assert timer['boots'] == len(timer['results']) == 4 and timer['default_timer_runtime_qualified'] is True
    assert timer['scheduler_qualified'] is False and timer['nested_nmi_smp_or_fpu_qualified'] is False
    assert timer['one_runtime_image_for_all_cases'] is True and timer['runtime_irq_quota'] is False
    for row in timer['results']:
        assert row['status'] == 'PASS' and row['hardware_irq_origin_checked'] is True
        assert row['disk_unchanged'] is True and len(row['machine']['snapshots']) == 2
        assert row['additional_idle_irqs'] >= 8 and row['workload_irq_events'] >= 2
    for key in ('actual_syscalls', 'completed_returns', 'actual_cpl3_irqs', 'additional_idle_irqs'):
        assert timer[key] == sum(row[key] for row in timer['results']), key
    assert timer['observer_controls'] == sum(len(row['observer_controls']) for row in timer['results']) > 0
    provider = reports['provider']['report']
    assert provider['actual_runtime_graph'] is True and provider['native_graph'] == native['boot_graph']
    assert provider['native_calls'] == len(provider['cases']) == provider['accepted_calls'] + provider['refusal_calls']
    assert provider['actual_guest_executions'] == 0 and provider['privileged_activation_qualified'] is False
    assert provider['guards']['status'] == 'PASS' and provider['guards']['native_calls'] == 9
    assert len(provider['compiled_controls']) == 6 and all(row['detected'] for row in provider['compiled_controls'])
    for key in ('complete_roots_and_canaries_compared', 'all256_targets_controlled',
                'all4200_initial_table_bytes_controlled', 'irq32_ist0_all_other_vectors_ist1',
                'distinct_rsp0_irq_and_ist1_fault_stacks', 'irq_stack_size_alignment_extent_and_overlap_refusals',
                'complete_gdt_bit_controls', 'loaded_native_text_unchanged'):
        assert provider[key] is True, key
    observer = reports['activation-observer']['report']
    assert observer['test_methods'] == 6 and observer['native_executions'] == observer['guest_executions'] == 0
    assert observer['source'] == identity(ROOT / 'tests/test_disk_init_activation_observer.py')
    assert observer['observer'] == identity(ROOT / 'tests/disk_init_activation_support.py')
    assert built['runtime_qualified'] is False and built['full_linux_acceptance'] == 'HOLD'
    for key in ('linked', 'image'):
        assert identity(built['executable'][key]['path']) == built['executable'][key]
    for relative, receipt in built['source_inputs'].items():
        assert not Path(relative).is_absolute() and '..' not in Path(relative).parts
        assert identity(ROOT / relative) == receipt
        captured = (Path(built['output']) / 'inputs' / relative).read_bytes()
        assert len(captured) == receipt['bytes'] and hashlib.sha256(captured).hexdigest() == receipt['sha256']
    assert identity(args.runtime_report) == runtime_identity
    assert identity(args.expected_counts) == counts_identity
    assert identity(descriptor_counts_identity['path']) == descriptor_counts_identity
    for name, row in all_reports.items():
        assert identity(row['receipt']['path']) == row['receipt'], name
    if device_counts_identity is not None:
        assert identity(device_counts_identity['path']) == device_counts_identity
    for readback in (device_transport_readback, import_transport_readback):
        if readback is not None:
            for receipt in readback['identities']:
                assert identity(receipt['path']) == receipt
    assert identity(native['preserved_timer_activate_runtime_report']['path']) == native['preserved_timer_activate_runtime_report']
    assert identity(native['loader_alias_start_report']['path']) == native['loader_alias_start_report']
    assert identity(native['loader_alias_start_inventory_extension_file']['path']) == native['loader_alias_start_inventory_extension_file']
    assert identity(native['preserved_syscall_start_runtime_report']['path']) == native['preserved_syscall_start_runtime_report']
    assert identity(native['preserved_import_prepare_runtime_report']['path']) == native['preserved_import_prepare_runtime_report']
    assert identity(import_predecessor_receipt['path']) == import_predecessor_receipt
    assert identity(device_predecessor_receipt['path']) == device_predecessor_receipt
    assert identity(previous_receipt['path']) == previous_receipt
    if runtime_count == 101:
        for key in ('callback_dispatch_report', 'preserved_loader_alias_start_runtime_report',
                    'callback_dispatch_inventory_extension_file'):
            assert identity(native[key]['path']) == native[key]
    for receipt in compiler_profiles['compiler_identities'].values():
        assert identity(receipt['path']) == receipt
    for receipt in compiler_profiles['supporting_identities']:
        assert identity(receipt['path']) == receipt
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip() == commit
    subprocess.run(['git', 'diff', '--exit-code'], check=True)
    subprocess.run(['git', 'diff', '--cached', '--exit-code'], check=True)
    guest_boots = sum(reports[name]['report']['boots'] for name in ('normal', 'process', 'readonly', 'timer'))
    guest_boots += cr3['actual_guest_executions'] + stop['actual_guest_executions']
    assert guest_boots == 42
    result = dict(schema='heptakernel.disk-init-' + scope + '-runtime-ci.v1', status='PASS',
        source_commit=commit, workflow=identity(workflow), checker=identity(__file__),
        entrypoint=identity(ROOT / ('tools/qualify_disk_init_' + scope.replace('-', '_') + '.py')),
        expected_counts=counts_identity, descriptor_expected_counts=descriptor_counts_identity,
        device_expected_counts=device_counts_identity, runtime=runtime_identity, native_objects=runtime_count,
        compiler_profile_inventory=compiler_profiles,
        preserved_timer_activate_runtime_report=native['preserved_timer_activate_runtime_report'],
        loader_alias_start_inventory_extension=extension,
        preserved_predecessor_objects=96 if import_prepare else 95 if device_prepare else 94,
        preserved_syscall_start_runtime_report=native['preserved_syscall_start_runtime_report'],
        preserved_import_prepare_runtime_report=native['preserved_import_prepare_runtime_report'],
        preserved_device_prepare_runtime_report=import_predecessor_receipt,
        preserved_descriptor_start_runtime_report=device_predecessor_receipt,
        preserved_paging_activate_runtime_report=previous_receipt,
        assembly_call_sites=25, source=import_component['binding']['source'] if import_prepare else device_component['binding']['source'] if device_prepare else source_identity,
        descriptor_source=source_identity, bootcall_aggregate=aggregate,
        descriptor_binding=transport_binding,
        descriptor_physical=physical['native_descriptor_start_containment'],
        import_prepare_component=native['import_prepare_report'],
        import_transport_readback=import_transport_readback,
        import_prepare_binding=built['native_import_prepare_binding'],
        import_prepare_physical=physical['native_import_prepare_containment'],
        device_prepare_component=native['device_prepare_report'],
        device_transport_readback=device_transport_readback,
        device_prepare_binding=built['native_device_prepare_binding'],
        device_prepare_physical=physical['native_device_prepare_containment'],
        stacks={name: built[name + '_stack_proof'] for name in capacities},
        reports=all_reports, campaign_count=len(all_reports), actual_guest_boots=guest_boots,
        descriptor_start_runtime_qualified=True, device_prepare_runtime_qualified=extended_prepare,
        import_prepare_runtime_qualified=import_prepare,
        complete_runtime_matrix_qualified=False,
        full_hia_rewrite_complete=False, full_linux_acceptance='HOLD')
    args.output.mkdir(parents=True, exist_ok=False)
    report_path = args.output / 'report.json'
    report_path.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', source_commit=commit, native_objects=runtime_count,
        campaigns=len(all_reports), actual_guest_boots=guest_boots, report=identity(report_path)), sort_keys=True))


def check_runtime_consumer_main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--runtime-inventory-only', action='store_true', required=True)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--expected-native-objects', type=int, choices=(100, 101))
    args = parser.parse_args()
    receipt = identity(args.runtime_report)
    built = authenticated(receipt)
    count = check_runtime_consumer(built, expected_count=args.expected_native_objects)
    assert identity(args.runtime_report) == receipt
    print(json.dumps(dict(status='PASS', native_objects=count, assembly_call_sites=25,
        runtime=receipt, runtime_qualified=False, guest_executions=0), sort_keys=True))


if __name__ == '__main__':
    if '--runtime-inventory-only' in sys.argv:
        check_runtime_consumer_main()
    else:
        main()
