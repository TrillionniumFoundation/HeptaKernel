#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the composed VM transaction/frame owner without changing old providers.

The full coordinator and original frame adapter bodies are retained. Only
the exact VM-view compiler emits machine bytes; no privileged host call is
performed here. Final provider binding belongs to the runtime wrapper.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('VM frame binding requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import bootstrap_hia_vm_views as compiler_support
import vm_views_contract as contract
import disk_init_anon_coordinator_build_support as coordinator_support

SOURCE = ROOT / 'src/disk_init_vm_frame.hepta'
ABI = ROOT / 'compatibility/disk-init-vm-frame-abi.json'
COORDINATOR = ROOT / 'src/disk_init_anon_coordinator.hepta'
COORDINATOR_ABI = ROOT / 'compatibility/disk-init-anon-coordinator-abi.json'
ADAPTER = ROOT / 'src/x86_vfs_syscall_frame.hepta'
AUTHOR = ROOT / 'tools/author_disk_init_vm_frame.py'
EXPORT = 'native_disk_init_vm_frame'
EXPORTS = {
    'native_disk_init_anon_init': ([6, 6, 7], 1, 30, 0),
    'native_disk_init_anon_syscall': ([6, 6, 7], 1, 30, 0),
    EXPORT: ([7, 7, 7], 3, 30, 0),
}
IMPORTS = {
    'native_disk_init_anon_ownership': ([6, 6, 6], 1, 10, 2),
    'native_disk_init_pmm_pages': ([6, 7, 7], 3, 14, 1),
    'native_disk_init_anon_map': ([6, 7, 7], 3, 14, 2),
    'native_disk_init_anon_shadow': ([6, 7, 7], 3, 14, 2),
    'native_disk_init_anon_publish': ([6, 7, 6], 1, 30, 2),
    'native_disk_init_anon_zero': ([6, 6, 6], 1, 30, 1),
    'native_vfs_frame_bridge': ([7, 7, 7], 3, 14, 1),
}
REGIONS = {
    'vm': dict(offset=0, bytes=40960),
    'pool': dict(offset=40960, bytes=12288),
    'paging_header': dict(offset=53248, bytes=64),
    'claim': dict(offset=53312, bytes=12288),
    'vfs': dict(offset=65600, bytes=13712),
    'tail': dict(offset=79312, bytes=2608),
}
PRIVATE_NAMES = {'f0': 'vf_adapter', 'read_req': 'vf_read_req',
                 'read_frame': 'vf_read_frame', 'write_word': 'vf_write_word'}
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve(); raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def write_json(path, value):
    path = Path(path); temporary = path.with_suffix(path.suffix + '.new')
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')
    temporary.replace(path)


def source_paths():
    return sorted(set(coordinator_support.source_paths()) | {
        compiler_support.LOCK, SOURCE, ABI, COORDINATOR, COORDINATOR_ABI,
        ADAPTER, AUTHOR, Path(__file__).resolve(),
        ROOT / 'src/x86_vfs_frame_bridge.hepta',
        ROOT / 'compatibility/x86-vfs-frame-bridge-abi.json'})


def source_binding():
    coordinator_binding = coordinator_support.binding()
    source, coordinator, adapter = SOURCE.read_bytes(), COORDINATOR.read_bytes(), ADAPTER.read_bytes()
    profile = b'hia-asm.v1 hepta.hia.program.vmviews.v1 selfhost_elf\n'
    old = b'exports(native_disk_init_anon_init,native_disk_init_anon_syscall)\n'
    new = b'exports(native_disk_init_anon_init,native_disk_init_anon_syscall,native_disk_init_vm_frame)\n'
    extra = b'import native_vfs_frame_bridge(mutbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)\n'
    assert coordinator.startswith(profile + old) and coordinator.count(old) == 1
    prefix = coordinator.replace(old, new + extra, 1)
    header, original_body = adapter.split(b'\n', 1)
    assert header == b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
    assert set(re.findall(rb'^fn ([A-Za-z0-9_]+)\(', original_body, re.M)) == {n.encode() for n in PRIVATE_NAMES}
    body = original_body
    for old_name, new_name in PRIVATE_NAMES.items():
        assert body.count(('fn ' + old_name + '(').encode()) == 1
        body = body.replace(('fn ' + old_name + '(').encode(), ('fn ' + new_name + '(').encode())
        body = body.replace(('"function":"' + old_name + '"').encode(), ('"function":"' + new_name + '"').encode())
    restored = body
    for old_name, new_name in PRIVATE_NAMES.items():
        restored = restored.replace(('fn ' + new_name + '(').encode(), ('fn ' + old_name + '(').encode())
        restored = restored.replace(('"function":"' + new_name + '"').encode(), ('"function":"' + old_name + '"').encode())
    assert restored == original_body
    assert source.startswith(prefix + body)
    route = source[len(prefix) + len(body):]
    assert route.startswith(b'fn native_disk_init_vm_frame(')
    assert re.findall(rb'^fn ([A-Za-z0-9_]+)\(', route, re.M) == [EXPORT.encode(), b'vf_adapter_apply']
    assert route.count(b'"function":"native_vfs_frame_bridge"') == 1
    assert route.count(b'"function":"native_disk_init_anon_syscall"') == 1
    assert route.count(b'"function":"vf_adapter_apply"') == 2
    assert route.count(b'"function":"vf_adapter"') == 1
    assert not any(token in route for token in (b'x86.', b'import ', b'fn f0('))
    abi = json.loads(ABI.read_bytes())
    assert abi['schema'] == 'heptakernel.disk-init-vm-frame-abi.v2'
    assert abi['source'] == str(SOURCE.relative_to(ROOT)) and abi['source_sha256'] == sha(source)
    assert abi['profile'] == contract.PROFILE and abi['export'] == EXPORT
    assert abi['parameters'] == ['mutbuf', 'mutbuf', 'mutbuf'] and abi['result'] == 'u32'
    assert abi['effects'] == ['privilege', 'read', 'write', 'trap']
    assert abi['root_bytes'] == [160, 4096, 81920] and abi['system_regions'] == REGIONS
    assert abi['syscall_argument_registers'] == ['rdi', 'rsi', 'rdx', 'r10', 'r8', 'r9']
    assert abi['syscall_argument_saved_offsets'] == [24, 32, 40, 64, 48, 56]
    assert abi['coordinator'] == dict(source=str(COORDINATOR.relative_to(ROOT)), source_sha256=sha(coordinator),
        bodies_unchanged=True, export_header_extended_only=True)
    assert abi['original_frame_adapter'] == dict(source=str(ADAPTER.relative_to(ROOT)),
        source_sha256=sha(adapter), private_function_renames=PRIVATE_NAMES, body_unchanged_except_private_names=True)
    assert abi['route_body_sha256'] == sha(route)
    assert (abi['saved_frame_offset'], abi['adapter_request_offset'], abi['process_state_offset']) == (79136, 79264, 79280)
    assert (abi['vm_admission_request_offset'], abi['frame_result_byte_offset']) == (384, 112)
    assert abi['vm_numbers'] == [9, 10, 11] and abi['syscall_number_mask'] == 0xffffffff
    assert abi['mprotect_policy'] == dict(protections=[0, 1, 2, 3], all_nx=True,
        positive_prefix_enomem_may_commit=True, physical_owners_and_contents_retained=True)
    assert abi['ordinary_provider'] == 'native_vfs_frame_bridge' and abi['ordinary_provider_call_sites'] == 1
    assert (abi['shape_error_status'], abi['process_stopped_status']) == (1, 17)
    assert abi['assembly_frame_adapter_calls'] == 0 and abi['coordinator_internal_same_object']
    assert not abi['new_privileged_imports'] and not abi['runtime_qualified']
    assert abi['full_linux_acceptance'] == 'HOLD'
    declared = json.loads(COORDINATOR_ABI.read_bytes())
    assert declared['source_sha256'] == sha(coordinator)
    expected_imports = {name: dict(parameters=spec[0], result=spec[1], effects=spec[2], call_sites=spec[3])
                        for name, spec in IMPORTS.items() if name != 'native_vfs_frame_bridge'}
    assert declared['metadata']['imports'] == expected_imports
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=abi,
        coordinator=identity(COORDINATOR), coordinator_abi=identity(COORDINATOR_ABI),
        adapter=identity(ADAPTER), unchanged_coordinator_prefix_sha256=sha(prefix),
        renamed_adapter_sha256=sha(body), route_sha256=sha(route),
        original_adapter_inverse_byte_identical=True, source_authoring_only=True,
        retained_coordinator_binding=coordinator_binding)


def build(output, args):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    directory = Path(args.vm_views_compiler_dir).resolve()
    compiler = directory / 'compiler-rebuilt-2'
    report = dict(schema='heptakernel.disk-init-vm-frame-native-build.v1', status='FAIL',
        output=str(output), runtime_qualified=False, actual_privileged_calls=0,
        guest_executions=0, unified_mixed_profile_gate_claimed=False,
        native_prelink_gate=False, full_linux_acceptance='HOLD')
    try:
        report['binding'] = source_binding()
        report['compiler_qualification'] = compiler_support.validate_compiler(directory)
        report['compiler'] = identity(compiler)
        report['source_inputs'] = {str(path): identity(path) for path in source_paths()}
        for name, row in report['source_inputs'].items():
            target = output / 'inputs' / Path(name).relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = Path(name).read_bytes(); assert sha(raw) == row['sha256']; target.write_bytes(raw)
        row = coordinator_support.compile_source(output / 'objects', compiler, SOURCE.read_bytes(),
            imports=IMPORTS, exports=EXPORTS, name='vm-frame')
        observed = contract.inspect_object(Path(row['path']).read_bytes(), imports=IMPORTS, exports=EXPORTS)
        assert len(observed['records']) == 10 and len(observed['relocations']) == 11
        row.update(original_source=identity(SOURCE), text_sha256=observed['text_sha256'],
            compile_outputs={f'compile-{index}.{stream}': identity(output / 'objects' / f'compile-{index}.{stream}')
                             for index in range(2) for stream in ('stdout', 'stderr')})
        report['native'] = row
        report.update(status='COMPILED', exports=list(EXPORTS), imports=list(IMPORTS),
            identical_native_compiles=2, only_exact_privileged_imports=True)
        verify(report)
        report['every_source_compiler_and_output_reread'] = True
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        write_json(output / 'report.json', report)
    return report


def verify(built):
    assert built['schema'] == 'heptakernel.disk-init-vm-frame-native-build.v1'
    assert built['status'] == 'COMPILED'
    assert built['binding'] == source_binding()
    assert built['compiler_qualification'] == compiler_support.validate_compiler(Path(built['compiler']['path']).parent)
    assert identity(built['compiler']['path']) == built['compiler']
    assert set(built['source_inputs']) == {str(path) for path in source_paths()}
    for name, row in built['source_inputs'].items():
        assert identity(name) == row
        snapshot = Path(built['output']) / 'inputs' / Path(name).relative_to(ROOT)
        assert sha(snapshot.read_bytes()) == row['sha256']
    row = built['native']; raw = Path(row['path']).read_bytes()
    assert sha(raw) == row['object_sha256']
    assert row['original_source'] == identity(SOURCE)
    assert identity(row['source']['path']) == row['source']
    assert Path(row['source']['path']).read_bytes() == SOURCE.read_bytes()
    assert row['source_sha256'] == sha(SOURCE.read_bytes())
    assert row['compiler'] == built['compiler']
    assert row['empty_PATH_identical_compiles'] == built['identical_native_compiles'] == 2
    assert row['actual_privileged_executions'] == 0
    assert set(row['compile_outputs']) == {f'compile-{index}.{stream}' for index in range(2) for stream in ('stdout', 'stderr')}
    for name, receipt in row['compile_outputs'].items():
        assert identity(receipt['path']) == receipt
        if name.endswith('.stdout'):
            assert Path(receipt['path']).read_bytes() == raw
    observed = contract.inspect_object(raw, imports=IMPORTS, exports=EXPORTS)
    assert observed == row['contract']
    assert (row['text_bytes'], row['text_sha256']) == (observed['text_bytes'], observed['text_sha256'])
    assert len(observed['records']) == 10 and len(observed['relocations']) == 11
    assert built['exports'] == list(EXPORTS) and built['imports'] == list(IMPORTS)
    assert not built['runtime_qualified'] and not built['native_prelink_gate']
    assert built['actual_privileged_calls'] == built['guest_executions'] == 0
    assert not built['unified_mixed_profile_gate_claimed'] and built['full_linux_acceptance'] == 'HOLD'
    return built
