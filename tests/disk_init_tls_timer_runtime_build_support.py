#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve all 102 native objects and append one closed versioned IRQ timer.

No provider object is loaded or executed. The complete raw object, ordinary
and privileged metadata inventories, and both final images remain separately
bound. This is an explicit new runtime layer, not an original profile change.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS owner timer native custody requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_tls_dispatch_runtime_build_support as base
import disk_init_tls_timer_build_support as component
import disk_init_tls_timer_binding as wiring

sha, identity, image_elf, object_elf = base.sha,base.identity,base.image_elf,base.object_elf
write_json, sealed_objects, verify_originals = base.write_json,base.sealed_objects,base.verify_originals
_run, composition, disk, unified = base._run,base.composition,base.disk,base.unified
SCHEMA = 'heptakernel.disk-init-tls-owner-timer-runtime-native-build.v1'
DOC = ROOT / 'docs/native-disk-init-tls-timer-native.md'
NEW_EXPORTS = dict(tls_timer_irq=component.EXPORT)
assert not set(NEW_EXPORTS) & set(base.EXPORTS)
EXPORTS = {**base.EXPORTS,**NEW_EXPORTS}
REPLACED_FIELDS = frozenset(('schema','output','source_inputs','exports','object_paths',
    'object_sha256','linked_object_count','base_native_object_count','new_native_object_count',
    'new_object_paths','new_object_sha256','bootcall_image_inventory'))


def source_paths():
    return sorted(set(base.source_paths()) | set(component.source_paths()) |
                  set(wiring.source_paths()) | {Path(__file__).resolve(),DOC})


def read_preserved_runtime(built):
    assert built['tls_timer_predecessor_storage'] == 'sha256-bound-json-report'
    row = built['preserved_tls_dispatch_runtime_report']
    path = (Path(built['output'])/'tls-dispatch-runtime/report.json').resolve()
    assert Path(row['path']).resolve() == path and identity(path) == row
    result = json.loads(path.read_bytes())
    assert result['schema'] == base.SCHEMA and result['status'] == 'COMPILED'
    assert len(result['object_paths']) == len(result['object_sha256']) == result['linked_object_count'] == 102
    return result


def read_timer(built):
    row = built['tls_timer_irq_report']
    path = (Path(built['output'])/'timer-irq/report.json').resolve()
    assert Path(row['path']).resolve() == path and identity(path) == row
    result = json.loads(path.read_bytes())
    assert result == built['tls_timer_irq']
    return component.verify(result)


def source_inputs(original,timer):
    result = dict(original['source_inputs'])
    extra = {str(ROOT/name):row for name,row in timer['source_inputs'].items()}
    extra.update({str(path):identity(path) for path in source_paths()})
    for name,row in extra.items():
        assert name not in result or result[name] == row
        result[name] = row
    return result


def verify_build(built):
    assert built['schema'] == SCHEMA and built['status'] == 'COMPILED'
    original = read_preserved_runtime(built)
    base.verify_build(original)
    timer = read_timer(built)
    row = timer['provider']
    assert timer['native_compiles'] == 2 and timer['new_native_object_count'] == 1
    assert timer['raw_kernel_object'] and not timer['typed_record_created']
    assert row['export'] == component.EXPORT and row['imports'] == row['relocations'] == 0
    assert not row['typed_metadata'] and row['provider_calls'] == 0
    assert row['path'] not in original['object_paths']
    assert built['object_paths'] == original['object_paths']+[row['path']]
    assert built['object_sha256'] == original['object_sha256']+[row['object_sha256']]
    assert len(built['object_paths']) == len(set(built['object_paths'])) == built['linked_object_count'] == 103
    assert (built['base_native_object_count'],built['new_native_object_count']) == (102,1)
    assert built['new_object_paths'] == [row['path']] and built['new_object_sha256'] == [row['object_sha256']]
    assert built['exports'] == EXPORTS
    assert built['ordinary_graph_sizes'] == original['ordinary_graph_sizes']
    assert built['tls_timer_new_ordinary_graph_sizes'] == []
    assert built['tls_timer_new_bootcall_objects'] == 0
    assert built['tls_timer_existing_objects_unchanged'] == 102
    assert built['tls_timer_old_provider_objects_changed'] == 0
    assert built['tls_timer_subject_object_compiles'] == 2
    assert (built['tls_timer_new_direct_call_sites'],built['tls_timer_expected_direct_call_sites']) == (1,31)
    assert built['tls_timer_source_binding'] == wiring.source_binding()
    assert built['tls_timer_no_new_compiler_profile'] and built['tls_timer_original_kernel_lock_required']
    assert built['tls_timer_whole_raw_object_preserved'] and built['tls_timer_original_timer_preserved']
    for name in ('tls_timer_complete_graph_is_ordinary','tls_timer_mixed_prelink_gate_qualified',
                 'tls_timer_runtime_qualified','tls_timer_default158_qualified',
                 'tls_timer_whole_image_stack_proof','tls_timer_current_task_authority_proved',
                 'tls_timer_nonzero_GS_runtime_qualified'):
        assert built[name] is False
    assert built['tls_timer_subject_calls'] == built['tls_timer_privileged_calls'] == built['tls_timer_guest_boots'] == 0
    sources = source_inputs(original,timer)
    assert built['source_inputs'] == sources
    for name,row in sources.items():
        assert identity(name) == row
        saved = Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)
        assert saved.read_bytes() == Path(name).read_bytes() and sha(saved.read_bytes()) == row['sha256']
    for name,row in timer['tools'].items():
        if name in original['tools']:
            assert row == original['tools'][name]
    assert built['bootcall_image_inventory'] == composition.inventory(
        built['object_paths'],built['object_sha256'],original['bootcall_image_inventory']['bootcall_objects'])
    assert built['tls_timer_all_metadata_inventory'] == base.metadata_inventory(
        built['object_paths'],built['object_sha256'])
    assert built['tls_timer_all_metadata_inventory']['sections'] == original['tls_all_metadata_inventory']['sections']
    for name,value in original.items():
        if name not in REPLACED_FIELDS:
            assert built[name] == value,name
    for path,digest in zip(built['object_paths'],built['object_sha256'],strict=True):
        assert sha(Path(path).read_bytes()) == digest
    return built


def build(output,args):
    output = Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    report = dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original = base.build(output/'tls-dispatch-runtime',args)
        assert original['linked_object_count'] == 102
        timer = component.build(output/'timer-irq',kernel_compiler_dir=args.kernel_compiler_dir)
        component.verify(timer)
        row = timer['provider']
        paths = original['object_paths']+[row['path']]
        hashes = original['object_sha256']+[row['object_sha256']]
        assert len(paths) == len(set(paths)) == 103
        sources = source_inputs(original,timer)
        for name,receipt in sources.items():
            raw = Path(name).read_bytes()
            assert sha(raw) == receipt['sha256']
            saved = output/'inputs'/Path(name).relative_to(ROOT)
            saved.parent.mkdir(parents=True,exist_ok=True)
            saved.write_bytes(raw)
        report = dict(original)
        report.update(schema=SCHEMA,status='COMPILED',output=str(output),
            tls_timer_predecessor_storage='sha256-bound-json-report',
            preserved_tls_dispatch_runtime_report=identity(output/'tls-dispatch-runtime/report.json'),
            tls_timer_irq=timer,tls_timer_irq_report=identity(output/'timer-irq/report.json'),
            tls_timer_source_binding=wiring.source_binding(),
            source_inputs=sources,exports=EXPORTS,object_paths=paths,object_sha256=hashes,
            bootcall_image_inventory=composition.inventory(paths,hashes,
                original['bootcall_image_inventory']['bootcall_objects']),
            tls_timer_all_metadata_inventory=base.metadata_inventory(paths,hashes),
            base_native_object_count=102,new_native_object_count=1,linked_object_count=103,
            new_object_paths=[row['path']],new_object_sha256=[row['object_sha256']],
            tls_timer_new_ordinary_graph_sizes=[],tls_timer_new_bootcall_objects=0,
            tls_timer_existing_objects_unchanged=102,tls_timer_old_provider_objects_changed=0,
            tls_timer_subject_object_compiles=2,tls_timer_new_direct_call_sites=1,
            tls_timer_expected_direct_call_sites=31,tls_timer_no_new_compiler_profile=True,
            tls_timer_original_kernel_lock_required=True,tls_timer_whole_raw_object_preserved=True,
            tls_timer_original_timer_preserved=True,tls_timer_complete_graph_is_ordinary=False,
            tls_timer_mixed_prelink_gate_qualified=False,tls_timer_runtime_qualified=False,
            tls_timer_default158_qualified=False,tls_timer_whole_image_stack_proof=False,
            tls_timer_current_task_authority_proved=False,tls_timer_nonzero_GS_runtime_qualified=False,
            tls_timer_subject_calls=0,tls_timer_privileged_calls=0,tls_timer_guest_boots=0)
        verify_build(report)
        report['every_source_tool_and_object_reread'] = True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error))
        raise
    finally:
        write_json(output/'report.json',report)
    return report


def linked_binding(built,linked,image):
    verify_build(built)
    original,timer = read_preserved_runtime(built),read_timer(built)
    return wiring.compose_native_binding(original,timer,linked,image)


def full_bootcall_binding(built,linked,image):
    """Recheck the existing explicit composition contract with all 103 rows."""
    verify_build(built)
    selected = built['bootcall_image_inventory']
    composition.verify_inventory(selected)
    result = [composition.linked_binding(selected,path,image_parser=image_elf) for path in (linked,image)]
    assert [row['image_bits'] for row in result] == [64,32]
    assert all(row['native_object_count'] == 103 and
        row['bootcall_object_count'] == len(selected['bootcall_objects']) and
        row['exact_explicit_inventory'] and row['complete_native_link_order_checked'] and
        row['all_metadata_bytes_and_native_text_bound'] for row in result)
    assert result[0]['native_text'] == result[1]['native_text']
    assert result[0]['metadata_layout'] == result[1]['metadata_layout']
    assert result[0]['metadata_sha256'] == result[1]['metadata_sha256']
    return result


def verify_executable(built,executable):
    verify_build(built)
    for name in ('linked','image','observer','linker'):
        assert identity(executable[name]['path']) == executable[name]
    sealed = executable['sealed_inputs']
    assert sealed == dict(objects=103,object_sha256=built['object_sha256'],seals=15,observer_seals=15)
    for row in executable['link_tools'].values():
        assert identity(row['path']) == row
    assert set(executable['link_tools']) == {'ld','nm','objcopy'}
    for name,row in executable['link_tools'].items():
        assert row == built['tools'][name]
    assert linked_binding(built,executable['linked']['path'],executable['image']['path']) == executable['executable_binding']
    assert full_bootcall_binding(built,executable['linked']['path'],executable['image']['path']) == \
        executable['complete_bootcall_image_binding']
    assert executable['native_mixed_gate_receipt_required_separately'] and \
        not executable['native_mixed_gate_qualified']
    assert executable['provider_executions'] == executable['guest_boots'] == 0
    return executable


def link_native(output,observer,linker,built):
    verify_build(built)
    output = Path(output).resolve()
    output.mkdir(parents=True,exist_ok=True)
    observer,linker = Path(observer).resolve(),Path(linker).resolve()
    observer_id,linker_id = identity(observer),identity(linker)
    tools = {name:identity(built['tools'][name]['path']) for name in ('ld','nm','objcopy')}
    assert all(tools[name] == built['tools'][name] for name in tools)
    linked,image = output/'guest.elf',output/'guest32.elf'
    assert not linked.exists() and not image.exists()
    with sealed_objects([observer],[observer_id['sha256']]) as boot, \
            sealed_objects(built['object_paths'],built['object_sha256']) as objects:
        _run(output,'link',[tools['ld']['path'],'-nostdlib','-z','noexecstack',
            '-z','max-page-size=0x1000','-T',linker,'-o',linked,*boot['paths'],*objects['paths']],
            pass_fds=boot['descriptors']+objects['descriptors'])
        verify_originals([observer],boot['payloads'])
        verify_originals(built['object_paths'],objects['payloads'])
        sealing = dict(objects=103,object_sha256=objects['sha256'],seals=objects['seals'],
                       observer_seals=boot['seals'])
    assert not _run(output,'undefined',[tools['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[tools['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer) == observer_id and identity(linker) == linker_id
    assert {name:identity(row['path']) for name,row in tools.items()} == tools
    result = dict(linked=identity(linked),image=identity(image),observer=observer_id,
        linker=linker_id,sealed_inputs=sealing,link_tools=tools,
        executable_binding=linked_binding(built,linked,image),
        complete_bootcall_image_binding=full_bootcall_binding(built,linked,image),
        native_mixed_gate_receipt_required_separately=True,native_mixed_gate_qualified=False,
        provider_executions=0,guest_boots=0,image_frozen_monotonic_ns=time.monotonic_ns())
    verify_executable(built,result)
    write_json(output/'link-report.json',result)
    return result
