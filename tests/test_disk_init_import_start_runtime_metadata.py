#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise retained observer metadata controls against the exact101 inventory.

The original50 controls retain their cases and oracles by a checked reversible
source projection. Six new controls cover the101st object's input identity and
actual ELF metadata tail. No altered object or image is executed.
"""
from __future__ import annotations
import argparse
from collections import Counter
import copy
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Runtime101 metadata checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_import_start_runtime as runtime
import disk_init_import_start_runtime_build_support as current_owner
import disk_init_boot_observe_runtime_build_support as owner
import disk_init_ordinary_runtime_binding as ordinary
import test_disk_init_boot_observe_runtime_binding as prior
import check_disk_init_import_start_runtime_metadata_source as source_guard

reject = prior.reject
patch_file = prior.patch_file
patch_text = prior.patch_text
section_header_field = prior.section_header_field
symbol_entry_field = prior.symbol_entry_field
ORIGINAL_CONTROLS, ADDED_INVENTORY_CONTROLS, ADDED_IMAGE_CONTROLS = 50, 2, 4
TOTAL_CONTROLS = 56
OBSERVER_INDEX, COORDINATOR_INDEX = 99, 100


def changed_observer_inputs(current, changed_layer):
    """Refresh the changed raw subject identity, avoiding a stale-prefix veto.

The original raw-ABI controls deliberately recompute the changed observer's
digest and parsed records. Keep that behavior when supplying the complete101
inventory; the ordinary signature checker must inspect the corrupted subject.
    """
    inputs = copy.deepcopy(current_owner.bootcall_inputs(current))
    assert len(inputs['object_paths']) == len(inputs['object_sha256']) == 101
    assert len(changed_layer['object_paths']) == len(changed_layer['object_sha256']) == 100
    for key in ('object_paths', 'object_sha256'):
        assert inputs[key][:99] == changed_layer[key][:99]
        inputs[key][99] = changed_layer[key][99]
        assert inputs[key][100] == current[key][100]
    owner.bootcall.require_extension(owner.bootcall_inputs(changed_layer), inputs)
    return inputs


def metadata_controls(current,layer,previous,paths,images,output,controls):
    before=len(controls);inputs=current_owner.bootcall_inputs(current)
    observed=owner.bootcall.bind_image(inputs,images[0])
    assert observed==owner.bootcall.bind_image(inputs,images[1])
    assert (observed['object_inventory_count'],observed['contributing_objects'],observed['metadata_bytes'],
            observed['metadata_records'],observed['external_call_sites'])==(101,3,2656,8,5)
    assert [row['object_index'] for row in observed['metadata_blocks']]==[91,92,93]
    assert inputs['callers']==owner.base.bootcall_inputs(previous)['callers']
    for path,image in zip(paths,images,strict=True):
        prefix=str(image['bits']);raw=path.read_bytes()
        row=owner.boot_observe_graph_text_binding(layer,image,object_inputs=inputs)[owner.EXPORT]
        def check(changed):
            parsed=runtime.elf(changed.read_bytes())
            owner.boot_observe_graph_text_binding(layer,parsed,object_inputs=inputs)
            owner.bootcall.bind_image(inputs,parsed)
        at=row['text_base'];text=image['sections']['.text']
        byte=text['data'][at-text['address']:at-text['address']+1]
        changed=patch_text(path,image,output,prefix+'-observer-text.elf',at,byte,bytes([byte[0]^1]))
        reject(prefix+'-observer-text',lambda:check(changed),controls,'complete-ordinary-object')
        section=image['sections']['.hia.abi'];offset=row['metadata_offset']
        for label,relative in (('magic',0),('record-count',16),('record-contract',32+312),('event-type',32+48)):
            at=section['offset']+offset+relative;byte=raw[at:at+1]
            changed=patch_file(path,output,prefix+'-ordinary-'+label+'.elf',at,byte,bytes([byte[0]^1]))
            reject(prefix+'-ordinary-'+label,lambda:check(changed),controls,'complete-ordinary-metadata')
        for label,field,value in (('type','type',8),('flags','flags',2),('alignment','alignment',1),
                ('unknown-tail','size',section['size']+8),('truncated-tail','size',section['size']-8)):
            at,encoding,old=section_header_field(raw,image,section,field)
            changed=patch_file(path,output,prefix+'-ordinary-section-'+label+'.elf',
                              at,struct.pack(encoding,old),struct.pack(encoding,value))
            reject(prefix+'-ordinary-section-'+label,lambda:check(changed),controls,'exact-ordinary-final-tail')
        for field in ('size','info','other','value'):
            at,encoding,old=symbol_entry_field(raw,image,owner.EXPORT,field)
            changed=patch_file(path,output,prefix+'-export-'+field+'.elf',
                              at,struct.pack(encoding,old),struct.pack(encoding,old+1))
            reject(prefix+'-export-'+field,lambda:check(changed),controls,'actual-export-symbol-entry')
        altered=bytearray(raw);at,encoding,old=section_header_field(raw,image,section,'size')
        struct.pack_into(encoding,altered,at,old+320);at=section['offset']+offset+16
        assert struct.unpack_from('<Q',altered,at)[0]==1;struct.pack_into('<Q',altered,at,2)
        changed=output/(prefix+'-ordinary-extra-record.elf');changed.write_bytes(altered)
        reject(prefix+'-ordinary-extra-record',lambda:check(changed),controls,'exact-ordinary-final-tail')
        bootcall=image['sections']['.hia.babi'];at,encoding,old=section_header_field(raw,image,bootcall,'size')
        assert old==2656
        changed=patch_file(path,output,prefix+'-bootcall-tail.elf',at,struct.pack(encoding,old),struct.pack(encoding,old+8))
        reject(prefix+'-bootcall-tail',lambda:owner.bootcall.bind_image(inputs,runtime.elf(changed.read_bytes())),
               controls,'unchanged-three-bootcall-metadata-owners')
    caller=Path(layer['boot_observe']['caller']['path']);raw=caller.read_bytes()
    section=owner.object_elf(raw)['sections']['.hia.abi'];assert section['size']==352
    for label,relative,value in (('kind',0,1),('arity',16,2),('result',24,10),
            ('effects',32,0),('view-readonly',40,6),('event-narrow',48,10),
            ('value-narrow',56,10),('import-call-count',304,1),('contract',312,2)):
        at=section['offset']+32+relative
        path=patch_file(caller,output,'raw-ordinary-'+label+'.o',at,raw[at:at+8],struct.pack('<Q',value))
        changed=copy.deepcopy(layer);row=changed['boot_observe']['caller']
        row.update(path=str(path.resolve()),object_sha256=owner.sha(path.read_bytes()),abi=owner.component.abi_records(path))
        changed['object_paths'][99]=row['path'];changed['object_sha256'][99]=row['object_sha256']
        reject('raw-ordinary-'+label,lambda:owner.boot_observe_graph_text_binding(changed,images[0],object_inputs=changed_observer_inputs(current,changed)),
               controls,'raw-ordinary-signature-with-digest-and-records-recomputed')
    mutations=[]
    changed=copy.deepcopy(inputs);del changed['schema'];mutations.append(('missing-schema',changed))
    changed=copy.deepcopy(inputs);changed['schema']='unknown';mutations.append(('wrong-schema',changed))
    changed=copy.deepcopy(inputs);changed['arbitrary_tail_allowed']=True;mutations.append(('unknown-field',changed))
    changed=copy.deepcopy(inputs)
    for key in ('object_paths','object_sha256'):changed[key].pop(99)
    mutations.append(('omitted-current-tail',changed));changed=copy.deepcopy(inputs)
    for key in ('object_paths','object_sha256'):changed[key].append(changed[key][99])
    mutations.append(('duplicate-current-tail',changed));changed=copy.deepcopy(inputs)
    for key in ('object_paths','object_sha256'):changed[key][0],changed[key][1]=changed[key][1],changed[key][0]
    mutations.append(('reordered-original-prefix',changed));changed=copy.deepcopy(inputs)
    changed['object_sha256'][0]='0'*64;mutations.append(('changed-original-digest',changed))
    changed=copy.deepcopy(inputs);changed['callers'].reverse();mutations.append(('reordered-original-callers',changed))
    for name,changed in mutations:
        reject('bootcall-input-'+name,lambda:current_owner._resolved_bootcall_inputs(current,changed),
               controls,'explicit101-input-custody-retaining-observer99')
    changed=copy.deepcopy(layer)
    for key in ('object_paths','object_sha256'):changed[key][0],changed[key][1]=changed[key][1],changed[key][0]
    reject('retained99-prefix-order',lambda:owner.bootcall_inputs(changed),controls,'complete-retained99-prefix')
    assert len(controls)-before==50
    return observed


def metadata_payload_copy(path, image, output, name, payload):
    """Relocate only the nonallocated ordinary section in a changed ELF copy."""
    original = Path(path).read_bytes()
    raw = bytearray(original)
    section = image['sections']['.hia.abi']
    assert section['type'] == 1 and section['flags'] == 0
    assert section['data'] == bytes(raw[section['offset']:section['offset'] + section['size']])
    if image['bits'] == 64:
        start = struct.unpack_from('<Q', raw, 40)[0]
        stride = struct.unpack_from('<H', raw, 58)[0]
        offset_field, size_field, encoding = 24, 32, '<Q'
    else:
        assert image['bits'] == 32
        start = struct.unpack_from('<I', raw, 32)[0]
        stride = struct.unpack_from('<H', raw, 46)[0]
        offset_field, size_field, encoding = 16, 20, '<I'
    header = start + section['index'] * stride
    assert struct.unpack_from(encoding, raw, header + offset_field)[0] == section['offset']
    assert struct.unpack_from(encoding, raw, header + size_field)[0] == section['size']
    first = (len(raw) + section['alignment'] - 1) & -section['alignment']
    raw.extend(bytes(first - len(raw)))
    raw.extend(payload)
    struct.pack_into(encoding, raw, header + offset_field, first)
    struct.pack_into(encoding, raw, header + size_field, len(payload))
    restored_prefix = bytearray(raw[:len(original)])
    struct.pack_into(encoding, restored_prefix, header + offset_field, section['offset'])
    struct.pack_into(encoding, restored_prefix, header + size_field, section['size'])
    assert restored_prefix == original
    assert raw[len(original):first] == bytes(first - len(original))
    assert raw[first:] == payload
    target = output / name
    with target.open('xb') as stream:
        stream.write(raw)
    parsed = runtime.elf(target.read_bytes())
    assert parsed['bits'] == image['bits']
    assert parsed['sections']['.hia.abi']['data'] == payload
    assert parsed['sections']['.hia.abi']['size'] == len(payload)
    assert parsed['sections']['.text']['data'] == image['sections']['.text']['data']
    assert parsed['sections']['.hia.babi']['data'] == image['sections']['.hia.babi']['data']
    assert parsed['symbols'] == image['symbols']
    assert {name: row for name, row in parsed['sections'].items() if name != '.hia.abi'} == {
        name: row for name, row in image['sections'].items() if name != '.hia.abi'}
    return target


def coordinator_tail_controls(current, paths, images, output, controls):
    before = len(controls)
    inputs = current_owner.bootcall_inputs(current)
    assert len(inputs['object_paths']) == len(inputs['object_sha256']) == 101
    assert inputs['object_paths'][100] == current['import_start']['caller']['path']
    for label, duplicate in (('omitted', False), ('duplicated', True)):
        changed = copy.deepcopy(inputs)
        for key in ('object_paths', 'object_sha256'):
            if duplicate:
                changed[key].append(changed[key][100])
                assert changed[key][:101] == inputs[key] and len(changed[key]) == 102
            else:
                assert changed[key].pop() == inputs[key][100]
                assert changed[key] == inputs[key][:100] and len(changed[key]) == 100
        reject('current101-' + label + '-coordinator-input',
            lambda: current_owner._resolved_bootcall_inputs(current, changed), controls,
            'exact101-current-coordinator-input')
    assert len(controls) - before == ADDED_INVENTORY_CONTROLS
    for path, image in zip(paths, images, strict=True):
        aggregate = ordinary.bind_image(inputs['object_paths'], inputs['object_sha256'], image)
        tail = aggregate['metadata_blocks'][-1]
        assert tail['object_index'] == 100 and tail['path'] == current['import_start']['caller']['path']
        assert tail['bytes'] == 992 and tail['end'] == aggregate['metadata_bytes']
        metadata = image['sections']['.hia.abi']['data']
        copied = metadata[tail['offset']:tail['end']]
        assert len(copied) == 992
        subject = current_owner.object_elf(Path(tail['path']).read_bytes())['sections']['.hia.abi']['data']
        assert copied == subject
        payloads = (('omitted', metadata[:tail['offset']]), ('duplicated', metadata + copied))
        for label, payload in payloads:
            name = str(image['bits']) + '-current101-' + label + '-coordinator-metadata-tail'
            changed = metadata_payload_copy(path, image, output, name + '.elf', payload)
            reject(name, lambda: ordinary.bind_image(inputs['object_paths'], inputs['object_sha256'],
                runtime.elf(changed.read_bytes())), controls, 'actual101-final-ordinary-metadata-tail')
            controls[-1].update(changed_image=owner.identity(changed),
                original_image=owner.identity(path), object_index=100, metadata_object_bytes=992,
                full_original_text_and_privileged_metadata_preserved=True,
                whole_image_receipt_not_used_as_rejection=True)
    assert len(controls) - before == ADDED_INVENTORY_CONTROLS + ADDED_IMAGE_CONTROLS


def source_inputs(built):
    result = dict(built['source_inputs'])
    for path in (Path(__file__).resolve(), Path(source_guard.__file__).resolve(), Path(prior.__file__).resolve()):
        name = str(path.relative_to(ROOT))
        row = owner.identity(path)
        assert name not in result or result[name] == row
        result[name] = row
    for name, row in result.items():
        assert not Path(name).is_absolute() and '..' not in Path(name).parts
        assert owner.identity(ROOT / name) == row
    return result


def run(runtime_report, output):
    runtime_report, output = Path(runtime_report).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-import-start-runtime-metadata-controls.v1',
        status='FAIL', runtime_report=owner.identity(runtime_report), native_executions=0,
        guest_executions=0, changed_image_executions=0, runtime_qualified=False,
        complete_runtime_matrix_qualified=False, full_linux_acceptance='HOLD')
    try:
        projection = source_guard.check(ROOT)
        built = runtime.verify_runtime(runtime_report)
        assert built['schema'] == 'heptakernel.disk-init-import-start-runtime-build.v1'
        current = built['native']
        assert current['schema'] == current_owner.SCHEMA and current['linked_object_count'] == 101
        assert built['native_linked_object_count'] == 101
        layer = current_owner.read_preserved_runtime(current)
        assert layer['schema'] == owner.SCHEMA and layer['linked_object_count'] == 100
        previous = owner.read_preserved_runtime(layer)
        assert previous['schema'] == owner.base.SCHEMA and previous['linked_object_count'] == 99
        for key in ('object_paths', 'object_sha256'):
            assert len(current[key]) == 101 and current[key][:100] == layer[key]
            assert layer[key][:99] == previous[key]
        assert current['object_paths'][100] == current['import_start']['caller']['path']
        assert layer['object_paths'][99] == layer['boot_observe']['caller']['path']
        assert current['ordinary_graph_sizes'] == layer['ordinary_graph_sizes'] + [3]
        assert current['compiler_identities'] == {
            **layer['compiler_identities'], 'compact': current['import_start']['compilers']['compact']}
        assert len(layer['compiler_identities']) == 11 and len(current['compiler_identities']) == 12
        inputs = current_owner.bootcall_inputs(current)
        assert current_owner._resolved_bootcall_inputs(current, inputs) == inputs
        owner.bootcall.require_extension(owner.bootcall_inputs(layer), inputs)
        paths = [Path(built['executable'][key]['path']) for key in ('linked', 'image')]
        images = [runtime.elf(path.read_bytes()) for path in paths]
        assert [image['bits'] for image in images] == [64, 32]
        symbols = built['physical_binding']['symbols']
        calls = runtime.call_binding(*paths, symbols)
        assert calls == built['native_call_binding'] and len(calls) == len(runtime.CALLS) == 33
        counts = Counter(row['target_symbol'] for row in calls.values())
        assert counts == Counter(runtime.CALLS.values()) and len(counts) == 27
        assert counts[owner.EXPORT] == 5 and counts[owner.EXPORTS['boot_progress']] == 3
        assert counts[current_owner.EXPORT] == 1
        assert counts[current_owner.PREPARE] == counts[current_owner.IMPORT] == 0
        assert all(count == 1 for name, count in counts.items()
            if name not in (owner.EXPORT, owner.EXPORTS['boot_progress']))
        executable = built['executable']['executable_binding']
        assert (executable['base_native_object_count'], executable['new_native_object_count'],
            executable['total_native_object_count']) == (100, 1, 101)
        texts = [owner.boot_observe_graph_text_binding(layer, image, object_inputs=inputs) for image in images]
        assert texts[0] == texts[1] == executable['boot_observe_graph_native_text']
        observer = texts[0][owner.EXPORT]
        ordinary_rows = [ordinary.bind_image(inputs['object_paths'], inputs['object_sha256'], image) for image in images]
        assert ordinary_rows[0] == ordinary_rows[1] == executable['ordinary_metadata_aggregate']
        for image in executable['images']:
            assert len(image['native']) == 101 and image['native'][99] == observer
            assert image['native'][100]['exports'] == {current_owner.EXPORT: symbols[current_owner.EXPORT]}
        blocks = ordinary_rows[0]['metadata_blocks']
        observer_blocks = [row for row in blocks if row['object_index'] == 99]
        assert len(observer_blocks) == 1 and observer_blocks[0]['bytes'] == 352
        assert observer_blocks[0]['path'] == layer['object_paths'][99]
        assert blocks[-1]['object_index'] == 100 and blocks[-1]['bytes'] == 992
        assert blocks[-1]['end'] == ordinary_rows[0]['metadata_bytes']
        assert observer_blocks[0]['end'] <= blocks[-1]['offset']
        originals = {str(path): owner.identity(path) for path in paths}
        originals.update({path: owner.identity(path) for path in current['object_paths']})
        sources = source_inputs(built)
        controls = []
        aggregate = metadata_controls(current, layer, previous, paths, images, output, controls)
        assert aggregate == executable['bootcall_aggregate']
        assert len(controls) == ORIGINAL_CONTROLS == 50
        assert [row['name'] for row in controls] == source_guard.original_case_names()
        coordinator_tail_controls(current, paths, images, output, controls)
        assert len(controls) == len({row['name'] for row in controls}) == TOTAL_CONTROLS == 56
        assert all(row['status'] == 'REJECT' and row['executed'] is False for row in controls)
        assert len(list(output.glob('*.elf'))) == 36
        assert len(list(output.glob('*.o'))) == 9
        assert owner.identity(runtime_report) == report['runtime_report']
        assert {path: owner.identity(path) for path in originals} == originals
        assert source_inputs(built) == sources and source_guard.check(ROOT) == projection
        report.update(status='PASS', native_object_count=100, current_native_object_count=101,
            current_runtime_native_object_count=101,
            preserved_observer_predecessor_objects=99, historical_observer_object_index=99,
            current_coordinator_object_index=100, assembly_call_sites=33, unique_assembly_targets=27,
            observer_call_sites=5, progress_call_sites=3, original_rejected_controls=50,
            added_current_tail_inventory_controls=2, added_current_tail_image_controls=4,
            rejected_controls=56, controls=controls,
            controls_by_stage=dict(Counter(row['stage'] for row in controls)),
            source_projection=projection, source_inputs=sources, original_artifacts=originals,
            observer_native_text=texts[0], bootcall_aggregate=aggregate,
            ordinary_metadata_aggregate=ordinary_rows[0], complete101_input_inventory_bound=True,
            historical_observer_omission_and_duplication_controls_retained=True,
            current101_tail_omission_and_duplication_controls_added=True,
            changed_images_created=36, changed_objects_created=9,
            whole_image_receipt_not_used_as_negative_control=True,
            all_original_sources_objects_and_images_reread=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = run(args.runtime_report, args.output)
    print(json.dumps({key: report[key] for key in ('status', 'current_native_object_count',
        'assembly_call_sites', 'unique_assembly_targets', 'original_rejected_controls',
        'added_current_tail_inventory_controls', 'added_current_tail_image_controls',
        'rejected_controls', 'native_executions', 'guest_executions')}))


if __name__ == '__main__':
    main()
