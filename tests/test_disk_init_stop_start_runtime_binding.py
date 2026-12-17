#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the original bootcall stop owner to every actual fatal stack path.

Changed images are inspected directly, without stale whole-image hashes.
These controls execute neither modified native code nor privileged terminals.
The original caller and reporter remain independently compiled and admitted.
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
    raise SystemExit('Stop-start runtime binding requires assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime
import disk_init_stop_start_runtime_build_support as owner

KIND = 'hia-stop-start-v1'
STACKS = (('boot', 65536), ('fault', 16384), ('syscall', 262144), ('irq', 262144))


def stop_start_layer(current):
    """Retain the exact 94-object stop owner under explicit activation95/paging96."""
    if current['schema']=='heptakernel.disk-init-fionbio-runtime-native-build.v1':
        from disk_init_fionbio_forward_binding_support import read_preserved_nonblock
        return stop_start_layer(read_preserved_nonblock(current))
    if current['schema']=='heptakernel.disk-init-nonblock-runtime-native-build.v1':
        import disk_init_nonblock_runtime_build_support as current_owner
        previous=current_owner.read_preserved_runtime(current)
        assert previous['linked_object_count']==104
        assert current['object_paths'][:104]==previous['object_paths']
        assert current['object_sha256'][:104]==previous['object_sha256']
        return stop_start_layer(previous)
    if current['schema']=='heptakernel.disk-init-tls-get-runtime-native-build.v1':
        import disk_init_tls_get_runtime_build_support as current_owner
        previous=current_owner.read_preserved_runtime(current)
        assert previous['linked_object_count']==103
        return stop_start_layer(previous)
    if current['schema']==owner.SCHEMA:
        return current
    assert current['schema'] in ('heptakernel.disk-init-activation-start-runtime-native-build.v1',
        'heptakernel.disk-init-paging-activate-runtime-native-build.v1',
        'heptakernel.disk-init-boot-observe-runtime-native-build.v1',
        'heptakernel.disk-init-tls-frame-runtime-native-build.v1')
    receipt=current['preserved_stop_start_runtime_report']
    path=Path(receipt['path']).resolve();raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=owner.sha(raw))
    layer=json.loads(raw)
    assert layer['schema']==owner.SCHEMA and layer['status']=='COMPILED'
    assert layer['linked_object_count']==94
    return layer


def reject(name, action, controls, stage):
    try:
        action()
    except (AssertionError, KeyError, ValueError) as error:
        controls.append(dict(name=name, status='REJECT', stage=stage,
                             exception=type(error).__name__, reason=str(error)))
    else:
        raise AssertionError(('changed stop-start binding accepted', name))


def boundary_binding(linked, image, symbols):
    runtime.call_binding(linked, image, symbols)
    return runtime.stop_start_binding(linked, image, symbols)


def patch_file(path, output, name, offset, before, after):
    raw = bytearray(path.read_bytes())
    assert 0 <= offset < offset + len(before) <= len(raw)
    assert len(before) == len(after) and before != after
    assert raw[offset:offset + len(before)] == before
    raw[offset:offset + len(before)] = after
    target = output / name
    target.write_bytes(raw)
    return target


def patch_text(path, image, output, name, address, before, after):
    section = image['sections']['.text']
    offset = section['offset'] + address - section['address']
    assert section['offset'] <= offset < offset + len(before) <= section['offset'] + section['size']
    return patch_file(path, output, name, offset, before, after)


def section_header_field(raw, image, section, name):
    """Read the actual ELF32/ELF64 field offset, independently of the binder."""
    if image['bits'] == 64:
        table = struct.unpack_from('<Q', raw, 40)[0]
        stride = struct.unpack_from('<H', raw, 58)[0]
        fields = dict(type=(4, '<I'), flags=(8, '<Q'), size=(32, '<Q'), alignment=(48, '<Q'))
        assert stride == 64
    else:
        assert image['bits'] == 32
        table = struct.unpack_from('<I', raw, 32)[0]
        stride = struct.unpack_from('<H', raw, 46)[0]
        fields = dict(type=(4, '<I'), flags=(8, '<I'), size=(20, '<I'), alignment=(32, '<I'))
        assert stride == 40
    relative, encoding = fields[name]
    offset = table + section['index'] * stride + relative
    value = struct.unpack_from(encoding, raw, offset)[0]
    assert value == section[name]
    return offset, encoding, value


def native_stop_graph(proof, symbols, native_text):
    by_start = {row['start']: row for row in proof['functions'] if row['mode'] == 'native'}
    spans = [(row['text_base'], row['text_base'] + row['text_bytes']) for row in native_text.values()]
    reached, pending = set(), [symbols[owner.EXPORT]]
    while pending:
        address = pending.pop()
        if address in reached:
            continue
        assert address in by_start and sum(first <= address < last for first, last in spans) == 1
        reached.add(address)
        pending.extend(call['target'] for call in by_start[address]['calls'])
    assert len(reached) == 7 and symbols[owner.REPORT] in reached
    assert by_start[symbols[owner.EXPORT]]['bytes'] == 3784
    assert by_start[symbols[owner.REPORT]]['bytes'] == 2584
    callers = [call for row in proof['functions'] for call in row['calls']
               if call['target'] == symbols[owner.EXPORT]]
    assert len(callers) == 1
    call = callers[0]
    assert call['address'] == symbols['stop_report_call_site'] and call['caller_debt'] == 16
    assert call['bound'] == 16 + 8 + by_start[symbols[owner.EXPORT]]['bytes'] == 3808
    caller = native_text[owner.EXPORT]
    cross = [entry for address in reached
             if caller['text_base'] <= address < caller['text_base'] + caller['text_bytes']
             for entry in by_start[address]['calls']
             if not caller['text_base'] <= entry['target'] < caller['text_base'] + caller['text_bytes']]
    assert len(cross) == 1 and cross[0]['target'] == symbols[owner.REPORT]
    return dict(reachable_native_functions=len(reached), export_stack_bytes=3784,
                original_reporter_stack_bytes=2584, fatal_envelope_stack_bytes=3808,
                direct_call=call, original_reporter_reachable=True, native_calls_executed=0)


def run(runtime_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-stop-start-runtime-binding.v1',
        status='FAIL', runtime_report=owner.identity(runtime_report), native_executions=0,
        guest_executions=0, privileged_host_executions=0, runtime_qualified=False,
        full_linux_acceptance='HOLD')
    try:
        built = runtime.verify_runtime(runtime_report)
        current = built['native']
        current_native_object_count = len(current['object_paths'])
        assert current_native_object_count in (94,95,96,97,103,104,105,106)
        if current_native_object_count==106:
            from disk_init_fionbio_forward_binding_support import verify_current
            verify_current(built)
        layer = stop_start_layer(current)
        bootcall_inventory = None if current['schema']==owner.SCHEMA else runtime.profile(built).native.metadata_inventory(current)
        expected_call_sites = {94:31,95:30,96:29,97:36,103:39,104:41,105:43,106:44}[current_native_object_count]
        def text_binding(selected, final):
            return owner.stop_start_text_binding(selected,final,bootcall_inventory=bootcall_inventory)
        owner.verify_build(layer)
        assert layer['schema'] == owner.SCHEMA and layer['linked_object_count'] == 94
        previous = owner.read_preserved_runtime(layer)
        assert previous['linked_object_count'] == 93
        assert layer['object_paths'][:93] == previous['object_paths']
        assert layer['object_sha256'][:93] == previous['object_sha256']
        assert layer['ordinary_graph_sizes'] == previous['ordinary_graph_sizes']
        assert layer['stop_start_existing_objects_unchanged'] == 93
        assert layer['stop_start_ordinary_graphs_added'] == 0
        assert not layer['stop_start_new_closed_ordinary_graph']
        assert not layer['stop_start_mixed_native_prelink_gate_claimed']
        part = layer['stop_start']
        assert part['ordinary_graphs_added'] == 0 and not part['native_prelink_gate']
        assert part['new_native_object_count'] == 1 and part['component_native_object_count'] == 2
        assert owner.EXPORT == 'native_disk_init_stop_start'
        assert owner.REPORT == 'native_disk_init_stop_report'
        assert layer['object_paths'][-1] == part['caller']['path']
        assert part['caller']['contract']['metadata_section'] == '.hia.babi'
        assert part['caller']['contract']['contract'] == 6
        assert not part['caller']['contract']['ordinary_abi_present']
        assert len(part['caller']['contract']['relocations']) == 1
        provider_binding = owner.verify_coordinator(part, previous)
        assert provider_binding == layer['stop_start_privileged_import_binding']
        assert provider_binding['unique_retained_provider'] and provider_binding['complete_object_bytes_identical']
        assert provider_binding['provider_profile'] == 'hepta.hia.program.kernel-tlb.v1'

        physical = built['physical_binding']
        symbols = physical['symbols']
        loads, roots = physical['allocated_load_segments'], physical['resident_roots']
        paths = [Path(built['executable'][name]['path']) for name in ('linked', 'image')]
        images = [runtime.elf(path.read_bytes()) for path in paths]
        assert [image['bits'] for image in images] == [64, 32]
        binding = boundary_binding(*paths, symbols)
        assert binding == built['native_stop_start_binding']
        assert binding['native_export'] == owner.EXPORT and binding['original_provider_export'] == owner.REPORT
        assert binding['root_bytes'] == [512, 16] and binding['machine_argument_words'] == 5
        assert binding['status_bits'] == 64 and binding['status_from_incoming_rax'] is True
        assert binding['phase_preserved'] and binding['runtime_preserved_bytes'] == 496
        assert binding['stop_coordination_owned_by_hia'] and not binding['assembly_stop_publications']
        assert binding['original_rsp_and_r12_restored'] and binding['every_native_result_leads_to_halt']
        assert binding['interrupts_disabled_before_call'] and binding['call_stack_alignment'] == 16
        envelope = binding['envelope']
        assert envelope == runtime.boot_stack.bind_stop_envelope(images, symbols, KIND)
        assert envelope['kind'] == KIND and envelope['bytes'] == 51
        assert envelope['full_rax_transported_to_r8'] and not envelope['assembly_state_publications']
        assert envelope['argument_site'] == symbols['fatal_status'] + 10
        assert envelope['call_site'] == symbols['fatal_status'] + 37
        assert envelope['call_return'] == symbols['fatal_status'] + 42
        assert envelope['restore_return'] == symbols['fatal_status'] + 47 == symbols['halt_forever']
        assert 'stop_report_count_site' not in symbols
        calls = runtime.call_binding(*paths, symbols)
        assert len(calls) == expected_call_sites
        counts = Counter(row['target_symbol'] for row in calls.values())
        assert counts[owner.EXPORT] == 1 and counts[owner.REPORT] == 0
        assert counts[owner.EXPORTS['boot_progress']] == 4
        assert calls['stop_report']['target_symbol'] == owner.EXPORT
        provider = runtime.stop_report_binding(*paths, symbols)
        assert provider == built['native_stop_report_binding']
        assert provider['native_export'] == owner.REPORT and provider['direct_native_export'] == owner.EXPORT
        assert provider['coordination_kind'] == KIND and provider['direct_assembly_call'] is False
        assert provider['coordinator_transport'] == binding

        views = runtime.stop_start_physical_views(symbols, loads, roots)
        assert views == physical['native_stop_start_containment']
        assert views['views'] == physical['native_stop_start_views'] == [
            dict(name='runtime', address=symbols['runtime_state'], bytes=512, readonly=False),
            dict(name='observation', address=symbols['stop_report_state'], bytes=16, readonly=False)]
        assert views['root_bytes'] == [512, 16] and views['roots_pairwise_disjoint']
        assert views['runtime_address'] == symbols['exec_fetch_context'] == symbols['runtime_state']
        assert views['observation_address'] == symbols['stop_report_state']
        assert views['all_four_active_stacks_excluded'] and views['new_resident_roots'] == 0

        native_text = text_binding(layer, images[0])
        assert text_binding(layer, images[1]) == native_text
        assert native_text == built['executable']['executable_binding']['stop_start_text']
        caller, reporter = native_text[owner.EXPORT], native_text[owner.REPORT]
        assert caller['metadata_section'] == '.hia.babi' and caller['metadata_offset'] == 0
        assert caller['metadata_bytes'] == 672 and caller['contract'] == 6
        assert caller['text_bytes'] == 3004 and reporter['text_bytes'] == 2578
        assert len(caller['relocations']) == 1 and caller['relocations'][0]['target'] == owner.REPORT
        assert reporter['relocations'] == []
        for image_row in built['executable']['executable_binding']['images']:
            assert len(image_row['native']) == current_native_object_count
            assert [row for row in image_row['native'] if owner.EXPORT in row['exports']] == [caller]
            assert [row for row in image_row['native'] if owner.REPORT in row['exports']] == [reporter]
        proofs = dict(boot=built['boot_stack_proof'], fault=built['fault_stack_proof'],
                      syscall=built['syscall_exit_stack_proof'])
        graphs = {}
        for name, proof in proofs.items():
            assert proof['status'] == 'PASS' and proof['fatal_path_kind'] == proof['expected_stop_kind'] == KIND
            assert proof['stop_binding'] == envelope and proof['native_regions'] == current_native_object_count
            assert proof['minimum_capacity_multiple'] == 3 and proof['additional_reserve_bytes'] == 4096
            assert proof['required_stack_bytes'] == 3 * proof['maximum_stack_bytes'] + 4096
            assert proof['required_stack_bytes'] <= dict(STACKS)[name]
            graphs[name] = native_stop_graph(proof, symbols, native_text)
        fault, syscall = proofs['fault'], proofs['syscall']
        assert fault['initial_stack_bytes'] == 176 and fault['fatal_transitive_bound_bytes'] == 3808
        assert fault['maximum_stack_bytes'] == max(176 + 3808, fault['publication_maximum_stack_bytes']) == 3984
        assert fault['required_stack_bytes'] == 16048 <= fault['configured_stack_bytes'] == 16384
        assert syscall['initial_stack_bytes'] == 224 and syscall['fatal_transitive_bound_bytes'] == 3808
        assert syscall['component_bounds']['same_stack_fail_stop'] == 224 + 3808 == 4032

        controls = []
        changed = copy.deepcopy(layer)
        changed['preserved_boot_progress_runtime_report']['sha256'] = '0' * 64
        reject('predecessor-receipt-sha', lambda: owner.read_preserved_runtime(changed),
               controls, 'preserved-predecessor-custody')
        changed = copy.deepcopy(layer)
        changed['preserved_boot_progress_runtime_native'] = previous
        reject('predecessor-embedded-substitution', lambda: owner.read_preserved_runtime(changed),
               controls, 'preserved-predecessor-custody')
        changed = copy.deepcopy(layer)
        moved = output / 'moved-predecessor.json'
        moved.write_bytes(Path(layer['preserved_boot_progress_runtime_report']['path']).read_bytes())
        changed['preserved_boot_progress_runtime_report'] = owner.identity(moved)
        reject('predecessor-path-substitution', lambda: owner.read_preserved_runtime(changed),
               controls, 'preserved-predecessor-custody')

        parts = envelope['parts']
        variants = [
            ('status-narrowed', 'status_scalar', 0, b'\x49', b'\x41'),
            ('status-source', 'status_scalar', 2, b'\xc0', b'\xc8'),
            ('runtime-length', 'runtime_bytes', 1, struct.pack('<I',512), struct.pack('<I',511)),
            ('observation-length', 'observation_bytes', 1, struct.pack('<I',16), struct.pack('<I',15)),
            ('save-r12', 'save_r12', 1, b'\x54', b'\x55'),
            ('save-rsp', 'save_rsp', 2, b'\xe4', b'\xe5'),
            ('alignment', 'align_rsp', 3, b'\xf0', b'\xf8'),
            ('restore-rsp', 'restore_rsp', 2, b'\xe4', b'\xec'),
            ('restore-r12', 'restore_r12', 1, b'\x5c', b'\x5d'),
            ('interrupts-enabled', 'disable_interrupts', 0, b'\xfa', b'\xfb'),
            ('halt-deleted', 'halt', 1, b'\xf4', b'\x90'),
            ('halt-loop-changed', 'halt', 3, b'\xfc', b'\xfb'),
            ('call-became-jump', 'native_call', 0, b'\xe8', b'\xe9'),
        ]
        for name in ('runtime_root', 'observation_root'):
            raw = bytes.fromhex(parts[name]['hex'])
            variants.append((name, name, 3, raw[3:], struct.pack('<i',struct.unpack('<i',raw[3:])[0]+8)))
        raw = bytes.fromhex(parts['native_call']['hex'])
        variants.append(('native-target', 'native_call', 1, raw[1:],
                         struct.pack('<i', symbols[owner.REPORT] - (parts['native_call']['address'] + 5))))
        assert len(variants) == 16
        for index, (path, image) in enumerate(zip(paths, images, strict=True)):
            original = path.read_bytes()
            prefix = str(image['bits'])
            for name, part_name, offset, before, after in variants:
                target = patch_text(path, image, output, prefix+'-'+name+'.elf',
                                    parts[part_name]['address']+offset, before, after)
                pair = list(paths); pair[index] = target
                reject(prefix+'-'+name, lambda: boundary_binding(*pair, symbols),
                       controls, 'actual-stop-instructions')
            for name, row in (('caller-text', caller), ('provider-text', reporter)):
                first = row['text_base']
                section = image['sections']['.text']
                at = section['offset']+first-section['address']
                before = original[at:at+1]
                target = patch_text(path,image,output,prefix+'-'+name+'.elf',first,
                                    before,bytes([before[0]^1]))
                reject(prefix+'-'+name,
                       lambda: text_binding(layer,runtime.elf(target.read_bytes())),
                       controls,'whole-original-native-text')
            relocation = caller['relocations'][0]
            at = caller['text_base']+relocation['offset']
            before = struct.pack('<i',relocation['displacement'])
            target = patch_text(path,image,output,prefix+'-privileged-import-target.elf',at,
                                before,struct.pack('<i',relocation['displacement']+1))
            reject(prefix+'-privileged-import-target',
                   lambda: text_binding(layer,runtime.elf(target.read_bytes())),
                   controls,'declared-privileged-import-relocation')
            metadata = image['sections']['.hia.babi']
            for name, offset in (('magic',0), ('record-contract',32+312), ('record-name',32+168)):
                at = metadata['offset']+offset
                before = original[at:at+1]
                target = patch_file(path,output,prefix+'-metadata-'+name+'.elf',at,before,bytes([before[0]^1]))
                reject(prefix+'-metadata-'+name,
                       lambda: text_binding(layer,runtime.elf(target.read_bytes())),
                       controls,'exact-bootcall-metadata')
            for name, value in (('type',8), ('flags',2), ('alignment',1), ('size',metadata['size']+8)):
                offset, encoding, before_value = section_header_field(original,image,metadata,name)
                target = patch_file(path,output,prefix+'-metadata-'+name+'.elf',offset,
                                    struct.pack(encoding,before_value),struct.pack(encoding,value))
                reject(prefix+'-metadata-'+name,
                       lambda: text_binding(layer,runtime.elf(target.read_bytes())),
                       controls,'actual-bootcall-section-header')

        # Exercise authored bootcall signatures on raw objects, without an
        # earlier SHA check concealing incorrect effects or parameter records.
        caller_path = Path(part['caller']['path'])
        caller_raw = caller_path.read_bytes()
        parsed = owner.object_elf(caller_raw)
        meta = parsed['sections']['.hia.babi']
        positions = {}
        for i in range(2):
            offset = 32+i*320
            length = struct.unpack_from('<Q',meta['data'],offset+8)[0]
            positions[meta['data'][offset+168:offset+168+length].decode()] = offset
        raw_variants = [
            ('export-root-type',positions[owner.EXPORT]+40,6),
            ('export-contract',positions[owner.EXPORT]+312,1),
            ('import-call-count',positions[owner.REPORT]+304,0),
            ('import-effects',positions[owner.REPORT]+32,8),
        ]
        for name, offset, value in raw_variants:
            at = meta['offset']+offset
            before = caller_raw[at:at+8]
            target = patch_file(caller_path,output,name+'.o',at,before,struct.pack('<Q',value))
            reject(name, lambda: owner.component.contract.inspect_object(target.read_bytes(),
                imports=owner.component.IMPORTS,exports=owner.component.EXPORTS),
                controls,'original-object-bootcall-contract')

        assert len(envelope['symbols']) == 12
        for name in envelope['symbols']:
            changed = dict(symbols); changed[name] += 1
            reject('symbol-'+name,lambda: boundary_binding(*paths,changed),
                   controls,'actual-symbol-and-transport')
        for name in ('runtime_state','exec_fetch_context_end'):
            changed = dict(symbols); changed[name] += 8
            reject('physical-'+name,lambda: runtime.stop_start_physical_views(changed,loads,roots),
                   controls,'physical-root-shape')
        changed = dict(symbols); changed['stop_report_state'] = symbols['runtime_state']+256
        reject('physical-roots-overlap',lambda: runtime.stop_start_physical_views(changed,loads,roots),
               controls,'physical-root-disjointness')
        for name, value in (('__kernel_start',symbols['runtime_state']+1),
                            ('__kernel_end',symbols['stop_report_state']+15)):
            changed = dict(symbols); changed[name] = value
            reject('physical-'+name,lambda: runtime.stop_start_physical_views(changed,loads,roots),
                   controls,'physical-resident-image-containment')
        for stem, extent in STACKS:
            for view in views['views']:
                changed = dict(symbols)
                changed[stem+'_stack'] = view['address'] & ~15
                changed[stem+'_top'] = changed[stem+'_stack']+extent
                reject('physical-'+stem+'-overlaps-'+view['name'],
                       lambda: runtime.stop_start_physical_views(changed,loads,roots),
                       controls,'all-active-stacks-excluded')
        for name in ('exec_fetch_context','stop_report_state'):
            resident = [row for row in roots if row['name']==name]
            assert len(resident)==1
            altered = [copy.deepcopy(row) for row in roots if row['name']!=name]
            reject('resident-'+name+'-missing',lambda: runtime.stop_start_physical_views(symbols,loads,altered),
                   controls,'original-resident-root')
            altered = copy.deepcopy(roots)+copy.deepcopy(resident)
            reject('resident-'+name+'-duplicate',lambda: runtime.stop_start_physical_views(symbols,loads,altered),
                   controls,'original-resident-root')
            altered = copy.deepcopy(roots)
            for row in altered:
                if row['name']==name:
                    row['end']-=8; row['bytes']-=8
            reject('resident-'+name+'-truncated',lambda: runtime.stop_start_physical_views(symbols,loads,altered),
                   controls,'original-resident-root')
        load_indices = {i for view in views['views'] for i,load in enumerate(loads)
                        if load['physical']<=view['address'] and
                        view['address']+view['bytes']<=load['physical']+load['memory_bytes']}
        assert len(load_indices)==1
        load_index = load_indices.pop()
        altered = copy.deepcopy(loads); altered[load_index]['flags']=7
        reject('resident-load-writable-executable',lambda: runtime.stop_start_physical_views(symbols,altered,roots),
               controls,'actual-load-permissions')
        altered = copy.deepcopy(loads); del altered[load_index]
        reject('resident-load-missing',lambda: runtime.stop_start_physical_views(symbols,altered,roots),
               controls,'actual-load-containment')
        altered = copy.deepcopy(loads)+[copy.deepcopy(loads[load_index])]
        reject('resident-load-duplicate',lambda: runtime.stop_start_physical_views(symbols,altered,roots),
               controls,'actual-load-containment')

        retained = layer['standalone']['stop_report']
        provider_index = layer['object_paths'].index(retained['path'])
        for duplicate in (False,True):
            changed = copy.deepcopy(layer)
            if duplicate:
                changed['object_paths'].append(retained['path'])
                changed['object_sha256'].append(retained['object_sha256'])
            else:
                del changed['object_paths'][provider_index]
                del changed['object_sha256'][provider_index]
            reject('provider-inventory-'+('duplicate' if duplicate else 'missing'),
                   lambda: text_binding(changed,images[0]),
                   controls,'unique-original-provider-object')
        reject('wrong-explicit-stop-kind',
               lambda: runtime.boot_stack.bind_stop_envelope(images,symbols,'original-direct-stop-report-v1'),
               controls,'explicit-stop-kind')

        assert len(controls)==len({row['name'] for row in controls})==96
        assert owner.identity(runtime_report)==report['runtime_report']
        for name,path in zip(('linked','image'),paths,strict=True):
            assert owner.identity(path)==built['executable'][name]
        for path,digest in zip(current['object_paths'],current['object_sha256'],strict=True):
            assert owner.sha(Path(path).read_bytes())==digest
        for name,receipt in built['source_inputs'].items():
            assert owner.identity(runtime.ROOT/name)==receipt
        report.update(status='PASS',native_object_count=94,preserved_predecessor_objects=93,
            current_native_object_count=current_native_object_count,
            rejected_controls=len(controls),controls=controls,transport=binding,physical=views,
            native_text=native_text,original_privileged_import_binding=provider_binding,
            stack_proofs={name:{key:proof[key] for key in ('maximum_stack_bytes','required_stack_bytes',
                'configured_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes','native_regions',
                'fatal_path_kind','expected_stop_kind')} for name,proof in proofs.items()},
            native_stop_graphs=graphs,stop_start_export_stack_bytes=3784,
            original_reporter_export_stack_bytes=2584,stop_reachable_native_functions=7,
            fault_path_maximum_stack_bytes=3984,fault_path_required_stack_bytes=16048,
            syscall_same_stack_fail_stop_bytes=4032,actual_all_native_call_sites=expected_call_sites,
            preserved94_native_call_sites=31,
            component_report=layer['stop_start_report'],native_stop_source=part['binding']['source'],
            original_reporter_reused_once=True,ordinary_graphs_added=0,
            mixed_profile_native_prelink_gate_claimed=False,bootcall_metadata_bound_separately=True,
            full_u64_status_transport_bound=True,all_original_objects_reread=True,
            copied_image_instruction_and_metadata_controls_bypass_image_receipt=True,
            privileged_terminal_executions=0,changed_images_executed=0)
    except BaseException as error:
        report['error']=repr(error)
        raise
    finally:
        (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    report=run(args.runtime_report.resolve(),args.output)
    print(json.dumps({name:report[name] for name in (
        'status','native_object_count','preserved_predecessor_objects','rejected_controls',
        'fault_path_required_stack_bytes','guest_executions')}))


if __name__=='__main__':
    main()

