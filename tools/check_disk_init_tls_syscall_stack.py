#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact synchronous stack proof for the isolated 102-object TLS callback.

The released canonical and runtime98 syscall checkers remain unchanged.
This module uses the separately qualified kernel-TLS analyzer explicitly.
Original images are decoded, never executed. Native mixed admission and the
other three stack proofs remain separate mandatory runtime gates.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import shutil
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS syscall stack custody requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_syscall_exit_stack as previous
import check_hia_kernel_tls_stack as stack
import disk_init_tls_dispatch_binding as wiring
import disk_init_tls_dispatch_runtime_build_support as native

sha, identity, require = stack.sha, stack.identity, stack.require
image_binding, completion = previous.image_binding, previous.completion
KINDS, CALLBACK_KINDS = previous.KINDS, previous.CALLBACK_KINDS
NONBLOCK_KINDS, COMPLETION_KINDS = previous.NONBLOCK_KINDS, previous.COMPLETION_KINDS
CAPTURE_EXPORT, BRIDGE_EXPORT = previous.CAPTURE_EXPORT, previous.BRIDGE_EXPORT
OBSERVER_EXPORT, PUBLISHER_EXPORT = previous.OBSERVER_EXPORT, previous.PUBLISHER_EXPORT
COMPLETION_EXPORT, NONBLOCK_EXPORTS = previous.COMPLETION_EXPORT, previous.NONBLOCK_EXPORTS
capture_entry = previous.capture_entry
bind_original_objects = previous.bind_original_objects
bind_capture_lock, bind_physical = previous.bind_capture_lock, previous.bind_physical
bind_setup, bind_exit = previous.bind_setup, previous.bind_exit
bind_relevant_symbols = previous.bind_relevant_symbols
POLICY = ROOT / 'compatibility/disk-init-tls-syscall-stack-abi.json'
DOC = ROOT / 'docs/native-disk-init-tls-syscall-stack.md'
POLICY_SHA256 = '22227ff2a28e528c987e30d818365ed8f1db75ba6ac9c84f0fe7fc2393c31f44'
SCHEMA = 'heptakernel.disk-init-tls-syscall-stack-proof.v1'


def source_paths():
    return set(previous.source_paths()) | set(stack.source_paths()) | set(wiring.source_paths()) | \
        set(native.source_paths()) | {Path(__file__).resolve(), POLICY, DOC}


def load_policy():
    raw = POLICY.read_bytes()
    require(sha(raw) == POLICY_SHA256, 'TLS syscall stack policy bytes changed')
    policy = json.loads(raw)
    old = previous.load_policy()
    require(policy['schema'] == 'heptakernel.disk-init-tls-syscall-stack-abi.v1',
            'unknown TLS syscall stack policy')
    for name in ('predecessor_syscall_checker', 'predecessor_syscall_policy',
                 'canonical_stack_checker', 'independent_tls_stack_checker'):
        row = policy[name]
        actual = identity(ROOT / row['path'])
        require((actual['bytes'], actual['sha256']) == (row['bytes'], row['sha256']),
                'TLS stack prerequisite source changed: ' + name)
    require(Path(previous.__file__).resolve() == ROOT / policy['predecessor_syscall_checker']['path'] and
            Path(previous.stack.__file__).resolve() == ROOT / policy['canonical_stack_checker']['path'] and
            Path(stack.__file__).resolve() == ROOT / policy['independent_tls_stack_checker']['path'] and
            stack is not previous.stack,
            'TLS analyzer must be explicitly isolated from the canonical checker')
    require((policy['expected_exit_kind'], policy['expected_callback_kind'],
             policy['expected_nonblock_kind'], policy['expected_completion_kind'],
             policy['expected_tls_kind']) == (
                 KINDS[1], CALLBACK_KINDS[1], NONBLOCK_KINDS[1], COMPLETION_KINDS[1], wiring.KIND),
            'TLS stack proof cannot silently use a legacy callback mode')
    require(policy['tls_entry_exports'] == list(wiring.EXPORTS),
            'TLS stack root exports changed')
    for field in ('syscall_stack_bytes', 'stack_alignment', 'hardware_entry_stack_bytes',
                  'expected_derived_callback_debt', 'minimum_capacity_multiple',
                  'additional_reserve_bytes', 'sequential_native_call_peaks_combined_by_maximum'):
        require(policy[field] == old[field], 'inherited syscall stack policy changed: ' + field)
    result = dict(old, **policy)
    result['preconditions'] = old['preconditions'] + policy['additional_preconditions']
    result['limitations'] = old['limitations'] + policy['additional_limitations']
    return result


def input_digest(executable, physical_binding, native_build, expected_tls_kind):
    return sha(json.dumps(dict(executable=executable, physical=physical_binding,
        native_build=native_build, expected_tls_kind=expected_tls_kind),
        sort_keys=True, separators=(',', ':')).encode())


def bind_tls_reachable_graph(analyzer, bound_objects, symbols, callback, gate_inputs):
    """Attribute every reachable TLS callee to an exact original closure object."""
    require(len(bound_objects) == 102 and gate_inputs['object_count'] == 7 and
            gate_inputs['typed_record_count'] == 17 and gate_inputs['external_relocations'] == 8,
            'TLS native closure inventory changed')
    expected = {Path(row['path']).resolve(): role for role, row in gate_inputs['objects'].items()}
    require(len(expected) == 7, 'TLS native closure repeats an object')
    bound_by_role = {}
    for row in bound_objects:
        path = Path(row['object']['path']).resolve()
        if path in expected:
            role = expected[path]
            require(row['object'] == gate_inputs['objects'][role],
                    'TLS closure object differs from its native gate input')
            bound_by_role[role] = row
    require(set(bound_by_role) == set(gate_inputs['role_order']),
            'TLS complete image lost an exact closure object')
    require(set(callback['tls_calls']) == {'owner_enter', 'dispatch', 'complete'},
            'TLS callback has a different top-level call inventory')
    graphs = {}
    combined_roles = set()
    combined_functions = set()
    for key, export in zip(('owner_enter', 'dispatch', 'complete'), wiring.EXPORTS, strict=True):
        call = callback['tls_calls'][key]
        require(call['target'] == symbols[export] and call['target_name'] == export,
                'TLS callback root differs from the actual native export')
        root = analyzer.function(symbols[export])
        require(root['return_sites'] > 0, 'TLS callback native root cannot return: ' + key)
        reached, roles, pending = set(), set(), [symbols[export]]
        while pending:
            address = pending.pop()
            if address in reached:
                continue
            reached.add(address)
            matches = [(role, row) for role, row in bound_by_role.items()
                       if row['text_base'] <= address < row['text_base'] + row['text_bytes']]
            require(len(matches) == 1, 'TLS reachable function escapes the exact seven-object closure')
            role, row = matches[0]
            roles.add(role)
            function = analyzer.functions.get((address, 'native'))
            require(function is not None, 'TLS reachable function lacks an actual native stack bound')
            pending.extend(edge['target'] for edge in function['calls'])
        graphs[key] = dict(export=export, call=call, transitive_bound_bytes=root['bytes'],
            functions=sorted(reached), object_roles=sorted(roles),
            all_calls_resolved_to_original_objects=True, external_cost_assumed_zero=False,
            standalone_bound_reused=False)
        combined_roles.update(roles)
        combined_functions.update(reached)
    require(combined_roles == set(gate_inputs['role_order']),
            'TLS actual call graph does not reach its complete declared provider closure')
    require(graphs['complete']['object_roles'] == ['caller'],
            'TLS completion unexpectedly gained an external provider dependency')
    return dict(schema='heptakernel.disk-init-tls-reachable-stack-graph.v1',
        entries=graphs, objects=bound_by_role, reached_object_count=len(combined_roles),
        reached_functions=sorted(combined_functions), object_roles=sorted(combined_roles),
        original_raw_reference=gate_inputs['original_raw_reference'],
        typed_record_count=17, real_external_relocations=8,
        raw_leaf_metadata_fabricated=False, all_actual_import_paths_analyzed=True,
        native_gate_admission_is_separate=True, guest_executions=0)


def prove(executable, physical_binding, native_build, *, expected_tls_kind=wiring.KIND):
    """Bound the complete original linked graph; no legacy TLS fallback exists."""
    require(expected_tls_kind == wiring.KIND, 'unsupported explicit TLS callback proof kind')
    expected_exit_kind, expected_callback_kind = KINDS[1], CALLBACK_KINDS[1]
    expected_nonblock_kind, expected_completion_kind = NONBLOCK_KINDS[1], COMPLETION_KINDS[1]
    source_before={str(path.relative_to(ROOT)):identity(path) for path in sorted(source_paths())}
    policy=load_policy();s=physical_binding['symbols']
    before_digest = input_digest(executable, physical_binding, native_build, expected_tls_kind)
    native.verify_build(native_build)
    actual_native_binding = native.linked_binding(native_build,
        executable['linked']['path'], executable['image']['path'])
    require(executable['executable_binding'] == actual_native_binding,
            'TLS executable binding differs from the complete reverified original graph')
    gate_inputs = native.mixed_gate_inventory(native_build)
    images,raw_images,rows=image_binding.bind_images(executable,s)
    symbols=bind_relevant_symbols(images,physical_binding,expected_exit_kind,expected_callback_kind,expected_nonblock_kind,expected_completion_kind)
    require(len(rows) == policy['total_native_objects'] == 102,
            'TLS syscall proof requires the complete 102-object image')
    symbols.update(wiring.bind_symbols(images, s))
    physical=bind_physical(images,physical_binding)
    spans,names,bound_text=image_binding.bind_native(images,rows,s)
    bound_objects=bind_original_objects(images,rows,s)
    require([row['object']['path'] for row in bound_objects] ==
            [str(Path(path).resolve()) for path in native_build['object_paths']] and
            [row['object']['sha256'] for row in bound_objects] == native_build['object_sha256'],
            'TLS syscall native order differs from original98 plus the exact four additions')
    capture_release=bind_capture_lock(rows,policy)
    setup=bind_setup(images,s)
    critical={}
    for name in ('native_vfs_syscall_gs','native_syscall_setup',BRIDGE_EXPORT):
        selected=[row for row in bound_objects if name in row['exports']]
        require(len(selected)==1, 'required syscall provider is not uniquely bound: '+name)
        critical[name]=selected[0]
    objdump_name=shutil.which('objdump')
    require(objdump_name is not None, 'objdump is required for syscall stack proof')
    objdump=Path(objdump_name).resolve()
    decoder_before=identity(objdump);python_before=identity(Path(sys.executable).resolve())
    section=images[0]['sections']['.text']
    start=s['syscall_callback'];end=section['address']+section['size']
    instructions=stack.decode(image_binding.section_bytes(images[0],start,end-start),start,objdump)
    capture=capture_entry(instructions,s)
    callback=wiring.bind_callback(images,s,capture,instructions,expected_callback_kind,expected_nonblock_kind)
    require(callback['tls_kind'] == expected_tls_kind, 'actual callback is not the explicit TLS route')
    tls_roots=wiring.physical_views(images,physical_binding,capture,callback)
    nonblock_roots=tls_roots['inherited_nonblock']
    exit_binding=bind_exit(images,s,expected_exit_kind)
    debt=callback['derived_before_native_call_bytes']
    require(debt == policy['expected_derived_callback_debt'] == 224 and
            capture['captured_frame_bytes'] == policy['captured_frame_bytes'] == 160 and
            capture['callback_entry_debt'] == policy['callback_entry_debt'] == 168 and
            callback['callback_local_bytes'] == policy['callback_save_and_alignment_bytes'] == 56,
            'actual capture and callback debts differ from the unchanged stack contract')
    completion_binding=completion.bind_transport(images,s,expected_kind=expected_completion_kind,
        callback_debt=debt,capture_return=capture['callback_return'],normal_entry=callback['normal_completion_entry'])
    completion_roots=completion.physical_views(s,[row for row in images[0]['segments'] if row['type']==1],
        physical_binding['resident_roots'])
    completion_object=None
    if completion_binding['call'] is not None:
        completion_object=completion.bind_native(images,rows,s)
    analyzer=stack.Analyzer(instructions,spans,s,-1,262144-debt)
    observer=None
    if callback['observer_call'] is not None:
        observer=analyzer.function(s[OBSERVER_EXPORT])
        require(observer['return_sites']>0, 'ordinary callback observer cannot return')
    nonblock_begin=nonblock_end=None;nonblock_object=None
    if callback['nonblock_begin_call'] is not None:
        selected=[row for row in bound_objects if any(name in row['exports'] for name in NONBLOCK_EXPORTS)]
        require(len(selected)==1 and set(selected[0]['exports'])==set(NONBLOCK_EXPORTS) and
                not selected[0]['relocations'], 'NONBLOCK entries do not share one whole closed native object')
        nonblock_object=selected[0]
        nonblock_begin=analyzer.function(s[NONBLOCK_EXPORTS[0]])
        nonblock_end=analyzer.function(s[NONBLOCK_EXPORTS[1]])
        require(nonblock_begin['return_sites']>0 and nonblock_end['return_sites']>0,
                'ordinary NONBLOCK entries cannot return')
    bridge=analyzer.function(s[BRIDGE_EXPORT])
    require(bridge['return_sites']>0, 'current bridge has no normal return to the terminal selector')
    publisher=None
    if exit_binding['call'] is not None:
        publisher=analyzer.function(s[PUBLISHER_EXPORT])
        require(publisher['return_sites']>0, 'ordinary exit publisher cannot return')
    finisher=None;completion_functions=[]
    if completion_binding['call'] is not None:
        finisher=analyzer.function(s[COMPLETION_EXPORT])
        require(finisher['return_sites']>0, 'ordinary callback finisher cannot return')
        first=completion_object['text_base'];last=first+completion_object['text_bytes']
        reached=set();pending=[s[COMPLETION_EXPORT]]
        while pending:
            address=pending.pop()
            if address in reached:continue
            require(first<=address<last, 'callback finish graph escapes its whole closed object')
            reached.add(address)
            function=analyzer.functions.get((address,'native'))
            require(function is not None, 'callback finish private function lacks an analyzed bound')
            pending.extend(call['target'] for call in function['calls'])
        completion_functions=sorted(reached)
    require(all(row is not None for row in (observer, nonblock_begin, nonblock_end, publisher, finisher)),
            'TLS image lost a required original callback, exit or completion owner')
    tls_graph = bind_tls_reachable_graph(analyzer, bound_objects, s, callback, gate_inputs)
    # A publication refusal reaches fatal_status on this same syscall stack,
    # without the hardware/stub/GPR debt of the separate IST1 fault path.
    require(image_binding.section_bytes(images[0],s['fatal_status'],1)==b'\xfa' and
            image_binding.section_bytes(images[0],s['halt_forever'],4)==bytes.fromhex('fa f4 eb fc'),
            'same-stack fail-stop envelope changed')
    fatal=analyzer.function(s['fatal_status'],'boot')
    require(fatal['return_sites']==0 and len(fatal['calls'])==1 and
            fatal['calls'][0]['address']==s['stop_report_call_site'] and
            fatal['calls'][0]['caller_debt']==16, 'same-stack stop-report envelope changed')
    stop_target=fatal['calls'][0]['target']
    require(names.get(stop_target) in ('native_disk_init_stop_report','native_disk_init_stop_start'),
            'same-stack refusal calls an unqualified stop target')
    reached=set();pending=[stop_target]
    while pending:
        address=pending.pop()
        if address in reached:continue
        reached.add(address)
        pending.extend(call['target'] for call in analyzer.functions[(address,'native')]['calls'])
    require(s['native_disk_init_stop_report'] in reached, 'same-stack refusal lost the original stop reporter')
    require(not analyzer.handoff_sites, 'syscall-exit native path reaches an unmodeled stack handoff')
    bounds=dict(capture_and_guard=capture['maximum_before_callback'],
        callback_prefix=debt,callback_observation=debt+(8+observer['bytes'] if observer else 0),
        nonblock_begin=debt+(8+nonblock_begin['bytes'] if nonblock_begin else 0),
        bridge_call=debt+8+bridge['bytes'],
        nonblock_end=debt+(8+nonblock_end['bytes'] if nonblock_end else 0),
        terminal_publication=debt+(8+publisher['bytes'] if publisher else 0),
        normal_completion=debt+(8+finisher['bytes'] if finisher else 0),
        same_stack_fail_stop=debt+fatal['bytes'],
        tls_owner_enter=debt+8+tls_graph['entries']['owner_enter']['transitive_bound_bytes'],
        tls_dispatch=debt+8+tls_graph['entries']['dispatch']['transitive_bound_bytes'],
        tls_complete=debt+8+tls_graph['entries']['complete']['transitive_bound_bytes'])
    maximum=max(bounds.values())
    required=maximum*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    require(required<=262144, 'syscall stack lacks the unchanged transitive-bound margin')
    require(identity(objdump)==decoder_before and identity(Path(sys.executable).resolve())==python_before,
            'syscall proof decoder/interpreter changed')
    require({str(path.relative_to(ROOT)) for path in source_paths()}==set(source_before),
            'syscall checker input inventory changed')
    for relative,receipt in source_before.items():
        require(identity(ROOT/relative)==receipt, 'syscall checker/source/policy changed during proof')
    for row in bound_objects:
        require(identity(row['object']['path'])==row['object'], 'native object changed during syscall proof')
    for key,raw in zip(('linked','image'),raw_images,strict=True):
        require(Path(executable[key]['path']).read_bytes()==raw, 'syscall image changed during proof')
    native.verify_build(native_build)
    require(input_digest(executable, physical_binding, native_build, expected_tls_kind) == before_digest,
            'TLS syscall input receipt changed during proof')
    functions=[dict(row,name=names.get(address,'fatal_status' if address==s['fatal_status'] else 'function@'+hex(address)))
        for (address,mode),row in sorted(analyzer.functions.items())]
    return dict(schema=SCHEMA,status='PASS',
        proof_kind='complete-linked-static-stack-and-custody',
        expected_tls_kind=expected_tls_kind,actual_tls_kind=callback['tls_kind'],
        tls_owner_enter_transitive_bound_bytes=tls_graph['entries']['owner_enter']['transitive_bound_bytes'],
        tls_dispatch_transitive_bound_bytes=tls_graph['entries']['dispatch']['transitive_bound_bytes'],
        tls_complete_transitive_bound_bytes=tls_graph['entries']['complete']['transitive_bound_bytes'],
        tls_reachable_graph=tls_graph,tls_physical_binding=tls_roots,
        tls_complete_native_binding=actual_native_binding,tls_mixed_gate_inputs=gate_inputs,
        tls_added_top_level_call_sites=3,total_top_level_call_sites=30,
        preserved_original_native_objects=98,added_native_objects=4,
        original_syscall_checker_unchanged=True,explicit_independent_tls_analyzer=True,
        canonical_checker_mutated_or_monkeypatched=False,
        unresolved_import_cost_assumed_zero=False,tls_standalone_bounds_reused=False,
        native_mixed_prelink_gate_separately_required=True,native_mixed_prelink_gate_qualified=False,
        original_boot_fault_irq_proofs_separately_required=True,
        current_task_authority_proved=False,default158_qualified=False,
        unknown_arch_prctl_options_compatibility='HOLD',
        scope=policy['scope'],expected_exit_kind=expected_exit_kind,actual_exit_kind=exit_binding['kind'],
        expected_callback_kind=expected_callback_kind,actual_callback_kind=callback['observation_kind'],
        expected_nonblock_kind=expected_nonblock_kind,actual_nonblock_kind=callback['nonblock_kind'],
        expected_completion_kind=expected_completion_kind,actual_completion_kind=completion_binding['kind'],
        baseline_runtime_verification_required=True,configured_stack_bytes=262144,evaluated_stack_bytes=262144,
        hardware_stack_bytes=0,initial_stack_bytes=debt,initial_stack_bytes_derived_from_actual_instructions=True,
        captured_frame_bytes=capture['captured_frame_bytes'],callback_entry_debt=capture['callback_entry_debt'],
        callback_local_bytes=callback['callback_local_bytes'],
        observer_transitive_bound_bytes=observer['bytes'] if observer else 0,
        nonblock_begin_transitive_bound_bytes=nonblock_begin['bytes'] if nonblock_begin else 0,
        bridge_transitive_bound_bytes=bridge['bytes'],
        nonblock_end_transitive_bound_bytes=nonblock_end['bytes'] if nonblock_end else 0,
        publisher_transitive_bound_bytes=publisher['bytes'] if publisher else 0,
        completion_transitive_bound_bytes=finisher['bytes'] if finisher else 0,
        fatal_transitive_bound_bytes=fatal['bytes'],component_bounds=bounds,
        maximum_stack_bytes=maximum,required_stack_bytes=required,
        minimum_capacity_multiple=3,additional_reserve_bytes=4096,unused_stack_bytes=262144-maximum,
        syscall_stack_address=s['syscall_stack'],syscall_top_address=s['syscall_top'],
        entry=capture,callback=callback,exit_binding=exit_binding,msr_setup=setup,
        capture_release=capture_release,critical_original_providers=critical,
        physical_binding=physical,relevant_symbol_binding=symbols,
        nonblock_physical_binding=nonblock_roots,nonblock_whole_native_object=nonblock_object,
        completion_binding=completion_binding,completion_physical_binding=completion_roots,
        completion_whole_native_object=completion_object,completion_reachable_functions=completion_functions,
        sequential_native_call_peaks_combined_by_maximum=True,
        native_regions=len(spans),complete_native_text_binding=bound_text,
        complete_raw_object_binding=bound_objects,all_original_objects_reread=True,
        complete_loaded_text_sha256=sha(section['data']),
        actual_PT_LOAD_bytes_bound=True,native_rows_equal_in_both_images=True,
        functions=functions,reachable_functions=len(functions),
        native_reachable_instructions=len(analyzer.decoded_reachable),
        synchronous_trap_sites=sorted(analyzer.trap_sites),further_exception_is_precondition_violation=True,
        explicit_resolved_indirect_callbacks=1,unresolved_indirect_calls=0,recursive_calls=0,
        unknown_instructions=0,unknown_stack_mutations=0,inconsistent_stack_merges=0,
        all_reachable_native_calls_analyzed=True,return_addresses_included=True,
        unchanged_boot_and_fault_analyzer=True,old_stack_reservations_unchanged=True,
        raw_frame_root_preserves_parent_call_frame=True,
        same_stack_fail_stop_bound=True,original_stop_report_reachable=True,
        normal_callback_ret_bound=True,normal_callback_returned_frame_address=s['syscall_top']-160,
        normal_callback_status_is_not_architectural_return=True,
        completion_standalone_bound_reused=False,post_callback_architectural_return_qualified=False,
        ordinary_user_return_qualified=False,irq_or_nested_entry_qualified=False,
        fred_or_shadow_stack_qualified=False,runtime_qualified=False,guest_executions=0,
        privileged_host_executions=0,changed_image_executions=0,full_linux_acceptance='HOLD',
        preconditions=policy['preconditions'],limitations=policy['limitations'],
        images={key:executable[key] for key in ('linked','image')},
        decoder=decoder_before,interpreter=python_before,source_inputs=source_before,
        checker=source_before[str(Path(__file__).resolve().relative_to(ROOT))],
        policy=source_before[str(POLICY.relative_to(ROOT))],all_inputs_reread=True)




def qualify(native_report, link_report, physical_report):
    """Read only complete original reports and images; do not build or boot."""
    paths = dict(native=Path(native_report).resolve(), link=Path(link_report).resolve(),
                 physical=Path(physical_report).resolve())
    before = {name: identity(path) for name, path in paths.items()}
    reports = {name: json.loads(path.read_bytes()) for name, path in paths.items()}
    result = prove(reports['link'], reports['physical'], reports['native'])
    require({name: identity(path) for name, path in paths.items()} == before,
            'TLS stack input report changed during qualification')
    result.update(input_reports=before, input_reports_reread=True,
                  complete_runtime_verification_is_separate=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--link-report', type=Path, required=True)
    parser.add_argument('--physical-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = dict(schema=SCHEMA, status='FAIL', runtime_qualified=False,
        default158_qualified=False, guest_executions=0, privileged_host_executions=0,
        changed_image_executions=0, full_linux_acceptance='HOLD')
    try:
        result = qualify(args.native_report, args.link_report, args.physical_report)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps({name: result[name] for name in (
        'status', 'actual_tls_kind', 'initial_stack_bytes',
        'tls_owner_enter_transitive_bound_bytes', 'tls_dispatch_transitive_bound_bytes',
        'tls_complete_transitive_bound_bytes', 'maximum_stack_bytes',
        'required_stack_bytes', 'configured_stack_bytes', 'native_regions',
        'native_mixed_prelink_gate_qualified', 'runtime_qualified', 'guest_executions')}))


if __name__ == '__main__':
    main()
