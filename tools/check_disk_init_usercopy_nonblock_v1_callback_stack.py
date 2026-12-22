#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve the full original dispatcher/RET proof after the new full-bridge proof.

The original module, dispatcher, finish provider and every original condition
remain unchanged. Only the preceding syscall proof selects the new entry.
"""
from __future__ import annotations
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('User-view NONBLOCK callback proof requires assertions')
import check_disk_init_callback_dispatch_stack as original
import check_disk_init_usercopy_nonblock_v1_stack as selected_syscall
import author_disk_init_usercopy_nonblock_v1_runtime as author
author.check_originals()
prior,component=original.prior,original.component
stack,image_binding=original.stack,original.image_binding
sha,identity,require=original.sha,original.identity,original.require
json=original.json
EXPORT,PROVIDER,POLICY=original.EXPORT,original.PROVIDER,original.POLICY
load_policy,bind_restore=original.load_policy,original.bind_restore
SCHEMA='heptakernel.disk-init-usercopy-nonblock-v1-callback-stack-proof.v1'


def source_paths():
    return set(original.source_paths()) | set(selected_syscall.source_paths(callback_kind='native-dispatch')) | {
        Path(__file__).resolve(),Path(author.__file__).resolve(),author.BOOT,author.LINKER}


def prove(executable,physical_binding):
    before={str(path.resolve()):identity(path) for path in sorted(source_paths())}
    policy,binding=load_policy()
    input_hash=sha(json.dumps(dict(executable=executable,physical=physical_binding),
                              sort_keys=True,separators=(',',':')).encode())
    previous=selected_syscall.prove(executable,physical_binding,
        expected_exit_kind=policy['required_exit_kind'],
        expected_callback_kind=policy['required_observation_kind'],
        callback_kind='native-dispatch')
    require(previous['status']=='PASS' and
            previous['dispatch_complete_original_provider_chain_bound'] is True and
            previous['return_addresses_included'] is True,
            'callback-dispatch predecessor lacks the complete native stack proof')
    require(previous['initial_stack_bytes']==policy['expected_callback_debt'],
            'derived callback-dispatch stack debt changed')
    symbols=physical_binding['symbols']
    images,raw_images,rows=image_binding.bind_images(executable,symbols)
    transport=bind_restore(images,symbols,previous)
    owners=prior.bind_dispatch_objects(previous['complete_raw_object_binding'],symbols)
    caller,provider=owners[EXPORT],owners[PROVIDER]
    provider_functions=[row for row in previous['functions'] if row['name']==PROVIDER]
    require(len(provider_functions)==1 and provider_functions[0]['return_sites']>0,
            'original finish provider lacks a bound ordinary return')
    provider_call=previous['dispatch_provider_call']
    require(provider_call['target']==symbols[PROVIDER] and
            provider_call['bound']==provider_call['caller_debt']+8+provider_functions[0]['bytes'] and
            provider_call['bound']<=previous['dispatch_transitive_bound_bytes'],
            'dispatch finish-provider frame or return-address cost changed')
    peak=previous['initial_stack_bytes']+8+previous['dispatch_transitive_bound_bytes']
    require(peak==previous['dispatch_peak_stack_bytes'], 'dispatch transitive stack contribution changed')
    bounds=dict(previous['component_bounds'],normal_callback_completion=peak)
    maximum=max(bounds.values())
    required=maximum*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    require(required<=policy['syscall_stack_bytes'], 'callback-dispatch stack margin exhausted')
    require(set(before)=={str(path.resolve()) for path in source_paths()},
            'callback-dispatch source inventory changed')
    for name,receipt in before.items():
        require(identity(Path(name))==receipt, 'callback-dispatch source changed during proof: '+name)
    for row in previous['complete_raw_object_binding']:
        require(identity(row['object']['path'])==row['object'], 'callback-dispatch native input changed')
    for receipt in (previous['decoder'],previous['interpreter']):
        require(identity(receipt['path'])==receipt, 'callback-dispatch analysis tool changed')
    for key,raw in zip(('linked','image'),raw_images,strict=True):
        require(Path(executable[key]['path']).read_bytes()==raw, 'callback-dispatch image changed')
    require(input_hash==sha(json.dumps(dict(executable=executable,physical=physical_binding),
            sort_keys=True,separators=(',',':')).encode()), 'callback-dispatch proof input changed')
    return dict(schema=SCHEMA,status='PASS',scope=policy['scope'],
        callback_kind='native-dispatch',
        baseline_runtime_verification_required=True,
        terminal_exit_proof_sha256=sha(json.dumps(previous,sort_keys=True,separators=(',',':')).encode()),
        callback_dispatch_transport_bound=True,original_finish_provider_shared=True,
        captured_frame_return_restored=True,dispatch_transport=previous['callback']['dispatch_transport'],
        transport=transport,source_binding=binding,complete_original_objects={EXPORT:caller,PROVIDER:provider},
        configured_stack_bytes=policy['syscall_stack_bytes'],initial_stack_bytes=previous['initial_stack_bytes'],
        dispatch_transitive_bound_bytes=previous['dispatch_transitive_bound_bytes'],
        dispatch_peak_stack_bytes=peak,finish_transitive_bound_bytes=provider_functions[0]['bytes'],
        finish_peak_stack_bytes=previous['initial_stack_bytes']+8+provider_call['bound'],
        dispatch_provider_call=provider_call,return_addresses_included=True,
        dispatch_call_return_bytes=8,finish_provider_call_return_bytes=8,
        component_bounds=bounds,maximum_stack_bytes=maximum,required_stack_bytes=required,
        minimum_capacity_multiple=policy['minimum_capacity_multiple'],
        additional_reserve_bytes=policy['additional_reserve_bytes'],
        remaining_stack_bytes=policy['syscall_stack_bytes']-maximum,
        native_regions=previous['native_regions'],complete_native_text_binding=previous['complete_native_text_binding'],
        native_reachable_instructions=previous['native_reachable_instructions'],
        ordinary_callback_ret_bound=True,ordinary_user_return_qualified=False,
        irq_or_nested_entry_qualified=False,runtime_qualified=False,guest_executions=0,
        privileged_host_executions=0,changed_image_executions=0,full_linux_acceptance='HOLD',
        terminal_exit_policy_unchanged=True,legacy_selector_mode_explicit=True,
        unchanged_boot_and_fault_policies=True,all_inputs_reread=True,
        preconditions=prior.load_policy()['preconditions'][:6]+[
            'The captured-frame slot stays unchanged between observer, bridge, dispatch and reload.',
            'The original bridge preserves caller-owned frame and runtime roots on its normal path.'],
        limitations=[
            'The bound ends at callback RET; native frame validation and IRET to CPL3 are separate.',
            'Stack depth and exact transport do not establish compiler correctness or memory safety.',
            'Further faults, IRQ/NMI, nested entry, SMP and reentrant ownership are outside this proof.'],
        images={name:executable[name] for name in ('linked','image')},
        source_inputs=before,policy=before[str(POLICY.resolve())],
        decoder=previous['decoder'],interpreter=previous['interpreter'])
