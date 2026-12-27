"""Bind native callback dispatch, its original finish provider, and normal RET."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-dispatch stack qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import check_disk_init_syscall_exit_stack as prior
import disk_init_callback_dispatch_build_support as component

stack,image_binding=prior.stack,prior.image_binding
sha,identity,require=prior.sha,prior.identity,prior.require
EXPORT,PROVIDER=component.EXPORT,component.PROVIDER
SCHEMA='heptakernel.disk-init-callback-dispatch-stack-proof.v1'
POLICY=ROOT/'compatibility/disk-init-callback-dispatch-stack-abi.json'
LABELS={'callback_dispatch_guard_return','callback_finish_restore_frame_site',
        'callback_finish_restore_return','callback_finish_return_end',EXPORT,PROVIDER}


def source_paths(*,launch=False,callback_exit=False,frame=False,frame_observe=False,prepared=False,entrycall=False,ingress=False,framevector=False):
    return set(prior.source_paths(callback_kind='native-dispatch',launch=launch,callback_exit=callback_exit,frame=frame,frame_observe=frame_observe,prepared=prepared,entrycall=entrycall,ingress=ingress,framevector=framevector))|set(component.source_paths())|{
        Path(__file__).resolve(),POLICY,ROOT/'tests/test_disk_init_callback_dispatch_stack.py'}


def load_policy():
    policy=json.loads(POLICY.read_bytes())
    require(policy['schema']=='heptakernel.disk-init-callback-dispatch-stack-abi.v1',
            'unknown callback-dispatch stack policy')
    require(policy['scope']=='single-BSP normal SYSCALL callback dispatch through RET to native capture',
            'callback-dispatch scope changed')
    require((policy['syscall_stack_bytes'],policy['minimum_capacity_multiple'],
             policy['additional_reserve_bytes'],policy['expected_callback_debt'])==
            (262144,3,4096,224), 'callback-dispatch stack reservation or margin changed')
    require(policy['required_exit_kind']==prior.KINDS[1] and
            policy['required_observation_kind']==prior.CALLBACK_KINDS[1] and
            policy['required_dispatch_kind']==prior.DISPATCH_KINDS[1],
            'callback-dispatch proof kind changed')
    binding=component.source_binding();contract=binding['contract']
    require(policy['source_sha256']==binding['source']['sha256'] and
            policy['provider_source_sha256']==contract['provider_source_sha256'],
            'callback-dispatch or original-provider source pin changed')
    require(policy['export']==EXPORT and policy['provider']==PROVIDER and
            policy['root_bytes']==[160,512] and policy['machine_argument_words']==6,
            'callback-dispatch root or scalar ABI changed')
    require((policy['bridge_classification_bits'],policy['terminal_action_bits'],policy['terminal_action'])==
            (32,64,16), 'bridge classification or full-width terminal action changed')
    require(policy['bridge_classification_bits']==contract['bridge_classification_bits'] and
            policy['terminal_action']==contract['terminal_action'] and
            contract['terminal_action_requires_exact_u64_match_in_caller'] is True,
            'callback-dispatch stack policy differs from the HIA status contract')
    require(policy['epilogue_pop_order']==list(reversed(prior.SAVED)),
            'callback-dispatch saved-register order changed')
    for name in ('restore_captured_frame_to_rax','full_u64_status_guard',
                 'existing_terminal_exit_proof_required','original_finish_provider_shared','all_native_objects_bound'):
        require(policy[name] is True, 'missing callback-dispatch obligation: '+name)
    for name in ('ordinary_user_return_qualified','irq_or_nested_entry_qualified',
                 'runtime_qualified','privileged_host_execution'):
        require(policy[name] is False, 'unsupported callback-dispatch credit: '+name)
    require(policy['guest_executions']==0 and policy['full_linux_acceptance']=='HOLD',
            'unexpected callback-dispatch execution credit')
    return policy,binding


def bind_restore(images,s,previous,*,frame_observe=False):
    require(len(images)==2 and [image['bits'] for image in images]==[64,32],
            'callback-dispatch return requires both ELF64 and ELF32 text bindings')
    require(LABELS<=set(s), 'missing callback-dispatch normal-return symbols')
    for image in images:
        require(LABELS<=set(image['symbols']) and all(
            image['symbols'][name]['value']==s[name] and
            image['symbols'][name]['section']==image['sections']['.text']['index']
            for name in LABELS), 'callback-dispatch normal-return symbol differs from actual ELF')
    dispatch=previous['callback']['dispatch_transport']
    require(previous['actual_dispatch_kind']==prior.DISPATCH_KINDS[1] and
            previous['callback']['refusal_branch']['target']==s['fatal_status'],
            'normal-return proof lacks native dispatch and the complete refusal guard')
    base=s['callback_finish_restore_frame_site']
    require(base==s['callback_dispatch_guard_return']==dispatch['end'],
            'frame restoration is not adjacent to dispatch success')
    code,parts,emit,rip=prior.sequence(base)
    paired='callback_framepair_site' in s
    if paired:
        require(frame_observe and dispatch.get('action_register')=='rdx' and
                dispatch.get('frame_or_diagnostic_register')=='rax' and
                len(previous['callback']['result_reads'])==2, 'missing paired callback recovery')
        slot=None
    else:
        slot=s['callback_recovery_slot' if frame_observe else 'captured_frame']
        rip('restore_frame',bytes.fromhex('48 8b 05'),slot)
    require(base+len(code)==s['callback_finish_restore_return'],
            'callback-dispatch frame reload boundary changed')
    debt=previous['initial_stack_bytes']-previous['callback'].get('ingress_stack_bytes',0)
    emit('restore_alignment',bytes.fromhex('48 83 c4 08'),stack_change=-8);debt-=8
    direct='callback_direct_site' in s
    if direct:
        require(paired and previous['callback']['direct_frame']['omitted_saves']==list(prior.SAVED)
                and previous['callback']['direct_frame']['call_debt']==176 and debt==168,
                'unverified callee saves on direct return')
    saved=() if direct else prior.SAVED
    for register in reversed(saved):
        index=stack.REG64.index(register)
        raw=(b'\x41' if index>=8 else b'')+bytes([0x58+index%8])
        emit('pop_'+register,raw,stack_change=-8);debt-=8
    require(debt==previous['callback_entry_debt'], 'callback dispatch epilogue changed entry RSP')
    emit('callback_ret',b'\xc3',stack_change=-8);debt-=8
    require(debt==previous['captured_frame_bytes'], 'callback dispatch RET changed captured-frame RSP')
    require(base+len(code)==s['callback_finish_return_end']==s['trap_0' if 'callback_halt_site' in s else 'process_exit'],
            'unbound bytes remain after callback-dispatch RET')
    for image in images:
        require(image_binding.section_bytes(image,base,len(code))==code,
                'callback-dispatch frame restoration or saved-register epilogue changed')
    return dict(site=base,end=base+len(code),bytes=len(code),hex=code.hex(),parts=parts,
        returned_frame_register='rax',captured_slot=slot,
        captured_frame_address=s['syscall_top']-160,callback_entry_debt_after_epilogue=previous['callback_entry_debt'],
        stack_debt_after_ret=debt,epilogue_pop_order=list(reversed(saved)),
        captured_frame_reloaded_after_zero_status=not paired,original_saved_register_restore=not direct)


def prove(executable,physical_binding,*,launch=False,callback_exit=False,usercopy_sha256=None,frame_observe=False,prepared=False,entrycall=False,ingress=False,framevector=False):
    frame=usercopy_sha256 is not None
    before={str(path.relative_to(ROOT)):identity(path) for path in sorted(source_paths(launch=launch,callback_exit=callback_exit,frame=frame,frame_observe=frame_observe,prepared=prepared,entrycall=entrycall,ingress=ingress,framevector=framevector))}
    policy,binding=load_policy()
    input_hash=sha(json.dumps(dict(executable=executable,physical=physical_binding),
                              sort_keys=True,separators=(',',':')).encode())
    previous=prior.prove(executable,physical_binding,
        expected_exit_kind=policy['required_exit_kind'],
        expected_callback_kind=policy['required_observation_kind'],
        callback_kind='native-dispatch',launch=launch,callback_exit=callback_exit,usercopy_sha256=usercopy_sha256,frame_observe=frame_observe,prepared=prepared,entrycall=entrycall,ingress=ingress,framevector=framevector)
    require(previous['status']=='PASS' and
            previous['dispatch_complete_original_provider_chain_bound'] is True and
            previous['return_addresses_included'] is True,
            'callback-dispatch predecessor lacks the complete native stack proof')
    import framecall_contract as frame_contract
    fixed=frame_contract.resident(physical_binding['symbols'])
    views='resident_views' if fixed else 'framevector_reads'
    require(framevector == (views in previous['callback']) and
            (not framevector or len(previous['callback'][views])==5) and
            (not fixed or len(previous['callback']['refusal_views'])==4),
            'frame vector proof differs')
    spills=previous['callback'].get('ingress_stack_bytes',0)
    omitted=8*len(previous['callback'].get('direct_frame',{}).get('omitted_saves',[]))
    tail='callback_transfer_site' in physical_binding['symbols']
    dispatch_word=0 if tail else 8
    require(omitted==(48 if tail or 'callback_direct_site' in physical_binding['symbols'] else 0) and
            spills==(16 if ingress else 0) and previous['initial_stack_bytes']-spills+omitted+(8 if tail else 0)==policy['expected_callback_debt'],
            'derived callback-dispatch stack debt changed')
    symbols=physical_binding['symbols']
    images,raw_images,rows=image_binding.bind_images(executable,symbols)
    if tail:
        import disk_init_frame_transfer as transfer
        transport=transfer.restore(images,symbols,previous)
    else:
        transport=bind_restore(images,symbols,previous,frame_observe=frame_observe)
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
    peak=previous['initial_stack_bytes']+dispatch_word+previous['dispatch_transitive_bound_bytes']
    require(peak==previous['dispatch_peak_stack_bytes'], 'dispatch transitive stack contribution changed')
    bounds=dict(previous['component_bounds'],normal_callback_completion=peak)
    maximum=max(bounds.values())
    required=maximum*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    require(required<=policy['syscall_stack_bytes'], 'callback-dispatch stack margin exhausted')
    require(set(before)=={str(path.relative_to(ROOT)) for path in source_paths(launch=launch,callback_exit=callback_exit,frame=frame,frame_observe=frame_observe,prepared=prepared,entrycall=entrycall,ingress=ingress,framevector=framevector)},
            'callback-dispatch source inventory changed')
    for name,receipt in before.items():
        require(identity(ROOT/name)==receipt, 'callback-dispatch source changed during proof: '+name)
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
        finish_peak_stack_bytes=peak if callback_exit else previous['initial_stack_bytes']+8+provider_call['bound'],
        dispatch_provider_call=provider_call,return_addresses_included=True,
        dispatch_call_return_bytes=dispatch_word,finish_provider_call_return_bytes=8,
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
            ('The paired result carries the validated frame on resume and diagnostic on refusal.'
             if tail or 'callback_framepair_site' in symbols else
             'The captured-frame slot stays unchanged between observer, bridge, dispatch and reload.'),
            'The original bridge preserves caller-owned frame and runtime roots on its normal path.'],
        limitations=[
            'The bound ends at callback RET; native frame validation and IRET to CPL3 are separate.',
            'Stack depth and exact transport do not establish compiler correctness or memory safety.',
            'Further faults, IRQ/NMI, nested entry, SMP and reentrant ownership are outside this proof.'],
        images={name:executable[name] for name in ('linked','image')},
        source_inputs=before,policy=before[str(POLICY.relative_to(ROOT))],
        decoder=previous['decoder'],interpreter=previous['interpreter'])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    import build_disk_init_runtime as runtime
    report=dict(schema=SCHEMA,status='FAIL',runtime_qualified=False,
                guest_executions=0,full_linux_acceptance='HOLD')
    try:
        raw=args.runtime_report.read_bytes()
        built=runtime.verify_runtime(args.runtime_report)
        report=prove(built['executable'],built['physical_binding'])
        require(args.runtime_report.read_bytes()==raw, 'runtime report changed during dispatch qualification')
        for name,receipt in built['source_inputs'].items():
            require(identity(ROOT/name)==receipt, 'runtime source changed during dispatch qualification')
            require(sha((Path(built['output'])/'inputs'/name).read_bytes())==receipt['sha256'],
                    'retained runtime source changed during dispatch qualification')
        for receipt in built['tools'].values():
            require(identity(receipt['path'])==receipt, 'runtime tool changed during dispatch qualification')
        report.update(original_runtime_verified=True,runtime_report=identity(args.runtime_report),
                      original_runtime_source_and_tool_receipts_reread=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({key:report[key] for key in ('status','dispatch_transitive_bound_bytes',
        'maximum_stack_bytes','required_stack_bytes','configured_stack_bytes')}))


if __name__=='__main__':main()
