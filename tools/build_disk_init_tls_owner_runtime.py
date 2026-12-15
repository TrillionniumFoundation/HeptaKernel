#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Require all static gates for the separate 103-object owner-aware timer image.

The ordinary mixed-object verifier is the only new executable subject.
Provider objects are never loaded; no guest runs. All original runtime
sources, matrices, producers, metadata contracts and stack budgets remain.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS owner runtime static custody requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_tls_runtime as prior
import disk_init_tls_timer_runtime_build_support as native
import disk_init_tls_timer_binding as wiring
import check_disk_init_tls_owner_syscall_stack as syscall_stack
import check_disk_init_tls_owner_irq_stack as irq_stack

original,mixed_gate = prior.original,prior.mixed_gate
sha,identity,elf = native.sha,native.identity,native.image_elf
write_json = original.write_json
command_custody,manifest,verify_manifest = prior.command_custody,prior.manifest,prior.verify_manifest
DOC = ROOT/'docs/native-disk-init-tls-owner-runtime-static.md'
STATIC_WORKFLOW = ROOT/'.github/workflows/native-hia-tls-owner-runtime-static.yml'
SCHEMA = 'heptakernel.disk-init-tls-owner-runtime-static.v1'
EXTRA_ARGUMENTS = prior.EXTRA_ARGUMENTS
PUBLICATION_REPLACEMENTS = dict(native_boot_policy_binding='boot_policy_binding',
                               native_timer_binding='timer_start_binding')


def source_paths():
    return sorted(set(prior.source_paths()) | set(native.source_paths()) |
        set(wiring.source_paths()) | set(syscall_stack.source_paths()) |
        set(irq_stack.source_paths()) | {Path(__file__).resolve(),DOC,STATIC_WORKFLOW})


def source_contract():
    inherited=prior.source_contract()
    assert len(original.CALLS)==27 and len(prior.PRESERVED_BINDINGS)==30
    assert set(PUBLICATION_REPLACEMENTS)<=set(prior.PRESERVED_BINDINGS)
    assert all(callable(getattr(wiring,name)) for name in PUBLICATION_REPLACEMENTS.values())
    return dict(inherited_102_source_contract=inherited,timer_source_binding=wiring.source_binding(),
        independent_candidate_workflow=identity(STATIC_WORKFLOW),
        original_regression_workflow=identity(prior.OLD_WORKFLOW),
        original_make=identity(ROOT/'tools/disk_init_runtime.mk'),
        original_runtime_binding_functions=prior.PRESERVED_BINDINGS,
        exact_publication_target_replacements=PUBLICATION_REPLACEMENTS,
        same_complete_tls_callback_byte_contract=True,
        old_checkers_policies_providers_and_default_assembly_unchanged=True,
        original_regression_execution_credit_inherited=False)


def remaining_runtime_blockers():
    return [dict(id='owner-aware-timer-needs-normal-CPL3-qualification',status='OPEN',
        original_zero_GS_timer_blocker=prior.timer_gs_blocker(),
        candidate_source=identity(wiring.component.SOURCE),selected_adapter=wiring.ADAPTER,
        static_contract=wiring.KIND,complete_IF_and_publication_checks_required=True,
        actual_FMASK_GS_owner_authority_and_IRQ_delivery_qualified=False,
        current_task_registry_or_arbitrary_user_selectors_qualified=False,
        nonzero_SET_GS_timer_runtime_qualified=False,default158_qualified=False,
        unknown_arch_prctl_options_compatibility='HOLD',
        successful_exec_transition_compatibility='HOLD',
        source_contract_is_not_runtime_behavior=True,
        no_original_timer_gate_or_stack_budget_weakened=True)]


def require_gate(report,built):
    native.verify_build(built)
    prefix=native.read_preserved_runtime(built)
    prior.require_gate(report,prefix)
    assert native.base.mixed_gate_inventory(prefix)['object_count']==7
    return report


def assembly_targets():
    targets=set(original.CALLS.values()) | set(wiring.prefix.EXPORTS) | {wiring.PROVIDER}
    assert len(targets)==31
    return targets


def call_bindings(executable,physical,callback,adapter):
    calls=prior.call_bindings(executable,physical,callback)
    assert len(calls)==30
    edge=adapter['call']
    assert edge['return_site']==edge['address']+5 and edge['target_name']==wiring.PROVIDER
    assert edge['target']==physical['symbols'][wiring.PROVIDER]
    observed=[]
    for name in ('linked','image'):
        final=elf(Path(executable[name]['path']).read_bytes())
        raw=native.disk.block.section_bytes_at(final,edge['address'],5)
        assert len(raw)==5 and raw[0]==0xe8
        assert edge['return_site']+int.from_bytes(raw[1:],'little',signed=True)==edge['target']
        observed.append(raw)
    assert observed[0]==observed[1] and 'tls_timer_irq' not in calls
    calls['tls_timer_irq']=dict(call_site=edge['address'],return_site=edge['return_site'],
        target=edge['target'],target_symbol=wiring.PROVIDER,bytes_hex=observed[0].hex(),sha256=sha(observed[0]))
    assert len(calls)==31
    return calls


def static_bindings(executable,physical,built,gate):
    require_gate(gate,built)
    native.verify_executable(built,executable)
    assert original.physical_binding(executable['linked']['path'])==physical
    prefix,timer=native.read_preserved_runtime(built),native.read_timer(built)
    linked,image,symbols=executable['linked']['path'],executable['image']['path'],physical['symbols']
    assert built['resource_profile']==original.resource_layout.terminal_binding(original.resource_layout.ARENA_PROFILE)
    retained={}
    for name,function in prior.PRESERVED_BINDINGS.items():
        if name in PUBLICATION_REPLACEMENTS:
            retained[name]=getattr(wiring,PUBLICATION_REPLACEMENTS[name])(linked,image,symbols)
        else:
            retained[name]=getattr(original,function)(linked,image,symbols)
    assert set(retained)==set(prior.PRESERVED_BINDINGS)
    boot=original.boot_stack.prove(executable,symbols)
    fault=original.fault_stack.prove(executable,physical)
    irq=irq_stack.prove(executable,physical,prefix,timer)
    # The IRQ observer mandates the complete 103-row syscall proof before IF exclusion.
    syscall=irq['complete_syscall_stack_proof']
    assert syscall['schema']==syscall_stack.SCHEMA
    assert boot['status']==fault['status']==syscall['status']==irq['status']=='PASS'
    assert boot['candidate_only'] is False and boot['configured_stack_bytes']==65536
    assert fault['actual_publication_kind']=='hia-fault-publish-v1'
    assert fault['fatal_path_kind']=='hia-stop-start-v1' and fault['configured_stack_bytes']==16384
    assert syscall['actual_tls_kind']==wiring.prefix.KIND
    assert syscall['actual_completion_kind']=='hia-callback-finish-v1'
    assert syscall['tls_physical_binding']['owner']['context_offset']==119200
    assert syscall['complete_image_inventory_is_103']
    assert syscall['predecessor_proof_not_called_with_partial_inventory']
    assert syscall['timer_adapter_not_reachable_from_syscall']
    assert irq['kind']==wiring.KIND and irq['configured_stack_bytes']==262144
    assert irq['complete_syscall_native_inventory_claim_is_exactly_103']
    assert irq['conditional_syscall_IF_exclusion']['complete_syscall_inventory']==103
    assert irq['conditional_syscall_IF_exclusion']['no_native_or_callback_IF_enable_before_final_iret']
    assert irq['maximum_stack_bytes']==max(168,184+irq['provider_transitive_bound_bytes'])
    for proof in (boot,fault,syscall,irq):
        assert proof['native_regions']==103 and proof['runtime_qualified'] is False
        assert proof['minimum_capacity_multiple']==3 and proof['additional_reserve_bytes']==4096
        assert proof['required_stack_bytes']==proof['maximum_stack_bytes']*3+4096
        assert proof['required_stack_bytes']<=proof['configured_stack_bytes']
        assert proof['images']=={key:executable[key] for key in ('linked','image')}
    assert fault['capture_physical_binding']==physical['native_fault_publish_containment']
    assert syscall['completion_physical_binding']==physical['native_callback_finish_containment']
    assert syscall['completion_whole_native_object']['object']['sha256']==built['callback_finish']['caller']['object_sha256']
    assert syscall['normal_callback_ret_bound']
    assert syscall['completion_binding']['derived_before_ret_bytes']==168
    assert syscall['completion_binding']['derived_after_ret_bytes']==160
    publication=irq['callback_publication_binding']
    assert publication==syscall['timer_publication_binding']
    assert publication['original_boot_policy_with_one_callback_word']==retained['native_boot_policy_binding']
    assert publication['original_timer_start_transport']==retained['native_timer_binding']
    calls=call_bindings(executable,physical,syscall['callback'],irq['adapter'])
    return dict(original_control_bindings=retained,native_call_binding=calls,
        complete_tls_callback_binding=syscall['callback'],
        complete_tls_physical_binding=syscall['tls_physical_binding'],
        complete_timer_publication_binding=publication,
        complete_timer_physical_binding=irq['physical_binding'],
        conditional_callback_IF_exclusion=irq['conditional_syscall_IF_exclusion'],
        changed_adjacency_replacements={name:dict(versioned_contract=wiring.prefix.KIND,
            exact_callback_byte_binding=syscall['callback'],
            original_operation_and_argument_obligations_retained=True)
            for name in prior.REPLACED_CALLBACK_BINDINGS},
        publication_replacements=PUBLICATION_REPLACEMENTS,
        resource_layout=original.resource_layout.binding(),
        boot_stack_proof=boot,fault_stack_proof=fault,syscall_stack_proof=syscall,irq_stack_proof=irq,
        native_mixed_gate_receipt_kept_separate=True,
        complete_bootcall_image_binding=executable['complete_bootcall_image_binding'],
        four_stack_extents=dict(boot=65536,fault=16384,syscall=262144,irq=262144),
        whole_image_native_object_count=103,original_native_objects_preserved=102,
        direct_call_sites=31,original_direct_call_sites=27,preserved_tls_direct_call_sites=30,
        original_runtime_matrix_execution_still_required=True,
        actual_runtime_or_guest_execution_credit=False,
        known_semantic_blockers=remaining_runtime_blockers())


def verify_runtime(report_or_path):
    if isinstance(report_or_path,(str,Path)):
        path=Path(report_or_path).resolve()
        report=json.loads(path.read_bytes())
        assert path.parent==Path(report['output']).resolve()
    else:
        report=report_or_path
    assert report['schema']==SCHEMA and report['status'] in ('BUILDING','STATIC_BUILT')
    output=Path(report['output']).resolve()
    for name in ('runtime_qualified','default158_qualified','default_kernel_replacement',
                 'nonzero_SET_GS_timer_runtime_qualified','original_runtime_matrix_execution_credit'):
        assert report[name] is False
    for name in ('source_only_default_assembly_preserved','static_image_only',
                 'native_gate_admission_required','native_gate_admission_pass',
                 'original_executable_binding_not_augmented',
                 'original_context_and_callback_physical_views_required',
                 'exact_callback_source_and_machine_bytes_required',
                 'complete_actual_provider_stack_graph_required',
                 'old_boot_fault_checkers_unchanged','complete_103_syscall_and_IRQ_observers',
                 'original_IF_closed_graph_required','original_timer_object_preserved'):
        assert report[name] is True
    assert report['full_linux_acceptance']=='HOLD'
    assert report['runtime_subject_calls']==report['privileged_host_executions']==report['guest_boots']==report['changed_image_executions']==0
    assert (report['native_linked_object_count'],report['prior_native_object_count'],
            report['top_level_native_call_sites'],report['prior_top_level_native_call_sites'])==(103,102,31,30)
    assert report['source_contract']==source_contract()
    assert report['known_semantic_blockers']==remaining_runtime_blockers()
    assert set(report['source_inputs'])=={str(path.relative_to(ROOT)) for path in source_paths()}
    for relative,row in report['source_inputs'].items():
        raw=(ROOT/relative).read_bytes()
        assert identity(ROOT/relative)==row and (output/'inputs'/relative).read_bytes()==raw
    assert set(report['tools'])=={'cc','ld','nm','objcopy','objdump','python'}
    for row in report['tools'].values():
        assert identity(row['path'])==row
    built=report['native']
    native.verify_build(built)
    assert built['linked_object_count']==103
    assert report['closed_ordinary_graphs']==built['ordinary_graph_sizes']
    assert Path(report['native_report']['path']).resolve()==output/'native/report.json'
    assert identity(output/'native/report.json')==report['native_report']
    assert json.loads((output/'native/report.json').read_bytes())==built
    prefix=native.read_preserved_runtime(built)
    assert report['mixed_gate_native_input_report']==built['preserved_tls_dispatch_runtime_report']
    assert prefix['linked_object_count']==102
    gate=report['native_mixed_prelink']
    assert Path(report['native_mixed_prelink_report']['path']).resolve()==output/'mixed-prelink/report.json'
    assert identity(output/'mixed-prelink/report.json')==report['native_mixed_prelink_report']
    assert json.loads((output/'mixed-prelink/report.json').read_bytes())==gate
    require_gate(gate,built)
    generated=output/'disk_init_tls_owner_boot.S'
    assert report['assembly_source']['path']==str(generated)
    assert identity(generated)==report['assembly_source'] and generated.read_bytes()==wiring.assembly_source()
    observer=output/'runtime.o'
    commands=report['assembly_commands']
    command_custody(output,commands)
    tools=report['tools']
    expected_argv=[
        [tools['cc']['path'],'-m64','-c','-nostdlib','-fno-pie',str(generated),'-o',str(observer)],
        [tools['objdump']['path'],'-dr',str(observer)],
        [tools['nm']['path'],'-u',str(observer)]]
    assert [row['argv'] for row in commands]==expected_argv
    dis=(output/'assembly-disassembly.stdout').read_text()
    original.check_assembly_disassembly(dis,observer)
    targets=assembly_targets()
    for target in targets:
        assert len(re.findall(r'\bR_X86_64_PLT32\s+'+re.escape(target)+r'-',dis))==1
    undefined=(output/'assembly-undefined.stdout').read_bytes()
    assert {line.split()[-1].decode() for line in undefined.splitlines()}==targets|{
        'native_syscall_capture','native_disk_init_irq_user','__kernel_start','__kernel_end'}
    executable=report['executable']
    native.verify_executable(built,executable)
    assert executable['observer']==identity(observer) and executable['linker']==identity(original.LINKER)
    assert identity(output/'link-report.json')==report['link_report']
    assert json.loads((output/'link-report.json').read_bytes())==executable
    assert identity(output/'physical-binding.json')==report['physical_report']
    assert json.loads((output/'physical-binding.json').read_bytes())==report['physical_binding']
    assert static_bindings(executable,report['physical_binding'],built,gate)==report['static_bindings']
    if report['status']=='STATIC_BUILT':
        assert report['all_sources_tools_inputs_and_artifacts_reread'] is True
        verify_manifest(output,report['artifact_manifest'])
    return report


def build(output,args):
    output=Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='BUILDING',output=str(output),
        runtime_qualified=False,default158_qualified=False,full_linux_acceptance='HOLD',
        runtime_subject_calls=0,privileged_host_executions=0,guest_boots=0,
        changed_image_executions=0,default_kernel_replacement=False,
        source_only_default_assembly_preserved=True,static_image_only=True,
        native_linked_object_count=103,prior_native_object_count=102,
        top_level_native_call_sites=31,prior_top_level_native_call_sites=30,
        nonzero_SET_GS_timer_runtime_qualified=False,original_runtime_matrix_execution_credit=False)
    def save():
        write_json(output/'report.json',report)
    try:
        contract=source_contract()
        sources={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for relative,row in sources.items():
            target=output/'inputs'/relative
            target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/relative).read_bytes()
            assert sha(raw)==row['sha256']
            target.write_bytes(raw)
        tools={name:identity(original.executable(name)) for name in ('cc','ld','nm','objcopy','objdump')}
        tools['python']=identity(Path(sys.executable).resolve())
        report.update(source_inputs=sources,tools=tools,source_contract=contract,
                      known_semantic_blockers=remaining_runtime_blockers())
        save()
        built=native.build(output/'native',args)
        native_path=output/'native/report.json'
        assert json.loads(native_path.read_bytes())==built
        for name in set(tools)&set(built['tools']):
            assert tools[name]==built['tools'][name]
        prefix=native.read_preserved_runtime(built)
        gate=mixed_gate.build(output/'mixed-prelink',core_compiler=args.mixed_gate_core_compiler,
            author_root=args.mixed_gate_author_root,native_build=prefix)
        require_gate(gate,built)
        gate_path=output/'mixed-prelink/report.json'
        assert json.loads(gate_path.read_bytes())==gate
        report.update(native=built,native_report=identity(native_path),
            native_mixed_prelink=gate,native_mixed_prelink_report=identity(gate_path),
            mixed_gate_native_input_report=built['preserved_tls_dispatch_runtime_report'],
            closed_ordinary_graphs=list(built['ordinary_graph_sizes']))
        save()
        generated=output/'disk_init_tls_owner_boot.S'
        generated.write_bytes(wiring.assembly_source())
        assert generated.read_bytes()==wiring.assembly_source()
        observer,commands=output/'runtime.o',[]
        original.command(output,'assembly-compile',
            [tools['cc']['path'],'-m64','-c','-nostdlib','-fno-pie',generated,'-o',observer],commands)
        dis=original.command(output,'assembly-disassembly',
            [tools['objdump']['path'],'-dr',observer],commands).decode()
        undefined=original.command(output,'assembly-undefined',
            [tools['nm']['path'],'-u',observer],commands)
        targets=assembly_targets()
        wanted=targets|{'native_syscall_capture','native_disk_init_irq_user','__kernel_start','__kernel_end'}
        assert {line.split()[-1].decode() for line in undefined.splitlines()}==wanted
        original.check_assembly_disassembly(dis,observer)
        for target in targets:
            assert len(re.findall(r'\bR_X86_64_PLT32\s+'+re.escape(target)+r'-',dis))==1,target
        assert all(word not in generated.read_text() for word in ('SCENARIO','CALL_COUNT','isa-debug-exit','.incbin'))
        command_custody(output,commands)
        executable=native.link_native(output,observer,original.LINKER,built)
        physical=original.physical_binding(executable['linked']['path'])
        write_json(output/'physical-binding.json',physical)
        bindings=static_bindings(executable,physical,built,gate)
        report.update(executable=executable,link_report=identity(output/'link-report.json'),
            physical_binding=physical,physical_report=identity(output/'physical-binding.json'),
            static_bindings=bindings,assembly_source=identity(generated),assembly_commands=commands,
            image_frozen_monotonic_ns=time.monotonic_ns(),
            native_gate_admission_required=True,native_gate_admission_pass=True,
            original_executable_binding_not_augmented=True,
            original_context_and_callback_physical_views_required=True,
            exact_callback_source_and_machine_bytes_required=True,
            complete_actual_provider_stack_graph_required=True,
            old_boot_fault_checkers_unchanged=True,complete_103_syscall_and_IRQ_observers=True,
            original_IF_closed_graph_required=True,original_timer_object_preserved=True)
        verify_runtime(report)
        report.update(status='STATIC_BUILT',all_sources_tools_inputs_and_artifacts_reread=True,
                      artifact_manifest=manifest(output))
        verify_runtime(report)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error))
        raise
    finally:
        save()
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    arguments=original.COMPILERS+EXTRA_ARGUMENTS
    for name in arguments:
        parser.add_argument('--'+name,type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-only',type=Path)
    args=parser.parse_args()
    if args.verify_only is not None:
        report=verify_runtime(args.verify_only.resolve())
        print(json.dumps(dict(status='VERIFIED_STATIC',runtime_qualified=False,
            default158_qualified=False,image=report['executable']['image'],
            known_semantic_blockers=report['known_semantic_blockers'])))
        return
    if args.output is None or any(getattr(args,name.replace('-','_')) is None for name in arguments):
        parser.error('building requires --output, the original thirteen compiler arguments and all five TLS/gate arguments')
    for name,value in vars(args).items():
        if isinstance(value,Path):
            setattr(args,name,value.resolve())
    report=build(args.output,args)
    print(json.dumps(dict(status=report['status'],runtime_qualified=False,
        default158_qualified=False,image=report['executable']['image'],
        native_gate_pass=report['native_gate_admission_pass'],
        objects=report['native_linked_object_count'],call_sites=report['top_level_native_call_sites'],
        guest_boots=report['guest_boots'],known_semantic_blockers=report['known_semantic_blockers'])))


if __name__=='__main__':
    main()
