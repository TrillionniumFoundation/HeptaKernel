#!/usr/bin/env python3
"""Read-only stack analysis of the exact already-qualified ownership library."""
import argparse
import json
from pathlib import Path
import shutil
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Stack measurement requires assertions')
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--source-root',type=Path,required=True)
parser.add_argument('--build-report',type=Path,required=True)
parser.add_argument('--host-report',type=Path,required=True)
parser.add_argument('--output',type=Path,required=True)
args=parser.parse_args()
root=args.source_root.resolve()
sys.path[:0]=[str(root/'tools'),str(root/'tests')]
import check_disk_init_boot_stack as stack
import disk_init_combined_ownership_build_support as support

result=dict(schema='heptakernel.disk-init-combined-ownership-stack-measurement.v1',status='FAIL',
    native_function_executions=0,guest_executions=0,privileged_host_executions=0,
    changed_image_executions=0,runtime_composition_qualified=False,full_linux_acceptance='HOLD')
try:
    build_path=args.build_report.resolve();host_path=args.host_report.resolve()
    before_build=stack.identity(build_path);before_host=stack.identity(host_path)
    built=json.loads(build_path.read_bytes());host=json.loads(host_path.read_bytes())
    assert host['status']=='PASS' and host['native_build_report']==before_build
    assert host['native_build']==built
    assert host['counts']['native_calls']==host['counts']['normal_returns']==1365
    assert host['phase_counts']=={'combined-contract':183,'combined-lifetime':258,
        'legacy-contract':280,'legacy-lifetime':644}
    assert built['status']=='COMPILED'
    support.verify(built)
    inputs={**built['source_inputs'],**{row['path']:row for row in host['source_inputs'].values()}}
    for path in (Path(stack.__file__).resolve(),stack.POLICY,Path(__file__).resolve()):
        inputs[str(path)]=stack.identity(path)
    # Current analyzer binds REP encodings to both qualified objdump spellings.
    # The unchanged stack policy and the complete native call graph remain required.
    assert inputs[str(Path(stack.__file__).resolve())]['sha256']=='5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb'
    assert inputs[str(stack.POLICY)]['sha256']=='a56f11dccf46619b02291ae567058284c8d0a8d7bd6e8bf86cc1b863d1134972'
    for path,receipt in inputs.items():assert stack.identity(path)==receipt
    policy=stack.load_policy()
    assert policy['minimum_capacity_multiple']==3 and policy['additional_reserve_bytes']==4096
    assert policy['separate_stack_bytes']['syscall']==262144
    library=built['shared_library'];assert stack.identity(library['path'])==library
    raw=Path(library['path']).read_bytes();image=stack.elf(raw)
    assert (image['bits'],image['kind'],image['machine'])==(64,3,62)
    text=image['sections']['.text']
    owners=[row for row in image['segments'] if row['type']==1 and row['flags']==5 and
        row['address']<=text['address'] and text['address']+text['size']<=row['address']+row['file_bytes']]
    assert len(owners)==1
    owner=owners[0];offset=owner['offset']+text['address']-owner['address']
    assert raw[offset:offset+text['size']]==text['data']
    object_row=built['objects']['ownership'];object_path=Path(object_row['path'])
    object_raw=object_path.read_bytes();assert stack.sha(object_raw)==object_row['object_sha256']
    original=stack.elf(object_raw);original_text=original['sections']['.text']
    assert (original['bits'],original['kind'],original['machine'])==(64,1,62)
    assert text['data']==original_text['data']
    assert len(text['data'])==object_row['text_bytes']==89305
    assert stack.sha(text['data'])==object_row['text_sha256']
    assert all(not row['size'] for row in original['sections'].values() if row['type'] in (4,9))
    export='native_disk_init_combined_ownership'
    start=image['symbols'][export]['value']
    assert image['symbols'][export]['section']==text['index']
    assert start-text['address']==original['symbols'][export]['value']-original_text['address']
    objdump=Path(shutil.which('objdump')).resolve()
    decoder=stack.identity(objdump);interpreter=stack.identity(Path(sys.executable).resolve())
    instructions=stack.decode(text['data'],text['address'],objdump)
    symbols={name:row['value'] for name,row in image['symbols'].items()}
    analyzer=stack.Analyzer(instructions,[(text['address'],text['address']+text['size'])],
        symbols,-1,policy['separate_stack_bytes']['syscall'])
    bound=analyzer.function(start)
    assert bound['return_sites']>0 and not analyzer.handoff_sites
    names={row['value']:name for name,row in image['symbols'].items() if row['info']&15==2}
    function_bytes=bound['bytes']
    caller_peak=8+function_bytes
    function_required=3*function_bytes+4096
    caller_required=3*caller_peak+4096
    functions=[dict(row,name=names.get(address,'function@'+hex(address)))
        for (address,mode),row in sorted(analyzer.functions.items())]
    assert all(mode=='native' for address,mode in analyzer.functions)
    assert stack.identity(library['path'])==library and Path(library['path']).read_bytes()==raw
    assert object_path.read_bytes()==object_raw
    assert stack.identity(objdump)==decoder and stack.identity(Path(sys.executable).resolve())==interpreter
    support.verify(built)
    assert stack.identity(build_path)==before_build and stack.identity(host_path)==before_host
    for path,receipt in inputs.items():assert stack.identity(path)==receipt
    result.update(status='PASS',export=export,native_build_report=before_build,
        host_qualification_report=before_host,shared_library=library,
        native_object=stack.identity(object_path),complete_loaded_text_sha256=stack.sha(text['data']),
        complete_loaded_text_bytes=text['size'],complete_loaded_text_equals_original_object=True,
        actual_RX_PT_LOAD_bytes_bound=True,entry=start,text_base=text['address'],
        maximum_function_stack_bytes=function_bytes,maximum_from_caller_pre_call_bytes=caller_peak,
        external_call_return_address_bytes=8,function_entry_origin_modulo16=8,
        required_function_stack_bytes=function_required,required_from_caller_pre_call_bytes=caller_required,
        minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        analysis_ceiling_bytes=policy['separate_stack_bytes']['syscall'],
        analysis_ceiling_is_not_runtime_admission=True,
        critical_chain=[dict(address=address,name=names.get(address,'function@'+hex(address)))
            for address in bound['chain']],functions=functions,reachable_functions=len(functions),
        reachable_instructions=len(analyzer.decoded_reachable),
        synchronous_trap_sites=sorted(analyzer.trap_sites),stack_handoffs=0,
        recursive_calls=0,unresolved_indirect_calls=0,unknown_instructions=0,
        unknown_stack_mutations=0,inconsistent_stack_merges=0,
        all_reachable_direct_native_calls_analyzed=True,nested_call_return_addresses_included=True,
        original_analyzer_and_policy_unchanged=True,all_source_tool_object_identities_reread=True,
        frozen_component_sources_and_qualification_reports_unchanged=True,
        decoder=decoder,interpreter=interpreter,source_inputs=inputs,
        execution_count_attribution=dict(qualified_new_export_native_calls=1365,
            qualified_new_export_normal_returns=1365,prior_fixture_cases_replayed_through_new_export=924,
            prior_fixture_contract_cases=280,prior_fixture_lifetime_snapshots=644,
            new_combined_contract_cases=183,new_combined_lifetime_snapshots=258,
            old_native_export_calls=0,side_by_side_old_native_comparisons=0,
            independent_reference='new set-union metadata model; prior module supplies fixtures and case generators'),
        composition_obligation='At a caller checkpoint with debt D, this call contributes D + 8 + maximum_function_stack_bytes; analyze the complete actual caller graph before applying 3x+4096 to runtime capacity.',
        limitations=['This is a standalone exact-library stack bound, not a composed syscall/runtime proof.',
            'Stack depth and instruction admission do not prove general memory safety or genuine pool/claim provenance.',
            'Synchronous refusal traps are terminals; exception, interrupt, nested-entry and recovery stack requirements remain outside this measurement.'])
except BaseException as error:
    result['error']=repr(error)
    raise
finally:
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
print(json.dumps({key:result[key] for key in ('status','maximum_function_stack_bytes',
    'maximum_from_caller_pre_call_bytes','required_function_stack_bytes',
    'required_from_caller_pre_call_bytes','reachable_functions','reachable_instructions',
    'native_function_executions','runtime_composition_qualified')}))
