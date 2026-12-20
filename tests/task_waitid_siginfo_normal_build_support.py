#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and recheck one ordinary, owned-buffer normal waitid formatter."""
from __future__ import annotations
import argparse, json, re, shutil, struct, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Normal siginfo formatter qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_terminal_wait_build_support as owner
sha,identity,elf=owner.sha,owner.identity,owner.elf
disjoint,stack,unified=owner.disjoint,owner.stack,owner.unified
abi_records=owner.abi_records
SOURCE=ROOT/'src/task_waitid_siginfo_normal.hepta'
ABI=ROOT/'compatibility/task-waitid-siginfo-normal-abi.json'
AUTHOR=ROOT/'tools/author_task_waitid_siginfo_normal.py'
DOC=ROOT/'docs/native-task-waitid-siginfo-normal.md'
STEP_SOURCE=ROOT/'src/task_waitid_normal_step.hepta'
STEP_ABI=ROOT/'compatibility/task-waitid-normal-step-abi.json'
EXPORT='native_task_waitid_siginfo_normal'
EXPORTS=(EXPORT,)
SCHEMA='heptakernel.task-waitid-siginfo-normal-native.v1'
SOURCE_SHA256='b2c0ec6a185455f2064b613a41a2b2327118806e227282edc78656ca361bc58d'
ABI_SHA256='672a42a890b08eb03ecc501e642532ab0ec5391dcbbc5834a7cecb55e00e8c5b'
FUNCTIONS=('native_task_waitid_siginfo_normal','wsi_context_valid','wsi_result_check',
    'wsi_event_valid','wsi_publish','wsi_read64','wsi_write32')
STEP_SOURCE_SHA256='ed8241250a392f968d0b5d9b6123ff629d21d800a9e0ab569d84655d367e8a1a'
STEP_ABI_SHA256='d1035b28befe229e08999bf3e56f435f2e2b4eae33a8b209f3d42045eec41bcb'
RECORDS=[[EXPORT,2,[6,6,7],1,14,6,0,1]]

def source_paths():
    """Fixed source union, independent of the host's imported-module set."""
    return sorted(set(owner.source_paths())|{SOURCE,ABI,AUTHOR,DOC,STEP_SOURCE,STEP_ABI,
        Path(__file__).resolve(),ROOT/'tests/test_task_waitid_siginfo_normal.py'})

def source_binding():
    assert isinstance(SOURCE_SHA256,str) and re.fullmatch(r'[0-9a-f]{64}',SOURCE_SHA256)
    assert isinstance(ABI_SHA256,str) and re.fullmatch(r'[0-9a-f]{64}',ABI_SHA256)
    raw=SOURCE.read_bytes();contract_raw=ABI.read_bytes();contract=json.loads(contract_raw)
    assert sha(raw)==SOURCE_SHA256 and sha(contract_raw)==ABI_SHA256
    assert raw.endswith(b'\n') and not raw.endswith(b'\n\n')
    assert raw.splitlines()[0]==b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf'
    assert tuple(re.findall(rb'^fn ([A-Za-z_][A-Za-z0-9_]*)',raw,re.M))==tuple(x.encode() for x in FUNCTIONS)
    assert not re.search(rb'^imports?\b',raw,re.M)
    assert re.findall(rb'^exports\(([^\n]*)\)',raw,re.M)==[EXPORT.encode()]
    assert contract['schema']=='heptakernel.task-waitid-siginfo-normal-abi.v1'
    assert contract['version']==1 and contract['profile']=='hepta.hia.program.disjoint.v1'
    assert contract['source']==str(SOURCE.relative_to(ROOT))
    assert contract['source_sha256']==SOURCE_SHA256 and contract['imports']==[]
    assert contract['exports']==[dict(name=EXPORT,parameters=['readbuf','readbuf','mutbuf'],
        root_bytes=[32,128,128],register_words=6,result='u64',effects=['read','write','trap'])]
    assert contract['functions']==list(FUNCTIONS)
    assert contract['source_author']==str(AUTHOR.relative_to(ROOT))
    assert contract['graph']==dict(expected_objects=1,expected_abi_records=1,
        expected_external_relocations=0,expected_complete_exports=1,expected_metadata_bytes=352,
        object_capacity=24,ordinary_contract=1,source_derived_expectations_only=True,native_graph_measured=False)
    ctx=contract['context']
    assert (ctx['bytes'],ctx['word_bytes'],ctx['byte_order'])==(32,8,'little')
    assert ctx['words']==['version_1','previous_component_status_u64','child_uid_u64','reserved_0']
    assert ctx['offsets']=={name:8*i for i,name in enumerate(ctx['words'])}
    assert contract['check_order']==['all_three_exact_full_width_root_lengths',
        'full_u64_previous_component_status_zero_before_reading_result',
        'context_version_1_reserved_0_and_full_u32_uid','full_16_word_result_consistency',
        'valid_BLOCK_rejected_as_no_completed_Linux_result',
        'six_infallible_fixed_bound_u32_writes_and_zero_component_return']
    output=contract['output']
    assert (output['bytes'],output['byte_order'],output['word_write_bytes'])==(128,'little',4)
    assert output['fields']==[
        dict(name='si_signo',offset=0,event_value=17,no_event_value=0),
        dict(name='si_errno',offset=4,event_value=0,no_event_value=0),
        dict(name='si_code',offset=8,event_value=1,no_event_value=0),
        dict(name='si_pid',offset=16,event_value='validated child_pid',no_event_value=0),
        dict(name='si_uid',offset=20,event_value='validated context child_uid_u64',no_event_value=0),
        dict(name='si_status',offset=24,event_value='validated exit_code, not encoded_wait_status',no_event_value=0)]
    assert output['written_ranges']==[[0,12],[16,12]] and output['preserved_ranges']==[[12,4],[28,100]]
    assert (output['written_byte_count_on_success'],output['preserved_byte_count_on_success'],
        output['preserved_byte_count_on_nonzero_return'])==(24,104,128)
    assert output['no_whole_buffer_clear'] is output['no_write_outside_declared_extent'] is True
    status=contract['component_status']
    assert (status['formatted_completed_result'],status['bad_shape_context_or_result'],
        status['previous_component_status_nonzero'],status['valid_block_pending'])==(0,-22,-11,-11)
    assert status['return_is_linux_waitid_result'] is False
    ownership=contract['ownership']
    assert ownership['fully_allocated_stable_roots'] is ownership['read_roots_unchanged'] is True
    assert ownership['output_disjoint_from_both_read_roots'] is ownership['read_roots_may_alias_each_other'] is True
    assert ownership['real_user_pointer_accepted'] is False
    publication=contract['publication']
    assert publication['all_refusal_branches_precede_any_store'] is True
    assert publication['only_mutation_function']=='wsi_write32'
    assert (publication['byte_stores_per_field'],publication['field_calls'])==(4,6)
    assert publication['write_order']==[row['name'] for row in output['fields']]
    assert publication['post_write_error_branch'] is publication['concurrent_multiword_atomicity'] is publication['hard_fault_rollback'] is False
    positive={'ordinary_typed_buffer_component','normal_terminal_events_only','formats_normal_NOHANG_and_ECHILD_records'}
    limits=dict(standalone_stack_reservation=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096)
    for name,value in contract['scope'].items():
        if name in positive:assert value is True
        elif name in limits:assert value==limits[name]
        elif name=='full_linux_acceptance':assert value=='HOLD'
        else:assert value is False,(name,value)
    assert sha(STEP_SOURCE.read_bytes())==STEP_SOURCE_SHA256
    assert sha(STEP_ABI.read_bytes())==STEP_ABI_SHA256
    prior=json.loads(STEP_ABI.read_bytes())
    assert prior['public_result']['bytes']==128
    assert prior['public_result']['magic_hex']=='0x3130444957414948'
    assert prior['public_result']['current_zero_component_return_required'] is True
    assert prior['public_result']['uid_not_in_result'] is True
    assert prior['scope']['full_linux_acceptance']=='HOLD'
    previous=contract['input_result']
    for name in ('words','offsets','dispositions','magic_ascii','magic_hex','bytes','word_bytes','byte_order'):
        assert previous[name]==prior['public_result'][name]
    assert previous['source']==str(STEP_SOURCE.relative_to(ROOT))
    assert previous['abi']==str(STEP_ABI.relative_to(ROOT))
    assert previous['source_sha256']==STEP_SOURCE_SHA256 and previous['abi_sha256']==STEP_ABI_SHA256
    assert previous['source_is_unmodified'] is True
    return dict(source=identity(SOURCE),abi=identity(ABI),author=identity(AUTHOR),
        document=identity(DOC),contract=contract,
        previous_result_contract=dict(source=identity(STEP_SOURCE),abi=identity(STEP_ABI)))

def inspect_object(row):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items()
        if value['info']==18 and value['section']==section['index']}
    assert set(exports)=={EXPORT}
    symbol=exports[EXPORT]
    assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    assert not {name:value for name,value in parsed['symbols'].items() if name and value['section']==0}
    assert all(not value['size'] for value in parsed['sections'].values() if value['type'] in (4,9))
    records=abi_records(Path(row['path']));assert records==row['abi']
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],
        r['register_words'],r['calls'],r['contract']] for r in records]==RECORDS
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,352)
    assert metadata['data'][:8]==b'HIALVW01'
    return raw,parsed,exports,records

def text_binding(row,library):
    raw,parsed,exports,records=inspect_object(row)
    final=elf(Path(library).read_bytes());section=parsed['sections']['.text']
    symbol=exports[EXPORT];linked=final['symbols'][EXPORT]
    base=linked['value']-symbol['value']
    assert linked['info']==18 and linked['size']==symbol['size']
    assert owner.prior.fetch.disk.block.section_bytes_at(final,base,len(section['data']))==section['data']
    metadata=final['sections']['.hia.abi'];original=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,352)
    assert metadata['data']==original['data']
    return dict(object_sha256=sha(raw),text_base=base,text_bytes=len(section['data']),
        text_sha256=sha(section['data']),complete_text_unchanged=True,relocations=[],
        exports={EXPORT:dict(address=linked['value'],object_offset=symbol['value'],bytes=symbol['size'])},
        abi_records=records,metadata=dict(bytes=352,sha256=sha(metadata['data']),alignment=8,
            explicit_link_order=['formatter'],record_counts=[1],extra_padding_bytes=0),
        ordinary_contract=1,mixed_privileged_prelink_claim=False)

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text'];symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy()
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    instructions=stack.decode(section['data'],section['address'],decoder)
    analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
    bound=analyzer.function(symbols[EXPORT]);assert bound['return_sites']>0 and not analyzer.handoff_sites
    complete=bound['bytes']+8;required=3*complete+4096;assert required<=65536
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),
        decoder=decoder_id,exports={EXPORT:dict(export_stack_bytes=bound['bytes'],
            with_one_call_return_bytes=complete,required_stack_bytes=required,
            reachable_functions=len(analyzer.functions),critical_chain=bound['chain'])},
        required_stack_bytes=required,fixed_stack_bytes=65536,minimum_capacity_multiple=3,
        additional_reserve_bytes=4096,complete_export_graph_analyzed=True,standalone_only=True,
        full_runtime_stack_proof_required=True,actual_syscall_stack_not_proved_here=True)

def compile_source(output,compiler,source,*,name='waitid-siginfo-normal'):
    return owner.compile_source(output,compiler,source,name=name)

def scope():
    return dict(runtime_qualified=False,default_waitid_qualified=False,default_x32_waitid_qualified=False,
        usercopy_qualified=False,fault_behavior_qualified=False,uid_authority_qualified=False,
        component_entry_calls=0,provider_entry_calls=0,actual_task_terminations=0,
        actual_wait_syscalls=0,privileged_operations_executed=0,guest_executions=0,
        full_linux_acceptance='HOLD')

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),**scope())
    try:
        binding=source_binding();inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        qualification=disjoint.validate_compiler(directory)
        result.update(binding=binding,source_inputs=inputs,compilers=dict(core=identity(core),
            disjoint=identity(directory/'compiler-rebuilt-2')),compiler_qualification=qualification)
        objects=output/'objects';objects.mkdir()
        caller=compile_source(objects,directory/'compiler-rebuilt-2',SOURCE.read_bytes())
        inspect_object(caller);result['caller']=caller
        gate_dir=output/'admission';gate_dir.mkdir()
        graph=unified.admit_and_link(core,gate_dir,[Path(caller['path'])],exported=EXPORT,
            expected_object_sha256=[caller['object_sha256']])
        result.update(status='COMPILED',graph=dict(object_paths=[caller['path']],
            object_sha256=[caller['object_sha256']],**graph),native_object_count=1,
            external_provider_count=0,ordinary_export_count=1,shared_library=identity(graph['linked']['path']),
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            gate_files={n:identity(gate_dir/n) for n in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            native_text_binding=text_binding(caller,graph['linked']['path']),stack=measure_stack(graph['linked']['path']))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error))
        try:owner.write_json(output/'report.json',result)
        except BaseException as save_error:
            if hasattr(error,'add_note'):error.add_note('Failure report save also failed: '+repr(save_error))
        raise
    owner.write_json(output/'report.json',result);return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    assert {str(p.relative_to(ROOT)) for p in source_paths()}==set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        raw=(Path(result['output'])/'inputs'/name).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert result['compilers']['core']['sha256']==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    assert result['compiler_qualification']==disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    caller=result['caller'];path=Path(caller['path']);raw=path.read_bytes();inspect_object(caller)
    assert caller['source_sha256']==sha(SOURCE.read_bytes())
    assert path.with_suffix('.hepta').read_bytes()==SOURCE.read_bytes()
    assert caller['compiler_sha256']==result['compilers']['disjoint']['sha256']
    assert caller['empty_PATH_identical_compiles']==2
    for generation in range(2):
        assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==raw
        assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
    assert path.parent==(Path(result['output'])/'objects').resolve()
    assert set(result['compile_files'])=={p.name for p in path.parent.iterdir() if p.is_file()}
    for row in result['compile_files'].values():assert identity(row['path'])==row
    graph=result['graph'];gate=graph['prelink']
    assert graph['object_paths']==[caller['path']] and graph['object_sha256']==[caller['object_sha256']]
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
    assert gate['profile']=='heptakernel.hia-view-prelink24.v1'
    assert gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15 and gate['output_bytes']==256
    assert set(result['gate_files'])=={'bundle.bin','gate-output.bin','gate-workspace.bin'}
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    linked=graph['linked']
    assert linked['admitted_objects_match_linked_objects'] is linked['complete_loaded_text_unchanged'] is True
    assert linked['ctypes_result_bits']==64 and linked['undefined_symbols']==[] and linked['native_observations']==[]
    assert result['shared_library']==identity(linked['path']) and result['shared_library']['sha256']==linked['shared_sha256']
    assert result['native_text_binding']==text_binding(caller,linked['path'])
    assert result['stack']==measure_stack(linked['path'])
    assert (result['native_object_count'],result['external_provider_count'],result['ordinary_export_count'])==(1,0,1)
    for key,value in scope().items():assert result[key]==value
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-compiler',type=Path);parser.add_argument('--disjoint-compiler-dir',type=Path)
    parser.add_argument('--output',type=Path);parser.add_argument('--verify-only',type=Path)
    args=parser.parse_args()
    if args.verify_only:
        assert args.output is None and args.core_compiler is None and args.disjoint_compiler_dir is None
        report=verify(json.loads(args.verify_only.read_bytes()))
    else:
        assert args.output and args.core_compiler and args.disjoint_compiler_dir
        report=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=report['status'],objects=1,records=1,relocations=0,
        required_stack_bytes=report['stack']['required_stack_bytes'],runtime_qualified=False,
        full_linux_acceptance='HOLD'),sort_keys=True))

if __name__=='__main__':main()
