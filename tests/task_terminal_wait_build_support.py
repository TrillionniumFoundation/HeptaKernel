#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict ordinary terminal-event and wait-plan object; no runtime task execution."""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Terminal/wait qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_exec_start_build_support as prior
from hia_link_views_support import abi_records
disjoint,stack=prior.disjoint,prior.stack
sha,identity,elf=prior.sha,prior.identity,prior.elf
unified,write_json=prior.unified,prior.write_json
SOURCE=ROOT/'src/task_terminal_wait.hepta'
ABI=ROOT/'compatibility/task-terminal-wait-abi.json'
DOC=ROOT/'docs/native-task-terminal-wait.md'
AUTHOR=ROOT/'tools/author_task_terminal_wait.py'
ORIGINAL_EXPORTS=('native_task_normal_terminal_publish','native_task_wait_plan',
    'native_task_wait_plan_validate','native_task_wait_consume')
OBSERVE_EXPORT='native_task_wait_observe'
EXPORTS=ORIGINAL_EXPORTS+(OBSERVE_EXPORT,)
EXPORT=EXPORTS[0]
SCHEMA='heptakernel.task-terminal-wait-native.v1'
SOURCE_SHA256='324dac6112cd2663664f009e821ac5b874db9b4283a807c8f185a32d5d02ba3c'
ABI_SHA256='e731e551d1b429972f4e4ecdbd69120c72e1869a5074f59a8d106fae04d14298'
FUNCTIONS=tuple(json.loads(r'''["native_task_normal_terminal_publish","native_task_wait_plan","native_task_wait_plan_validate","native_task_wait_consume","tw_publish_check","tw_wait_check","tw_wait_class","tw_plan_check","tw_plan_matches","tw_consume_check","tw_plan_write","tw_ledger_valid","tw_zero","tw_read","tw_mut_word","tw_write","tw_copy","tw_equal","native_task_wait_observe","tw_wait_common_check"]'''))
RECORDS=[
    [EXPORTS[0],2,[6,7,7],1,14,6,0,1],
    [EXPORTS[1],2,[6,6,7],1,14,6,0,1],
    [EXPORTS[2],2,[6,6,6],1,10,6,0,1],
    [EXPORTS[3],2,[6,7,7],1,14,6,0,1],
    [EXPORTS[4],2,[6,6,7],1,14,6,0,1]]

def own_source_paths():
    return {SOURCE,ABI,DOC,AUTHOR,Path(__file__).resolve(),
        ROOT/'tests/test_task_terminal_wait.py',ROOT/'tests/test_task_wait_observe.py',
        ROOT/'compatibility/hia-toolchain-lock.json',*stack.source_paths()}

def source_paths():
    paths=own_source_paths()|set(disjoint.input_paths())|set(unified.prelink_input_paths())
    pending=[Path(__file__).resolve()];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted(paths|seen)

def source_binding():
    raw=SOURCE.read_bytes();abi=ABI.read_bytes();c=json.loads(abi)
    assert sha(raw)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    assert c['schema']=='heptakernel.task-terminal-wait-abi.v1' and c['version']==1
    assert c['interface_revision']==2
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_sha256']==SOURCE_SHA256
    assert c['profile']=='hepta.hia.program.disjoint.v1' and c['imports']==[]
    expected=[]
    for name,params,sizes,effects in (
        (EXPORTS[0],['readbuf','mutbuf','mutbuf'],[64,128,32],['read','write','trap']),
        (EXPORTS[1],['readbuf','readbuf','mutbuf'],[64,128,288],['read','write','trap']),
        (EXPORTS[2],['readbuf','readbuf','readbuf'],[64,128,288],['read','trap']),
        (EXPORTS[3],['readbuf','mutbuf','mutbuf'],[288,128,32],['read','write','trap']),
        (EXPORTS[4],['readbuf','readbuf','mutbuf'],[64,128,32],['read','write','trap'])):
        expected.append(dict(name=name,parameters=params,root_bytes=sizes,result='u64',effects=effects))
    assert c['exports']==expected
    assert c['graph']==dict(objects=1,abi_records=5,external_relocations=0,object_capacity=24)
    assert c['inventory']==dict(parent_processes=1,child_slots=1,threads_per_process=1,
        pid_max=2147483647,leaders_independent=True)
    assert (c['ledger']['bytes'],c['plan']['bytes'])==(128,288)
    assert (c['ledger']['magic_hex'],c['plan']['magic_hex'])==('0x3130304c54414948','0x3130505754414948')
    assert c['plan']['request']==[64,64] and c['plan']['ledger']==[128,128]
    assert c['wait_request']['options']==dict(blocking=0,WNOHANG=1)
    assert c['observe_request']==dict(bytes=64,words=c['wait_request']['words'],
        selectors=dict(any=0,exact_positive_pid=1),
        options=dict(WNOWAIT=0x01000000,WNOWAIT_WNOHANG=0x01000001),
        raw_syscall_normalization_performed=False,mode=1)
    assert c['observe_reply']['bytes']==32 and c['observe_reply']['words']==c['wait_reply']['words']
    assert c['observe_reply']['non_consuming'] is True and c['observe_reply']['is_consumable_plan'] is False
    assert c['source_author']==dict(path=str(AUTHOR.relative_to(ROOT)),new_script=True,
        recovered_historical_author=False,baseline_source_git_blob='4e3b888353dc359f717af19304c7177f189d80a3',
        baseline_source_sha256='04ad76ec065938789e4a57807cb30103e8e941d71ba31ab42022610dae3c6669')
    assert c['scope']['standalone_stack_reservation']==65536
    assert (c['scope']['minimum_capacity_multiple'],c['scope']['additional_reserve_bytes'])==(3,4096)
    for name in ('default_runtime','actual_task_creation','actual_current_frame_authentication',
            'actual_exit_resource_teardown','ready_queue_or_block_wake','actual_user_copyout',
            'concurrent_atomic_ownership','slot_or_PID_reuse','thread_groups',
            'process_groups_signals_ptrace_namespaces_reparenting','raw_wait4_argument_normalization',
            'waitid_syscall','raw_waitid_argument_normalization','waitid_result_normalization',
            'pidfd_wait','siginfo_copyout','default_syscall_247','default_x32_syscall_529'):
        assert c['scope'][name] is False
    assert c['scope']['normal_terminal_events_only'] is True
    assert c['scope']['waitid_WNOWAIT'] is c['scope']['normal_wait_observation'] is True
    assert c['scope']['waitid_WNOWAIT_scope']=='canonical read-only observation of normal terminal events only'
    assert c['scope']['full_linux_acceptance']=='HOLD'
    assert c['scope']['default_waitable_child_policy_required_externally'] is True
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+
        ','.join(EXPORTS).encode()+b')\n')
    assert tuple(n.decode() for n in re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M))==FUNCTIONS
    assert not re.findall(rb'^import ',raw,re.M)
    assert raw.endswith(b'end\n') and b'\n\n' not in raw
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address',b'mmio.'))
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=c)

def inspect_object(row):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items()
        if value['info']==18 and value['section']==section['index']}
    assert set(exports)==set(EXPORTS)
    intervals=[]
    for symbol in exports.values():
        assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
        intervals.append((symbol['value'],symbol['value']+symbol['size']))
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    records=abi_records(Path(row['path']));assert records==row['abi']
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],
        r['register_words'],r['calls'],r['contract']] for r in records]==RECORDS
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,1632)
    assert metadata['data'][:8]==b'HIALVW01'
    assert all(not value['size'] for value in parsed['sections'].values() if value['type'] in (4,9))
    assert parsed['sections'].get('.rela.text',dict(size=0))['size']==0
    return raw,parsed,exports,records

def text_binding(row,library):
    raw,parsed,exports,records=inspect_object(row)
    final=elf(Path(library).read_bytes());section=parsed['sections']['.text']
    bases={final['symbols'][name]['value']-symbol['value'] for name,symbol in exports.items()}
    assert len(bases)==1
    base=bases.pop()
    assert prior.fetch.disk.block.section_bytes_at(final,base,section['size'])==section['data']
    for name,symbol in exports.items():
        linked=final['symbols'][name]
        assert linked['info']==18 and linked['size']==symbol['size']
    final_metadata=final['sections']['.hia.abi'];metadata=parsed['sections']['.hia.abi']
    assert (final_metadata['type'],final_metadata['flags'],final_metadata['alignment'])==(1,0,8)
    assert final_metadata['data']==metadata['data'] and final_metadata['size']==1632
    return dict(object_sha256=sha(raw),text_base=base,text_bytes=section['size'],
        original_text_sha256=sha(section['data']),loaded_text_sha256=sha(section['data']),
        relocations=[],exports={name:dict(address=final['symbols'][name]['value'],
            object_offset=symbol['value'],bytes=symbol['size']) for name,symbol in exports.items()},
        abi_records=records,all_four_exports_bound_to_same_complete_object=True,
        all_five_exports_bound_to_same_complete_object=True,original_four_export_names=list(ORIGINAL_EXPORTS),
        metadata=dict(bytes=1632,sha256=sha(metadata['data']),alignment=8,exact_complete_section=True),
        original_provider_count=0,mixed_privileged_prelink_claim=False)

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text'];symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy()
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    instructions=stack.decode(section['data'],section['address'],decoder);measured={}
    for name in EXPORTS:
        analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],
            symbols,-1,65536)
        bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
        complete=bound['bytes']+8;required=3*complete+4096
        assert required<=65536
        measured[name]=dict(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
            required_stack_bytes=required,reachable_functions=len(analyzer.functions),critical_chain=bound['chain'])
    worst=max(EXPORTS,key=lambda name:measured[name]['required_stack_bytes'])
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
        exports=measured,maximum_export=worst,required_stack_bytes=measured[worst]['required_stack_bytes'],
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        standalone_only=True,all_four_complete_export_graphs_analyzed=True,
        all_five_complete_export_graphs_analyzed=True,original_four_export_names=list(ORIGINAL_EXPORTS),
        full_runtime_callback_stack_proof_required=True,actual_syscall_stack_not_proved_here=True)

def compile_source(output,compiler,source,*,name='terminal-wait'):
    """Compile production or bounded normal-return source controls twice."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    compiler=Path(compiler).resolve()
    assert isinstance(source,bytes) and re.fullmatch(r'[a-z0-9][a-z0-9-]*',name)
    return unified.strict.compile_twice(compiler,output,name,source)

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',interface_revision=2,output=str(output),runtime_qualified=False,
        component_entry_calls=0,privileged_operations_executed=0,guest_executions=0,
        actual_task_terminations=0,actual_wait_syscalls=0,default_wait_route_changed=False,
        full_linux_acceptance='HOLD')
    try:
        binding=source_binding()
        inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        core=Path(core_compiler).resolve();dd=Path(disjoint_compiler_dir).resolve()
        lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(core.read_bytes())==lock['compiler_sha256']
        qualification=disjoint.validate_compiler(dd)
        compilers=dict(core=identity(core),disjoint=identity(dd/'compiler-rebuilt-2'))
        objects=output/'objects';objects.mkdir()
        caller=compile_source(objects,dd/'compiler-rebuilt-2',SOURCE.read_bytes())
        inspect_object(caller)
        admission=output/'admission';admission.mkdir()
        graph=unified.admit_and_link(core,admission,[Path(caller['path'])],exported=EXPORT,
            expected_object_sha256=[caller['object_sha256']])
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,caller=caller,
            compilers=compilers,compiler_qualification=qualification,
            graph=dict(object_paths=[caller['path']],object_sha256=[caller['object_sha256']],**graph),
            native_object_count=1,external_provider_count=0,ordinary_export_count=5,
            shared_library=identity(graph['linked']['path']),
            gate_files={name:identity(admission/name) for name in
                ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            native_text_binding=text_binding(caller,graph['linked']['path']),
            stack=measure_stack(graph['linked']['path']))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['interface_revision']==2
    assert result['binding']==source_binding()
    assert {str(path.relative_to(ROOT)) for path in source_paths()}==set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((Path(result['output'])/'inputs'/name).read_bytes())==row['sha256']
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert result['compilers']['core']['sha256']==json.loads(
        (ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    assert result['compiler_qualification']==disjoint.validate_compiler(
        Path(result['compilers']['disjoint']['path']).parent)
    caller=result['caller'];raw,parsed,exports,records=inspect_object(caller)
    assert caller['source_sha256']==SOURCE_SHA256
    assert caller['compiler_sha256']==result['compilers']['disjoint']['sha256']
    assert caller['empty_PATH_identical_compiles']==2
    obj=Path(caller['path']);assert obj.with_suffix('.hepta').read_bytes()==SOURCE.read_bytes()
    files=result['compile_files']
    assert set(files)=={p.name for p in obj.parent.iterdir() if p.is_file()}
    for row in files.values():assert identity(row['path'])==row
    for generation in range(2):
        assert obj.with_name(f'{obj.stem}.compile-{generation}.stdout').read_bytes()==raw
        assert obj.with_name(f'{obj.stem}.compile-{generation}.stderr').read_bytes()==b''
    graph=result['graph']
    assert graph['object_paths']==[caller['path']] and graph['object_sha256']==[caller['object_sha256']]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,5,0,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    assert result['shared_library']==identity(graph['linked']['path'])
    assert result['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert graph['linked']['admitted_objects_match_linked_objects'] is True
    assert result['native_text_binding']==text_binding(caller,graph['linked']['path'])
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
    assert set(result['stack']['exports'])==set(EXPORTS)
    assert (result['native_object_count'],result['external_provider_count'],result['ordinary_export_count'])==(1,0,5)
    assert result['runtime_qualified'] is result['default_wait_route_changed'] is False
    assert result['component_entry_calls']==result['privileged_operations_executed']==result['guest_executions']==0
    assert result['actual_task_terminations']==result['actual_wait_syscalls']==0
    assert result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],objects=result['native_object_count'],
        exports=result['ordinary_export_count'],caller_text_bytes=result['caller']['text_bytes'],
        standalone_required_stack_bytes=result['stack']['required_stack_bytes'])))
if __name__=='__main__':main()
