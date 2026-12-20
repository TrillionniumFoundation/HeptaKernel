#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fresh complete-object qualification of staged task-pair resource collection."""
from __future__ import annotations
import argparse, ast, hashlib, json, re, shutil, struct, sys
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Assertions required')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools')]
import task_wait4_plan_build_support as planner
import task_rusage_values_build_support as usage
import author_task_pair_rusage as author
import task_wait4_rusage_step_build_support as step
import task_pair_authority_build_support as pair
import check_stack_unsigned_core_arithmetic as stack
import build_hia_linux_vfs_dispatch as linking
owner = planner.owner
disjoint, elf, abi_records = owner.disjoint, owner.elf, owner.abi_records
sha, identity, write_json = usage.sha, usage.identity, usage.write_json
SOURCE = ROOT/'src/task_pair_rusage.hepta'
ABI = ROOT/'compatibility/task-pair-rusage-abi.json'
CALLER_EXPORTS=author.EXPORTS
EXPORT=CALLER_EXPORTS[2]
IMPORTS=('native_task_wait4_plan','native_task_normal_terminal_publish','native_task_wait_consume',
         'native_task_wait4_rusage_step','native_task_rusage_snapshot')
ROLES=LINK_ORDER=('adapter','original','step','planner','owner','rusage')
EXPORTS=CALLER_EXPORTS+pair.CALLER_EXPORTS+step.EXPORTS
SOURCES=dict(adapter=SOURCE,original=pair.SOURCE,step=step.SOURCE,planner=planner.SOURCE,owner=owner.SOURCE,rusage=usage.SOURCE)
ALLOWED=dict(adapter=IMPORTS,original=pair.IMPORTS,step=step.IMPORTS,planner=(planner.PROVIDER,),owner=(),rusage=())
RECORDS=[[CALLER_EXPORTS[0],2,[6,6,7],1,14,6,0,1],
         [CALLER_EXPORTS[1],2,[6,7],1,14,4,0,1],
         [CALLER_EXPORTS[2],2,[6,7,7],1,14,6,0,1],
         [IMPORTS[0],1,[6,6,7],1,14,6,1,1],
         [IMPORTS[1],1,[6,7,7],1,14,6,1,1],
         [IMPORTS[2],1,[6,7,7],1,14,6,1,1],
         [IMPORTS[3],1,[6,7,7],1,14,6,1,1],
         [IMPORTS[4],1,[6,7],1,14,4,1,1]]
SCHEMA='heptakernel.task-pair-rusage-native.v1'
CONTROLS={'planner-high':('planner',IMPORTS[0]),'terminal-high':('owner',IMPORTS[1]),
 'consume-high':('owner',IMPORTS[2]),'merge-high':('rusage','native_task_rusage_merge'),
 'snapshot-high':('adapter','tpr_snapshot'),'step-high':('step',step.EXPORT),
 'plan-mismatch':('adapter','tpr_consume'),'defer-no-marker':('adapter','tp_wait_apply'),
 'defer-high':('adapter','tp_wait_apply')}
_SOURCE_GRAPH = None


def check_source_graph(graph):
    """Reuse parsed imports only after exact bytes and every candidate match."""
    originals,candidates=graph
    for path,raw in originals.items():
        assert path.is_file() and not path.is_symlink() and path.resolve()==path,path
        assert path.read_bytes()==raw,('Changed source in parsed closure',path)
    for path,resolved in candidates.items():
        assert not path.is_symlink(),path
        assert path.is_file()==(resolved is not None),('Changed local import candidate',path)
        if resolved is not None:
            assert path.resolve()==resolved,('Changed import resolution',path)
    return sorted(originals)


def source_paths():
    global _SOURCE_GRAPH
    if _SOURCE_GRAPH is not None:return check_source_graph(_SOURCE_GRAPH)
    paths = set(step.source_paths()) | set(pair.source_paths()) | set(stack.source_paths())
    paths.update({SOURCE, ABI, Path(__file__).resolve(), ROOT/'tools/author_task_pair_rusage.py',
                  ROOT/'tests/task_pair_rusage_oracle.py', ROOT/'tests/test_task_pair_rusage.py',
                  ROOT/'docs/native-task-pair-rusage.md', ROOT/'tools/task_pair_rusage.mk'})
    pending, seen, originals, candidates = list(paths), set(), {}, set()
    while pending:
        path = pending.pop()
        assert not path.is_symlink(), path
        path = path.resolve()
        assert path.is_relative_to(ROOT) and path.is_file() and not path.is_symlink(), path
        if path in seen:continue
        seen.add(path)
        raw=path.read_bytes();originals[path]=raw
        if path.suffix != '.py':continue
        names = []
        for node in ast.walk(ast.parse(raw)):
            if isinstance(node,ast.Import):names.extend(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node,ast.ImportFrom) and node.level==0 and node.module:names.append(node.module.split('.')[0])
        for name in names:
            for directory in (ROOT,ROOT/'tools',ROOT/'tests'):
                for candidate in (directory/(name+'.py'),directory/name/'__init__.py'):
                    candidates.add(candidate)
                    if candidate.is_file():pending.append(candidate)
    presence={path:path.resolve() if path.is_file() else None for path in candidates}
    assert {path for path in presence.values() if path is not None}<=seen
    graph=(originals,presence)
    result=check_source_graph(graph)
    _SOURCE_GRAPH=graph
    return result


def source_binding():
    contract=json.loads(ABI.read_bytes())
    assert contract['schema']=='heptakernel.task-pair-rusage-abi.v1'
    assert contract['profile']=='hepta.hia.program.disjoint.v1'
    assert SOURCE.read_bytes()==author.render().encode('ascii')
    for row in [contract['source'],contract['author']]+[r[k] for r in contract['providers'] for k in ('source','abi')]:
        raw=(ROOT/row['path']).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        assert hashlib.sha1(('blob '+str(len(raw))).encode()+b'\0'+raw).hexdigest()==row['git_blob']
    assert [row['name'] for row in contract['exports']]==list(CALLER_EXPORTS)
    assert [row['root_bytes'] for row in contract['exports']]==[[304,320,8632],[160,8632],[160,8632,4096]]
    assert [row['name'] for row in contract['imports']]==list(IMPORTS)
    assert contract['graph']==dict(objects=6,abi_records=28,exports=15,external_relocations=13,
        metadata_bytes=9152,object_capacity=24,roles=list(ROLES),original_terminal_object_exports=4,
        original_planner_plus_terminal_exports=5)
    assert contract['stack_policy']==dict(fixed_stack_bytes=65536,minimum_capacity_multiple=3,
        additional_reserve_bytes=4096,all_complete_export_graphs_required=True,architectural_stack_binding_separate=True)
    assert contract['authority']['bytes']==8632 and contract['authority']['live_bytes']==1488
    assert contract['scope']['full_linux_acceptance']=='HOLD'
    return dict(source=identity(SOURCE),abi=identity(ABI),author=identity(Path(author.__file__)),contract=contract,
                providers=dict(original=pair.source_binding(),step=step.source_binding(),
                    planner=planner.source_binding(),owner=owner.source_binding(),rusage=usage.source_binding()))


def save_inputs(output):
    rows={}
    for path in source_paths():
        name=str(path.relative_to(ROOT));raw=path.read_bytes();rows[name]=identity(path)
        dest=Path(output)/'inputs'/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
    return rows


def verify_inputs(output, rows):
    assert {str(p.relative_to(ROOT)) for p in source_paths()}==set(rows)
    for name,row in rows.items():
        current=(ROOT/name).read_bytes();saved=(Path(output)/'inputs'/name).read_bytes()
        assert current==saved and len(current)==row['bytes'] and sha(current)==row['sha256']
    critical={name:sha(ast.dump(ast.parse((ROOT/name).read_bytes()),include_attributes=False).encode())
              for name in ('tests/test_task_pair_rusage.py','tests/task_pair_rusage_build_support.py')}
    return dict(source_count=len(rows),current_and_saved_equal=True,critical_ast=critical)


def inspect_adapter(row):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    parsed=elf(raw);text=parsed['sections']['.text']
    assert (text['size'],sha(text['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:r for name,r in parsed['symbols'].items() if r['info']==18 and r['section']==text['index']}
    assert set(exports)==set(CALLER_EXPORTS)
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)==set(IMPORTS) and all(r['info']==18 for r in undefined.values())
    records=abi_records(Path(row['path']));assert records==row['abi']
    assert [[r[k] for k in ('name','kind','parameters','result','effects','register_words','calls','contract')]
            for r in records]==RECORDS
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,2592)
    assert metadata['data'][:8]==b'HIALVW01'
    reloc=parsed['sections']['.rela.text'];assert reloc['size']==120
    assert all(not r['size'] or name=='.rela.text' for name,r in parsed['sections'].items() if r['type'] in (4,9))
    return raw,parsed,exports,records


def inspect_rows(rows):
    assert set(rows)==set(ROLES)
    return dict(adapter=inspect_adapter(rows['adapter']),original=pair.inspect_caller(rows['original']),
                step=step.inspect_caller(rows['step']),planner=planner.inspect_caller(rows['planner']),
                owner=owner.inspect_object(rows['owner']),rusage=usage.inspect_object(rows['rusage']))


def text_binding(rows, library):
    inspected=inspect_rows(rows);final=elf(Path(library).read_bytes());text=final['sections']['.text']
    results={};intervals=[];metadata=[];exports_seen=set()
    for role in ROLES:
        raw,parsed,exports,records=inspected[role];section=parsed['sections']['.text']
        bases={final['symbols'][name]['value']-value['value'] for name,value in exports.items()}
        assert len(bases)==1;base=bases.pop();offset=base-text['address']
        assert 0<=offset and offset+section['size']<=text['size']
        expected=bytearray(section['data']);calls=[];slots=[]
        reloc=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
        assert reloc['size']==24*len(ALLOWED[role])
        for at in range(0,reloc['size'],24):
            slot,info,addend=struct.unpack_from('<QQq',reloc['data'],at)
            assert info&0xffffffff==4 and addend==-4 and 1<=slot and slot+4<=len(expected)
            assert expected[slot-1]==0xe8 and expected[slot:slot+4]==bytes(4)
            symbol=parsed['records'][info>>32];target=symbol['name']
            assert target in ALLOWED[role] and symbol['section']==0 and symbol['info']==18
            address=final['symbols'][target]['value'];delta=address+addend-base-slot
            assert -(1<<31)<=delta<(1<<31);struct.pack_into('<i',expected,slot,delta)
            slots.append(slot);calls.append(dict(offset=slot,target=target,address=address,displacement=delta))
        assert len(slots)==len(set(slots)) and all(a+4<=b for a,b in zip(sorted(slots),sorted(slots)[1:]))
        assert Counter(r['target'] for r in calls)==Counter(ALLOWED[role])
        assert text['data'][offset:offset+len(expected)]==expected
        assert not exports_seen.intersection(exports);exports_seen.update(exports)
        for name,symbol in exports.items():
            assert final['symbols'][name]['info']==18 and final['symbols'][name]['size']==symbol['size']
        intervals.append((base,base+len(expected)));metadata.append(parsed['sections']['.hia.abi']['data'])
        results[role]=dict(object_sha256=sha(raw),original_text_sha256=sha(section['data']),
            text_base=base,text_bytes=len(expected),loaded_text_sha256=sha(expected),relocations=calls,
            exports={name:dict(address=final['symbols'][name]['value'],bytes=symbol['size']) for name,symbol in exports.items()},
            abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    assert exports_seen==set(EXPORTS) and len(exports_seen)==15
    assert {name for name,r in final['symbols'].items() if r['info']==18 and r['section']==text['index']}==set(EXPORTS)
    meta=final['sections']['.hia.abi']
    assert (meta['type'],meta['flags'],meta['alignment'],meta['size'])==(1,0,8,9152)
    assert meta['data']==b''.join(metadata) and [len(inspected[role][3]) for role in ROLES]==[8,6,5,2,4,3]
    assert not {name for name,r in final['symbols'].items() if name and r['section']==0}
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    return dict(objects=results,complete_texts_preserved=True,only_thirteen_declared_rel32_changed=True,
        linked_text=dict(address=text['address'],bytes=text['size'],sha256=sha(text['data'])),
        metadata=dict(bytes=9152,sha256=sha(meta['data']),record_counts=[8,6,5,2,4,3],role_order=list(ROLES),extra_padding_bytes=0))


def measure_stack(library):
    path=Path(library);before=identity(path);parsed=elf(path.read_bytes());text=parsed['sections']['.text']
    symbols={name:r['value'] for name,r in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy()
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    instructions=stack.decode(text['data'],text['address'],decoder);measured={}
    for name in EXPORTS:
        analyzer=stack.Analyzer(instructions,[(text['address'],text['address']+text['size'])],symbols,-1,65536)
        bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
        required=3*(bound['bytes']+8)+4096;assert 0<required<=65536,(name,required)
        measured[name]=dict(export_stack_bytes=bound['bytes'],required_stack_bytes=required,
            critical_chain=bound['chain'],reachable_functions=len(analyzer.functions),
            explicit_trap_sites=sorted(analyzer.trap_sites),possible_divide_exception_sites=sorted(analyzer.arithmetic_trap_sites))
    worst=max(EXPORTS,key=lambda n:measured[n]['required_stack_bytes'])
    assert identity(path)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
        exports=measured,maximum_export=worst,required_stack_bytes=measured[worst]['required_stack_bytes'],
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        complete_export_graphs_analyzed=True,standalone_only=True,actual_syscall_stack_proved=False)


def controlled_sources(control):
    sources={role:path.read_bytes() for role,path in SOURCES.items()}
    if control is None:return sources
    role,export=CONTROLS[control];text=sources[role].decode('ascii')
    start=text.index('fn '+export+'(');finish=text.index('\nend\n',start)+5
    function=text[start:finish]
    if control=='plan-mismatch':
        anchor='block compare(compare_b:mutbuf)\n';assert function.count(anchor)==1
        inserted=('  controlled_offset:usize = const() {"value":832}\n'
                  '  controlled_zero:u64 = const() {"value":0}\n'
                  '  controlled_written:u32 = call(compare_b,controlled_offset,controlled_zero) {"function":"tp_write"}\n')
        changed=function.replace(anchor,anchor+inserted)
    elif control=='defer-no-marker':
        before='{"value":'+str(author.PENDING)+'}';assert function.count(before)==1
        changed=function.replace(before,'{"value":0}')
    elif control=='defer-high':
        pattern=r'(  tpr_pending_[0-9]+:u64 = const\(\) \{"value":)3(\}\n  ret\(tpr_pending_[0-9]+\))'
        changed,count=re.subn(pattern,lambda m:m[1]+'4294967296'+m[2],function)
        assert count==1
    else:
        counter=[0]
        def change(match):
            name='controlled_status_'+str(counter[0]);counter[0]+=1
            return '  '+name+':u64 = const() {"value":4294967296}\n  ret('+name+')'
        changed=re.sub(r'^  ret\([^\n]+\)$',change,function,flags=re.M)
        assert counter[0]>0
    assert changed!=function
    sources[role]=(text[:start]+changed+text[finish:]).encode('ascii')
    return sources


def artifacts(output):
    root=Path(output)
    return {str(p.relative_to(root)):identity(p) for p in sorted(root.rglob('*'))
            if p.is_file() and p!=root/'report.json' and not p.is_relative_to(root/'inputs')}


def build(output, *, core_compiler, disjoint_compiler_dir, control=None):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    assert control is None or control in CONTROLS
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),control=control,
        subject_entry_calls=0,guest_executions=0,actual_wait4_calls=0,real_scheduler_samples=0,
        default_syscalls_qualified=False,full_linux_acceptance='HOLD',completed_source_pairs=0,
        completed_source_compiles=0,compiler_invocation_total=None,objects={})
    try:
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        result.update(binding=source_binding(),source_inputs=save_inputs(output),tools=usage.tools_binding(),
            compiler_qualification=disjoint.validate_compiler(directory),
            compilers=dict(core=identity(core),disjoint=identity(directory/'compiler-rebuilt-2')))
        sources=controlled_sources(control);result['source_check']=verify_inputs(output,result['source_inputs'])
        result['compiled_source_sha256']={role:sha(raw) for role,raw in sources.items()}
        write_json(output/'report.json',result)
        for role in ROLES:
            row=owner.compile_source(output/'objects',directory/'compiler-rebuilt-2',sources[role],name='task-pair-rusage-'+role)
            result['objects'][role]=row;result['completed_source_pairs']+=1;result['completed_source_compiles']+=2
            write_json(output/'report.json',result)
        rows=result['objects'];inspect_rows(rows)
        admission=output/'admission';admission.mkdir()
        paths=[Path(rows[role]['path']) for role in ROLES];hashes=[rows[role]['object_sha256'] for role in ROLES]
        graph=linking.admit_and_link(core,admission,paths,exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',graph=dict(object_paths=list(map(str,paths)),object_sha256=hashes,**graph),
            shared_library=identity(graph['linked']['path']),native_text_binding=text_binding(rows,graph['linked']['path']),
            stack=measure_stack(graph['linked']['path']),object_count=6,record_count=28,export_count=15,
            external_relocations=13,metadata_bytes=9152,all_artifacts=artifacts(output))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),all_artifacts=artifacts(output))
        raise
    finally:write_json(output/'report.json',result)
    return result


def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    assert result['source_check']==verify_inputs(result['output'],result['source_inputs'])
    assert result['tools']==usage.tools_binding()
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert result['compilers']['core']['sha256']==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    assert result['compiler_qualification']==disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    output=Path(result['output']);assert output==output.resolve()
    sources=controlled_sources(result['control']);rows=result['objects'];inspect_rows(rows)
    assert result['compiled_source_sha256']=={role:sha(raw) for role,raw in sources.items()}
    for role in ROLES:
        row=rows[role];path=Path(row['path']);raw=path.read_bytes()
        assert path==output/'objects'/('task-pair-rusage-'+role+'.o')
        assert row['source_sha256']==sha(sources[role]) and path.with_suffix('.hepta').read_bytes()==sources[role]
        assert row['compiler_sha256']==result['compilers']['disjoint']['sha256']
        assert row['empty_PATH_identical_compiles']==2
        for index in range(2):
            assert path.with_name(path.stem+f'.compile-{index}.stdout').read_bytes()==raw
            assert path.with_name(path.stem+f'.compile-{index}.stderr').read_bytes()==b''
    graph=result['graph'];gate=graph['prelink'];admission=output/'admission'
    assert graph['object_paths']==[rows[role]['path'] for role in ROLES]
    assert graph['object_sha256']==[rows[role]['object_sha256'] for role in ROLES]
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(6,28,13,24,0)
    assert gate['profile']=='heptakernel.hia-view-prelink24.v1' and gate['admitted_object_sha256']==graph['object_sha256']
    order=gate['order'];assert len(order)==6 and set(order)==set(range(6))
    assert order.index(4)<order.index(3)<order.index(2)<order.index(0)
    assert order.index(5)<order.index(2) and order.index(3)<order.index(1)
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15 and gate['output_bytes']==256
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        assert sha((admission/name).read_bytes())==gate[field]
    answer=(admission/'gate-output.bin').read_bytes()
    assert answer[:8]==b'HIALVO01' and struct.unpack_from('<3Q',answer,8)==(6,28,13)
    assert list(struct.unpack_from('<6Q',answer,32))==order and answer[80:]==bytes(176)
    assert (admission/'bundle.bin').read_bytes()==linking.bundle([Path(rows[role]['path']).read_bytes() for role in ROLES])
    lockpath=ROOT/'compatibility/hia-view-prelink24-lock.json';lock=json.loads(lockpath.read_bytes());tool=gate['native_gate']
    gate_object=(admission/'gate.o').read_bytes();gate_text=elf(gate_object)['sections']['.text']['data']
    assert (admission/'gate.stdout').read_bytes()==gate_object and (admission/'gate.stderr').read_bytes()==b''
    assert (admission/'gate.hepta').read_bytes()==(ROOT/lock['source']).read_bytes()
    assert tool['compiler_sha256']==lock['compiler_sha256']==result['compilers']['core']['sha256']
    assert tool['source_sha256']==lock['source_sha256']==sha((admission/'gate.hepta').read_bytes())
    assert tool['object_sha256']==lock['object_sha256']==sha(gate_object)
    assert tool['loaded_complete_text_sha256']==lock['text_sha256']==sha(gate_text)
    assert elf((admission/'gate.so').read_bytes())['sections']['.text']['data']==gate_text
    assert tool['loaded_complete_text_unchanged'] is tool['original_16_object_gate_and_locks_unchanged'] is True
    assert tool['undefined_symbols']==[] and tool['lock_sha256']==sha(lockpath.read_bytes())
    assert (tool['object_capacity'],tool['abi_record_capacity'],tool['output_bytes'],tool['workspace_bytes'])==(24,1024,256,65536)
    assert len((admission/'gate-workspace.bin').read_bytes())==65536
    linked=graph['linked'];assert Path(linked['path'])==admission/'linked'/(EXPORT+'.so')
    assert linked['admitted_objects_match_linked_objects'] is linked['complete_loaded_text_unchanged'] is True
    assert linked['ctypes_result_bits']==64 and linked['undefined_symbols']==[] and linked['native_observations']==[]
    assert result['shared_library']==identity(linked['path']) and result['shared_library']['sha256']==linked['shared_sha256']
    assert result['native_text_binding']==text_binding(rows,linked['path'])
    assert result['stack']==measure_stack(linked['path']) and set(result['stack']['exports'])==set(EXPORTS)
    assert (result['object_count'],result['record_count'],result['export_count'],result['external_relocations'],result['metadata_bytes'])==(6,28,15,13,9152)
    assert result['completed_source_pairs']==6 and result['completed_source_compiles']==12
    assert result['all_artifacts']==artifacts(output)
    assert result['subject_entry_calls']==result['guest_executions']==result['actual_wait4_calls']==result['real_scheduler_samples']==0
    assert result['default_syscalls_qualified'] is False and result['full_linux_acceptance']=='HOLD'
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output','verify-only'):parser.add_argument('--'+name,type=Path)
    parser.add_argument('--control',choices=sorted(CONTROLS))
    args=parser.parse_args()
    if args.verify_only:
        assert args.output is args.core_compiler is args.disjoint_compiler_dir is args.control is None
        raw=args.verify_only.read_bytes();result=verify(json.loads(raw));assert args.verify_only.read_bytes()==raw
    else:
        assert args.output and args.core_compiler and args.disjoint_compiler_dir
        result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir,control=args.control)
    print(json.dumps(dict(status=result['status'],objects=6,records=28,exports=15,relocations=13,
        required_stack_bytes=result['stack']['required_stack_bytes'],subject_entries=0),sort_keys=True))
