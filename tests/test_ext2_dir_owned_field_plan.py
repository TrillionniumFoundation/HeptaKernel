#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native ordered directory-field plans and independent saved-byte replay."""
from __future__ import annotations
import argparse,ctypes as C,json,lzma,mmap,platform,shutil,struct,sys,time
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('field-plan checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import linux_dirent64_batch_support as common
import bootstrap_hia_link_disjoint as disjoint
import author_ext2_dir_owned_field_plan as author
import ext2_dir_owned_field_plan_reference as reference
SCHEMA='heptakernel.ext2-dir-owned-field-plan-native.v1'
EXPORT='native_ext2_dir_owned_field_plan'
SOURCE=ROOT/'src/ext2_dir_owned_field_plan.hepta'
ABI=ROOT/'compatibility/native-ext2-dir-owned-field-plan-abi.json'
identity,sha,write_json=common.identity,common.sha,common.write_json

class Buffers:
    def __init__(self,output):self.output=Path(output)
    def put(self,raw):
        assert isinstance(raw,bytes);digest=sha(raw);path=self.output/'buffers'/(digest+'.xz')
        path.parent.mkdir(parents=True,exist_ok=True)
        if path.exists():assert lzma.decompress(path.read_bytes())==raw
        else:path.write_bytes(lzma.compress(raw,preset=3))
        packed=path.read_bytes();assert lzma.decompress(packed)==raw
        return dict(bytes=len(raw),sha256=digest,file='buffers/'+path.name,compressed_bytes=len(packed),compressed_sha256=sha(packed))
    def get(self,row):
        assert len(row['sha256'])==64 and all(x in '0123456789abcdef' for x in row['sha256'])
        assert row['file']=='buffers/'+row['sha256']+'.xz'
        path=self.output/row['file'];assert path.is_file() and not path.is_symlink()
        packed=path.read_bytes();assert len(packed)==row['compressed_bytes'] and sha(packed)==row['compressed_sha256']
        raw=lzma.decompress(packed);assert len(raw)==row['bytes'] and sha(raw)==row['sha256'];return raw

def source_paths():
    return sorted(set(common.source_paths())|set(disjoint.input_paths())|{
        SOURCE,ABI,Path(__file__).resolve(),Path(author.__file__).resolve(),Path(reference.__file__).resolve(),
        ROOT/'tools/author_ext2_dir_fd_owner.py',ROOT/'tools/ext2_dir_owned_field_plan.mk',
        ROOT/'docs/native-ext2-dir-owned-field-plan.md'})

def check_contract():
    raw,abi=author.author();assert SOURCE.read_bytes()==raw and json.loads(ABI.read_bytes())==abi
    assert abi['export']==EXPORT and abi['parameter_codes']==[6,6,7]
    assert (abi['register_words'],abi['result'],abi['effects'],abi['contract'])==(6,1,14,1)
    assert abi['roots']==dict(stage=4096,slots=264192,plan=320)
    assert abi['order']==['previous_d_off','d_ino','d_reclen','d_type','name_NUL','name_body']
    assert abi['snapshot_type_flags_maximum']==15
    assert abi['default_runtime_integrated'] is False and abi['full_linux_acceptance']=='HOLD'
    return dict(source=identity(SOURCE),abi=identity(ABI),complete_author_match=True)

def qualify(core,views,compiler):
    result=common.qualify(core,views);directory=Path(compiler).resolve()
    result.update(disjoint_binary=identity(directory/'compiler-rebuilt-2'),disjoint_original_report=identity(directory/'report.json'),
        disjoint_qualification=disjoint.validate_compiler(directory))
    assert sha(common.GATE_SOURCE.read_bytes())==disjoint.load_lock()['prelink_source_sha256'];return result

def check_object(path):
    parsed=common.elf(Path(path).read_bytes());records=common.abi_records(path)
    assert len(records)==1;r=records[0]
    assert (r['kind'],r['name'],r['parameters'],r['result'],r['effects'],r['register_words'],r['calls'],r['contract'])==(2,EXPORT,[6,6,7],1,14,6,0,1)
    assert parsed['records'][r['symbol']]['name']==EXPORT
    assert {n for n,row in parsed['symbols'].items() if row['info']==18 and row['section']==1}=={EXPORT}
    assert all(row['size']==0 for name,row in parsed['sections'].items() if name.startswith('.rel'))
    return parsed,records

def compile_twice(compiler,output,raw,label):
    output.mkdir(parents=True,exist_ok=False);source=output/(label+'.hepta');source.write_bytes(raw)
    objects=[common.run_logged(output,label+'.compile-'+str(i),[compiler],stdin=raw,env={'PATH':''}) for i in range(2)]
    assert objects[0]==objects[1] and objects[0].startswith(b'\x7fELF')
    obj=output/(label+'.o');obj.write_bytes(objects[0]);parsed,records=check_object(obj)
    return dict(source=identity(source),object=identity(obj),compiler=identity(compiler),abi=records,
        identical_real_compilations=2,text_bytes=len(parsed['sections']['.text']['data']),text_sha256=sha(parsed['sections']['.text']['data']),
        commands=[identity(output/(label+'.compile-'+str(i)+'.command.json')) for i in range(2)],
        statuses=[identity(output/(label+'.compile-'+str(i)+'.status.json')) for i in range(2)],
        outputs=[identity(output/(label+'.compile-'+str(i)+'.stdout')) for i in range(2)])

def text_binding(shared,obj,exported):
    original=common.elf(Path(obj).read_bytes());final=common.elf(Path(shared).read_bytes())
    assert all(row['size']==0 for name,row in original['sections'].items() if name.startswith('.rel'))
    assert all(row['size']==0 for name,row in final['sections'].items() if name.startswith('.rel'))
    source=original['sections']['.text']['data'];text=final['sections']['.text']
    entry=original['symbols'][exported];placed=final['symbols'][exported]
    delta=placed['value']-entry['value'];offset=delta-text['address']
    assert 0<=offset<=len(text['data']) and text['data'][offset:offset+len(source)]==source
    assert placed['size']==entry['size']
    return dict(object=identity(obj),shared=identity(shared),source_text_bytes=len(source),source_text_sha256=sha(source),
        final_text_bytes=len(text['data']),final_text_sha256=sha(text['data']),linked_offset=offset,complete_text_unchanged=True)

def admit_link(gate,compiled,directory,activity):
    directory.mkdir(parents=True,exist_ok=False);obj=Path(compiled['object']['path'])
    with common.sealed_objects([obj],[compiled['object']['sha256']]) as sealed:
        payload=common.bundle(sealed['payloads']);(directory/'bundle.bin').write_bytes(payload)
        activity['native_gate_calls_attempted']+=1
        code,result,workspace,memory=common.gate_call_guarded(gate,payload)
        activity['native_gate_calls_completed']+=1
        (directory/'gate-output.bin').write_bytes(result);(directory/'gate-workspace.bin').write_bytes(workspace)
        write_json(directory/'gate-memory.json',memory)
        assert code==0 and result==b'HIALVO01'+struct.pack('<QQQQ',1,1,0,0)+bytes(216)
        shared=directory/'subject.so'
        assert not common.run_logged(directory,'subject.nm-object',['nm','-u',sealed['paths'][0]],pass_fds=sealed['descriptors']).strip()
        common.run_logged(directory,'subject.link',['ld','-shared','--no-undefined','-Bsymbolic','-z','noexecstack','-o',shared,sealed['paths'][0]],pass_fds=sealed['descriptors'])
        common.verify_originals([obj],sealed['payloads'])
    assert not common.run_logged(directory,'subject.nm-shared',['nm','-u',shared]).strip()
    library,function,binding=common.load_shared(shared,obj,EXPORT)
    return library,function,dict(shared=identity(shared),binding=binding,text_binding=text_binding(shared,obj,EXPORT),
        gate_code=code,bundle=identity(directory/'bundle.bin'),gate_output=identity(directory/'gate-output.bin'),
        gate_workspace=identity(directory/'gate-workspace.bin'),gate_memory=identity(directory/'gate-memory.json'),
        admitted_objects=1,admitted_abi_records=1,admitted_external_calls=0,same_sealed_bytes_admitted_and_linked=True)

def loaded_text(function,obj,exported):
    parsed=common.elf(Path(obj).read_bytes());source=parsed['sections']['.text']['data']
    base=C.cast(function,C.c_void_p).value-parsed['symbols'][exported]['value']
    observed=C.string_at(base,len(source));assert observed==source
    return dict(bytes=len(observed),sha256=sha(observed),complete_loaded_text_unchanged=True)

def append(log,row):
    log.write(json.dumps(row,sort_keys=True)+'\n');log.flush()

def observe(name,values,function,control,activity,store,log,ordinal):
    expected_code,expected_plan=reference.oracle(*values)
    views=[common.GuardedView(raw,readonly=i<2,salt=(137,151,173)[i],guard_end=True) for i,raw in enumerate(values)]
    try:
        roots=[dict(before=store.put(bytes(view.initial)),logical_bytes=view.length,mapped_bytes=view.accessible_size,
            offset=view.offset,readonly=i<2,guard_end=True,salt=(137,151,173)[i]) for i,view in enumerate(views)]
        append(log,dict(event='before',ordinal=ordinal,name=name,control=control,roots=roots,
                       expected_code=expected_code,expected_plan=store.put(expected_plan)))
        category='control' if control else 'subject';activity[category+'_calls_attempted']+=1
        args=[word for view in views for word in (view.address,view.length)]
        actual=int(function(*args));activity[category+'_calls_completed']+=1
        observed=[]
        for i,view in enumerate(views):
            whole=bytes(view.mapping[view.prefix:view.prefix+view.accessible_size]);raw=whole[view.offset:view.offset+view.length]
            expected_whole=bytearray(view.initial);expected_whole[view.offset:view.offset+view.length]=raw
            roots[i].update(after=store.put(whole),canaries_unchanged=whole==expected_whole)
            observed.append(raw)
        match=actual==expected_code and observed==[values[0],values[1],expected_plan]
        append(log,dict(event='after',ordinal=ordinal,name=name,control=control,actual_code=actual,
                       roots=roots,oracle_matches=match,expected_code=expected_code,expected_plan=store.put(expected_plan)))
        assert all(root['canaries_unchanged'] for root in roots),(name,'canary')
        assert observed[:2]==list(values[:2]),(name,'readonly mutation')
        if control:
            omitted=bytearray(expected_plan);omitted[256:264]=values[2][256:264]
            assert expected_code==actual==0 and observed[2]==bytes(omitted) and not match,(name,'semantic control did not omit NUL address')
        else:assert match,(name,actual,expected_code,'complete output mismatch')
        return dict(name=name,control=control,actual_code=actual,oracle_matches=match,
            compared_mapping_bytes=sum(root['mapped_bytes'] for root in roots),complete_buffer_bytes=sum(map(len,values)))
    finally:
        for view in views:view.close()

def artifacts(output):
    return {str(path.relative_to(output)):dict(bytes=path.stat().st_size,sha256=sha(path.read_bytes()))
        for path in sorted(output.rglob('*')) if path.is_file() and path.name!='report.json'}

def snapshot_sources(output):
    rows=[]
    for source in source_paths():
        relative=source.relative_to(ROOT);target=output/'inputs'/relative
        target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(source.read_bytes())
        rows.append(dict(original=identity(source),snapshot=identity(target),relative=str(relative)))
    return rows

def verify_sources(rows,output):
    assert [row['original']['path'] for row in rows]==[str(path.resolve()) for path in source_paths()]
    for row in rows:
        source=ROOT/row['relative'];snapshot=output/'inputs'/row['relative']
        assert identity(source)==row['original'] and identity(snapshot)==row['snapshot']
        assert source.read_bytes()==snapshot.read_bytes()

def control_bytes(raw):
    before=b'{"value":256}';after=b'{"value":288}'
    assert raw.count(before)==1
    return raw.replace(before,after,1)

def initial(output,mode):
    return dict(schema=SCHEMA,status='RUNNING',mode=mode,output=str(output),started_unix=time.time(),
        subject_calls_attempted=0,subject_calls_completed=0,control_calls_attempted=0,control_calls_completed=0,
        native_gate_calls_attempted=0,native_gate_calls_completed=0,actual_guest_executions=0,
        default_runtime_integrated=False,full_linux_acceptance='HOLD')

def finalize(report,output):
    report['finished_unix']=time.time();report.update(common.compilation_counts(output))
    values=[report[name] for name in ('actual_subject_hia_compilations','actual_control_hia_compilations','actual_core_gate_compilations')]
    report['actual_native_compilations']=None if None in values else sum(values)
    report['artifacts']=artifacts(output);write_json(output/'report.json',report)


def campaign(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False);report=initial(output,'new-native-campaign')
    write_json(output/'report.json',report)
    try:
        assert sys.platform=='linux' and platform.machine()=='x86_64' and mmap.PAGESIZE==4096
        report['contract']=check_contract();report['sources']=snapshot_sources(output)
        report['toolchains']=qualify(args.core_compiler,args.views_compiler_dir,args.disjoint_compiler_dir)
        compiler=Path(report['toolchains']['disjoint_binary']['path'])
        report['subject']=compile_twice(compiler,output/'build/subject',SOURCE.read_bytes(),'subject')
        report['control']=compile_twice(compiler,output/'controls/omit-nul/objects',control_bytes(SOURCE.read_bytes()),'omit-nul')
        gate_library,gate,report['gate']=common.make_gate(args.core_compiler.resolve(),output/'build/gate')
        library,function,report['subject_link']=admit_link(gate,report['subject'],output/'build/linked',report)
        control_library,control_function,report['control_link']=admit_link(gate,report['control'],output/'controls/omit-nul/linked',report)
        store=Buffers(output);rows=[];journal=output/'cases.jsonl'
        with journal.open('w') as log:
            for ordinal,(name,values) in enumerate(reference.cases()):
                rows.append(observe(name,values,function,False,report,store,log,ordinal))
            control=observe('omit-nul-address',reference.fixture(),control_function,True,report,store,log,len(rows))
        report['cases']=rows;report['semantic_control']=control;report['case_journal']=identity(journal)
        report['loaded_text_after_campaign']=dict(subject=loaded_text(function,report['subject']['object']['path'],EXPORT),
            control=loaded_text(control_function,report['control']['object']['path'],EXPORT),gate=loaded_text(gate,report['gate']['object']['path'],'f0'))
        verify_sources(report['sources'],output)
        assert (report['subject_calls_completed'],report['control_calls_completed'],report['native_gate_calls_completed'])==(len(rows),1,2)
        report.update(status='PASS',complete_buffer_and_canary_comparison=True,
            compared_mapping_bytes=sum(row['compared_mapping_bytes'] for row in rows)+control['compared_mapping_bytes'])
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:finalize(report,output)
    return report

def verify_identity(row):
    assert identity(row['path'])==row;return Path(row['path'])

def verify_command(directory,name,compiler,source,output):
    command=json.loads((directory/(name+'.command.json')).read_bytes())
    status=json.loads((directory/(name+'.status.json')).read_bytes())
    assert command['argv']==[str(Path(compiler).resolve())] and command['environment']=={'PATH':''}
    assert command['stdin_bytes']==len(source) and command['stdin_sha256']==sha(source) and command['inherited_fds']==[]
    assert status['status']=='PASS' and status['exit_code']==0 and status['process_started'] is True
    assert status['timed_out'] is False and status['output_capture_complete'] is True
    assert (directory/(name+'.stdout')).read_bytes()==output
    assert status['stdout_bytes']==len(output) and status['stderr_bytes']==len((directory/(name+'.stderr')).read_bytes())

def verify_compiled(row,raw,compiler,label):
    source=verify_identity(row['source']);obj=verify_identity(row['object']);verify_identity(row['compiler'])
    assert source.read_bytes()==raw and row['compiler']==identity(compiler)
    parsed,records=check_object(obj);assert records==row['abi'] and row['identical_real_compilations']==2
    assert row['text_bytes']==len(parsed['sections']['.text']['data']) and row['text_sha256']==sha(parsed['sections']['.text']['data'])
    for i in range(2):
        for field,suffix in (('commands','command.json'),('statuses','status.json'),('outputs','stdout')):
            assert verify_identity(row[field][i])==source.parent/(label+'.compile-'+str(i)+'.'+suffix)
        verify_command(source.parent,label+'.compile-'+str(i),compiler,raw,obj.read_bytes())

def verify_gate_memory(row,before,after,readonly):
    size=((len(after)+64+4095)//4096)*4096;prefix=b'\xa5'*(size-len(after))
    assert row['logical_bytes']==len(after) and row['mapped_bytes']==size and row['readonly_mapping'] is readonly
    assert row['payload_hex']==after.hex()
    assert row['initial_complete_mapping_sha256']==sha(prefix+before)
    assert row['observed_complete_mapping_sha256']==row['expected_complete_mapping_sha256']==sha(prefix+after)
    assert row['complete_mapping_matches'] is row['canaries_unchanged'] is row['exact_logical_end_has_prot_none_page'] is True

def verify_link(row,compiled):
    obj=verify_identity(compiled['object']);shared=verify_identity(row['shared'])
    assert row['text_binding']==text_binding(shared,obj,EXPORT)
    assert row['binding']==dict(object_sha256=sha(obj.read_bytes()),complete_text_sha256=compiled['text_sha256'],
        linked_complete_text_unchanged=True,loaded_complete_text_unchanged=True)
    assert row['gate_code']==0 and (row['admitted_objects'],row['admitted_abi_records'],row['admitted_external_calls'])==(1,1,0)
    assert row['same_sealed_bytes_admitted_and_linked'] is True
    bundle=verify_identity(row['bundle']).read_bytes();result=verify_identity(row['gate_output']).read_bytes()
    workspace=verify_identity(row['gate_workspace']).read_bytes();memory=json.loads(verify_identity(row['gate_memory']).read_bytes())
    assert bundle==common.bundle([obj.read_bytes()]) and result==b'HIALVO01'+struct.pack('<QQQQ',1,1,0,0)+bytes(216)
    assert len(workspace)==65536
    for key,before,after,readonly in (('input',bundle,bundle,True),('output',b'\xa5'*256,result,False),('scratch',b'\x5a'*65536,workspace,False)):
        verify_gate_memory(memory[key],before,after,readonly)
    return row['text_binding']

def replay_journal(original,output):
    path=verify_identity(original['case_journal']);events=[json.loads(line) for line in path.read_text().splitlines()]
    cases=list(reference.cases());assert len(events)==2*(len(cases)+1)
    expected_rows=cases+[('omit-nul-address',reference.fixture())];store=Buffers(output);compared=0
    report_rows=original['cases']+[original['semantic_control']]
    assert len(report_rows)==len(expected_rows)
    for ordinal,((name,values),summary) in enumerate(zip(expected_rows,report_rows)):
        before,after=events[2*ordinal:2*ordinal+2];control=ordinal==len(cases)
        expected_code,expected_plan=reference.oracle(*values)
        observed_plan=bytearray(expected_plan)
        if control:observed_plan[256:264]=values[2][256:264]
        assert before['event']=='before' and after['event']=='after'
        assert before['ordinal']==after['ordinal']==ordinal and before['name']==after['name']==summary['name']==name
        assert before['control'] is after['control'] is summary['control'] is control
        assert before['expected_code']==after['expected_code']==after['actual_code']==summary['actual_code']==expected_code
        assert store.get(before['expected_plan'])==store.get(after['expected_plan'])==expected_plan
        assert after['oracle_matches'] is summary['oracle_matches'] is (not control)
        assert len(before['roots'])==len(after['roots'])==3;case_bytes=0
        for i,(row0,row1,raw,observed) in enumerate(zip(before['roots'],after['roots'],values,(values[0],values[1],bytes(observed_plan)))):
            size=((len(raw)+64+4095)//4096)*4096;offset=size-len(raw);prefix=bytes([(137,151,173)[i]])*offset
            expected_meta=dict(logical_bytes=len(raw),mapped_bytes=size,offset=offset,readonly=i<2,guard_end=True,salt=(137,151,173)[i])
            assert {key:row0[key] for key in expected_meta}=={key:row1[key] for key in expected_meta}==expected_meta
            assert row0['before']==row1['before'] and row1['canaries_unchanged'] is True
            assert store.get(row0['before'])==prefix+raw and store.get(row1['after'])==prefix+observed
            case_bytes+=size
        assert summary['compared_mapping_bytes']==case_bytes and summary['complete_buffer_bytes']==sum(map(len,values))
        compared+=case_bytes
    assert compared==original['compared_mapping_bytes']
    return dict(historical_subject_calls=len(cases),historical_control_calls=1,historical_gate_calls=2,
        historical_compilations=5,complete_mapping_bytes_rechecked=compared,full_buffers_and_canaries_rechecked=True,
        independent_byte_oracle_recomputed=True,loaded_native_library=False,new_native_calls=0,new_native_compilations=0)

def saved_verify(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False);report=initial(output,'saved-no-call-readback')
    try:
        path=args.verify_only.resolve();receipt=identity(path);original=json.loads(path.read_bytes());directory=Path(original['output'])
        assert original['schema']==SCHEMA and original['status']=='PASS' and original['mode']=='new-native-campaign'
        assert original['default_runtime_integrated'] is False and original['full_linux_acceptance']=='HOLD' and original['actual_guest_executions']==0
        assert path==directory/'report.json' and original['artifacts']==artifacts(directory)
        assert original['contract']==check_contract();verify_sources(original['sources'],directory)
        q=original['toolchains'];core=Path(q['core_binary']['path']);views=Path(q['views_binary']['path']).parent;compiler=Path(q['disjoint_binary']['path'])
        assert qualify(core,views,compiler.parent)==q
        verify_compiled(original['subject'],SOURCE.read_bytes(),compiler,'subject')
        verify_compiled(original['control'],control_bytes(SOURCE.read_bytes()),compiler,'omit-nul')
        for key,compiled in (('subject_link','subject'),('control_link','control')):verify_link(original[key],original[compiled])
        gate=original['gate'];gate_obj=verify_identity(gate['object']);gate_shared=verify_identity(gate['shared'])
        assert verify_identity(gate['source'])==common.GATE_SOURCE and gate['actual_core_gate_compilations']==1
        assert (gate_obj.parent/'gate.hepta').read_bytes()==common.GATE_SOURCE.read_bytes()
        verify_command(gate_obj.parent,'gate.compile',core,common.GATE_SOURCE.read_bytes(),gate_obj.read_bytes())
        gate_text=common.elf(gate_obj.read_bytes())['sections']['.text']['data'];text_binding(gate_shared,gate_obj,'f0')
        assert gate['binding']==dict(object_sha256=sha(gate_obj.read_bytes()),complete_text_sha256=sha(gate_text),
            linked_complete_text_unchanged=True,loaded_complete_text_unchanged=True)
        expected_loaded={key:dict(bytes=item['text_bytes'],sha256=item['text_sha256'],complete_loaded_text_unchanged=True)
            for key,item in (('subject',original['subject']),('control',original['control']))}
        expected_loaded['gate']=dict(bytes=len(gate_text),sha256=sha(gate_text),complete_loaded_text_unchanged=True)
        assert original['loaded_text_after_campaign']==expected_loaded
        counts=common.compilation_counts(directory)
        assert all(original[key]==value for key,value in counts.items())
        assert (counts['actual_subject_hia_compilations'],counts['actual_control_hia_compilations'],counts['actual_core_gate_compilations'])==(2,2,1)
        assert original['actual_native_compilations']==5
        report['historical_readback']=replay_journal(original,directory)
        total=report['historical_readback']['historical_subject_calls']
        assert original['subject_calls_attempted']==original['subject_calls_completed']==total
        assert original['control_calls_attempted']==original['control_calls_completed']==1
        assert original['native_gate_calls_attempted']==original['native_gate_calls_completed']==2
        assert identity(path)==receipt and original['artifacts']==artifacts(directory)
        report.update(status='PASS',original=receipt,complete_saved_readback=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:finalize(report,output)
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','views-compiler-dir','disjoint-compiler-dir','verify-only'):parser.add_argument('--'+name,type=Path)
    parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    if args.verify_only:
        if args.core_compiler or args.views_compiler_dir or args.disjoint_compiler_dir:parser.error('saved replay reads recorded artifacts without compiler or native calls')
        report=saved_verify(args)
    else:
        if not args.core_compiler or not args.views_compiler_dir or not args.disjoint_compiler_dir:parser.error('native campaign requires the Core, Views and Disjoint toolchain paths')
        report=campaign(args)
    keys=('status','mode','subject_calls_completed','control_calls_completed','native_gate_calls_completed','actual_native_compilations','actual_guest_executions')
    print(json.dumps({key:report[key] for key in keys},sort_keys=True))

if __name__=='__main__':main()
