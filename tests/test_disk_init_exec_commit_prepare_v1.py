#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe whole guarded exec packets from actual HIA and replay independent models."""
from __future__ import annotations
import argparse,ctypes as C,json,re,secrets,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Packet observations require assertions')
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_exec_commit_prepare_v1_build_support as native
import test_disk_init_production_exec_plan_v1 as joint
R,CX,P,G=160,122880,390704,64
INPUT,PLAN,WORK,BEFORE,AFTER,RAW,NEW,BEGIN,FQ,FS=256,13440,78880,144320,267200,390080,390240,390400,390560,390576
CANON,NB=70112,119040
MAGIC=0x3130504358454b48;MASK=(1<<64)-1
word,put,words,noise=joint.word,joint.put,joint.words,joint.noise
sha,identity,write_json=native.sha,native.identity,native.write_json
SCHEMA='heptakernel.disk-init-exec-commit-prepare-host.v1'
PROVIDERS=('begin-high-status','joint-high-status','frame-zero-wrong-entry','end-high-status')
CONTROLS=('publish-after-plan-refusal','header-rsp-from-phdr')
def prediction(before,lengths,provider=None):
    r,c,dirty=before
    if tuple(lengths)!=(R,CX,P):return (-22)&MASK,tuple(before)
    p=bytearray(P);p[INPUT:PLAN]=dirty[INPUT:PLAN]
    p[BEFORE:AFTER]=c;p[AFTER:RAW]=c;p[RAW:NEW]=r;p[NEW:BEGIN]=r
    p[INPUT+48:INPUT+9072]=c[CANON:CANON+9024];put(p,152,1)
    def fail(code):return code&MASK,(r,c,bytes(p))
    if ((word(r,112)&0xffffffff)!=59 or word(r,128)!=67 or word(r,152)!=59 or
        not 0x40000000<=word(r,120)<0x40001000 or not 0x40002000<=word(r,144)<=0x40003000 or
        c[79280:79312]!=bytes(32)):return fail(-22)
    flags=[word(c,NB+8*i) for i in range(8)]
    if any(f not in (0,2048) for f in flags) or c[NB+64:NB+160]!=bytes(96):
        put(p,96,(-5)&MASK);return fail(-5)
    oldrefs=[word(c,CANON+424+48*i) for i in range(8)]
    live=sum((1<<i) for i,n in enumerate(oldrefs) if n)
    armed=c[NB:NB+64]+words(1,59,word(r,80)&0xffffffff,word(r,72)&0xffffffff,0,0,live,0,0,0,0,0)
    assert len(armed)==160;p[AFTER+NB:AFTER+NB+160]=armed
    if provider=='begin-high-status':put(p,96,1<<32);return fail(1<<32)
    put(p,152,2);p[BEGIN:BEGIN+160]=armed
    status,plan=joint.prepare_model(bytes(p[INPUT:PLAN]))
    if provider=='joint-high-status':assert status==0;status=1<<32
    p[PLAN:WORK]=plan;put(p,104,status)
    if status:return fail(status)
    put(p,152,3)
    check,again=joint.prepare_model(bytes(p[INPUT:PLAN]));assert check==0 and again==plan
    p[WORK:BEFORE]=again;put(p,152,4)
    staged=plan[joint.IMAGE+128+9136:joint.IMAGE+128+9136+9024]
    p[AFTER+CANON:AFTER+CANON+9024]=staged
    epoch,inode,generation=word(plan,48)+1,word(plan,32),word(plan,40)
    for off,value in [(9000,epoch),(9008,inode),(9016,generation)]:put(p,AFTER+CANON+off,value)
    entry,rsp=word(plan,56),word(plan,72)
    put(p,FQ+8,rsp);put(p,FS+104,entry);put(p,FS+112,514)
    frame=bytearray(160)
    for off,value in [(32,514),(96,entry),(120,entry),(128,67),(136,514),(144,rsp),(152,59)]:put(frame,off,value)
    if provider=='frame-zero-wrong-entry':put(frame,120,0x40000040)
    p[NEW:BEGIN]=frame;put(p,152,5)
    newrefs=[word(p,AFTER+CANON+424+48*i) for i in range(8)]
    final=words(*(flags[i] if oldrefs[i] and newrefs[i] else 0 for i in range(8)))+bytes(96)
    p[AFTER+NB:AFTER+NB+160]=final
    if provider=='end-high-status':put(p,128,1<<32);return fail(1<<32)
    put(p,152,6)
    if provider=='frame-zero-wrong-entry':return fail(-5)
    p[:160]=words(MAGIC,1,P,CX,R,65440,word(plan,48),epoch,inode,generation,entry,rsp,0,0,0,0,0,0,0,7)
    return 0,(r,c,bytes(p))
def fixture(seed,name,*,candidate=1,mask=0x55,pattern=(1,1,2,2,3,3,4,4),epoch=1,active=0,nb=0xaa,args=None):
    image=joint.im.fixture_input(seed+name.encode(),candidate=candidate,pattern=pattern,mask=mask,epoch=epoch,active=active)
    vq=joint.vm.captured(seed,name,[b'new-program',b'argument'] if args is None else args,[b'A=one',b'B=two'])
    q=joint.request(image,vq);c=bytearray(noise(seed,name+'-context',CX))
    c[CANON:CANON+9024]=image[48:];c[79280:79312]=bytes(32)
    c[NB:NB+160]=words(*(2048 if (nb>>i)&1 else 0 for i in range(8)))+bytes(96)
    r=bytearray(noise(seed,name+'-frame',R))
    for at,value in [(112,59),(120,0x40000131),(128,67),(136,514),(144,0x40003000),(152,59)]:put(r,at,value)
    p=bytearray(noise(seed,name+'-packet',P));p[INPUT:PLAN]=q
    p[INPUT+48:INPUT+9072]=noise(seed,name+'-deliberately-stale-input-canonical',9024)
    return bytes(r),bytes(c),bytes(p)
def change(roots,root,at,value):
    out=list(roots);raw=bytearray(out[root]);put(raw,at,value);out[root]=bytes(raw);return tuple(out)
def planned(seed):
    rows=[]
    def add(name,before,category,*,lengths=(R,CX,P),reuse=False):
        assert tuple(map(len,before))==(R,CX,P)
        rows.append(dict(name=name,before=before,category=category,lengths=lengths,reuse_packet=reuse))
    patterns=((1,1,2,2,3,3,4,4),(1,1,1,1,1,1,1,1),(1,2,3,4,5,6,7,8),(1,0,2,0,3,0,4,0))
    for candidate in (1,2):
        for pi,pattern in enumerate(patterns):
            for mask in (0,0x55,0x80,0xff):
                name=f'coherent-{candidate}-{pi}-{mask}'
                before=fixture(seed,name,candidate=candidate,pattern=pattern,mask=mask,epoch=(1,0xffffffff,0x100000000,MASK-1)[pi],
                  active=pi%3,nb=mask^0xaa,args=[] if mask==0 else None)
                add(name,before,'private-six-pages-fd-pin-nonblock-frame')
    base=fixture(seed,'baseline');add('baseline',base,'baseline')
    for at,value,label in [(112,(1<<32)|59,'high59-one'),(112,(1<<63)|59,'high59-sign'),
       (112,0xffffffff00000000|59,'high59-all'),(112,(1<<32)|60,'other-low-number'),
       (112,0,'not-exec'),(128,35,'cs'),(152,43,'ss'),
       (120,0x3fffffff,'rip-low'),(120,0x40001000,'rip-high'),(144,0x40001fff,'rsp-low'),(144,0x40003001,'rsp-high')]:
        add('raw-'+label,change(base,0,at,value),'low32-classification-and-frame-admission')
    for at in (79280,79288,79296,79304):
        add('process-'+str(at),change(base,1,at,1),'process-state-refusal')
    for at,value,label in [(NB,1,'bad-flag'),(NB+56,MASK,'bad-last-flag'),(NB+64,1,'active'),
                          (NB+72,59,'stale-number'),(NB+152,1,'last-reserved')]:
        add('nonblock-'+label,change(base,1,at,value),'unchanged-owner-begin-refusal')
    for at,value,label in [(INPUT,2,'version'),(INPUT+8,(1<<32)|59,'full-request-number'),
        (INPUT+16,2,'stale-exec'),(INPUT+24,0,'candidate-zero'),(INPUT+32,2,'stale-inode'),
        (INPUT+40,1,'reserved'),(INPUT+9072,MASK,'argv'),(INPUT+9080,MASK,'envp')]:
        add('plan-'+label,change(base,2,at,value),'private-plan-refusal')
    for at,value,label in [(CANON+8992,0,'pin-magic'),(CANON+9000,MASK,'epoch-overflow'),(CANON+24,1,'fd-reserved')]:
        bad=change(base,1,at,value)
        if label=='epoch-overflow':bad=change(bad,2,INPUT+16,MASK)
        add('canonical-'+label,bad,'fresh-live-canonical-precedes-plan')
    writer=bytearray(base[1]);writer[CANON:CANON+9024]=joint.fm.with_access(base[1][CANON:CANON+9024],1,3)
    add('cloexec-writer',(base[0],bytes(writer),base[2]),'etxtbsy-even-cloexec')
    for root,size in enumerate((R,CX,P)):
        for length in (0,size-1,size+1,(1<<32)|size,MASK):
            lengths=[R,CX,P];lengths[root]=length
            add(f'shape-{root}-{length}',base,'exact-root-shapes',lengths=tuple(lengths))
    good,after=prediction(base,(R,CX,P));assert good==0
    add('reuse-success',base,'same-packet-allocation')
    bad=change((base[0],base[1],after[2]),2,INPUT+9072,MASK)
    add('reuse-vector-refusal',bad,'same-packet-invalidates-ready',reuse=True)
    code,failed=prediction(bad,(R,CX,P));assert code==((-14)&MASK) and word(failed[2],0)==0
    recovered=change((base[0],base[1],failed[2]),2,INPUT+9072,word(base[2],INPUT+9072))
    add('reuse-recovery',recovered,'same-packet-success-after-refusal',reuse=True)
    assert len({r['name'] for r in rows})==len(rows)
    return rows
def guarded(raw,seed,label):return noise(seed,label+'-left',G)+raw+noise(seed,label+'-right',G)
def split(raw):
    out=[];at=0
    for size in (R,CX,P):out.append(raw[at:at+size+2*G]);at+=size+2*G
    assert at==len(raw);return out
def invoke(library,fixtures,seed,output,*,provider=None,match=True):
    lib=C.CDLL(str(library));function=getattr(lib,native.EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64]*3;function.restype=C.c_uint64
    buffers=[C.create_string_buffer(n+2*G) for n in (R,CX,P)];rows=[]
    for index,f in enumerate(fixtures):
        directory=output/f'{index:04d}';directory.mkdir();before=[]
        for root,raw in enumerate(f['before']):
            old=bytes(buffers[root].raw)
            if root==2 and f['reuse_packet']:
                full=old[:G+INPUT]+raw[INPUT:PLAN]+old[G+PLAN:]
                assert full[G:-G]==raw
            else:full=guarded(raw,seed,f['name']+f'-root{root}')
            C.memmove(C.addressof(buffers[root]),full,len(full));before.append(full)
        code,expected=prediction(f['before'],f['lengths'],provider)
        args=[]
        for b,n in zip(buffers,f['lengths'],strict=True):args.extend((C.addressof(b)+G,n))
        actual=int(function(*args));after=[bytes(b.raw) for b in buffers]
        wanted=[old[:G]+raw+old[-G:] for old,raw in zip(before,expected,strict=True)]
        agreement=actual==code and after==wanted
        assert agreement==match,(f['name'],actual,code,
          next((i for i,(a,b) in enumerate(zip(b''.join(after),b''.join(wanted))) if a!=b),None))
        assert after[:2]==before[:2]
        bp,ap=directory/'buffers-before.bin',directory/'buffers-after.bin'
        bp.write_bytes(b''.join(before));ap.write_bytes(b''.join(after))
        row=dict(index=index,name=f['name'],category=f['category'],lengths=list(f['lengths']),reuse_packet=f['reuse_packet'],
          result=actual,expected_result=code,complete_match=agreement,buffers_before=identity(bp),buffers_after=identity(ap),
          actual_addresses=[C.addressof(b)+G for b in buffers],external_raw_context_unchanged=True,
          whole_roots_and_guards_compared=True)
        write_json(directory/'report.json',row);rows.append(row)
    return rows
def altered_source(name):
    if name=='begin-high-status':
        return 'nonblock',joint.mutate_function(native.NONBLOCK.read_bytes(),'native_disk_init_nonblock_begin',
          b'  ret(nb_v11)\n',b'  full_status:u64 = const() {"value":4294967296}\n  ret(full_status)\n')
    if name=='end-high-status':
        return 'nonblock',joint.mutate_function(native.NONBLOCK.read_bytes(),'native_disk_init_nonblock_end',
          b'  ret(nb_v12)\n',b'  full_status:u64 = const() {"value":4294967296}\n  ret(full_status)\n')
    if name=='joint-high-status':
        return 'joint',joint.mutate_function(native.prior.SOURCE.read_bytes(),native.prior.EXPORT,
          b'  ret(publish_status)\n',b'  full_status:u64 = const() {"value":4294967296}\n  ret(full_status)\n')
    if name=='frame-zero-wrong-entry':
        raw=native.FRAME.read_bytes();before=b'  wrote_rip:u32 = call(pf,target_rip,prip) {"function":"er_write_word"}'
        after=b'  wrong_entry:u64 = const() {"value":1073741888}\n  wrote_rip:u32 = call(pf,target_rip,wrong_entry) {"function":"er_write_word"}'
        assert raw.count(before)==1;return 'return_frame',raw.replace(before,after)
    if name=='publish-after-plan-refusal':
        raw=native.SOURCE.read_bytes()
        pattern=rb'branch (v[0-9]+) plan_done\(plan_p\) forward\((v[0-9]+)\)'
        assert len(re.findall(pattern,raw))==1
        return 'caller',re.sub(pattern,rb'branch \1 plan_done(plan_p) publish(plan_p)',raw)
    if name=='header-rsp-from-phdr':
        return 'caller',joint.mutate_function(native.SOURCE.read_bytes(),'kp_publish',
          b'const() {"value":13512}',b'const() {"value":13504}')
    raise AssertionError(name)
def compile_graph(built,name,directory):
    role,source=altered_source(name)
    obj=native.compile_source(directory,Path(built['compilers']['disjoint']['path']),source,name=name)
    objects=dict(built['objects']);objects[role]=obj
    for r,row in objects.items():native.inspect_object(row,r)
    gate=directory/'admission';gate.mkdir()
    graph=native.unified.admit_and_link(Path(built['compilers']['core']['path']),gate,
      [Path(objects[r]['path']) for r in native.ROLES],exported=native.EXPORT,
      expected_object_sha256=[objects[r]['object_sha256'] for r in native.ROLES])
    return dict(name=name,role=role,object=obj,graph=graph,library=identity(graph['linked']['path']),
      native_text_binding=native.text_bindings(objects,graph['linked']['path']),
      stack=native.measure_stack(graph['linked']['path']),
      gate_files={n:identity(gate/n) for n in ('bundle.bin','gate-output.bin','gate-workspace.bin')})
def verify_altered(built,row):
    role,source=altered_source(row['name']);obj=row['object'];assert row['role']==role
    native.inspect_object(obj,role);assert obj['source_sha256']==sha(source)
    assert obj['compiler_sha256']==built['compilers']['disjoint']['sha256'] and obj['empty_PATH_identical_compiles']==2
    path=Path(obj['path']);assert path.with_suffix('.hepta').read_bytes()==source
    for i in range(2):
        assert path.with_name(path.stem+f'.compile-{i}.stdout').read_bytes()==path.read_bytes()
        assert path.with_name(path.stem+f'.compile-{i}.stderr').read_bytes()==b''
    objects=dict(built['objects']);objects[role]=obj;graph=row['graph'];gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(12,30,17,24,0)
    assert gate['admitted_object_sha256']==[objects[r]['object_sha256'] for r in native.ROLES]
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15 and graph['linked']['admitted_objects_match_linked_objects'] is True
    assert identity(row['library']['path'])==row['library'] and row['library']['sha256']==graph['linked']['shared_sha256']
    for name,field in [('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')]:
        item=row['gate_files'][name];assert identity(item['path'])==item and item['sha256']==gate[field]
    assert row['native_text_binding']==native.text_bindings(objects,row['library']['path'])
    assert row['stack']==native.measure_stack(row['library']['path'])
def run(native_report,output):
    built=native.verify(json.loads(native_report.read_bytes()));output.mkdir(parents=True,exist_ok=False)
    seed=secrets.token_bytes(32);fixtures=planned(seed)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),seed=seed.hex(),native_report=identity(native_report),
      cases=[],providers=[],controls=[],default_runtime_adopted=False,actual_image_replacements=0,
      guest_executions=0,full_linux_acceptance='HOLD')
    try:
        original=output/'original';original.mkdir()
        report['cases']=invoke(built['shared_library']['path'],fixtures,seed,original)
        baseline=next(r for r in fixtures if r['name']=='baseline')
        refusal=next(r for r in fixtures if r['name']=='plan-argv')
        for name in (*PROVIDERS,*CONTROLS):
            directory=output/name;directory.mkdir();row=compile_graph(built,name,directory)
            observed=directory/'observed';observed.mkdir();positive=name in PROVIDERS
            challenge=refusal if name=='publish-after-plan-refusal' else baseline
            row['calls']=invoke(row['library']['path'],[challenge],seed,observed,match=positive,provider=name if positive else None)
            row['status']='PASS' if positive else 'DETECTED'
            if not positive:assert row['calls'][0]['result']==0
            verify_altered(built,row);report['providers' if positive else 'controls'].append(row)
        native.verify(built)
        report.update(status='PASS',native_calls=len(fixtures),provider_native_calls=4,control_native_calls=2,
          saved_guarded_records=len(fixtures)+6,external_raw_context_unchanged=True,
          whole_packet_bytes=P,same_packet_allocation_reused=True,private_nonblock_begin_end_executed=True,
          actual_image_publication=False,error_counts={
            str(value):sum(r['result']==value for r in report['cases']) for value in sorted({r['result'] for r in report['cases']})})
    except BaseException as error:report.update(error=repr(error));raise
    finally:write_json(output/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_calls','provider_native_calls','control_native_calls','error_counts')}))
    return report
def replay(report_path,output):
    report=json.loads(report_path.read_bytes());assert report['schema']==SCHEMA and report['status']=='PASS'
    assert report['default_runtime_adopted'] is report['actual_image_publication'] is False
    assert report['guest_executions']==report['actual_image_replacements']==0 and report['full_linux_acceptance']=='HOLD'
    assert identity(report['native_report']['path'])==report['native_report']
    built=native.verify(json.loads(Path(report['native_report']['path']).read_bytes()))
    seed=bytes.fromhex(report['seed']);fixtures=planned(seed)
    assert len(report['cases'])==len(fixtures)==report['native_calls']
    def check(row,f,match,provider=None,previous=None):
        for field in ('buffers_before','buffers_after'):assert identity(row[field]['path'])==row[field]
        before=split(Path(row['buffers_before']['path']).read_bytes());after=split(Path(row['buffers_after']['path']).read_bytes())
        assert row['name']==f['name'] and row['category']==f['category']
        assert row['lengths']==list(f['lengths']) and row['reuse_packet']==f['reuse_packet']
        assert row['external_raw_context_unchanged'] is row['whole_roots_and_guards_compared'] is True
        for root,raw in enumerate(f['before']):
            if root==2 and f['reuse_packet']:
                assert previous is not None
                expected_before=previous[root][:G+INPUT]+raw[INPUT:PLAN]+previous[root][G+PLAN:]
                assert before[root]==expected_before and before[root][G:-G]==raw
            else:assert before[root]==guarded(raw,seed,f['name']+f'-root{root}')
        code,expected=prediction(f['before'],f['lengths'],provider)
        wanted=[old[:G]+raw+old[-G:] for old,raw in zip(before,expected,strict=True)]
        assert row['expected_result']==code and row['complete_match']==match and after[:2]==before[:2]
        assert (row['result']==code and after==wanted)==match
        intervals=sorted((a-G,a+s+G) for a,s in zip(row['actual_addresses'],(R,CX,P),strict=True))
        assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
        return after
    previous=None
    for row,f in zip(report['cases'],fixtures,strict=True):previous=check(row,f,True,previous=previous)
    assert [r['name'] for r in report['providers']]==list(PROVIDERS)
    assert [r['name'] for r in report['controls']]==list(CONTROLS)
    baseline=next(r for r in fixtures if r['name']=='baseline');refusal=next(r for r in fixtures if r['name']=='plan-argv')
    for group,match in [('providers',True),('controls',False)]:
        for row in report[group]:
            verify_altered(built,row);assert len(row['calls'])==1 and row['status']==('PASS' if match else 'DETECTED')
            challenge=refusal if row['name']=='publish-after-plan-refusal' else baseline
            check(row['calls'][0],challenge,match,provider=row['name'] if match else None)
            if not match:assert row['calls'][0]['result']==0
    assert (report['provider_native_calls'],report['control_native_calls'],report['saved_guarded_records'])==(4,2,len(fixtures)+6)
    assert sum(report['error_counts'].values())==len(fixtures)
    output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA+'.saved-replay',status='PASS',source_report=identity(report_path),
      complete_guarded_buffer_records=len(fixtures)+6,native_calls_reexecuted=0,
      provider_outcomes_replayed=4,compiled_controls_replayed=2,external_raw_context_unchanged=True,
      default_runtime_adopted=False,actual_image_publication=False,actual_image_replacements=0,full_linux_acceptance='HOLD')
    write_json(output/'report.json',result);print(json.dumps(result));return result
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--native-report',type=Path);p.add_argument('--replay-report',type=Path)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    if a.replay_report:assert not a.native_report;replay(a.replay_report.resolve(),a.output.resolve())
    else:assert a.native_report;run(a.native_report.resolve(),a.output.resolve())
if __name__=='__main__':main()
