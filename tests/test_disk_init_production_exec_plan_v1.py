#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual ordinary HIA private exec composition with independent byte models."""
from __future__ import annotations
import argparse,ctypes as C,hashlib,json,re,secrets,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Private exec plan checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_production_exec_plan_v1_build_support as native
import test_disk_init_exec_image_plan as im
import test_disk_init_exec_fd_plan as fm
import test_disk_init_production_exec_vectors_v1 as vm
I,P,G=13184,65440,64
SAVED,IMAGE,VREQUEST,VPLAN=128,13312,57064,61216
READY=0x314e4c5058454b48;MASK=(1<<64)-1
SCHEMA='heptakernel.disk-init-production-exec-plan-host.v1'
sha,identity,write_json=native.sha,native.identity,native.write_json
word,put,words,noise=vm.word,vm.put,vm.words,vm.noise

def request(image,vectors):
    assert len(image)==9072 and len(vectors)==4152
    return image+vectors[16:32]+vectors[56:]

def image_header_good(p,q):
    fixed={0:im.READY,8:1,16:9072,24:43752,56:4096,72:vm.PHDR,80:vm.STACK,
        88:0,96:0,104:0,112:0,120:0}
    return (all(word(p,at)==value for at,value in fixed.items()) and
        [word(p,at) for at in (32,40,48)]==[word(q,at) for at in (24,32,16)] and
        vm.CODE<=word(p,64)<vm.CODE+4096)

def vector_header_good(v,ip):
    fixed={0:vm.READY,8:1,16:4152,24:4224,88:0,96:0,104:0,112:0,120:0}
    if any(word(v,at)!=value for at,value in fixed.items()):return False
    ac,ec,nb,sp,entry,phdr,encoded=struct.unpack_from('<7Q',v,32)
    if (entry,phdr)!=(word(ip,64),word(ip,72)):return False
    if not (1<=ac<497 and 0<=ec<497 and 1<=nb<=4096 and vm.STACK<=sp<vm.STACK+4096):return False
    used=8*(ac+ec+15)+nb
    return used<=4096 and sp==(vm.STACK+4096-used)&~15 and encoded==((1<<62)|(ac<<32)|(ec<<16)|nb)

def prepare_model(q,provider=None):
    """Join the existing independent FD/ELF and vector models by byte ranges."""
    assert len(q)==I
    out=bytearray(P);out[SAVED:SAVED+I]=q;put(out,120,1)
    image_status,ip,_=im.prepare_model(q[:9072]);ip=bytearray(ip)
    if provider=='image-high-status':assert image_status==0;image_status=1<<32
    if provider=='image-zero-wrong-phdr':assert image_status==0;put(ip,72,word(ip,64))
    out[IMAGE:IMAGE+43752]=ip;put(out,104,image_status)
    if image_status:return image_status,bytes(out)
    if not image_header_good(ip,q):return (-5)&MASK,bytes(out)
    vq=words(1,59,word(q,9072),word(q,9080),word(ip,64),word(ip,72),0)+q[9088:]
    assert len(vq)==4152
    out[VREQUEST:VPLAN]=vq;put(out,120,2)
    vector_status,vp=vm.model(vq,(4152,4224),bytes(4224));vp=bytearray(vp)
    if provider=='vectors-high-status':assert vector_status==0;vector_status=1<<32
    if provider=='vectors-zero-wrong-phdr':assert vector_status==0;put(vp,72,0x600040)
    out[VPLAN:]=vp;put(out,112,vector_status)
    if vector_status:return vector_status,bytes(out)
    if not vector_header_good(vp,ip):return (-5)&MASK,bytes(out)
    header=(READY,1,I,P,word(ip,32),word(ip,40),word(ip,48),word(ip,64),word(ip,72),
        word(vp,56),word(vp,32),word(vp,40),word(vp,48),0,0,3)
    out[:128]=words(*header);return 0,bytes(out)

def prediction(entry,before,lengths,provider=None):
    sizes=(I,P) if entry=='prepare' else (I,P,P)
    assert len(before)==len(lengths)==len(sizes)
    assert [len(raw) for raw in before]==list(sizes)
    if tuple(lengths)!=sizes:return (-22)&MASK,tuple(before)
    q,p=before[:2]
    if entry=='prepare':
        status,result=prepare_model(q,provider);return status,(q,result)
    header={0:READY,8:1,16:I,24:P,104:0,112:0,120:3}
    if any(word(p,at)!=value for at,value in header.items()):return (-22)&MASK,tuple(before)
    if q!=p[SAVED:SAVED+I]:return (-11)&MASK,tuple(before)
    status,result=prepare_model(q,provider)
    return (0 if status==0 and result==p else (-5)&MASK),(q,p,result)

def changed_word(raw,at,value):
    result=bytearray(raw);put(result,at,value);return bytes(result)

def changed_byte(raw,at):
    result=bytearray(raw);result[at]^=0x80;return bytes(result)

def planned(seed):
    rows=[]
    def add(name,entry,before,category,*,lengths=None,reuse_plan=False):
        sizes=(I,P) if entry=='prepare' else (I,P,P)
        assert [len(raw) for raw in before]==list(sizes)
        rows.append(dict(name=name,entry=entry,before=tuple(map(bytes,before)),
            lengths=sizes if lengths is None else tuple(lengths),category=category,reuse_plan=reuse_plan))
    masks=(0,1,0x55,0xaa,0x7f,0x80,0xfe,0xff)
    patterns=((1,1,2,2,3,3,4,4),(1,1,1,1,1,1,1,1),(1,2,3,4,5,6,7,8),(1,0,2,0,3,0,4,0))
    epochs=(1,0xffffffff,0x100000000,MASK-1)
    for candidate in (1,2):
        for pi,pattern in enumerate(patterns):
            for mi,mask in enumerate(masks):
                name=f'coherent-{candidate}-{pi}-{mask}'
                old=im.fixture_input(seed+name.encode(),candidate=candidate,pattern=pattern,mask=mask,
                    epoch=epochs[mi%4],code_bytes=(176,512,4095,4096)[mi%4],active=mi%3)
                args=[bytes([65+pi])*((mi%3)*37) for _ in range(mi%5)]
                env=[b'A=one',b'B=two'] if mi%2 else []
                vq=vm.captured(seed,name,args,env,null_argv=mi==0,null_env=mi==0)
                q=request(old,vq);dirty=noise(seed,name,P);status,ready=prepare_model(q);assert status==0
                add(name,'prepare',(q,dirty),'coherent-fd-image-stack')
                add(name+'-fresh','validate',(q,ready,dirty),'complete-fresh-recomputation',reuse_plan=True)
    image=im.fixture_input(seed,mask=0x55)
    vq=vm.captured(seed,'baseline',[b'program-B',b'argument'],[b'A=1',b'B=two'])
    q=request(image,vq);dirty=noise(seed,'baseline-plan',P);status,ready=prepare_model(q);assert status==0
    add('baseline','prepare',(q,dirty),'baseline')
    vector_failures=[]
    for at,label in ((9072,'argv'),(9080,'envp')):
        for pointer in (vm.COPY-1,vm.COPY+4096,1<<63,MASK):
            vector_failures.append((f'{label}-{pointer}',changed_word(q,at,pointer)))
    no_nul=bytearray(vq[56:]);put(no_nul,32,vm.COPY+4095);put(no_nul,40,0);no_nul[-1]=65
    vector_failures.append(('string-final-byte',request(image,vm.request(bytes(no_nul),vm.COPY+32))))
    for count in (496,497,510):
        page=bytearray(noise(seed,f'repeat-{count}',4096))
        for index in range(count):put(page,index*8,vm.COPY+4095)
        put(page,count*8,0);page[-1]=0
        current=request(image,vm.request(bytes(page),vm.COPY))
        add(f'capacity-{count}','prepare',(current,dirty),'stack-capacity-after-image')
    for label,current in vector_failures:
        result,partial=prepare_model(current);assert result==((-14)&MASK)
        assert word(partial,IMAGE)==im.READY and word(partial,IMAGE+128)==fm.READY
        assert word(partial,0)==0 and word(partial,120)==2
        add('vector-refusal-'+label,'prepare',(current,ready),'private-cloexec-before-vector-refusal')
    image_failures=[]
    for at,value,label in ((0,2,'bad-version'),(8,(1<<32)|59,'full-width-number'),
        (16,word(image,16)+1,'stale-exec'),(32,word(image,32)+1,'stale-candidate'),
        (48+8992,0,'bad-pin'),(48+24,1,'bad-fd-reserved'),
        (48+fm.inode_at(1)+8,4095,'short-image')):
        image_failures.append((label,changed_word(image,at,value)))
    writer=fm.with_access(image[48:],1,3)
    image_failures.append(('cloexec-writer',fm.request(writer)+writer))
    for offset,value,label in ((0,0,'bad-elf-magic'),(16,3,'dynamic-layout')):
        current=bytearray(image);candidate_at=48+fm.inode_at(1)+16
        if offset==0:current[candidate_at]=value
        else:struct.pack_into('<H',current,candidate_at+offset,value)
        image_failures.append((label,bytes(current)))
    exhausted=changed_word(image[48:],9000,MASK)
    image_failures.append(('exec-epoch-overflow',fm.request(exhausted)+exhausted))
    for label,bad_image in image_failures:
        current=changed_word(request(bad_image,vq),9072,MASK)
        result,partial=prepare_model(current);assert result and word(partial,120)==1
        assert partial[VREQUEST:]==bytes(P-VREQUEST) and word(partial,0)==0
        add('image-refusal-'+label,'prepare',(current,ready),'image-refusal-precedes-vectors')
    for entry in ('prepare','validate'):
        sizes=(I,P) if entry=='prepare' else (I,P,P)
        roots=(q,ready) if entry=='prepare' else (q,ready,dirty)
        for index,size in enumerate(sizes):
            for length in (0,size-1,size+1,(1<<32)|size,MASK):
                lengths=list(sizes);lengths[index]=length
                add(f'shape-{entry}-{index}-{length}',entry,roots,'exact-root-shapes',lengths=lengths)
    freshness={0,7,8,15,16,23,24,31,32,39,40,47,48,815,831,832,4943,4944,9039,9040,9071,
        9072,9079,9080,9087,9088,9089,9095,9119,9120,9199,9200,11136,13176,13183}
    for offset in sorted(freshness):
        add(f'stale-input-{offset}','validate',(changed_byte(q,offset),ready,dirty),'full-input-freshness')
    plan_offsets=set(range(0,128,8))
    for start,size in ((SAVED,I),(IMAGE,43752),(VREQUEST,4152),(VPLAN,4224)):
        plan_offsets.update((start,start+7,start+size-8,start+size-1))
    plan_offsets.update(IMAGE+128+at for at in (0,40,48,64,112,9136,9168,9392,9520,18152,18160,18168,18383))
    for page in range(5):
        plan_offsets.update(IMAGE+22784+4096*page+at for at in (0,2048,4095))
    for at in range(0,128,8):plan_offsets.add(VPLAN+at)
    sp=word(ready,72)-vm.STACK
    plan_offsets.update(VPLAN+128+sp+at for at in (0,8,16,24,32,40,48,64,80,96,112))
    plan_offsets.update((VPLAN+128,VPLAN+128+2048,P-2,P-1))
    for offset in sorted(plan_offsets):
        add(f'plan-mutation-{offset}','validate',(q,changed_byte(ready,offset),dirty),'complete-private-plan-recompute')
    add('reuse-success','prepare',(q,dirty),'same-allocation-ready')
    bad=changed_word(q,9072,MASK);code,failed=prepare_model(bad);assert code==((-14)&MASK)
    add('reuse-vector-refusal','prepare',(bad,ready),'same-allocation-invalidates-outer-ready',reuse_plan=True)
    add('reuse-recover','prepare',(q,failed),'same-allocation-new-success',reuse_plan=True)
    add('reuse-fresh','validate',(q,ready,dirty),'same-allocation-validated',reuse_plan=True)
    assert len({row['name'] for row in rows})==len(rows)
    return rows

def guarded(raw,seed,label):return noise(seed,label+'-left',G)+raw+noise(seed,label+'-right',G)

def split(raw,entry):
    sizes=(I,P) if entry=='prepare' else (I,P,P)
    result=[];offset=0
    for size in sizes:result.append(raw[offset:offset+size+2*G]);offset+=size+2*G
    assert offset==len(raw);return result

def invoke(library,fixtures,seed,output,*,match=True,provider=None):
    lib=C.CDLL(str(library));functions={}
    for entry,name in (('prepare',native.EXPORT),('validate',native.VALIDATE)):
        function=getattr(lib,name);function.restype=C.c_uint64
        function.argtypes=[C.c_void_p,C.c_uint64]*(2 if entry=='prepare' else 3);functions[entry]=function
    buffers=[C.create_string_buffer(size+2*G) for size in (I,P,P)];rows=[]
    for index,fixture in enumerate(fixtures):
        directory=output/f'{index:04d}';directory.mkdir()
        entry=fixture['entry'];count=len(fixture['before']);before=[]
        for root,raw in enumerate(fixture['before']):
            if root==1 and fixture['reuse_plan']:
                complete=bytes(buffers[root].raw);assert complete[G:-G]==raw
            else:
                complete=guarded(raw,seed,fixture['name']+f'-root{root}')
                C.memmove(C.addressof(buffers[root]),complete,len(complete))
            before.append(complete)
        code,expected=prediction(entry,fixture['before'],fixture['lengths'],provider)
        args=[]
        for root,length in enumerate(fixture['lengths']):args.extend((C.addressof(buffers[root])+G,length))
        actual=int(functions[entry](*args));after=[bytes(b.raw) for b in buffers[:count]]
        wanted=[old[:G]+raw+old[-G:] for old,raw in zip(before,expected,strict=True)]
        agreement=actual==code and after==wanted
        assert agreement==match,(fixture['name'],actual,code,
            next((i for i,(a,b) in enumerate(zip(b''.join(after),b''.join(wanted))) if a!=b),None))
        bp,ap=directory/'buffers-before.bin',directory/'buffers-after.bin'
        bp.write_bytes(b''.join(before));ap.write_bytes(b''.join(after))
        row=dict(index=index,name=fixture['name'],entry=entry,category=fixture['category'],
            lengths=list(fixture['lengths']),reuse_plan=fixture['reuse_plan'],result=actual,expected_result=code,
            complete_match=agreement,buffers_before=identity(bp),buffers_after=identity(ap),
            actual_addresses=[C.addressof(b)+G for b in buffers[:count]],whole_roots_and_guards_compared=True)
        write_json(directory/'report.json',row);rows.append(row)
    return rows

def mutate_function(raw,name,before,after):
    pattern=rb'^fn '+name.encode()+rb'\([\s\S]*?^end\n'
    body=re.search(pattern,raw,re.M).group(0);assert body.count(before)==1,(name,before)
    return raw.replace(body,body.replace(before,after),1)

def altered_source(name):
    if name=='publish-after-vector-refusal':
        raw=native.SOURCE.read_bytes()
        before=b'branch vector_okay vector_header(vector_vector_p) forward(vector_status)'
        after=b'branch vector_okay vector_header(vector_vector_p) publish(vector_vector_p)'
        assert raw.count(before)==1;return 'caller',raw.replace(before,after)
    if name=='outer-entry-from-phdr':
        return 'caller',mutate_function(native.SOURCE.read_bytes(),'cx_publish',
            b'const() {"value":13376}',b'const() {"value":13384}')
    if name=='image-high-status':
        return 'image',mutate_function(native.image.SOURCE.read_bytes(),native.image.EXPORT,
            b'  ret(v37)\n',b'  override_status:u64 = const() {"value":4294967296}\n  ret(override_status)\n')
    if name=='image-zero-wrong-phdr':
        return 'image',mutate_function(native.image.SOURCE.read_bytes(),'eip_publish',
            b'v29:u64 = const() {"value":18560}',b'v29:u64 = const() {"value":18552}')
    if name=='vectors-high-status':
        return 'vectors',mutate_function(native.vectors.SOURCE.read_bytes(),native.vectors.EXPORT,
            b'  ret(status)\n',b'  override_status:u64 = const() {"value":4294967296}\n  ret(override_status)\n')
    if name=='vectors-zero-wrong-phdr':
        return 'vectors',mutate_function(native.vectors.SOURCE.read_bytes(),'pv_finish',
            b'phdr:u64 = const() {"value":1073741888}',b'phdr:u64 = const() {"value":6291520}')
    raise AssertionError(name)

def compile_graph(built,name,directory):
    role,source=altered_source(name)
    row=native.compile_source(directory,Path(built['compilers']['disjoint']['path']),source,name=name)
    objects=dict(built['objects']);objects[role]=row
    for key,obj in objects.items():native.inspect_object(obj,key)
    gate=directory/'admission';gate.mkdir()
    graph=native.unified.admit_and_link(Path(built['compilers']['core']['path']),gate,
        [Path(objects[r]['path']) for r in native.ROLES],exported=native.EXPORT,
        expected_object_sha256=[objects[r]['object_sha256'] for r in native.ROLES])
    return dict(name=name,role=role,object=row,graph=graph,
        library=identity(graph['linked']['path']),
        native_text_binding=native.text_bindings(objects,graph['linked']['path']),
        stack=native.measure_stack(graph['linked']['path']),
        gate_files={n:identity(gate/n) for n in ('bundle.bin','gate-output.bin','gate-workspace.bin')})

def verify_altered_graph(built,row):
    role,source=altered_source(row['name']);assert row['role']==role
    obj=row['object'];native.inspect_object(obj,role)
    assert obj['source_sha256']==sha(source) and obj['compiler_sha256']==built['compilers']['disjoint']['sha256']
    assert obj['empty_PATH_identical_compiles']==2
    path=Path(obj['path']);assert path.with_suffix('.hepta').read_bytes()==source
    for index in range(2):
        assert path.with_name(path.stem+f'.compile-{index}.stdout').read_bytes()==path.read_bytes()
        assert path.with_name(path.stem+f'.compile-{index}.stderr').read_bytes()==b''
    objects=dict(built['objects']);objects[role]=obj
    graph=row['graph'];gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(9,21,12,24,0)
    assert gate['admitted_object_sha256']==[objects[r]['object_sha256'] for r in native.ROLES]
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15 and graph['linked']['admitted_objects_match_linked_objects'] is True
    assert identity(row['library']['path'])==row['library']
    assert row['library']['sha256']==graph['linked']['shared_sha256']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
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
        baseline=next(row for row in fixtures if row['name']=='baseline')
        refusal=next(row for row in fixtures if row['name']=='vector-refusal-argv-'+str(MASK))
        for name in ('image-high-status','vectors-high-status','image-zero-wrong-phdr','vectors-zero-wrong-phdr',
                     'publish-after-vector-refusal','outer-entry-from-phdr'):
            directory=output/name;directory.mkdir();row=compile_graph(built,name,directory)
            observed=directory/'observed';observed.mkdir();positive=name not in ('publish-after-vector-refusal','outer-entry-from-phdr')
            challenge=refusal if name=='publish-after-vector-refusal' else baseline
            row['calls']=invoke(row['library']['path'],[challenge],seed,observed,match=positive,provider=name if positive else None)
            row['status']='PASS' if positive else 'DETECTED'
            if not positive:assert row['calls'][0]['result']==0
            verify_altered_graph(built,row)
            report['providers' if positive else 'controls'].append(row)
        native.verify(built)
        report.update(status='PASS',native_calls=len(fixtures),provider_native_calls=4,control_native_calls=2,
            saved_guarded_records=len(fixtures)+6,
            error_counts={str(e):sum(r['expected_result']==(e&MASK) for r in report['cases'])
                for e in (0,-5,-7,-8,-11,-14,-22,-26,-38,-75)},
            same_plan_allocation_reused=True,complete_input_bytes=I,complete_plan_bytes=P,
            live_input_changed=False,actual_capture_implemented=False,
            complete_fd_image_stack_transaction_is_private=True)
    except BaseException as error:report.update(error=repr(error));raise
    finally:write_json(output/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_calls','provider_native_calls','control_native_calls','error_counts')}))
    return report

def replay(report_path,output):
    report=json.loads(report_path.read_bytes());assert report['schema']==SCHEMA and report['status']=='PASS'
    assert report['default_runtime_adopted'] is False
    assert report['guest_executions']==report['actual_image_replacements']==0 and report['full_linux_acceptance']=='HOLD'
    assert identity(report['native_report']['path'])==report['native_report']
    built=native.verify(json.loads(Path(report['native_report']['path']).read_bytes()))
    seed=bytes.fromhex(report['seed']);fixtures=planned(seed)
    assert len(report['cases'])==len(fixtures)==report['native_calls']
    def check(row,fixture,match,provider=None,previous=None):
        for field in ('buffers_before','buffers_after'):assert identity(row[field]['path'])==row[field]
        before=split(Path(row['buffers_before']['path']).read_bytes(),fixture['entry'])
        after=split(Path(row['buffers_after']['path']).read_bytes(),fixture['entry'])
        assert row['name']==fixture['name'] and row['entry']==fixture['entry']
        assert row['lengths']==list(fixture['lengths']) and row['reuse_plan']==fixture['reuse_plan']
        assert row['category']==fixture['category'] and row['whole_roots_and_guards_compared'] is True
        for root,raw in enumerate(fixture['before']):
            if root==1 and fixture['reuse_plan']:
                assert previous is not None and before[root]==previous[root]
                assert before[root][G:-G]==raw
            else:assert before[root]==guarded(raw,seed,fixture['name']+f'-root{root}')
        code,expected=prediction(fixture['entry'],fixture['before'],fixture['lengths'],provider)
        wanted=[old[:G]+raw+old[-G:] for old,raw in zip(before,expected,strict=True)]
        assert row['expected_result']==code and row['complete_match']==match
        assert (row['result']==code and after==wanted)==match
        sizes=(I,P) if fixture['entry']=='prepare' else (I,P,P)
        intervals=sorted((address-G,address+size+G) for address,size in zip(row['actual_addresses'],sizes,strict=True))
        assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
        return after
    previous=None
    for row,fixture in zip(report['cases'],fixtures,strict=True):previous=check(row,fixture,True,previous=previous)
    provider_names=['image-high-status','vectors-high-status','image-zero-wrong-phdr','vectors-zero-wrong-phdr']
    control_names=['publish-after-vector-refusal','outer-entry-from-phdr']
    assert [r['name'] for r in report['providers']]==provider_names
    assert [r['name'] for r in report['controls']]==control_names
    baseline=next(r for r in fixtures if r['name']=='baseline')
    refusal=next(r for r in fixtures if r['name']=='vector-refusal-argv-'+str(MASK))
    for group,match in (('providers',True),('controls',False)):
        for row in report[group]:
            verify_altered_graph(built,row);assert len(row['calls'])==1
            assert row['status']==('PASS' if match else 'DETECTED')
            challenge=refusal if row['name']=='publish-after-vector-refusal' else baseline
            check(row['calls'][0],challenge,match,provider=row['name'] if match else None)
            if not match:assert row['calls'][0]['result']==0
    assert report['provider_native_calls']==4 and report['control_native_calls']==2
    assert report['saved_guarded_records']==len(fixtures)+6
    output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA+'.saved-replay',status='PASS',source_report=identity(report_path),
        complete_guarded_buffer_records=len(fixtures)+6,native_calls_reexecuted=0,
        provider_outcomes_replayed=4,compiled_controls_replayed=2,default_runtime_adopted=False,
        actual_capture_implemented=False,actual_image_replacements=0,full_linux_acceptance='HOLD')
    write_json(output/'report.json',result);print(json.dumps(result));return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path);parser.add_argument('--replay-report',type=Path)
    parser.add_argument('--output',required=True,type=Path);args=parser.parse_args()
    if args.replay_report:
        assert not args.native_report;replay(args.replay_report.resolve(),args.output.resolve())
    else:
        assert args.native_report;run(args.native_report.resolve(),args.output.resolve())
if __name__=='__main__':main()
