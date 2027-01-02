#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the entire materializer over explicitly modeled registers and owned arrays.

No x86 instruction, generated subject or guest is executed. Ordinary fixture
leases are produced by the original reserve/handoff HIA and original PMM.
The packet/table bytes and zero table-provider status are independent controlled
fixtures, not actual admission provenance or proof of the complete exec caller.
"""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, re, struct, sys, traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Materialization checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import author_disk_init_exec_materialize_v1 as author
MODEL=ROOT/'tests/test_disk_init_exec_joint_frames_source_v1.py'
MODEL_SHA='08de68c3b52cf4bfa0e040634b815e7a667270c014b48c61037265bba43a4796'
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha(MODEL.read_bytes())==MODEL_SHA
spec=importlib.util.spec_from_file_location('exec_materialize_original_model',MODEL)
model=importlib.util.module_from_spec(spec);sys.modules[spec.name]=model;spec.loader.exec_module(model)
MASK=(1<<64)-1;NX=1<<63
RBASE=0x410000;CBASE=0x430000;WBASE=0x480000
put=lambda b,a,v:struct.pack_into('<Q',b,a,v)
word=lambda b,a=0:struct.unpack_from('<Q',b,a)[0]
pack=lambda *a:struct.pack('<'+'Q'*len(a),*a)
NEG=lambda n:(-n)&MASK
CACHE={}

class MemoryModel(model.SourceInterpreter):
    def __init__(self,source,regions,registers=None):
        super().__init__(source=source)
        self.regions=[(n,b,bytearray(raw)) for n,b,raw in regions]
        for i,(n,b,raw) in enumerate(self.regions):
            assert b%4==0 and len(raw)%4==0
            assert all(b+len(raw)<=p or p+len(r)<=b for _,p,r in self.regions[:i])
        self.initial={n:bytes(r) for n,_,r in self.regions}
        self.registers=dict(cr0=2147549185,cr4=32,efer=3328,cr3=RBASE,rflags=2)
        self.registers.update(registers or {})
        self.reads=[];self.writes=[];self.hardware_operations=[]
    def locate(self,address):
        assert type(address) is int and address%4==0,'unaligned owned model memory'
        found=[(n,b,r) for n,b,r in self.regions if b<=address and address+4<=b+len(r)]
        assert len(found)==1,'outside owned model memory'
        return found[0]
    def operation(self,op,a,kind,meta):
        if op in ('x86.cr0.read','x86.cr3.read','x86.cr4.read','x86.rflags.read'):
            assert not a;self.hardware_operations.append(op)
            return self.registers[op.split('.')[1]]
        if op=='x86.msr.read':
            assert a==[0xc0000080];self.hardware_operations.append(op)
            return self.registers['efer']
        if op=='x86.mmio.read32':
            name,base,raw=self.locate(a[0]);value=struct.unpack_from('<I',raw,a[0]-base)[0]
            self.reads.append((name,a[0]-base,value));return value
        if op=='x86.mmio.write32':
            name,base,raw=self.locate(a[0]);old=struct.unpack_from('<I',raw,a[0]-base)[0]
            assert 0<=a[1]<1<<32
            struct.pack_into('<I',raw,a[0]-base,a[1])
            self.writes.append((name,a[0]-base,old,a[1]));return None
        return super().operation(op,a,kind,meta)

def fixture(generation=1,multiple=False):
    key=(generation,multiple)
    if key in CACHE:return [(n,b,bytes(r)) for n,b,r in CACHE[key]]
    rows=[(0xc01000,8),(0x1000000,16)] if multiple else [(0xc01000,24)]
    taken=[range(6),()] if multiple else [range(6)]
    pool,metadata,expected,choices=model.fixture(rows=rows,occupied=taken)
    status,after,lease,reserve_vm,_=model.invoke(model.author.EXPORTS[0],pool,metadata,model.blank())
    assert status==0 and after==expected and len(reserve_vm.provider_calls)==10
    handoff_status,after2,lease,handoff_vm,_=model.invoke(model.author.EXPORTS[2],pool,after,lease)
    assert handoff_status==0 and after2==after and word(lease,96)==2
    assert len(handoff_vm.provider_calls)==10
    frames=[word(lease,128+8*i) for i in range(8)]
    arenas=[word(lease,192+8*i) for i in range(8)]
    old=[0xc01000+4096*i for i in range(6)]
    context=bytearray(122880);work=bytearray(522800);root=bytearray(24576)
    active=(generation-1)&1;newactive=generation&1;target=CBASE+32768+4096*newactive
    values={0:author.magic('HKVMC001'),8:1,16:0x100000,24:0x5df000,32:RBASE,40:RBASE+4096,
        48:RBASE+8192,56:RBASE+16384,64:CBASE,72:40960,80:CBASE+32768,88:CBASE+36864,
        96:0x40200000,104:64,112:0xc01000,120:0x4000000,128:CBASE+40960,136:12288,
        144:CBASE+53312,152:12288,256:author.magic('HKVMR001'),264:1,272:generation,280:active,
        8192:author.magic('HKVM0001'),8200:1,8208:generation,8216:64}
    for at,value in values.items():put(context,at,value)
    context[4096:8192]=after;context[40960:53248]=pool
    for i,pa in enumerate(old):put(context,53440+8*i,pa)
    work[:20480]=lease;work[57344:61440]=metadata;work[61440:65536]=after
    put(work,20480,author.magic('HKXJB001'));put(work,20488,1)
    for i in range(8):
        start=24576+4096*i
        tag=author.PAGE_OFFSETS[i] if i<6 else MASK-(i-6)
        work[20736+32*i:20768+32*i]=pack(i,frames[i],tag,start)
        if i<6:
            data=bytes(((i*17+j*13)^0xa5)&255 for j in range(4096))
            work[start:start+4096]=data
            packet=132096+tag;work[packet:packet+4096]=data
    put(work,49152,frames[7]|7)
    for slot,i in [(0,1),(2,0),(4,2),(5,3),(6,4),(7,5)]:
        put(work,53248+8*slot,frames[i]|(5 if i==1 else NX|7))
    work[65600:73792]=context[4096:12288]
    record=71744
    rv=[author.magic('HKXMM001'),1,1,4096,8,6,2,4,generation+1,RBASE,RBASE+4096,RBASE+8192,frames[6],frames[7],0,0]
    work[record:record+128]=pack(*rv)
    work[record+128:record+192]=pack(*frames);work[record+192:record+256]=pack(*arenas)
    out=81984
    tv=[author.magic('HKXTT001'),1,16384,4096,RBASE,RBASE+4096,RBASE+16384,frames[6],frames[7],
        CBASE,CBASE+32768,CBASE+36864,generation,generation+1,active,newactive,target,frames[6]|7,target|7,
        65600,71744,49152,4096,8192,12288,8,1]
    work[out:out+216]=pack(*tv)
    work[86080:94272]=work[49152:57344];put(work,86088,target|7)
    put(root,0,RBASE+4096|7);put(root,2048,RBASE+4096|3)
    put(root,4096,RBASE+8192|7);put(root,4104,RBASE+16384|7)
    for i in range(512):put(root,8192+8*i,(i<<21)|0x83)
    put(root,16384,RBASE+20480|7);put(root,16392,CBASE+32768+4096*active|7)
    for slot,i in [(0,1),(2,0),(4,2),(5,3),(6,4),(7,5)]:
        put(root,20480+8*slot,old[i]|(5 if i==1 else NX|7))
    regions=[('context',CBASE,bytes(context)),('work',WBASE,bytes(work)),('root',RBASE,bytes(root))]
    regions += [('old'+str(i),p,bytes([0x50+i])*4096) for i,p in enumerate(old)]
    regions += [('new'+str(i),p,bytes([0xe0+i])*4096) for i,p in enumerate(frames)]
    CACHE[key]=regions
    return [(n,b,bytes(r)) for n,b,r in regions]

def patched(regions,edits):
    result=[]
    for name,base,raw in regions:
        value=bytearray(raw)
        for label,offset,word_value in edits:
            if name==label:put(value,offset,word_value)
        result.append((name,base,bytes(value)))
    return result

def plans():
    default=(0,0,CBASE,122880,WBASE,522800)
    cases=[]
    def add(name,expected=0,args=default,edits=(),registers=None,generation=1,multiple=False,no_payload=False):
        cases.append(dict(name=name,expected=expected,args=args,edits=edits,registers=registers or {},
            generation=generation,multiple=multiple,no_payload=no_payload))
    add('whole-eight-pages-bank1')
    add('whole-eight-pages-bank0',generation=2)
    add('whole-eight-pages-high-generation',generation=(1<<63)+1)
    add('whole-eight-pages-two-arenas',generation=2,multiple=True)
    for index,size in [(3,122880),(5,522800)]:
        for wrong in (size-1,size+1,size+(1<<32),MASK):
            a=list(default);a[index]=wrong
            add('extent-'+str(index)+'-'+str(wrong),NEG(22),tuple(a),no_payload=True)
    for index in (0,1):
        for status in (1,1<<32,MASK-4):
            a=list(default);a[index]=status
            add('full-status-'+str(index)+'-'+str(status),status,tuple(a),no_payload=True)
    for name,reg in [('if',{'rflags':514}),('df',{'rflags':1026})]:
        add('mode-'+name,NEG(16),registers=reg,no_payload=True)
    for name,reg in [('cr0',{'cr0':2147483649}),('pcid',{'cr4':32|(1<<17)}),('nx',{'efer':1280})]:
        add('mode-'+name,NEG(5),registers=reg,no_payload=True)
    for index,value in [(2,CBASE+8),(2,MASK),(4,WBASE+1),(4,CBASE),(4,MASK)]:
        a=list(default);a[index]=value
        add('geometry-'+str(index)+'-'+str(value),NEG(22),tuple(a),no_payload=True)
    for name,edits in [
        ('lease-stage',[('work',96,1)]),('lease-count',[('work',16,6)]),
        ('lease-purpose',[('work',72,3)]),('pending-reserved',[('work',71744+120,1)]),
        ('official-metadata-tail',[('context',8184,1)]),('capture-ready',[('work',123040,1)]),
        ('new-generation',[('work',81984+104,3)]),
        ('late-pt-word',[('work',53248+4088,1),('work',90176+4088,1)]),
        ('pd-permission',[('work',86080,word(fixture()[1][2],184)|5)]),
        ('header-padding',[('work',81984+4088,1)]),
        ('anonymous-candidate',[('work',94272+4088,1)]),
        ('packet-source',[('work',24576+4088,1)]),
        ('old-anonymous-collision',[('context',8224,word(fixture()[1][2],128))]),
        ('root-parent',[('root',4104,RBASE+16384|3)]),
        ('kernel-identity',[('root',8192+6*8,(6<<21)|0x87)])]:
        add(name,NEG(5),edits=edits)
    for value in (0,0xc00000,0x4000000,MASK,0xc07001):
        add('frame-range-'+str(value),NEG(5),edits=[('work',128,value),('work',71744+128,value)])
    for label,value in [('old-initial',0xc01000),('duplicate',word(fixture()[1][2],136))]:
        add('frame-'+label,NEG(5),edits=[('work',128,value),('work',71744+128,value)])
    add('actual-cr3',NEG(5),registers={'cr3':RBASE+4096})
    assert len({x['name'] for x in cases})==len(cases)
    return cases

def evaluate(plan,source,output=None,control=None):
    regions=patched(fixture(plan['generation'],plan['multiple']),plan['edits'])
    vm=MemoryModel(source,regions,plan['registers']);status=None;failure=None
    try:
        status=vm.run('f0',plan['args'])
        assert status==plan['expected'],'status mismatch'
        assert not vm.provider_calls,'unexpected materializer allocator call'
        if plan['no_payload']:assert not vm.reads and not vm.writes,'payload before admission'
        after={n:bytes(r) for n,_,r in vm.regions}
        if status:
            assert not vm.writes and after==vm.initial,'refusal modified owned bytes'
        else:
            assert len(vm.writes)==8192,'write count'
            work=vm.initial['work']
            for i in range(8):
                at=24576+4096*i if i<6 else 86080+4096*(i-6)
                assert after['new'+str(i)]==work[at:at+4096],'destination bytes'
                selected=[row for row in vm.writes if row[0]=='new'+str(i)]
                assert [r[1] for r in selected]==list(range(0,4096,4)),'write address order'
            for name,before in vm.initial.items():
                if not name.startswith('new'):assert after[name]==before,'non-destination bytes'
    except AssertionError as exc:
        failure=str(exc)
    row=dict(name=plan['name'],control=control,status=status,expected=plan['expected'],failure=failure,
        entry_instructions=vm.instructions,helper_counter_resets=0,modeled_payload_reads=len(vm.reads),
        modeled_word_stores=len(vm.writes),native_calls=0,guest_executions=0,
        arguments=list(plan['args']),modeled_registers=dict(vm.registers),
        modeled_region_layout=[dict(name=n,base=b,bytes=len(raw)) for n,b,raw in regions],
        modeled_privileged_reads=list(vm.hardware_operations),expected_no_payload=plan['no_payload'],
        source_sha256=sha(source),table_status_provenance='controlled fixture only',
        actual_provider_composition_qualified=False)
    if output:
        directory=output/((control+'-') if control else '')/plan['name'];directory.mkdir(parents=True,exist_ok=False)
        for name,base,raw in regions:
            (directory/(name+'.before')).write_bytes(raw)
            after=next(bytes(r) for n,_,r in vm.regions if n==name)
            (directory/(name+'.after')).write_bytes(after)
        (directory/'reads.json').write_text(json.dumps(vm.reads)+'\n')
        (directory/'writes.json').write_text(json.dumps(vm.writes)+'\n')
        (directory/'trace.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n')
    if control:
        assert failure is not None and failure in ('status mismatch','destination bytes','write count','outside owned model memory'),row
    else:assert failure is None,row
    return row

def controls(source,cases):
    byname={x['name']:x for x in cases};fs=author.functions(source)
    tail=fs['xm_tables'];needle=b'const() {"value":512}';assert tail.count(needle)==1
    yield 'skip-last-pt-word',source.replace(tail,tail.replace(needle,b'const() {"value":511}')),byname['late-pt-word']
    copy=fs['xm_copy32'];needle=b'const() {"value":4096}';assert copy.count(needle)==1
    yield 'skip-last-word',source.replace(copy,copy.replace(needle,b'const() {"value":4092}')),byname['whole-eight-pages-bank1']
    entry=fs['f0'];pattern=rb'  branch \w+ geometry\(c,w\) forward\(h\)'
    assert len(re.findall(pattern,entry))==1
    yield 'truncate-handoff-status',source.replace(entry,re.sub(pattern,b'  jump geometry(c,w)',entry)),byname['full-status-1-4294967296']
    materialize=fs['xm_materialize']
    calls=list(re.finditer(rb'  (\w+):u64 = call\([^\n]*\) {"function":"xm_copy32"}',materialize));assert len(calls)==8
    last=calls[-1];changed=materialize[:last.start()]+b'  '+last[1]+b':u64 = const() {"value":0}'+materialize[last.end():]
    yield 'skip-eighth-page',source.replace(materialize,changed),byname['whole-eight-pages-bank1']

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path);parser.add_argument('--smoke',action='store_true');args=parser.parse_args()
    source,abi=author.compose();assert source==author.SOURCE.read_bytes()
    assert abi==json.loads(author.ABI.read_bytes())
    output=args.output.resolve() if args.output else None
    if output:output.mkdir(parents=True,exist_ok=False)
    cases=plans();cases=cases[:1] if args.smoke else cases
    rows=[]
    try:
        for plan in cases:rows.append(evaluate(plan,source,output))
        if not args.smoke:
            for name,changed,plan in controls(source,cases):
                if output:(output/(name+'.hepta')).write_bytes(changed)
                rows.append(evaluate(plan,changed,output,name))
        report=dict(status='MATERIALIZER_SOURCE_MODEL_PASS',fixed_cases=len(cases),
            rejected_controls=sum(r['control'] is not None for r in rows),cases=rows,
            source_sha256=sha(source),original_model_sha256=MODEL_SHA,
            guest_executions=0,native_calls=0,actual_hardware_stores=0,
            actual_provider_composition_qualified=False,default_runtime_integrated=False,full_linux_acceptance='HOLD')
        if output:(output/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        print(json.dumps({k:v for k,v in report.items() if k!='cases'},sort_keys=True))
    except BaseException:
        if output:(output/'failure.json').write_text(json.dumps(dict(cases=rows,failure=traceback.format_exc()),indent=2)+'\n')
        raise

if __name__=='__main__':main()
