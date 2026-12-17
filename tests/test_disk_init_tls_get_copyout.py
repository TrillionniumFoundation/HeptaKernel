#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the real HIA GET caller and ordinary providers with one explicit copy double."""
from __future__ import annotations
import argparse,ast,collections,ctypes as C,gzip,hashlib,json,os,random,resource,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('TLS GET qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_tls_get_copyout_build_support as native
import test_disk_init_arch_prctl_plan as arch
import test_disk_init_usercopy_plan as intervals
MASK=(1<<64)-1;PAGE=4096;SEED=2026121699
FIXTURE=ROOT/'tests/fixtures/disk_init_tls_get_copyout_double.c'
sha,identity=native.sha,native.identity
words=arch.words
def get(raw,offset):return int.from_bytes(raw[offset:offset+8],'little')
def put(raw,offset,value):raw[offset:offset+8]=words(value)
def signed(v):return v-(1<<64) if v>>63 else v
def pattern(n,seed=0):return (bytes((i*29+61+seed*37)&255 for i in range(256))*((n+255)//256))[:n]
def changed(raw,offset,value):
    result=bytearray(raw);put(result,offset,value);return bytes(result)

def roots(owners,destination,*,option=0x1003,snapshot=(0x123456789,0x7fffffffefff,0,0),generation=0,seed=1):
    raw=bytearray(pattern(160,seed));tls=bytearray(pattern(1024,seed+1))
    mode=3 if 0x600000<=destination<0x602000 else 2
    raw[72:88]=words(option,destination);put(raw,112,158)
    tls[:64]=words(1,1,1,0,1,generation,0xffff800000001000,0)
    tls[64:80]=words(option,destination);tls[80:112]=words(*snapshot)
    tls[112:272]=arch.expected_plan(tls[64:80],tls[80:112])
    tls[272:368]=words(1,2 if generation else 0,1,1,0,1,generation,0xffff800000001000,*snapshot)
    put(tls,576,0);put(tls,584,0);tls[928:]=words(mode)+bytes(88)
    work=bytearray(pattern(8192 if mode==3 else 122880,seed+2))
    if mode==2:work[:65600]=owners
    return [bytes(raw),bytes(tls),bytes(work)]

def request_status(raw,tls,mode):
    # Decode the serialized contract independently of the HIA emitter or CFG.
    h=struct.unpack_from('<8Q',tls);o=struct.unpack_from('<40Q',tls,272)
    if any(tls[936:]):return -116
    if h[:5]!=(1,1,1,0,1) or h[7]!=0:return -116
    if o[0]!=1 or o[2:6]!=(1,1,0,1) or o[39]!=0:return -116
    if h[5]!=o[6] or h[6]!=o[7] or not h[6] or h[6]%16:return -116
    if tls[80:112]!=tls[336:368]:return -116
    if o[1]==1:return -16
    if o[1]==3:return -5
    if not ((o[1]==0 and o[6]==0) or (o[1]==2 and o[6]>0)) or o[38]:return -22
    option,destination=struct.unpack_from('<2Q',raw,72)
    requested=struct.unpack_from('<2Q',tls,64)
    desired=3 if 0x600000<=destination<0x602000 else 2
    if get(raw,112)&0xffffffff!=158 or option&0xffffffff not in (0x1003,0x1004):return -116
    if (option,destination)!=requested or mode!=desired or get(tls,928)!=mode:return -116
    values=struct.unpack_from('<4Q',tls,80)
    if any(v>65535 for v in values[2:]):return -22
    if tls[112:272]!=arch.expected_plan(tls[64:80],tls[80:112]):return -116
    return 0

def prediction(before,lengths,*,override=None):
    raw,tls,work=map(bytearray,before)
    result=dict(status=0,roots=list(map(bytes,before)),copy_calls=0,copied_bytes=0,
                user_writes=[],plan=None,stage=None,diagnostic=None)
    if tuple(lengths[:2])!=(160,1024) or lengths[2] not in (8192,122880):
        result['status']=(-22)&MASK;return result
    mode=3 if lengths[2]==8192 else 2
    status=request_status(bytes(raw),bytes(tls),mode)
    if status:
        result['status']=status&MASK;return result
    option,dest=struct.unpack_from('<2Q',raw,72)
    value=get(tls,80 if option&0xffffffff==0x1003 else 88)
    put(tls,928,0)
    if mode==3:
        if not 0x600000<=dest<=0x602000-8:put(raw,112,-14)
        else:put(work,dest-0x600000,value);put(raw,112,0);result['copied_bytes']=8
    else:
        q=intervals.request(dest,8,1);work[79448:79512]=q
        planned=intervals.model(q,bytes(work[:65600]),bytes(work[79512:79704]))
        work[79512:79704]=planned['output']
        if planned['status']:
            if planned['signed_status']==-14:put(raw,112,-14)
            else:result['status']=planned['status']
        elif planned['prefix']!=8:put(raw,112,-14)
        else:
            put(work,66016,value)
            result.update(copy_calls=1,plan=planned['output'],stage=bytes(work[66016:70112]))
            if override is not None:
                result['status']=(override if override>>63 else -5)&MASK
            else:
                put(raw,112,0);result['copied_bytes']=8
                result['user_writes']=[dict(page=s[0],offset=s[2],data=words(value)[s[4]:s[4]+s[3]]) for s in planned['segments']]
    result['roots']=[bytes(raw),bytes(tls),bytes(work)]
    return result

class Guarded:
    def __init__(self,data,tag=0):
        self.payload=bytes(data);self.left=pattern(64,tag+91);self.right=pattern(64,tag+123)
        raw=self.left+self.payload+self.right
        self.buffer=C.create_string_buffer(raw,len(raw));self.pointer=C.addressof(self.buffer)+64
    def read(self):
        raw=self.buffer.raw
        assert raw[:64]==self.left and raw[-64:]==self.right
        return raw[64:-64]

def source_paths():
    paths=set(native.source_paths())|{Path(__file__).resolve(),FIXTURE}
    pending=[Path(__file__).resolve()];seen=set()
    while pending:
        p=pending.pop().resolve()
        if p in seen:continue
        seen.add(p)
        for node in ast.walk(ast.parse(p.read_bytes())):
            names=[a.name for a in node.names] if isinstance(node,ast.Import) else [node.module] if isinstance(node,ast.ImportFrom) and node.module else []
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for q in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if q.is_file():pending.append(q)
    return sorted(paths|seen)

def bind_real_texts(objects,library):
    final=native.elf(Path(library).read_bytes());text=final['sections']['.text'];receipt={}
    for role in native.ROLES[:-1]:
        row=objects[role];raw=Path(row['path']).read_bytes();assert identity(row['path'])==row
        part=native.elf(raw);section=part['sections']['.text']
        exports={n:s for n,s in part['symbols'].items() if s['info']==18 and s['section']==section['index']}
        starts={final['symbols'][n]['value']-s['value'] for n,s in exports.items()};assert len(starts)==1;base=starts.pop()
        expected=bytearray(section['data']);calls=[]
        for off,info,add in struct.iter_unpack('<QQq',part['sections'].get('.rela.text',dict(data=b''))['data']):
            target=part['records'][info>>32]['name']
            assert info&0xffffffff==4 and add==-4 and expected[off-1]==0xe8 and expected[off:off+4]==bytes(4)
            assert target in (set(native.IMPORTS) if role=='caller' else {'native_disk_init_anon_ownership'} if role=='usercopy_plan' else set())
            struct.pack_into('<i',expected,off,final['symbols'][target]['value']-4-base-off);calls.append(target)
        offset=base-text['address'];assert offset>=0 and text['data'][offset:offset+len(expected)]==expected
        for n,s in exports.items():
            actual=final['symbols'][n]
            assert (actual['info'],actual['other'],actual['size'])==(s['info'],s['other'],s['size'])
        receipt[role]=dict(original_object=row,complete_original_text_sha256=sha(section['data']),linked_text_sha256=sha(expected),
                           original_text_bytes=len(expected),only_declared_rel32_changed=True,targets=calls)
    assert sum(len(r['targets']) for r in receipt.values())==4
    return receipt

def link_host(output,built,caller=None):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    tools={n:identity(Path(shutil.which(n)).resolve()) for n in ('gcc','ld')}
    obj=output/'host-copy-double.o';lib=output/'host-copy-double.so'
    cmd=[tools['gcc']['path'],'-O2','-fPIC','-fno-stack-protector','-fno-builtin','-c',str(FIXTURE),'-o',str(obj)]
    p=subprocess.run(cmd,capture_output=True,timeout=60)
    (output/'compile.stdout').write_bytes(p.stdout);(output/'compile.stderr').write_bytes(p.stderr)
    assert p.returncode==0,(p.returncode,p.stderr)
    objects={k:v for k,v in built['objects'].items() if k!='transfer'}
    if caller is not None:objects['caller']=identity(caller)
    paths=[objects[k]['path'] for k in native.ROLES[:-1]]+[str(obj)]
    hashes=[sha(Path(p).read_bytes()) for p in paths]
    with native.sealed_objects(paths,hashes) as sealed:
        p=subprocess.run([tools['ld']['path'],'-shared','-Bsymbolic','--no-undefined','--build-id=none','-z','noexecstack',
            '-e',native.EXPORT,'-o',str(lib),*map(str,sealed['paths'])],capture_output=True,pass_fds=sealed['descriptors'],timeout=60)
        (output/'link.stdout').write_bytes(p.stdout);(output/'link.stderr').write_bytes(p.stderr)
        assert p.returncode==0,(p.returncode,p.stderr)
        native.verify_originals(paths,sealed['payloads'])
    binding=bind_real_texts(objects,lib)
    return dict(library=identity(lib),tools=tools,fixture=identity(FIXTURE),fixture_object=identity(obj),
        real_objects=objects,original_text_binding=binding,privileged_terminal_replaced_by_explicit_host_double=True,
        production_privileged_object_never_loaded=True)

def load_host(linked):
    path=Path(linked['library']['path']);raw=path.read_bytes();assert identity(path)==linked['library']
    lib=C.CDLL(str(path));fn=getattr(lib,native.EXPORT)
    fn.argtypes=[C.c_void_p,C.c_uint64]*3;fn.restype=C.c_uint64
    lib.tls_get_double_reset.argtypes=[C.c_uint64,C.c_uint64];lib.tls_get_double_reset.restype=None
    lib.tls_get_double_page.argtypes=[C.c_uint64,C.c_void_p];lib.tls_get_double_page.restype=None
    lib.tls_get_double_stat.argtypes=[C.c_uint64];lib.tls_get_double_stat.restype=C.c_uint64
    for name in ('tls_get_double_plan','tls_get_double_stage'):
        getattr(lib,name).argtypes=[];getattr(lib,name).restype=C.c_void_p
    parsed=native.elf(raw);base=C.cast(fn,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert path.read_bytes()==raw
        text=parsed['sections']['.text'];assert C.string_at(base+text['address'],text['size'])==text['data']
        assert bind_real_texts(linked['real_objects'],path)==linked['original_text_binding']
        return dict(bytes=text['size'],sha256=sha(text['data']),all_loaded_native_text_reread=True)
    reread();return lib,fn,reread

class Campaign:
    def __init__(self,linked,output,stream):
        self.lib,self.fn,self.reread=load_host(linked);self.output=Path(output);self.trace=stream
        self.counts=collections.Counter();self.returns=collections.Counter();self.names=set();self.payloads={}
        (self.output/'roots').mkdir(parents=True,exist_ok=False)
        self.user_pages=[intervals.INITIAL+i*PAGE for i in range(8)]+[intervals.ANON+i*PAGE for i in range(64)]
    def retain(self,data):
        data=bytes(data);digest=sha(data)
        if digest not in self.payloads:
            path=self.output/'roots'/(digest+'.bin.gz')
            with path.open('wb') as f:
                with gzip.GzipFile(filename='',mode='wb',fileobj=f,mtime=0) as z:z.write(data)
            with gzip.open(path,'rb') as z:assert z.read()==data
            self.payloads[digest]=dict(raw_sha256=digest,raw_bytes=len(data),compressed=identity(path))
        return digest
    def call(self,name,before,*,lengths=None,category='behavior',override=None,reuse=None):
        assert name not in self.names;self.names.add(name)
        before=list(map(bytes,before));lengths=list(map(len,before)) if lengths is None else list(lengths)
        expected=prediction(before,lengths,override=override)
        roots_=[Guarded(v,i) for i,v in enumerate(before)] if reuse is None else reuse
        assert [b.read() for b in roots_]==before
        user_before=pattern(len(self.user_pages)*PAGE,71);user=Guarded(user_before,37)
        self.lib.tls_get_double_reset(int(override is not None),0 if override is None else override)
        for i,page in enumerate(self.user_pages):self.lib.tls_get_double_page(page,user.pointer+i*PAGE)
        answer=self.fn(*[v for b,n in zip(roots_,lengths,strict=True) for v in (b.pointer,n)])
        observed=[b.read() for b in roots_];user_after=user.read();wanted=bytearray(user_before)
        for write in expected['user_writes']:
            start=self.user_pages.index(write['page'])*PAGE+write['offset']
            wanted[start:start+len(write['data'])]=write['data']
        diagnostic=dict(calls=self.lib.tls_get_double_stat(0),bad=self.lib.tls_get_double_stat(1),
                        copied=self.lib.tls_get_double_stat(2),owner_pointer=self.lib.tls_get_double_stat(3),
                        owner_length=self.lib.tls_get_double_stat(4))
        delta=[(i,sha(a),sha(b)) for i,(a,b) in enumerate(zip(observed,expected['roots'],strict=True)) if a!=b]
        assert answer==expected['status'] and not delta and user_after==wanted,(name,'oracle',signed(answer),signed(expected['status']),delta,user_after==wanted)
        assert diagnostic['calls']==expected['copy_calls'] and diagnostic['bad']==0,(name,diagnostic,expected['copy_calls'])
        captured=None
        if expected['copy_calls']:
            assert diagnostic['owner_pointer']==roots_[2].pointer and diagnostic['owner_length']==65600
            cp=C.string_at(self.lib.tls_get_double_plan(),192);st=C.string_at(self.lib.tls_get_double_stage(),4096)
            assert cp==expected['plan'] and st==expected['stage'],name
            assert diagnostic['copied']==(0 if override is not None else 8)
            captured=dict(plan=self.retain(cp),stage=self.retain(st),owner_pointer_within_work_exact=True)
        else:assert diagnostic['copied']==0
        assert observed[1][272:592]==before[1][272:592] and observed[1][592:928]==before[1][592:928]
        if answer:assert observed[0]==before[0]
        if answer or get(observed[0],112)==(-14&MASK):
            assert user_after==user_before
            if lengths[2]==8192:assert observed[2]==before[2]
            self.counts['refusal_all_user_bytes_unchanged']+=1
        if get(before[1],928)==0:self.counts['consumed_token_replay_cases']+=1
        self.counts['native_entry_calls']+=1;self.counts[category+'_calls']+=1
        self.counts['privileged_double_calls']+=diagnostic['calls']
        self.counts['copied_bytes']+=expected['copied_bytes']
        self.counts['complete_root_bytes_compared']+=sum(map(len,before))+len(user_before)
        self.counts['guard_bytes_compared']+=8*64
        self.counts['full_owner_320_and_SET_evidence_336_preserved']+=1
        self.returns[str(signed(answer))]+=1
        row=dict(name=name,category=category,lengths=lengths,override=override,result=answer,
            before=[self.retain(v) for v in before]+[self.retain(user_before)],
            after=[self.retain(v) for v in observed]+[self.retain(user_after)],
            pointers=[b.pointer for b in roots_],double=diagnostic,captured=captured,
            expected_user_writes=[dict(page=w['page'],offset=w['offset'],data=w['data'].hex()) for w in expected['user_writes']],
            all_four_roots_and_eight_guards_compared=True)
        self.trace.write(json.dumps(row,sort_keys=True)+'\n')
        return observed,roots_

def cases():
    states=intervals.states();empty=states['empty'];dense=states['dense']
    base=roots(empty,intervals.INITIAL+4*PAGE+17)
    for option in (0x1003,0x1004):
        for high in (0,1<<32,1<<63,0xffffffff00000000):
            for snapshot in ((0,0,0,0),(MASK,1<<63,16,16),(1<<32,0x123456789abcdef,65535,0)):
                for gen in (0,1,MASK):
                    yield dict(name=f'fullwidth-{option}-{high}-{snapshot}-{gen}',category='fullwidth',
                        before=roots(empty,intervals.INITIAL+4*PAGE+17,option=high|option,snapshot=snapshot,generation=gen))
        for state_name,state in states.items():
            for region,start,npages in (('initial',intervals.INITIAL,8),('anonymous',intervals.ANON,64)):
                indices=range(npages) if state_name in ('mixed','holes') else (0,1,2,4,npages-1)
                for page in indices:
                    for off in (0,PAGE-8,PAGE-7,PAGE-1):
                        yield dict(name=f'interval-{option}-{state_name}-{region}-{page}-{off}',category='interval',
                            before=roots(state,start+page*PAGE+off,option=option,generation=9,seed=page%8))
        for page in (0,1):
            for off in (0,1,PAGE-8,PAGE-7,PAGE-6,PAGE-5,PAGE-4,PAGE-3,PAGE-2,PAGE-1):
                yield dict(name=f'legacy-{option}-{page}-{off}',category='legacy',
                    before=roots(empty,0x600000+page*PAGE+off,option=option,snapshot=(MASK,0xdeadbeef01234567,0,65535)))
        for address in (0,1,0x5fffff,0x602000,0x610000,intervals.INITIAL-1,intervals.INITIAL+8*PAGE,
                        intervals.ANON-1,intervals.ANON+64*PAGE,0x7ffffffff000,0x7fffffffffff,1<<47,1<<63,MASK-7,MASK):
            yield dict(name=f'invalid-destination-{option}-{address}',category='bad_user_address',before=roots(dense,address,option=option))
    for i,wanted in enumerate((160,1024,122880)):
        for length in (0,1,wanted-1,wanted+1,wanted+(1<<32),wanted+(1<<63),MASK):
            lengths=[160,1024,122880];lengths[i]=length
            yield dict(name=f'shape-{i}-{length}',category='shape',before=base,lengths=lengths)
    for length in (8191,8193,8192+(1<<32),8192+(1<<63)):
        yield dict(name=f'legacy-shape-{length}',category='shape',before=roots(empty,0x600000),lengths=[160,1024,length])
    for i in (0,8,16,24,32,40,48,56,272,288,296,304,312,320,328,584):
        for bit in (0,31,63):
            before=base.copy();before[1]=changed(before[1],i,get(before[1],i)^(1<<bit))
            yield dict(name=f'identity-{i}-{bit}',category='identity',before=before)
    for phase in (1,3,4,MASK):
        before=base.copy();before[1]=changed(before[1],280,phase)
        yield dict(name=f'phase-{phase}',category='phase',before=before)
    for offset,value in ((280,2),(320,1),(576,1),(576,(-5)&MASK),(48,0),(48,15),(328,0)):
        before=base.copy();before[1]=changed(before[1],offset,value)
        yield dict(name=f'state-{offset}-{value}',category='phase',before=before)
    for at in range(936,1024):
        before=base.copy();mut=bytearray(before[1]);mut[at]=1;before[1]=bytes(mut)
        yield dict(name=f'reserved-tail-{at}',category='reserved_tail',before=before)
    for at in range(112,272,8):
        for bit in (0,31,63):
            before=base.copy();before[1]=changed(before[1],at,get(before[1],at)^(1<<bit))
            yield dict(name=f'arch-plan-{at}-{bit}',category='plan_freshness',before=before)
    for i in range(4):
        for which in ('fresh','cached'):
            before=base.copy();at=(80 if which=='fresh' else 336)+8*i
            before[1]=changed(before[1],at,get(before[1],at)^1)
            yield dict(name=f'snapshot-{which}-{i}',category='snapshot',before=before)
    for selector in (65536,1<<32,1<<63,MASK):
        for i in (2,3):
            snap=[1,2,0,0];snap[i]=selector
            yield dict(name=f'selector-{i}-{selector}',category='snapshot',before=roots(empty,intervals.INITIAL+4*PAGE,snapshot=snap))
    for at in (64,72,928):
        for value in (0,1,2,3,4,1<<32,1<<63,MASK):
            before=base.copy();before[1]=changed(before[1],at,value)
            yield dict(name=f'pending-{at}-{value}',category='token_identity',before=before)
    for at in (72,80,112):
        for value in (0,1,158,0x1001,0x1003,0x1004,1<<32,1<<63,MASK):
            before=base.copy();before[0]=changed(before[0],at,value)
            yield dict(name=f'raw-identity-{at}-{value}',category='raw_identity',before=before)
    for high in (1<<32,1<<63,0xffffffff00000000):
        before=base.copy();before[0]=changed(before[0],112,158|high)
        yield dict(name=f'linux-low32-nr-{high}',category='fullwidth',before=before)
    for offset in (0,8,16,64,128,256,272,280,352,4096,8192,8208,8224,32768,40960,53248,53312):
        before=base.copy();before[2]=changed(before[2],offset,get(before[2],offset)^1)
        yield dict(name=f'bad-owned-root-{offset}',category='owned_inconsistency',before=before)
    for result in (0,1,2,3,7,9,1<<32,1<<63,(-5)&MASK,(-14)&MASK,MASK):
        yield dict(name=f'copy-return-{result}',category='terminal_status',before=base,override=result)
    rng=random.Random(SEED)
    for i in range(96):
        state=states[tuple(states)[i%len(states)]]
        dest=rng.choice((intervals.INITIAL,intervals.ANON,0x600000))+rng.randrange(8192)
        snapshot=(rng.getrandbits(64),rng.getrandbits(64),rng.randrange(65536),rng.randrange(65536))
        yield dict(name=f'seeded-{i}',category='seeded',before=roots(state,dest,option=(0x1003,0x1004)[i%2],
            snapshot=snapshot,generation=rng.choice((0,1,MASK)),seed=i%17))

def protected_shapes(linked,output):
    _,fn,reread=load_host(linked)
    libc=C.CDLL(None);libc.mmap.argtypes=[C.c_void_p,C.c_size_t,C.c_int,C.c_int,C.c_int,C.c_long]
    libc.mmap.restype=C.c_void_p;libc.munmap.argtypes=[C.c_void_p,C.c_size_t]
    none=libc.mmap(None,PAGE,0,0x22,-1,0);assert none not in (None,C.c_void_p(-1).value)
    cases_=[]
    for shape in ((160,1024,122880),(160,1024,8192)):
        for i,n in enumerate(shape):
            for bad in (0,n-1,n+1,n+(1<<32),n+(1<<63),MASK):
                lengths=list(shape);lengths[i]=bad;cases_.append(lengths)
    rows=[]
    try:
        for lengths in cases_:
            child=os.fork()
            if child==0:
                resource.setrlimit(resource.RLIMIT_CORE,(0,0))
                result=fn(*[v for n in lengths for v in (none,n)])
                os._exit(0 if result==(-22&MASK) else 21)
            _,status=os.waitpid(child,0)
            row=dict(lengths=lengths,wait_status=status,all_payload_pointers_owned_PROT_NONE=True)
            rows.append(row);native.write_json(Path(output)/'protected-shapes.json',rows)
            assert os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,row
        reread();return rows
    finally:assert libc.munmap(none,PAGE)==0

def mutation_sources():
    raw=native.SOURCE.read_text()
    def variant(name,start,end,old,new):
        a=raw.index(start);b=raw.index(end,a)
        part=raw[a:b];assert part.count(old)==1,(name,old,part.count(old))
        modified=raw[:a]+part.replace(old,new)+raw[b:]
        assert modified!=raw;return name,modified.encode()
    result=[
      variant('raw-shape-narrowed','block start(raw:mutbuf','block reserved(', '{"value":160}','{"value":159}'),
      variant('reserved-tail-last-byte-ignored','block reserved(','block authenticate(', '{"value":88}','{"value":87}'),
      variant('token-not-consumed','block consume(','block legacy(', '{"value":0}','{"value":2}'),
      variant('copy-value-is-destination','block consume(','block legacy(', '{"value":232}','{"value":224}'),
      variant('legacy-last-eight-rejected','block legacy(','block legacy_write(', '{"value":6299640}','{"value":6299639}'),
      variant('seven-byte-prefix-accepted','block prefix(','block short_prefix(', '{"value":8}','{"value":7}'),
      variant('stage-offset-shifted','fn tg_copy(','fn tg_read(', 'tg_v318:usize = const() {"value":66016}','tg_v318:usize = const() {"value":66024}'),
      variant('bad-terminal-positive-treated-as-success','block transfer(','block copy_error(', '{"value":8}','{"value":7}'),
      variant('terminal-negative-status-erased','block copy_error(','block success(', '{"value":9223372036854775808}','{"value":18446744073709551615}'),
      variant('wrong-linux-errno','block efault(','block publish(', '{"value":18446744073709551602}','{"value":18446744073709551611}'),
      variant('GET-result-overwrites-option','block publish(','block diagnostic(', '{"value":112}','{"value":72}')]
    a=raw.index('fn tg_validate(');b=raw.index('\nend\n',a)
    body=raw[a:b];line=[s for s in body.splitlines() if s.startswith('  ret(')];assert len(line)==1
    body=body.replace(line[0],'  tg_mut_validate:u64 = const() {"value":0}\n  ret(tg_mut_validate)')
    result.append(('architecture-plan-validation-ignored',(raw[:a]+body+raw[b:]).encode()))
    return result

def mutation_witness(name):
    empty=intervals.fixture();normal=roots(empty,intervals.INITIAL+4*PAGE+17)
    if name=='reserved-tail-last-byte-ignored':
        normal[1]=normal[1][:-1]+b'\x01'
    elif name=='legacy-last-eight-rejected':normal=roots(empty,0x602000-8)
    elif name=='seven-byte-prefix-accepted':normal=roots(empty,intervals.INITIAL+8*PAGE-7)
    elif name=='wrong-linux-errno':normal=roots(empty,0)
    elif name=='architecture-plan-validation-ignored':normal[1]=changed(normal[1],232,get(normal[1],232)^1)
    override=7 if name=='bad-terminal-positive-treated-as-success' else (-14&MASK) if name=='terminal-negative-status-erased' else None
    return dict(name='witness-'+name,before=normal,category='mutation',override=override)

def mutants(built,output):
    output=Path(output);output.mkdir(parents=True,exist_ok=False);rows=[]
    for name,source in mutation_sources():
        target=output/name;target.mkdir()
        original=native.compile_source(target/'native',built['compiler']['path'],source)
        linked=link_host(target/'link',built,original['path'])
        native.write_json(target/'linked.json',linked)
        witness=mutation_witness(name);witness['before']=[v.hex() for v in witness['before']]
        native.write_json(target/'witness.json',witness)
        command=[sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),'--mutation-worker',str(target)]
        p=subprocess.run(command,capture_output=True,timeout=90)
        (target/'worker.stdout').write_bytes(p.stdout);(target/'worker.stderr').write_bytes(p.stderr)
        assert p.returncode==0,(name,p.returncode,p.stderr)
        observed=json.loads((target/'observation.json').read_bytes())
        assert observed['status']=='REJECTED' and observed['native_entry_attempted']
        rows.append(dict(name=name,source=identity(target/'native/tls-get-copyout.hepta'),
            object=identity(original['path']),linked=linked,witness=identity(target/'witness.json'),
            observation=identity(target/'observation.json'),stdout=identity(target/'worker.stdout'),stderr=identity(target/'worker.stderr')))
        native.write_json(output/'report.json',dict(status='PASS',rejected=len(rows),variants=rows))
    return rows

def mutation_worker(output):
    output=Path(output);linked=json.loads((output/'linked.json').read_bytes())
    witness=json.loads((output/'witness.json').read_bytes());witness['before']=[bytes.fromhex(v) for v in witness['before']]
    with gzip.open(output/'trace.jsonl.gz','wt') as stream:
        campaign=Campaign(linked,output,stream);record=dict(status='FAIL',native_entry_attempted=False)
        try:
            record['native_entry_attempted']=True;campaign.call(**witness)
        except AssertionError as error:
            record.update(status='REJECTED',reason=repr(error))
        finally:native.write_json(output/'observation.json',record)
        assert record['status']=='REJECTED','mutant escaped independent oracle'
        campaign.reread()

def verify_saved(output):
    output=Path(output);payloads=json.loads((output/'payloads.json').read_bytes())
    def read(key):
        row=payloads[key];assert identity(row['compressed']['path'])==row['compressed']
        with gzip.open(row['compressed']['path'],'rb') as z:data=z.read()
        assert sha(data)==key==row['raw_sha256'] and len(data)==row['raw_bytes'];return data
    counts=collections.Counter();returns=collections.Counter()
    with gzip.open(output/'calls.jsonl.gz','rt') as stream:
        for line in stream:
            row=json.loads(line);before=list(map(read,row['before']));after=list(map(read,row['after']))
            expected=prediction(before[:3],row['lengths'],override=row['override'])
            assert row['result']==expected['status'] and after[:3]==expected['roots']
            pages=[intervals.INITIAL+i*PAGE for i in range(8)]+[intervals.ANON+i*PAGE for i in range(64)]
            user=bytearray(before[3])
            for w in expected['user_writes']:
                at=pages.index(w['page'])*PAGE+w['offset'];user[at:at+len(w['data'])]=w['data']
            assert after[3]==user and row['double']['calls']==expected['copy_calls'] and row['double']['bad']==0
            if expected['copy_calls']:
                assert read(row['captured']['plan'])==expected['plan'] and read(row['captured']['stage'])==expected['stage']
            assert after[1][272:928]==before[1][272:928]
            counts['native_entry_calls']+=1;counts['privileged_double_calls']+=expected['copy_calls']
            counts['copied_bytes']+=expected['copied_bytes'];returns[str(signed(expected['status']))]+=1
    return dict(counts=dict(counts),return_counts=dict(returns),independent_replay_adds_native_calls=0)

def run(native_report,output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-tls-get-copyout-host.v1',status='FAIL',output=str(output),
        privileged_host_executions=0,guest_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD',
        real_HIA_caller_and_three_ordinary_providers_executed=True,explicit_privileged_copy_double=True,
        actual_page_table_permission_or_fault_recovery_qualified=False)
    try:
        path=Path(native_report).resolve();built=json.loads(path.read_bytes());native.verify(built)
        report['native_report']=identity(path);report['native_stack']=built['stack']
        sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in sources.items():
            p=output/'inputs'/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(Path(row['path']).read_bytes())
            assert sha(p.read_bytes())==row['sha256']
        report['source_inputs']=sources
        linked=link_host(output/'host-link',built);report['host_link']=linked
        with gzip.open(output/'calls.jsonl.gz','wt') as trace:
            campaign=Campaign(linked,output,trace);before=campaign.reread()
            for case in cases():campaign.call(**case)
            initial=roots(intervals.fixture(),intervals.INITIAL+4*PAGE+17)
            observed,live=campaign.call('replay-first',initial,category='reuse')
            campaign.call('replay-same-three-buffers',observed,category='reuse',reuse=live)
            campaign.call('replay-other-user-target', [changed(observed[0],80,intervals.INITIAL+5*PAGE),*observed[1:]],category='reuse')
            final=campaign.reread();assert before==final
        native.write_json(output/'payloads.json',campaign.payloads)
        replay=verify_saved(output)
        for key,value in replay['counts'].items():assert campaign.counts[key]==value
        assert replay['return_counts']==dict(campaign.returns)
        report.update(counts=dict(campaign.counts),return_counts=dict(campaign.returns),independent_saved_replay=replay,
            loaded_native_text=final,trace=identity(output/'calls.jsonl.gz'),payload_index=identity(output/'payloads.json'))
        guarded=protected_shapes(linked,output);report['protected_shape_cases']=len(guarded)
        variants=mutants(built,output/'negative-controls');report['rejected_native_variants']=len(variants)
        native.verify(built)
        for name,row in sources.items():
            assert identity(row['path'])==row and sha((output/'inputs'/name).read_bytes())==row['sha256']
        assert identity(path)==report['native_report']
        report.update(status='PASS',native_entry_calls=campaign.counts['native_entry_calls'],
            native_entry_calls_including_protected_shapes=campaign.counts['native_entry_calls']+len(guarded),
            native_mutation_entry_attempts=len(variants),complete_owner_and_SET_evidence_preserved=True,
            all_user_refusals_before_privileged_double=True,all_original_sources_compilers_and_objects_reread=True,
            saved_full_root_bytes_available=True,
            artifacts={str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*')) if p.is_file()})
    except BaseException as error:report['error']=repr(error);raise
    finally:native.write_json(output/'report.json',report)
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path);parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-saved',action='store_true');parser.add_argument('--mutation-worker',type=Path)
    args=parser.parse_args()
    if args.mutation_worker:mutation_worker(args.mutation_worker);return
    assert args.output is not None
    if args.verify_saved:result=verify_saved(args.output)
    else:
        assert args.native_report is not None
        report=run(args.native_report,args.output)
        result={k:report[k] for k in ('status','native_entry_calls','protected_shape_cases','rejected_native_variants','counts','return_counts')}
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
