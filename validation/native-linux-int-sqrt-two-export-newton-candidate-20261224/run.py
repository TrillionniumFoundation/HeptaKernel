#!/usr/bin/env python3
"""Complete equivalent two-export ordinary sqrt provider, actual unchanged typed consumers."""
import resource
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
import ctypes as C,hashlib,json,math,pathlib,random,re,statistics,struct,subprocess,sys,tempfile,os,shutil
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
pack,selected,cc=map(lambda x:P(x).resolve(),sys.argv[1:4])
assert shutil.disk_usage(root).free>=5.3*(1<<30) and os.statvfs(root).f_favail>=70000
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**kw):return subprocess.check_output([str(v) for v in a],**kw)
assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
oldsrc=selected/'src/linux_int_sqrt_v1.hepta';typed=selected/'src/linux_int_sqrt_typed_v1.hepta'
newton=here.parent/'native-linux-int-sqrt64-newton-candidate-20261224/candidate.hepta'
newton_receipt=here.parent/'native-linux-int-sqrt64-newton-candidate-20261224/receipt.json'
assert [blob(p.read_bytes()) for p in (oldsrc,typed,newton,newton_receipt)]==['890bf1f86f1b5bf55ad7a501a67d93d79ab16222','7c83ee69566242fb35ff122bc8a7d6edb0f94536','8d9fc94851eddf3a5d9d61abd7733d893f51aad2','23a3bf3869fa13b7ddb35b79d2ae2781fb5552c1']
source=(here/'candidate.hepta').read_bytes();assert run(sys.executable,here/'author.py',oldsrc,newton)==source
orig=root/'tests/linux_reference/int_sqrt_locked/lib/math/int_sqrt.c';header=root/'tests/linux_reference/int_pow_locked/include/linux/math.h'
assert [blob(p.read_bytes()) for p in (orig,header)]==['a8170bb9142f396263a4164db4d83ba56665bdef','1e8fb3efbc8ce9099e11f43db6ff3088f1570e46']
original_body=re.search(r'^unsigned long int_sqrt\([^\n]*\)\n\{.*?\n\}',orig.read_text(),re.M|re.S).group(0)
inline64=re.search(r'^static inline u32 int_sqrt64\([^\n]*\)\n\{.*?\n\}',header.read_text(),re.M|re.S).group(0)
prefix='#include <stdint.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n_Static_assert(sizeof(unsigned long)==8,"LP64");\nstatic inline unsigned long __fls(unsigned long x){return sizeof(unsigned long)*8-1-__builtin_clzl(x);}\n'
csource=prefix+original_body+'\n'+inline64+'\nu64 f32(u64 n){return int_sqrt((u32)n);}\nu64 f64(u64 n){return int_sqrt(n);}\nu32 ft64(u64 n){return int_sqrt64(n);}\nu64 bench_id_one(u64 x){return x;}\nu32 bench_id_typed(u64 x){return (u32)x;}\n'
pklock=(root/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_bytes();assert blob(pklock)=='952fe3b41e474d7c61f62cdc743bd88a80e51f42'
lock=json.loads(pklock);oldlibs=[pack/'ordinary_math_v15.so',pack/'reverse.so'];assert [sha(p.read_bytes()) for p in oldlibs]==[lock['forward_sha256'],lock['reverse_sha256']]
oldobj=pack/'objects/18.o';typedobj=pack/'objects/17.o'
assert [sha(p.read_bytes()) for p in (oldobj,typedobj)]==['6784b8883f78e15ad4bb05854e92e941161e69a762263f2f7c6e79d053b5e899','f11e920b691e2152c779b230d3e5421297928790607637f4d9693e35020cd521']
rel=run('readelf','-Wr',typedobj,text=True);assert rel.count('R_X86_64_PLT32')==2 and all(rel.count(s)==1 for s in ('native_linux_int_sqrt32_v1','native_linux_int_sqrt64_v1'))
typed_receipt=(root/'validation/native-linux-int-sqrt-typed-values-20261224/receipt.json').read_bytes();assert blob(typed_receipt)=='94c5ecf872fd49086e40271d2904903f83d70211'
proof_receipt=(root/'validation/native-linux-int-sqrt-proof-20261224/receipt.json').read_bytes();assert blob(proof_receipt)=='75442fa08dac75e96e0571788aece2233767f817'
M=(1<<64)-1;U=(1<<32)-1;typedrows=[[],[]];counts=[0,0];digest=hashlib.sha256();rng=random.Random(735)
for mode,mask in [(0,U),(1,M)]:
    maxroot=math.isqrt(mask)
    def append(n,known=None):
        r=math.isqrt(n&mask);assert known is None or known==r
        digest.update(f'{mode},{n},{r}\n'.encode());counts[mode]+=1;typedrows[mode].append((mode,n,r))
    roots=set(range(1024))|{maxroot,maxroot-1}
    roots|={x for k in range(maxroot.bit_length()) for x in (max(0,(1<<k)-1),1<<k,min(maxroot,(1<<k)+1))}
    roots|={rng.randrange(maxroot+1) for _ in range(2048)}
    for r in sorted(roots):
        lo=r*r;hi=min(mask,(r+1)*(r+1)-1);assert hi-lo+1==2*r+1
        append(lo,r);append(hi,r)
        if lo:append(lo-1,r-1)
        if hi<mask:append(hi+1,r+1)
    for _ in range(2048):append(rng.getrandbits(64))
    for x in (0,1,2,3,mask-1,mask,2**32,2**32+1,M):append(x)
assert counts==[14191,14611] and digest.hexdigest()==json.loads(typed_receipt)['transcript_sha256']=='28430c0926d23f11bcff667c4291e17b7164dda7491d432d16f1a10306c71ac3'
rng=random.Random(493);proof=[]
for W in (32,64):
    R=1<<(W//2);mask=R*R-1
    roots={0,1,2,R-1,R-2,*[r for k in range(W//2) for r in ((1<<k)-1,1<<k,(1<<k)+1) if r<R]}
    roots.update(rng.randrange(R) for _ in range(64))
    vals={v for r in roots for v in (r*r-1,r*r,r*r+1,(r+1)**2-1,(r+1)**2) if 0<=v<=mask}
    for k in range(W):vals.update(v for v in ((1<<k)-1,1<<k,(1<<k)+1) if v<=mask)
    proof.extend((W,n,math.isqrt(n)) for n in sorted(vals))
assert len(proof)==1282 and sha(json.dumps(proof).encode())==json.loads(proof_receipt)['transcript_sha256']
kunit=P(sys.argv[4]).read_bytes();assert blob(kunit)=='1798e1312eb71ba7e0003c0c9d5779cc62f1b20d'
kv=[(int(a),int(b)) for a,b in re.findall(rb'\{\s*(\d+),\s*(\d+),\s*"',kunit)];assert len(kv)==21 and all(math.isqrt(n)==v for n,v in kv)
small=[(n,math.isqrt(n)) for w in (2,4,6,8,10,12,14,16) for n in range(1<<w)];assert len(small)==87380
rows64=typedrows[1]+[(1,n,w) for _,n,w in proof]+[(1,n,w) for n,w in kv+small]
assert len(rows64)==103294
rows32=typedrows[0]+[(0,n,w) for W,n,w in proof if W==32]+[(0,n|(1<<63),w) for W,n,w in proof if W==32]+[(0,n,w) for n,w in kv+small]
rows=rows32+rows64
corpus=b''.join(struct.pack('<QQQ',m,n,w) for m,n,w in rows)
assert all(math.isqrt(n&(U if m==0 else M))==w for m,n,w in rows)
assert sha(b''.join(struct.pack('<QQ',n,w) for _,n,w in rows64))==json.loads(newton_receipt.read_bytes())['all_scalar_corpus_sha256']
prior_cost=root/'validation/native-linux-ordinary-math-v23-scalar-paired-cost-20261224'
assert blob((prior_cost/'bench.c').read_bytes())=='2683b555f6ebd9680920f5fbb1f84c680f0ba9de'
assert blob((prior_cost/'receipt.json').read_bytes())=='ba23c48dc92b1e3b3afd6b21e3936b727b1887f5'
oldp=next(p for p in json.loads((prior_cost/'receipt.json').read_bytes())['profiles'] if p['function']=='int_sqrt')
rng=random.Random(442231);cost_data=bytearray()
for i in range(16384):
    rng.getrandbits(64);rng.randrange(64);rng.getrandbits(32);rng.randrange(256)
    n=rng.getrandbits(i%65) if i%3==0 else rng.getrandbits(64)
    if i%3==1:
        v=rng.getrandbits(32);n=max(0,min(M,v*v+(i%3-1 if i%4 else -1)))
    rng.getrandbits(i%32+1) if i%2 else rng.getrandbits(32)
    rng.getrandbits(64);rng.getrandbits(64);rng.getrandbits(32)
    cost_data+=struct.pack('<QQQ',n,0,math.isqrt(n))
assert sha(cost_data)==oldp['input_and_oracle_sha256']
with tempfile.TemporaryDirectory() as tmp:
    d=P(tmp)
    def compile_one(src,name):
        p=d/(name+'.o');p.write_bytes(run(cc,input=src,env={'PATH':''}));return p
    def link(name,objs,ok=True):
        so=d/(name+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,objs)],capture_output=True)
        assert (r.returncode==0)==ok,r.stderr
        if ok:assert not run('nm','-u',so).strip();return so
        return {'exit':r.returncode,'stderr_sha256':sha(r.stderr)}
    builds=[compile_one(source,n) for n in ('new-a','new-b')]
    assert builds[0].read_bytes()==builds[1].read_bytes()
    singles=[link(n,[o]) for n,o in zip(('single-a','single-b'),builds)]
    assert singles[0].read_bytes()==singles[1].read_bytes()
    pairs=[link('pair-F',[builds[0],typedobj]),link('pair-R',[typedobj,builds[1]])]
    oldpair=[link('old-pair-F',[oldobj,typedobj]),link('old-pair-R',[typedobj,oldobj])]
    static=[]
    for name,lib,t in [('single-F',singles[0],False),('single-R',singles[1],False),('typed-F',pairs[0],True),('typed-R',pairs[1],True)]:
        args=[sys.executable,here/'static.py',lib]+([typed] if t else [])
        st=json.loads(run(*args))
        assert st['actual_export_wrappers']==(4 if t else 2) and all(3*(q['conservative_call_stack_bytes']+8)+4096<=16384 for q in st['actual_exports'].values())
        if t:
            dis=run('objdump','-d',lib,text=True)
            for sym in ('native_linux_int_sqrt32_v1','native_linux_int_sqrt64_v1'):
                assert len(re.findall(r'\bcall\s+[0-9a-f]+ <'+sym+r'>',dis))==1
        static.append({'profile':name,'object_sha256':sha(builds[0].read_bytes()),'elf_sha256':sha(lib.read_bytes()),'actual_export_bounds':{n:{'raw':v['conservative_call_stack_bytes'],'original_formula':3*(v['conservative_call_stack_bytes']+8)+4096} for n,v in st['actual_exports'].items()},'decoder_receipt':st})
    cpath=d/'ref.c';cpath.write_text(csource);refs=[];c_profiles={}
    for n,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
        so=d/(n+'.so');run('gcc','-shared','-fPIC','-std=gnu11',*flags,cpath,'-o',so);l=C.CDLL(str(so));f=[]
        for k in ('f32','f64','ft64'):
            fun=getattr(l,k);fun.argtypes=[C.c_uint64];fun.restype=C.c_uint32 if k=='ft64' else C.c_uint64;f.append(fun)
        refs.append(f);c_profiles[n]=sha(so.read_bytes())
    def bind(path,pair):
        l=C.CDLL(str(path));names=['native_linux_int_sqrt32_v1','native_linux_int_sqrt64_v1']
        if pair:names+=['native_linux_int_sqrt_u32_typed_v1','native_linux_int_sqrt64_typed_v1']
        fs=[]
        for i,n in enumerate(names):
            f=getattr(l,n);f.argtypes=[C.c_uint32 if i==2 else C.c_uint64];f.restype=C.c_uint32 if i>=2 else C.c_uint64;fs.append(f)
        return l,fs
    singleton=[bind(p,False) for p in singles]
    allpairs=[bind(p,True) for p in oldlibs+oldpair+pairs]
    for m,n,w in rows:
        assert all(f[m](n)==w and (m==0 or f[2](n)==w) for f in refs)
        assert all(f[m](n)==w for _,f in singleton)
        assert all(f[m](n)==w and f[m+2](n)==w for _,f in allpairs)
    negatives=[{'name':'missing-provider',**link('missing',[typedobj],False)}]
    badtype=typed.read_bytes().replace(b'native_linux_int_sqrt64_v1(u64) -> (u64)',b'native_linux_int_sqrt64_v1(u64) -> (u32)')
    p=subprocess.run([str(cc)],input=badtype,env={'PATH':''},capture_output=True);assert p.returncode!=0
    negatives.append({'name':'wrong-typed-import','exit':p.returncode,'stderr_sha256':sha(p.stderr)})
    muts=[(b'two:u64 = const() {"value":2}\n  single:',b'two:u64 = const() {"value":0}\n  single:',15),
          (b'finished:bool = compare.ge(next,r)',b'finished:bool = compare.le(next,r)',15)]
    for i,(a,b,v) in enumerate(muts):
        assert source.count(a)==1;o=compile_one(source.replace(a,b),f'bad-provider{i}');lib=link(f'bad-provider{i}',[o,typedobj]);l,f=bind(lib,True)
        got=f[3](v);assert got!=math.isqrt(v) and f[1](v)==got and f[0](81)==f[2](81)==9
        negatives.append({'name':f'compiled-newton-provider-mutant-{i}','input':v,'raw_wrong':got,'typed_wrong':got,'square32_unchanged':True,'object_sha256':sha(o.read_bytes())})
    raw=typed.read_bytes()
    tm=[(b'  r:u64 = call(wide) {"function":"native_linux_int_sqrt32_v1"}\n  out:u32 = int.cast(r)',b'  r:u64 = call(wide) {"function":"native_linux_int_sqrt32_v1"}\n  one:u64 = const() {"value":1}\n  altered:u64 = int.add.wrap(r,one)\n  out:u32 = int.cast(altered)',0,81,9),
    (b'  r:u64 = call(n) {"function":"native_linux_int_sqrt64_v1"}\n  out:u32 = int.cast(r)',b'  r:u64 = call(n) {"function":"native_linux_int_sqrt64_v1"}\n  one:u64 = const() {"value":1}\n  altered:u64 = int.sub.wrap(r,one)\n  out:u32 = int.cast(altered)',1,2**40,2**20)]
    for i,(a,b,m,v,w) in enumerate(tm):
        assert raw.count(a)==1;o=compile_one(raw.replace(a,b),f'bad-typed{i}');lib=link(f'bad-typed{i}',[o,builds[0]]);l,f=bind(lib,True);assert f[m+2](v)!=w and f[m](v)==w
        negatives.append({'name':f'compiled-prior-typed-mutant-{i}','input':v,'expected':w,'wrong_actual':f[m+2](v),'object_sha256':sha(o.read_bytes())})
    corpus_file=d/'corpus.bin';corpus_file.write_bytes(corpus);bad=d/'bad.bin';bad.write_bytes(struct.pack('<QQQ',1,0,1));guards=[]
    for idx,lib in enumerate(pairs):
        exe=d/f'guard{idx}';run('gcc','-O2','-std=gnu11','-pthread',here/'guard.c',lib,'-Wl,-rpath,'+str(d),'-o',exe)
        r=json.loads(run(exe,corpus_file));assert r=={'calls':2*len(rows),'mismatches':0,'stack_bytes':16384,'caller_reserve_verified':4096,'guard_faults':2,'read_only_corpus':True}
        neg=subprocess.run([str(exe),str(bad)],capture_output=True);assert neg.returncode==1 and json.loads(neg.stdout)['mismatches']==2
        guards.append({'elf_sha256':sha(exe.read_bytes()),'positive':r,'wrong_expected':json.loads(neg.stdout),'wrong_expected_exit':neg.returncode})
    # Exact previous typed timing loop, with only actual signature and symbol
    # changed for the typed-64 arm; same external call pattern and corpus.
    oldbench=(prior_cost/'bench.c').read_text()
    bench=oldbench.replace('assert(c==7);int kind','assert(c==9);int kind').replace('struct funcs a=bind(orig,kind,0,0),b=bind(hia,kind,1,0),id=bind(orig,kind,0,1);','void *baseline=dlopen(v[7],RTLD_NOW|RTLD_LOCAL);assert(baseline);\n    struct funcs a=bind(orig,kind,atoi(v[8]),0),b=bind(hia,kind,1,0),id=bind(baseline,kind,0,1);')
    bench_typed=bench.replace('typedef uint64_t (*one_fn)(uint64_t);','typedef uint32_t (*one_fn)(uint64_t);').replace('baseline?"bench_id_one":native?"native_linux_int_sqrt64_v1":"int_sqrt"','baseline?"bench_id_typed":native?"native_linux_int_sqrt64_typed_v1":"ft64"')
    bench_typed=bench_typed.replace('expect_id+=kind==2?(uint32_t)r[i].a:r[i].a;', 'expect_id+=(kind==1||kind==2)?(uint32_t)r[i].a:r[i].a;')
    assert bench_typed!=bench and 'native_linux_int_sqrt64_typed_v1' in bench_typed and 'kind==1||kind==2' in bench_typed
    exes=[]
    for i,s in enumerate((bench,bench_typed)):
        bp=d/f'bench{i}.c';bp.write_text(s);exe=d/f'bench{i}';run('gcc','-O2','-std=gnu11',bp,'-ldl','-o',exe);exes.append(exe)
    cso=d/'O2.so';inputfile=d/'cost.bin';inputfile.write_bytes(cost_data);cpu=min(os.sched_getaffinity(0))
    def pin():os.sched_setaffinity(0,{cpu})
    def cost(label,firsts,kind):
        processes=[]
        for p in range(4):
            first=firsts[p%len(firsts)];second=pairs[p%2]
            txt=run(exes[kind],first,second,inputfile,1,16,p//2,cso,1,text=True,preexec_fn=pin).splitlines()
            assert len(txt)==10 and txt[0]==f'CHECK 16384 {oldp["oracle_sum_u64"]}'
            base=txt[1].split();assert base[0]=='BASE' and list(map(int,base[3:]))==[cpu,cpu]
            entries=[]
            for l in txt[2:]:
                tag,block,seq,who,t,checksum,c0,c1=l.split();assert tag=='ARM' and int(c0)==int(c1)==cpu and int(checksum)==(oldp["oracle_sum_u64"]*16)&M
                entries.append({'block':int(block),'position':int(seq),'provider':'first' if who=='C' else 'candidate','elapsed_ns':int(t),'checksum':int(checksum),'cpu':cpu})
            paired=[]
            for block in range(2):
                z=[v for v in entries if v['block']==block];assert z[0]['provider']==z[3]['provider']!=z[1]['provider']==z[2]['provider']
                a=sum(v['elapsed_ns'] for v in z if v['provider']=='first');b=sum(v['elapsed_ns'] for v in z if v['provider']=='candidate')
                paired.append({'block':block,'candidate_over_first':b/a,'first_two_arm_ns':a,'candidate_two_arm_ns':b})
            processes.append({'process':p,'first_elf_sha256':sha(first.read_bytes()),'candidate_elf_sha256':sha(second.read_bytes()),'identity_baseline_ns':int(base[1]),'arms':entries,'paired':paired})
        ratios=[z['candidate_over_first'] for p in processes for z in p['paired']]
        return {'label':label,'timed_calls_per_arm':16384*16,'processes':processes,'median_ratio':statistics.median(ratios),'min_ratio':min(ratios),'max_ratio':max(ratios),'median_first_ns_per_call':statistics.median(a['elapsed_ns'] for p in processes for a in p['arms'] if a['provider']=='first')/(16384*16),'median_candidate_ns_per_call':statistics.median(a['elapsed_ns'] for p in processes for a in p['arms'] if a['provider']=='candidate')/(16384*16)}
    costs=[cost('raw64-old-full-v23-F/R-to-new-typed-pair',oldlibs,0),cost('typed64-old-full-v23-F/R-to-new-typed-pair',oldlibs,1),cost('typed64-old-exact-pair-F/R-to-new-typed-pair',oldpair,1)]
    receipt={'scope':'Complete two-export ordinary sqrt provider candidate and unchanged two-export typed consumer; original sqrt32 source byte-exact and already qualified independent Newton sqrt64 byte-exact. Original v23 and its dependent graphs remain unchanged. Actual original numerical domain, same original C O0/O2/UBSan, exact 32-bit masking and typed width, actual typed calls and same original guarded stack. No real kernel, actual state, or production.',
'old_provider_blob':blob(oldsrc.read_bytes()),'unchanged_typed_source_blob':blob(typed.read_bytes()),'unchanged_typed_object_sha256':sha(typedobj.read_bytes()),'newton_scalar_blob':blob(newton.read_bytes()),'newton_receipt_blob':blob(newton_receipt.read_bytes()),'new_provider_sha256':sha(source),'new_provider_object_sha256':sha(builds[0].read_bytes()),'compiler_sha256':sha(cc.read_bytes()),'actual_typed_relocations':2,'real_link_orders':2,'static':static,'original_C_profiles':c_profiles,'original_sqrt_blob':blob(orig.read_bytes()),'original_inline64_header_blob':blob(header.read_bytes()),'typed_historic_transcript_sha256':digest.hexdigest(),'proof_historic_transcript_sha256':sha(json.dumps(proof).encode()),'original_32_typed_rows':len(typedrows[0]),'original_64_typed_rows':len(typedrows[1]),'complete_scalar32_rows':len(rows32),'complete_scalar64_rows':len(rows64),'total_rows':len(rows),'actual_32_high_bits_proof_controls':sum(W==32 for W,_,_ in proof),'full_corpus_sha256':sha(corpus),'old_pair_profiles':4,'new_pair_profiles':2,'new_singleton_profiles':2,'negative_controls':negatives,'actual_guard':guards,'cost_input_sha256':sha(cost_data),'cost_cpu':cpu,'costs':costs,'cost_harness_sha256':[sha(bench.encode()),sha(bench_typed.encode())],'cost_overhead':'Same historical exact 16384-row corpus, typed external-call loop, candidate and old ABI match (raw u64 return or typed u32 return); same indirect call+load+accumulator+clock, identity baseline separate not subtracted, independent pinned processes ABBA; original C O2 correctness unchanged. Actual paired timings only, no generalized kernel performance.'}
    print(json.dumps(receipt,sort_keys=True,indent=2))
