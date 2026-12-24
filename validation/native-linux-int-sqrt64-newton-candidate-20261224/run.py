#!/usr/bin/env python3
"""One pure u64 Newton square-root alternative, exact historic and cost corpus."""
import ctypes as C,hashlib,json,math,pathlib,random,re,statistics,struct,subprocess,sys,tempfile,os,shutil
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
pack,selected,cc=map(lambda x:P(x).resolve(),sys.argv[1:4])
assert shutil.disk_usage(root).free>=5.3*(1<<30) and os.statvfs(root).f_favail>=70000
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**kw):return subprocess.check_output([str(v) for v in a],**kw)
assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
oldsrc=selected/'src/linux_int_sqrt_v1.hepta'
assert blob(oldsrc.read_bytes())=='890bf1f86f1b5bf55ad7a501a67d93d79ab16222'
source=(here/'candidate.hepta').read_bytes();assert run(sys.executable,here/'author.py',oldsrc)==source
rejected=(here/'layout-rejected.hepta').read_bytes();block=b'block done(d:u64)\n  ret(d)\n'
assert rejected.count(block)==source.count(block)==1 and rejected.replace(block,b'')==source.replace(block,b'')
assert sha(rejected)==json.loads((here/'layout-rejected.json').read_bytes())['source_sha256']
orig=root/'tests/linux_reference/int_sqrt_locked/lib/math/int_sqrt.c';assert blob(orig.read_bytes())=='a8170bb9142f396263a4164db4d83ba56665bdef'
original_body=re.search(r'^unsigned long int_sqrt\([^\n]*\)\n\{.*?\n\}',orig.read_text(),re.M|re.S).group(0)
prefix='#include <stdint.h>\n_Static_assert(sizeof(unsigned long)==8,"LP64");\nstatic inline unsigned long __fls(unsigned long x){return sizeof(unsigned long)*8-1-__builtin_clzl(x);}\n'
csource=prefix+original_body+'\nuint64_t bench_id_one(uint64_t x){return x;}\n'
pklock=(root/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_bytes();assert blob(pklock)=='952fe3b41e474d7c61f62cdc743bd88a80e51f42'
lock=json.loads(pklock);oldlibs=[pack/'ordinary_math_v15.so',pack/'reverse.so'];assert [sha(p.read_bytes()) for p in oldlibs]==[lock['forward_sha256'],lock['reverse_sha256']]
oldobj=pack/'objects/18.o';assert sha(oldobj.read_bytes())=='6784b8883f78e15ad4bb05854e92e941161e69a762263f2f7c6e79d053b5e899'
typed_receipt=(root/'validation/native-linux-int-sqrt-typed-values-20261224/receipt.json').read_bytes();assert blob(typed_receipt)=='94c5ecf872fd49086e40271d2904903f83d70211'
proof_receipt=(root/'validation/native-linux-int-sqrt-proof-20261224/receipt.json').read_bytes();assert blob(proof_receipt)=='75442fa08dac75e96e0571788aece2233767f817'
M=(1<<64)-1;U=(1<<32)-1;typed=[];counts=[0,0];digest=hashlib.sha256();rng=random.Random(735)
for mode,mask in [(0,U),(1,M)]:
    maxroot=math.isqrt(mask)
    def append(n,known=None):
        r=math.isqrt(n&mask);assert known is None or known==r
        digest.update(f'{mode},{n},{r}\n'.encode());counts[mode]+=1
        if mode:typed.append((n,r))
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
assert len(proof)==1282 and sha(json.dumps(proof).encode())==json.loads(proof_receipt)['transcript_sha256']=='0e82db637361bd1e7ebf7afb9daa41dbd2d979e4392ba616be95c45cd1d8987a'
kunit=P(sys.argv[4]).read_bytes();assert blob(kunit)=='1798e1312eb71ba7e0003c0c9d5779cc62f1b20d'
kv=[(int(a),int(b)) for a,b in re.findall(rb'\{\s*(\d+),\s*(\d+),\s*"',kunit)];assert len(kv)==21 and all(math.isqrt(n)==v for n,v in kv)
small=[(n,math.isqrt(n)) for w in (2,4,6,8,10,12,14,16) for n in range(1<<w)];assert len(small)==87380
rows=typed+[(n,w) for _,n,w in proof]+kv+small;assert len(rows)==103294
# Independent integer model verifies candidate invariants, including Newton
# iteration bound, on every replay value. Mathematical proof in README.
iteration_hist={}
def newton(n,w):
    if n<=1:assert n==w;return 0
    r=1<<((n.bit_length()+1)//2);count=0
    while True:
        assert w<=r<=1<<32 and r>0
        q=n//r;assert q<=w+2 and r+q<=2**33+1
        y=(r+q)//2;count+=1;assert count<=7
        if y>=r:assert r==w;return count
        assert w<=y<r;r=y
for n,w in rows:
    steps=newton(n,w);iteration_hist[steps]=iteration_hist.get(steps,0)+1
corpus=b''.join(struct.pack('<QQ',n,w) for n,w in rows)
prior_cost=root/'validation/native-linux-ordinary-math-v23-scalar-paired-cost-20261224'
assert blob((prior_cost/'bench.c').read_bytes())=='2683b555f6ebd9680920f5fbb1f84c680f0ba9de'
assert blob((prior_cost/'receipt.json').read_bytes())=='ba23c48dc92b1e3b3afd6b21e3936b727b1887f5'
oldp=next(p for p in json.loads((prior_cost/'receipt.json').read_bytes())['profiles'] if p['function']=='int_sqrt')
# Same exact RNG stream; no evaluation of unrelated native functions.
rng=random.Random(442231);cost_data=bytearray()
for i in range(16384):
    rng.getrandbits(64);rng.randrange(64);rng.getrandbits(32);rng.randrange(256)
    n=rng.getrandbits(i%65) if i%3==0 else rng.getrandbits(64)
    if i%3==1:
        v=rng.getrandbits(32);n=max(0,min(M,v*v+(i%3-1 if i%4 else -1)))
    rng.getrandbits(i%32+1) if i%2 else rng.getrandbits(32)
    rng.getrandbits(64);rng.getrandbits(64);rng.getrandbits(32)
    cost_data+=struct.pack('<QQQ',n,0,math.isqrt(n))
assert sha(cost_data)==oldp['input_and_oracle_sha256'] and oldp['timed_calls_per_arm']==16384*16
with tempfile.TemporaryDirectory() as tmp:
    d=P(tmp)
    def compile_one(src,name):
        o=d/(name+'.o');lib=d/(name+'.so');o.write_bytes(run(cc,input=src,env={'PATH':''}))
        assert not run('nm','-u',o).strip()
        run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,o)
        return o,lib
    builds=[compile_one(source,n) for n in ('new-a','new-b')]
    assert builds[0][0].read_bytes()==builds[1][0].read_bytes() and builds[0][1].read_bytes()==builds[1][1].read_bytes()
    static=[]
    for o,lib in builds:
        st=json.loads(run(sys.executable,here/'static.py',lib));ra=st['maximum_conservative_call_stack_bytes'];assert 3*(ra+8)+4096<=16384
        static.append({'object_sha256':sha(o.read_bytes()),'elf_sha256':sha(lib.read_bytes()),'raw':ra,'original_formula':3*(ra+8)+4096,'decoder_receipt':st})
    old_single=d/'old-isolated.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',old_single,oldobj)
    libpaths=oldlibs+[old_single]+[p[1] for p in builds]
    handles=[C.CDLL(str(p)) for p in libpaths];fs=[h.native_linux_int_sqrt64_v1 for h in handles]
    for f in fs:f.argtypes=[C.c_uint64];f.restype=C.c_uint64
    cpath=d/'original.c';cpath.write_text(csource);refs=[];refprofiles={}
    for n,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        so=d/(n+'.so');run('gcc','-std=gnu11','-shared','-fPIC',*flags,cpath,'-o',so)
        l=C.CDLL(str(so));f=l.int_sqrt;f.argtypes=[C.c_uint64];f.restype=C.c_uint64;refs.append(f);refprofiles[n]=sha(so.read_bytes())
    for n,w in rows:assert all(f(n)==w for f in refs+fs),(n,w)
    muts=[(b'two:u64 = const() {"value":2}',b'two:u64 = const() {"value":0}',15),(b'finished:bool = compare.ge(next,r)',b'finished:bool = compare.le(next,r)',15)]
    mutant_results=[]
    for i,(a,b,v) in enumerate(muts):
        assert source.count(a)==1;o,lib=compile_one(source.replace(a,b),f'mutant{i}')
        l=C.CDLL(str(lib));f=l.native_linux_int_sqrt64_v1;f.argtypes=[C.c_uint64];f.restype=C.c_uint64
        want=math.isqrt(v);got=f(v);assert got!=want,(i,v,got,want)
        mutant_results.append({'index':i,'input':v,'expected':want,'wrong_actual':got,'object_sha256':sha(o.read_bytes())})
    corpus_file=d/'corpus.bin';corpus_file.write_bytes(corpus);bad=d/'bad.bin';bad.write_bytes(struct.pack('<QQ',0,1));guard=[]
    for idx,(o,lib) in enumerate(builds):
        exe=d/f'guard{idx}';run('gcc','-O2','-std=gnu11','-pthread',here/'guard.c',lib,'-Wl,-rpath,'+str(d),'-o',exe)
        result=json.loads(run(exe,corpus_file));assert result=={'calls':len(rows),'mismatches':0,'stack_bytes':16384,'caller_reserve_verified':4096,'guard_faults':2,'read_only_corpus':True}
        neg=subprocess.run([str(exe),str(bad)],capture_output=True);assert neg.returncode==1 and json.loads(neg.stdout)['mismatches']==1
        guard.append({'elf_sha256':sha(exe.read_bytes()),'positive':result,'wrong_expected':json.loads(neg.stdout),'wrong_expected_exit':neg.returncode})
    oldbench=(prior_cost/'bench.c').read_text()
    bench=oldbench.replace('assert(c==7);int kind','assert(c==9);int kind').replace('struct funcs a=bind(orig,kind,0,0),b=bind(hia,kind,1,0),id=bind(orig,kind,0,1);','void *baseline=dlopen(v[7],RTLD_NOW|RTLD_LOCAL);assert(baseline);\n    struct funcs a=bind(orig,kind,atoi(v[8]),0),b=bind(hia,kind,1,0),id=bind(baseline,kind,0,1);')
    assert bench!=oldbench and 'void *baseline=' in bench
    bp=d/'bench.c';bp.write_text(bench);exe=d/'bench';run('gcc','-O2','-std=gnu11',bp,'-ldl','-o',exe)
    cso=d/'O2.so';inputfile=d/'cost.bin';inputfile.write_bytes(cost_data);cpu=min(os.sched_getaffinity(0))
    def pin():os.sched_setaffinity(0,{cpu})
    def cost(label,firsts,native_first):
        processes=[]
        for p in range(4):
            first=firsts[p%len(firsts)];second=builds[p%2][1]
            txt=run(exe,first,second,inputfile,1,16,p//2,cso,int(native_first),text=True,preexec_fn=pin).splitlines()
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
    costs=[cost('exact-old-full-v23-F/R-to-new',oldlibs,True),cost('exact-old-singleton-to-new',[old_single],True),cost('original-C-O2-to-new',[cso],False)]
    receipt={'scope':'Independent pure u64 floor square-root scalar only. Original v23 two-export object/pack and all prior gates unchanged. No actual kernel/production, no compiler change, no repeated tuning. Initial bitlength fixed six steps; integer Newton strictly decreases from a guaranteed upper bound until floor root. Original C pure LP64 body exact, typed 64 corpus exact, original proof and stock vector input plus exhaustive reduced-width rows; 32-bit ABI not replaced.',
'old_source_blob':blob(oldsrc.read_bytes()),'new_source_sha256':sha(source),'fixed_compiler_sha256':sha(cc.read_bytes()),'layout_rejected_blob':blob(rejected),'layout_only_reorder':True,'static':static,'original_body_sha256':sha(original_body.encode()),'original_sqrt_blob':blob(orig.read_bytes()),'original_C_profiles':refprofiles,'actual_original_rows':len(rows),'original_64_typed_rows':len(typed),'original_proof_rows':len(proof),'original_stock_kunit_rows':len(kv),'original_reduced_width_replay_rows':len(small),'typed_original_transcript_sha256':digest.hexdigest(),'original_proof_transcript_sha256':sha(json.dumps(proof).encode()),'all_scalar_corpus_sha256':sha(corpus),'actual_old_scalar_profiles':3,'actual_new_scalar_profiles':2,'independent_model_division_count_histogram':iteration_hist,'mutants':mutant_results,'actual_guard':guard,'cost_input_sha256':sha(cost_data),'old_cost_receipt_blob':'ba23c48dc92b1e3b3afd6b21e3936b727b1887f5','cost_C_elf_sha256':sha(cso.read_bytes()),'cost_harness_sha256':sha(bp.read_bytes()),'cost_old_singleton_elf_sha256':sha(old_single.read_bytes()),'cost_cpu':cpu,'costs':costs,'cost_overhead':'Same typed historical timed loop and exact 16384 input/oracle rows, indirect call, row loads, accumulator and CLOCK_MONOTONIC_RAW included; identity baseline separate not subtracted; independent pinned processes and symmetric ABBA blocks, warmups and verification excluded. Original C O2 DSO contains extracted exact LP64 body with prior __fls numeric helper and identity; not byte-identical historical multifunc DSO. Actual scoped host result only.'}
    print(json.dumps(receipt,sort_keys=True,indent=2))
