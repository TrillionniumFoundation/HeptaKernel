#!/usr/bin/env python3
"""One independently different pure scalar normalization, original corpus and unchanged stack/paired cost."""
import ctypes as C,hashlib,json,pathlib,random,re,statistics,struct,subprocess,sys,tempfile,os,shutil
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
pack,selected,cc=map(lambda x:P(x).resolve(),sys.argv[1:4])
assert shutil.disk_usage(root).free>=5.3*(1<<30) and os.statvfs(root).f_favail>=70000
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**kw):return subprocess.check_output([str(v) for v in a],**kw)
def check_source(path,h):assert blob(path.read_bytes())==h
assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
orig=selected/'validation/native-linux-intlog-buffer-compact-20261224/candidate.hepta'
check_source(orig,'b14117db3620186fc257638f9112c604050e564b')
source=(here/'candidate.hepta').read_bytes();assert run(sys.executable,here/'author.py',orig)==source
ref_test=root/'tests/test_linux_int_log_v1_native.py';check_source(ref_test,'d0c98b7dd6e0cd0f5f911624bda4508d74a6bc8b')
sys.path.insert(0,str(root/'tests'));sys.dont_write_bytecode=True
import test_linux_int_log_v1_native as ref
table=ref.verify_table();assert len(table)==256
pklock=(root/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_bytes();assert blob(pklock)=='952fe3b41e474d7c61f62cdc743bd88a80e51f42'
lock=json.loads(pklock);oldlibs=[pack/'ordinary_math_v15.so',pack/'reverse.so'];assert [sha(p.read_bytes()) for p in oldlibs]==[lock['forward_sha256'],lock['reverse_sha256']]
oldobj=pack/'objects/15.o';assert sha(oldobj.read_bytes())=='a1832b3d6af133e8636f69a5a73f0602d9a04a2dba57e789264d38b4b1dada78'
rows=set(range(65536));U32=(1<<32)-1
for exp in range(32):
    base=1<<exp
    for k in (0,1,2,3,-1,-2,-3):
        if 0<=base+k<=U32:rows.add(base+k)
    for idx in range(256):
        for numerator in (idx*2,idx*2+1,idx*2+2):
            near=base+base*numerator//512
            for off in (-1,0,1):
                if 0<=near+off<=U32:rows.add(near+off)
for k in range(10):
    if 10**k<=U32:rows.update(v for v in range(10**k-2,10**k+3) if 0<=v<=U32)
rng=random.Random(0x109CEE);rows.update(rng.getrandbits(32) for _ in range(40000));assert len(rows)==130199
historic=hashlib.sha256();corpus=bytearray()
for v in sorted(rows):
    w=ref.model(v,table);historic.update(struct.pack('<4I',v,*w));corpus+=struct.pack('<II',v,w[0])
assert historic.hexdigest()=='0e0ae8521608e7cee79b5150d1c817bfa5ba81b2ae0cd7ac390ecfada1c48eb2'
prior_cost=root/'validation/native-linux-ordinary-math-v23-scalar-paired-cost-20261224'
check_source(prior_cost/'bench.c','2683b555f6ebd9680920f5fbb1f84c680f0ba9de')
check_source(prior_cost/'receipt.json','ba23c48dc92b1e3b3afd6b21e3936b727b1887f5')
oldcost=json.loads((prior_cost/'receipt.json').read_bytes());oldp=next(p for p in oldcost['profiles'] if p['function']=='intlog2')
# Recreate only log2 rows while consuming the exact historical RNG stream.
# No other original or native function is evaluated.
rng=random.Random(442231);cost_data=bytearray()
for i in range(16384):
    rng.getrandbits(64);rng.randrange(64);rng.getrandbits(32);rng.randrange(256)
    rng.getrandbits(i%65) if i%3==0 else rng.getrandbits(64)
    if i%3==1:rng.getrandbits(32)
    v=(rng.getrandbits(i%32+1) or 1) if i%2 else rng.getrandbits(32) or 1
    if i%7==0:v=max(1,min(U32,(1<<(i%32))+(i%3-1)))
    rng.getrandbits(64);rng.getrandbits(64);rng.getrandbits(32)
    cost_data+=struct.pack('<QQQ',v,0,ref.model(v,table)[0])
assert sha(cost_data)==oldp['input_and_oracle_sha256'] and oldp['timed_calls_per_arm']==16384*64
with tempfile.TemporaryDirectory() as tmp:
    d=P(tmp);native=[]
    def compile_one(src,name):
        o=d/(name+'.o');lib=d/(name+'.so')
        o.write_bytes(run(cc,input=src,env={'PATH':''}))
        assert not run('nm','-u',o).strip()
        run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,o)
        assert not run('nm','-u',lib).strip()
        return o,lib
    builds=[compile_one(source,n) for n in ('new-a','new-b')]
    assert builds[0][0].read_bytes()==builds[1][0].read_bytes() and builds[0][1].read_bytes()==builds[1][1].read_bytes()
    static=[]
    for o,lib in builds:
        st=json.loads(run(sys.executable,here/'static.py',lib));ra=st['maximum_conservative_call_stack_bytes'];assert 3*(ra+8)+4096<=16384
        static.append({'object_sha256':sha(o.read_bytes()),'elf_sha256':sha(lib.read_bytes()),'raw':ra,'original_formula':3*(ra+8)+4096,'decoder_receipt':st})
    # Isolate the actual already qualified old object (no compiler changes).
    old_single=d/'old-isolated.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',old_single,oldobj)
    libpaths=oldlibs+[old_single]+[p[1] for p in builds]
    handles=[C.CDLL(str(p)) for p in libpaths];fs=[h.native_linux_intlog2_scalar_v1 for h in handles]
    for f in fs:f.argtypes=[C.c_uint32];f.restype=C.c_uint32
    refs=ref.c_oracles(d)
    for v,w in struct.iter_unpack('<II',corpus):
        for a,_,warning,clear in refs:
            clear();assert a(v)==w and warning()==int(v==0)
        assert all(f(v)==w for f in fs),v
    # Two compiled normalization mutants, each with one explicit boundary witness.
    muts=[(b'threshold16:u64 = const() {"value":65536}',b'threshold16:u64 = const() {"value":65537}',65536),(b'bits8:u64 = const() {"value":8}\n  take8:',b'bits8:u64 = const() {"value":7}\n  take8:',1)]
    mutant_results=[]
    for i,(a,b,v) in enumerate(muts):
        assert source.count(a)==1;o,lib=compile_one(source.replace(a,b),f'mutant{i}')
        l=C.CDLL(str(lib));f=l.native_linux_intlog2_scalar_v1;f.argtypes=[C.c_uint32];f.restype=C.c_uint32
        want=ref.model(v,table)[0];got=f(v);assert got!=want,(i,v,got,want)
        mutant_results.append({'index':i,'input':v,'expected':want,'wrong_actual':got,'object_sha256':sha(o.read_bytes())})
    corpus_file=d/'corpus.bin';corpus_file.write_bytes(corpus)
    bad=d/'bad.bin';bad.write_bytes(struct.pack('<II',0,1))
    guard=[]
    for idx,(o,lib) in enumerate(builds):
        exe=d/f'guard{idx}';run('gcc','-O2','-std=gnu11','-pthread',here/'guard.c',lib,'-Wl,-rpath,'+str(d),'-o',exe)
        result=json.loads(run(exe,corpus_file));assert result=={'calls':130199,'mismatches':0,'stack_bytes':16384,'caller_reserve_verified':4096,'guard_faults':2,'read_only_corpus':True}
        neg=subprocess.run([str(exe),str(bad)],capture_output=True);assert neg.returncode==1 and json.loads(neg.stdout)['mismatches']==1
        guard.append({'elf_sha256':sha(exe.read_bytes()),'positive':result,'wrong_expected':json.loads(neg.stdout),'wrong_expected_exit':neg.returncode})
    # Exact prior typed timed loop unchanged; only permit native first provider
    # and separately select common identity C oracle, so direct HIA/HIA as
    # well as original C/new HIA comparisons are paired.
    oldbench=(prior_cost/'bench.c').read_text()
    bench=oldbench.replace('assert(c==7);int kind','assert(c==9);int kind').replace('struct funcs a=bind(orig,kind,0,0),b=bind(hia,kind,1,0),id=bind(orig,kind,0,1);','void *baseline=dlopen(v[7],RTLD_NOW|RTLD_LOCAL);assert(baseline);\n    struct funcs a=bind(orig,kind,atoi(v[8]),0),b=bind(hia,kind,1,0),id=bind(baseline,kind,0,1);')
    assert bench!=oldbench and 'void *baseline=' in bench
    bp=d/'bench.c';bp.write_text(bench);exe=d/'bench';run('gcc','-O2','-std=gnu11',bp,'-ldl','-o',exe)
    # Actual exact original intlog C body O2 and prior identity signature.
    identity=d/'identity.c';identity.write_text('#include <stdint.h>\nuint32_t bench_id_log(uint32_t a){return a;}\n')
    cso=d/'cost-original.so';run('gcc','-shared','-fPIC','-std=gnu11','-O2','-I',d,ref.REF/'lib/math/int_log.c',d/'warn.c',identity,'-o',cso)
    inputfile=d/'cost.bin';inputfile.write_bytes(cost_data)
    cpu=min(os.sched_getaffinity(0))
    def pin():os.sched_setaffinity(0,{cpu})
    def cost(label,firsts,native_first):
        processes=[]
        for p in range(4):
            first=firsts[p%len(firsts)];second=builds[p%2][1]
            txt=run(exe,first,second,inputfile,2,64,p//2,cso,int(native_first),text=True,preexec_fn=pin).splitlines()
            assert len(txt)==10 and txt[0]==f'CHECK 16384 {oldp["oracle_sum_u64"]}'
            base=txt[1].split();assert base[0]=='BASE' and list(map(int,base[3:]))==[cpu,cpu]
            entries=[]
            for l in txt[2:]:
                tag,block,seq,who,t,checksum,c0,c1=l.split();assert tag=='ARM' and int(c0)==int(c1)==cpu and int(checksum)==(oldp["oracle_sum_u64"]*64)&((1<<64)-1)
                entries.append({'block':int(block),'position':int(seq),'provider':'first' if who=='C' else 'candidate','elapsed_ns':int(t),'checksum':int(checksum),'cpu':cpu})
            paired=[]
            for block in range(2):
                z=[v for v in entries if v['block']==block];assert z[0]['provider']==z[3]['provider']!=z[1]['provider']==z[2]['provider']
                a=sum(v['elapsed_ns'] for v in z if v['provider']=='first');b=sum(v['elapsed_ns'] for v in z if v['provider']=='candidate')
                paired.append({'block':block,'candidate_over_first':b/a,'first_two_arm_ns':a,'candidate_two_arm_ns':b})
            processes.append({'process':p,'first_elf_sha256':sha(first.read_bytes()),'candidate_elf_sha256':sha(second.read_bytes()),'identity_baseline_ns':int(base[1]),'arms':entries,'paired':paired})
        ratios=[z['candidate_over_first'] for p in processes for z in p['paired']]
        return {'label':label,'timed_calls_per_arm':16384*64,'processes':processes,'median_ratio':statistics.median(ratios),'min_ratio':min(ratios),'max_ratio':max(ratios),'median_first_ns_per_call':statistics.median(a['elapsed_ns'] for p in processes for a in p['arms'] if a['provider']=='first')/(16384*64),'median_candidate_ns_per_call':statistics.median(a['elapsed_ns'] for p in processes for a in p['arms'] if a['provider']=='candidate')/(16384*64)}
    costs=[cost('exact-old-full-v23-F/R-to-new',oldlibs,True),cost('exact-old-singleton-to-new',[old_single],True),cost('original-C-O2-to-new',[cso],False)]
    receipt={'scope':'Single independent pure intlog2 scalar candidate only; same signature/effects, original other two exports and v23 untouched. No actual kernel/production, no repeated tuning, no change to compiler, original conservative formula or historic test. Prior module’s table and interpolation unchanged; only leading-bit normalization changed. Original warning zero scoped to original C witness; scalar value zero preserved. New scalar is not an ABI-complete replacement of the original three-export module.',
'fixed_compiler_sha256':sha(cc.read_bytes()),'old_candidate_source_blob':blob(orig.read_bytes()),'new_source_sha256':sha(source),'static':static,'actual_original_rows':130199,'actual_original_C_profiles':3,'actual_old_scalar_profiles':3,'actual_new_scalar_profiles':2,'historical_full_model_transcript_sha256':historic.hexdigest(),'scalar_corpus_sha256':sha(corpus),'mutants':mutant_results,'actual_guard':guard,'cost_input_sha256':sha(cost_data),'old_cost_receipt_blob':'ba23c48dc92b1e3b3afd6b21e3936b727b1887f5','cost_C_elf_sha256':sha(cso.read_bytes()),'cost_harness_sha256':sha(bp.read_bytes()),'cost_old_singleton_elf_sha256':sha(old_single.read_bytes()),'cost_cpu':cpu,'costs':costs,'cost_overhead':'Same prior exact typed timed loop and exact 16384 input corpus; indirect calls, row loads, unsigned accumulation, CLOCK_MONOTONIC_RAW included; identity baseline separate and not subtracted. Four independent pinned processes, two symmetric blocks per process, warmups and verification excluded. Original C O2 DSO rebuilt with identical original body and warning shim plus identity; one common direct C oracle but not byte-identical to historical multi-function C DSO. Old whole pack vs new and old singleton vs new both measured directly. No generalized kernel timing claim.'}
    print(json.dumps(receipt,sort_keys=True,indent=2))
