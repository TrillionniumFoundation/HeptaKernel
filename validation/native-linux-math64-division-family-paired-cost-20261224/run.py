#!/usr/bin/env python3
"""Paired six exact ordinary scalar division functions; no undefined divisions."""
import ctypes as C,hashlib,itertools,json,pathlib,random,statistics,struct,subprocess,sys,tempfile,os,shutil
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
def budget():assert shutil.disk_usage(root).free>=5.3*(1<<30) and os.statvfs(root).f_favail>=70000
budget()
p1,p2=[P(p).resolve() for p in sys.argv[1:3]]
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**kw):return subprocess.check_output([str(v) for v in a],**kw)
test=root/'tests/test_linux_math64_div_v1_native.py'
assert blob(test.read_bytes())=='ccdcc89cc9238161074437cb51af857564204170'
old_receipt=(root/'validation/native-linux-math64-div-v1-20261224/receipt.json').read_bytes();assert blob(old_receipt)=='2a7d99eb427ed5a03630ea7435a49fc6cb7843eb'
sys.path.insert(0,str(root/'tests'));sys.dont_write_bytecode=True
import test_linux_math64_div_v1_native as ref
raw=(root/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_bytes();assert blob(raw)=='952fe3b41e474d7c61f62cdc743bd88a80e51f42';lock=json.loads(raw)
r=lock['source_objects'][29];assert r['source']=='src/linux_math64_div_scalar_v1.hepta' and not r['actual_plt32'] and set(r['exports'])==set(ref.NAMES)
objects=[p/'objects/29.o' for p in (p1,p2)];assert objects[0].read_bytes()==objects[1].read_bytes() and sha(objects[0].read_bytes())==r['object_sha256']
libs=[p1/'ordinary_math_v15.so',p2/'reverse.so'];assert [sha(p.read_bytes()) for p in libs]==[lock['forward_sha256'],lock['reverse_sha256']]
# Exact previous independent per-export static gate evidence.
shape=(root/'validation/native-linux-ordinary-math-v23-real-shape-20261224/rows-24.json').read_bytes()
assert blob(shape)=='38617857500999c7d4b718d74791881c08e6f0d3'
sh=next(q for q in json.loads(shape) if q['ordinal']==29)
assert sh['object_sha256']==r['object_sha256']
bounds={v['name']:v['external_wrapper'] for v in sh['functions']}
assert set(bounds)==set(ref.NAMES) and all(q[o]['original_formula_bytes']<=16384 for q in bounds.values() for o in ('forward','reverse'))
M=(1<<64)-1;MIN=-(1<<63);MAX=(1<<63)-1
unsigned={0,1,2,3,M,M-1};signed={MIN,MIN+1,-1,0,1,2,-2,MAX,MAX-1};signed32={-(1<<31),-(1<<31)+1,-1,0,1,2,-2,(1<<31)-1}
for k in range(64):
    unsigned.update(v for v in ((1<<k)-1,1<<k,(1<<k)+1) if 0<=v<=M)
    signed.update(v for v in ((1<<k)-1,1<<k,(1<<k)+1,-(1<<k)-1,-(1<<k),-(1<<k)+1) if MIN<=v<=MAX)
    signed32.update(v for v in signed if -(1<<31)<=v<(1<<31))
rng=random.Random(0xD16464);corpus=[];rejected=[0,0,0];digest=hashlib.sha256()
def valid(k,n,d):return d!=0 and not(k and n==MIN and d==-1)
for k,(ns,ds) in enumerate([(unsigned,unsigned),(signed,signed32),(signed,signed)]):
    rows=[]
    for n,d in itertools.product(sorted(ns),sorted(ds)):
        if valid(k,n,d):rows.append((n,d))
        else:rejected[k]+=1
    for _ in range(30000):
        n=rng.getrandbits(64) if k==0 else rng.randrange(MIN,MAX+1)
        d=rng.randrange(1,M+1) if k==0 else (rng.randrange(-(1<<31),1<<31) if k==1 else rng.randrange(MIN,MAX+1))
        if valid(k,n,d):rows.append((n,d))
        else:rejected[k]+=1
    group=[]
    for n,d in rows:
        q,s=ref.expected(k,n,d);assert q*d+s==n and abs(s)<abs(d) and (s==0 or (s<0)==(n<0))
        digest.update(struct.pack('<5Q',k,n&M,d&M,q&M,s&M));group.append((n,d,q,s))
    corpus.append(group)
assert list(map(len,corpus))==[66290,97874,170249] and digest.hexdigest()==json.loads(old_receipt)['transcript_sha256']=='8da6a9cd575a38882788ba50f4af50416fef0be5a1ecbe678ddfdc4fc3ef148a'
# Original exact functions, same scalar return ABI wrapper for original
# remainder pointer writes into a private stack local only.
source=ref.original_source()+'''
#include <string.h>
u64 bench_q0(u64 n,u64 d){return div64_u64(n,d);}
u64 bench_r0(u64 n,u64 d){u64 r;div64_u64_rem(n,d,&r);return r;}
s64 bench_q1(s64 n,s32 d){return div_s64(n,d);}
s32 bench_r1(s64 n,s32 d){s32 r;div_s64_rem(n,d,&r);return r;}
s64 bench_q2(s64 n,s64 d){return div64_s64(n,d);}
s64 bench_r2(s64 n,s64 d){s64 r;div64_s64_rem(n,d,&r);return r;}
u64 bench_id0(u64 n,u64 d){return n;}
s64 bench_id1(s64 n,s32 d){return n;}
s32 bench_idr1(s64 n,s32 d){uint32_t u=(uint32_t)n;s32 r;memcpy(&r,&u,4);return r;}
s64 bench_id2(s64 n,s64 d){return n;}
'''
types=[(C.c_uint64,C.c_uint64,C.c_uint64),(C.c_uint64,C.c_uint64,C.c_uint64),(C.c_int64,C.c_int32,C.c_int64),(C.c_int64,C.c_int32,C.c_int32),(C.c_int64,C.c_int64,C.c_int64),(C.c_int64,C.c_int64,C.c_int64)]
c_names=['bench_q0','bench_r0','bench_q1','bench_r1','bench_q2','bench_r2']
cpu=min(os.sched_getaffinity(0))
def pin():os.sched_setaffinity(0,{cpu})
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
    d=P(tmp);sourcepath=d/'ref.c';sourcepath.write_text(source);c_libs=[];c_artifacts={}
    for label,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        so=d/(label+'.so');run('gcc','-shared','-fPIC','-std=gnu11',*flags,sourcepath,'-o',so);c_libs.append(so);c_artifacts[label]=sha(so.read_bytes())
    singles=[]
    for i,o in enumerate(objects):
        so=d/f'cold{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o);assert not run('nm','-u',so).strip();singles.append(so)
    assert singles[0].read_bytes()==singles[1].read_bytes()
    def bind(p,names):
        l=C.CDLL(str(p));fs=[]
        for n,(a,b,c) in zip(names,types):
            f=getattr(l,n);f.argtypes=[a,b];f.restype=c;fs.append(f)
        return l,fs
    profiles=[bind(p,c_names) for p in c_libs]+[bind(p,ref.NAMES) for p in libs+singles]
    # Each original arithmetic row validated in every original and native arm.
    for k,g in enumerate(corpus):
        for n,dv,q,s in g:
            assert valid(k,n,dv)
            assert all(f[2*k](n,dv)==q and f[2*k+1](n,dv)==s for _,f in profiles)
    full=d/'full.bin'
    with full.open('wb') as f:
        for k,g in enumerate(corpus):
            for n,dv,q,s in g:f.write(struct.pack('<5Q',k,n&M,dv&M,q&M,s&M))
    assert sha(full.read_bytes())==digest.hexdigest()
    bad=d/'bad.bin';bad.write_bytes(struct.pack('<5Q',0,19,3,7,1));guards=[]
    for i,so in enumerate(singles):
        exe=d/f'guard{i}';run('gcc','-O2','-std=gnu11','-pthread',here/'guard.c',so,'-Wl,-rpath,'+str(d),'-o',exe)
        pos=json.loads(run(exe,full));assert pos=={'calls':2*sum(map(len,corpus)),'mismatches':0,'stack_bytes':16384,'caller_reserve_verified':4096,'guard_faults':2,'read_only_corpus':True}
        neg=subprocess.run([str(exe),str(bad)],capture_output=True);assert neg.returncode==1 and json.loads(neg.stdout)['mismatches']==1
        guards.append({'elf_sha256':sha(exe.read_bytes()),'positive':pos,'wrong_expected':json.loads(neg.stdout),'wrong_expected_exit':neg.returncode})
    bench=d/'bench';run('gcc','-O2','-std=gnu11',here/'bench.c','-ldl','-o',bench)
    costs=[];N=16384;reps=64;rr=random.Random(442640)
    for k,g in enumerate(corpus):
        sample=rr.sample(g,N)
        for t in (0,1):
            kind=2*k+t;data=b''.join(struct.pack('<QQQ',n&M,dv&M,(q if t==0 else s)&M) for n,dv,q,s in sample);inp=d/'cost.bin';inp.write_bytes(data)
            wanted=sum((q if t==0 else s)&M for n,dv,q,s in sample)&M
            processes=[]
            for p in range(4):
                ix=p%2;lines=run(bench,c_libs[1],libs[ix],inp,kind,reps,p//2,preexec_fn=pin,text=True).splitlines()
                assert len(lines)==10 and lines[0]==f'CHECK {N} {wanted}'
                base=lines[1].split();assert base[0]=='BASE' and list(map(int,base[3:]))==[cpu,cpu]
                arms=[]
                for line in lines[2:]:
                    tag,block,seq,who,tim,checksum,c0,c1=line.split();assert tag=='ARM' and int(checksum)==(wanted*reps)&M and int(c0)==int(c1)==cpu
                    arms.append({'block':int(block),'position':int(seq),'provider':who,'elapsed_ns':int(tim),'checksum':int(checksum),'cpu':cpu})
                pairs=[]
                for block in range(2):
                    z=[a for a in arms if a['block']==block];assert z[0]['provider']==z[3]['provider']!=z[1]['provider']==z[2]['provider']
                    ct=sum(a['elapsed_ns'] for a in z if a['provider']=='C');ht=sum(a['elapsed_ns'] for a in z if a['provider']=='H')
                    pairs.append({'block':block,'order':''.join(q['provider'] for q in z),'C_total_ns':ct,'HIA_total_ns':ht,'HIA_over_C':ht/ct})
                processes.append({'process':p,'link_order':'forward' if ix==0 else 'reverse','identity_baseline_ns':int(base[1]),'arms':arms,'paired':pairs})
            ratios=[q['HIA_over_C'] for p in processes for q in p['paired']]
            def median(provider):return statistics.median(q['elapsed_ns'] for p in processes for q in p['arms'] if q['provider']==provider)/(N*reps)
            costs.append({'function':ref.NAMES[kind],'C_scalar_wrapper':c_names[kind],'input_and_expected_sha256':sha(data),'rows_per_process':N,'timed_calls_per_arm':N*reps,'original_corpus_seed':442640,'oracle_sum_u64':wanted,'paired_ratio_median':statistics.median(ratios),'paired_ratio_min':min(ratios),'paired_ratio_max':max(ratios),'C_median_ns_per_call':median('C'),'HIA_median_ns_per_call':median('H'),'identity_median_ns_per_call':statistics.median(p['identity_baseline_ns'] for p in processes)/(N*reps),'processes':processes})
    # One expected-value mismatch while arithmetic inputs remain original-defined.
    inp=d/'wrong-cost.bin';badcost=bytearray(data);struct.pack_into('<Q',badcost,16,struct.unpack_from('<Q',badcost,16)[0]^1);inp.write_bytes(badcost)
    neg=subprocess.run([str(bench),str(c_libs[1]),str(libs[0]),str(inp),'5',str(reps),'0'],capture_output=True,preexec_fn=pin);assert neg.returncode==1 and b'mismatch' in neg.stderr
    result={'scope':'Existing exact six ordinary scalar math64 division values only, no numerical source changes, actual kernel or production replacement. Same original LP64 exact C helpers and wrappers (remainder writes only a C local), no zero divisors or signed MIN/-1 ever passed to scalar or original C. Previous original UB/packet no-write evidence remains historical, not reexecuted as invalid scalar.',
'original_full_corpus_receipt_blob':blob(old_receipt),'original_corpus_rows_by_kind':list(map(len,corpus)),'original_corpus_digest':digest.hexdigest(),'original_rejected_input_rows_not_called':rejected,'original_C_profiles':c_artifacts,'C_reference_source_sha256':sha(source.encode()),'exact_v23_source_lock_blob':blob(raw),'provider_source_blob':r['source_blob'],'provider_object_sha256':r['object_sha256'],'two_cold_singletons_exact_elf_sha256':sha(singles[0].read_bytes()),'F_R_full_pack_sha256':[sha(p.read_bytes()) for p in libs],'prior_exact_static_bounds':bounds,'actual_original_C_profiles':3,'actual_native_profiles':4,'actual_guard':guards,'bench_sha256':sha((here/'bench.c').read_bytes()),'bench_elf_sha256':sha(bench.read_bytes()),'cpu':cpu,'cpu_model':next(x.split(':',1)[1].strip() for x in P('/proc/cpuinfo').read_text().splitlines() if x.startswith('model name')),'gcc_version':run('gcc','--version',text=True).splitlines()[0],'costs':costs,'wrong_expected_cost_control_exit':neg.returncode,'overhead':'Exact same-signature C/HIA external function-pointer loop (row loads, indirect calls, unsigned accumulator and CLOCK_MONOTONIC_RAW included; setup, warm-ups and verification excluded), separate identity baseline not subtracted. Four independent pinned processes per export, two ABBA/BAAB blocks, same deterministic sample from original defined corpus. Original C O2 shared wrapper no LTO; old full exact v23 F/R. No inlined C performance or whole-kernel extrapolation.'}
    print(json.dumps(result,sort_keys=True,indent=2))
budget()
