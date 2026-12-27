#!/usr/bin/env python3
"""Measure only existing basic reciprocal scalar generation and divide."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,statistics,struct,subprocess,sys,tempfile,os,shutil
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
def budget():assert shutil.disk_usage(root).free>=5.3*(1<<30) and os.statvfs(root).f_favail>=70000
budget();p1,p2=[P(p).resolve() for p in sys.argv[1:3]]
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**kw):return subprocess.check_output([str(v) for v in a],**kw)
test=root/'tests/test_linux_reciprocal_div_v1_native.py';assert blob(test.read_bytes())=='1d790993185a8b42744a8f7f8c1cd6289bcde666'
old_receipt=(root/'validation/native-linux-reciprocal-div-v1-20261224/receipt.json').read_bytes();assert blob(old_receipt)=='d6f43896910f57b61af4eaae05a5e28ab86e920c'
sys.path.insert(0,str(root/'tests'));sys.dont_write_bytecode=True
import test_linux_reciprocal_div_v1_native as ref
ref.verify_lock()
raw=(root/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_bytes();assert blob(raw)=='952fe3b41e474d7c61f62cdc743bd88a80e51f42';lock=json.loads(raw)
r=lock['source_objects'][55];assert r['source']=='src/linux_reciprocal_div_scalar_v1.hepta' and not r['actual_plt32'] and set(r['exports'])=={ref.P,ref.Q}
objects=[p/'objects/55.o' for p in (p1,p2)];assert objects[0].read_bytes()==objects[1].read_bytes() and sha(objects[0].read_bytes())==r['object_sha256']
libs=[p1/'ordinary_math_v15.so',p2/'reverse.so'];assert [sha(p.read_bytes()) for p in libs]==[lock['forward_sha256'],lock['reverse_sha256']]
shape=(root/'validation/native-linux-ordinary-math-v23-real-shape-20261224/rows-48.json').read_bytes();assert blob(shape)=='968b6be8813fe9cc451a09c95ca23a5a82f14cb1'
sh=next(q for q in json.loads(shape) if q['ordinal']==55);assert sh['object_sha256']==r['object_sha256']
bounds={v['name']:v['external_wrapper'] for v in sh['functions']};assert set(bounds)=={ref.P,ref.Q} and all(q[o]['original_formula_bytes']<=16384 for q in bounds.values() for o in ('forward','reverse'))
# Extract only exact basic source and inline, no advanced implementation
# or JIT-related source compiled. Exact original LP64 numeric do_div macro.
src=(ref.REF/'lib/math/reciprocal_div.c').read_text();head=(ref.REF/'include/linux/reciprocal_div.h').read_text();generic=(ref.REF/'include/asm-generic/div64.h').read_text()
basic=re.search(r'^struct reciprocal_value reciprocal_value\(u32 d\)\n\{.*?\n\}',src,re.M|re.S).group(0)
inline=re.search(r'^static inline u32 reciprocal_divide\([^\n]*\)\n\{.*?\n\}',head,re.M|re.S).group(0)
struct_value=re.search(r'^struct reciprocal_value \{.*?^\};',head,re.M|re.S).group(0)
lp=generic.split('#if BITS_PER_LONG == 64',1)[1].split('#elif BITS_PER_LONG == 32',1)[0]
m=re.search(r'^#\s*define do_div\(',lp,re.M);ls=[]
for l in lp[m.start():].splitlines():
    ls.append(l)
    if not l.endswith('\\'):break
macro='\n'.join(ls)+'\n'
source='#include <stdint.h>\ntypedef uint64_t u64;typedef uint32_t u32;typedef uint8_t u8;\n_Static_assert(sizeof(long)==8,"LP64");\nstatic inline int fls(uint32_t x){return x?32-__builtin_clz(x):0;}\n#define min(a,b) ((a)<(b)?(a):(b))\n#define max(a,b) ((a)>(b)?(a):(b))\n'+macro+struct_value+'\n'+basic+'\n'+inline+'''
u64 generated(u32 d){struct reciprocal_value r=reciprocal_value(d);return (u64)r.m|((u64)r.sh1<<32)|((u64)r.sh2<<40);}
u32 quotient(u32 a,u32 m,u8 x,u8 y){struct reciprocal_value r={m,x,y};return reciprocal_divide(a,r);}
u64 bench_id_gen(u32 d){return d;}
u32 bench_id_div(u32 a,u32 m,u8 x,u8 y){return a;}
'''
assert 'reciprocal_value_adv' not in source
U32=(1<<32)-1;M=(1<<64)-1;gen=[];arb=[];rng=random.Random(0xC1D3);edges={0,1,2,3,U32,U32-1}
for i in range(32):edges.update(x for x in ((1<<i)-1,1<<i,(1<<i)+1) if 0<=x<=U32)
rows=[]
for d in range(1,65537):rows.extend((a,d) for a in (0,d-1,d,U32,rng.getrandbits(32)))
rows.extend(itertools.product(sorted(edges),sorted(edges-{0})))
for _ in range(40000):
    d=rng.randrange(1,U32+1);rows.append((rng.getrandbits(32),d));base=d*rng.randrange(U32//d+1)
    rows.extend((v,d) for v in (base-1,base,base+1) if 0<=v<=U32)
digest=hashlib.sha256()
for a,d in rows:
    assert d>0
    m,s1,s2=ref.recip(d);q=a//d;assert ref.apply(a,m,s1,s2)==q and 0<=s1<32 and 0<=s2<32
    gen.append((a,d,m,s1,s2,q));digest.update(struct.pack('<6I',a,d,m,s1,s2,q))
small=[0,1,2,3,0x7fffffff,0x80000000,0xfffffffe,0xffffffff]
arows=list(itertools.product(small,small,range(32),range(32)))
arows.extend((rng.getrandbits(32),rng.getrandbits(32),rng.randrange(32),rng.randrange(32)) for _ in range(30000))
for a,m,s1,s2 in arows:
    assert 0<=s1<32 and 0<=s2<32;q=ref.apply(a,m,s1,s2);arb.append((a,m,s1,s2,q));digest.update(struct.pack('<5I',a,m,s1,s2,q))
assert (len(gen),len(arb))==(482427,95536) and digest.hexdigest()==json.loads(old_receipt)['transcript_sha256']=='53bd98893f2e60519db935319c4210e6313f858dcca669eceaff1e44f9c0380c'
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
        l=C.CDLL(str(p));g,q=[getattr(l,n) for n in names];g.argtypes=[C.c_uint32];g.restype=C.c_uint64;q.argtypes=[C.c_uint32,C.c_uint32,C.c_uint8,C.c_uint8];q.restype=C.c_uint32;return l,g,q
    profiles=[bind(p,['generated','quotient']) for p in c_libs]+[bind(p,[ref.P,ref.Q]) for p in libs+singles]
    for a,dv,m,s1,s2,q in gen:
        packed=ref.packed(m,s1,s2);assert all(g(dv)==packed and f(a,m,s1,s2)==q for _,g,f in profiles)
    for a,m,s1,s2,q in arb:assert all(f(a,m,s1,s2)==q for _,_,f in profiles)
    full=d/'full.bin'
    with full.open('wb') as f:
        for a,dv,m,s1,s2,q in gen:f.write(struct.pack('<7Q',0,a,dv,m,s1,s2,q))
        for a,m,s1,s2,q in arb:f.write(struct.pack('<7Q',1,a,0,m,s1,s2,q))
    aa,dd,mm,x,y,qq=gen[0];bad=d/'bad.bin';bad.write_bytes(struct.pack('<7Q',0,aa,dd,mm,x,y,qq^1))
    guards=[];calls=2*len(gen)+len(arb)
    for i,so in enumerate(singles):
        exe=d/f'guard{i}';run('gcc','-O2','-std=gnu11','-pthread',here/'guard.c',so,'-Wl,-rpath,'+str(d),'-o',exe)
        pos=json.loads(run(exe,full));assert pos=={'calls':calls,'mismatches':0,'stack_bytes':16384,'caller_reserve_verified':4096,'guard_faults':2,'read_only_corpus':True}
        neg=subprocess.run([str(exe),str(bad)],capture_output=True);assert neg.returncode==1 and json.loads(neg.stdout)['mismatches']==1
        guards.append({'elf_sha256':sha(exe.read_bytes()),'positive':pos,'wrong_expected':json.loads(neg.stdout),'wrong_expected_exit':neg.returncode})
    exe=d/'bench';run('gcc','-O2','-std=gnu11',here/'bench.c','-ldl','-o',exe)
    N=16384;rr=random.Random(442551);samplegen=rr.sample(gen,N)
    # Sample combined quotient corpus by exact index without evaluating any
    # extra range. Original generated and arbitrary struct rows represented.
    qidx=rr.sample(range(len(gen)+len(arb)),N);sampleq=[(gen[i][0],*gen[i][2:]) if i<len(gen) else arb[i-len(gen)] for i in qidx]
    samples=[[(dv,0,0,0,ref.packed(m,s1,s2)) for a,dv,m,s1,s2,q in samplegen],sampleq]
    costs=[]
    for k,sample in enumerate(samples):
        reps=(16,128)[k];data=b''.join(struct.pack('<5Q',*row) for row in sample);inp=d/f'cost{k}.bin';inp.write_bytes(data);expected=sum(row[-1] for row in sample)&M
        processes=[]
        for p in range(4):
            i=p%2;lines=run(exe,c_libs[1],libs[i],inp,k,reps,p//2,preexec_fn=pin,text=True).splitlines()
            assert len(lines)==10 and lines[0]==f'CHECK {N} {expected}'
            base=lines[1].split();assert base[0]=='BASE' and list(map(int,base[3:]))==[cpu,cpu]
            arms=[]
            for line in lines[2:]:
                tag,block,seq,who,t,checksum,c0,c1=line.split();assert tag=='ARM' and int(checksum)==(expected*reps)&M and int(c0)==int(c1)==cpu
                arms.append({'block':int(block),'position':int(seq),'provider':who,'elapsed_ns':int(t),'checksum':int(checksum),'cpu':cpu})
            pairs=[]
            for block in range(2):
                z=[a for a in arms if a['block']==block];assert z[0]['provider']==z[3]['provider']!=z[1]['provider']==z[2]['provider']
                a=sum(v['elapsed_ns'] for v in z if v['provider']=='C');b=sum(v['elapsed_ns'] for v in z if v['provider']=='H')
                pairs.append({'block':block,'order':''.join(v['provider'] for v in z),'C_total_ns':a,'HIA_total_ns':b,'HIA_over_C':b/a})
            processes.append({'process':p,'link_order':'forward' if i==0 else 'reverse','identity_baseline_ns':int(base[1]),'arms':arms,'paired':pairs})
        ratios=[z['HIA_over_C'] for p in processes for z in p['paired']]
        def median(label):return statistics.median(a['elapsed_ns'] for p in processes for a in p['arms'] if a['provider']==label)/(N*reps)
        costs.append({'function':(ref.P,ref.Q)[k],'input_sha256':sha(data),'oracle_sum_u64':expected,'timed_calls_per_arm':N*reps,'ratio_median':statistics.median(ratios),'ratio_min':min(ratios),'ratio_max':max(ratios),'C_median_ns_per_call':median('C'),'HIA_median_ns_per_call':median('H'),'identity_median_ns_per_call':statistics.median(p['identity_baseline_ns'] for p in processes)/(N*reps),'processes':processes})
    badcost=d/'badcost.bin';tmpdata=bytearray((d/'cost1.bin').read_bytes());struct.pack_into('<Q',tmpdata,32,struct.unpack_from('<Q',tmpdata,32)[0]^1);badcost.write_bytes(tmpdata)
    neg=subprocess.run([str(exe),str(c_libs[1]),str(libs[0]),str(badcost),'1','128','0'],capture_output=True,preexec_fn=pin);assert neg.returncode==1 and b'mismatch' in neg.stderr
    result={'scope':'Only existing basic reciprocal_value and reciprocal_divide ordinary scalar values. Original advanced/JIT definition not compiled or executed. Divisor zero and shifts outside 0..31 not evaluated; original adapter refusal/UB historical evidence preserved. No code or actual kernel/production modifications.',
'original_receipt_blob':blob(old_receipt),'original_transcript_sha256':digest.hexdigest(),'original_generated_rows':len(gen),'original_arbitrary_valid_shift_rows':len(arb),'original_C_profile_artifacts':c_artifacts,'C_exact_basic_source_sha256':sha(source.encode()),'C_basic_function_sha256':sha(basic.encode()),'C_inline_function_sha256':sha(inline.encode()),'C_pure_LP64_do_div_sha256':sha(macro.encode()),'provider_source_blob':r['source_blob'],'provider_object_sha256':r['object_sha256'],'two_cold_singleton_elf_sha256':sha(singles[0].read_bytes()),'v23_full_F_R_sha256':[sha(p.read_bytes()) for p in libs],'prior_static_bounds':bounds,'actual_original_C_profiles':3,'actual_native_profiles':4,'actual_guard':guards,'advanced_or_JIT_compiled_or_called':False,'invalid_input_executions':0,'cost_sample_generated_quotient_count':sum(i<len(gen) for i in qidx),'cost_sample_arbitrary_quotient_count':sum(i>=len(gen) for i in qidx),'cost_cpu':cpu,'bench_sha256':sha((here/'bench.c').read_bytes()),'bench_elf_sha256':sha(exe.read_bytes()),'costs':costs,'wrong_expected_cost_exit':neg.returncode,'overhead':'Same ABI function-pointer loop, original C O2 shared external wrapper and exact v23 F/R, four independent CPU-affined processes with two symmetric ABBA/BAAB blocks. Input loads, call, accumulator and CLOCK_MONOTONIC_RAW included; dlsym, warmup, verification and I/O excluded. Identity baseline separate not subtracted. One host experiment, no inline C or entire kernel claim.'}
    print(json.dumps(result,sort_keys=True,indent=2))
budget()
