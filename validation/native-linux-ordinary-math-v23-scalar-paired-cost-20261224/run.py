#!/usr/bin/env python3
"""Paired existing ordinary scalar C vs exact v23 HIA external calls; no tuning."""
import hashlib,json,math,pathlib,random,re,statistics,struct,subprocess,sys,tempfile,os,shutil
P=pathlib.Path
here=P(__file__).resolve().parent;root=here.parent.parent
pack=P(sys.argv[1]).resolve();assert shutil.disk_usage(root).free>=5.3*(1<<30) and os.statvfs(root).f_favail>=70000
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**kw):return subprocess.check_output([str(v) for v in a],**kw)
cold=root/'validation/native-linux-ordinary-math-v23-cold-20261224'
raw=(cold/'source-lock.json').read_bytes();assert blob(raw)=='952fe3b41e474d7c61f62cdc743bd88a80e51f42'
lock=json.loads(raw);catalog=(pack/'catalog.json').read_bytes();assert sha(catalog)==lock['catalog_sha256']
libs=[pack/'ordinary_math_v15.so',pack/'reverse.so']
assert [sha(p.read_bytes()) for p in libs]==[lock['forward_sha256'],lock['reverse_sha256']]
assert all(not re.search(rb'\((?:NEEDED|INIT|INIT_ARRAY)\)',run('readelf','-Wd',p)) for p in libs)
refs=root/'tests/linux_reference'
orig={
'pow':refs/'int_pow_locked/lib/math/int_pow.c',
'sqrt':refs/'int_sqrt_locked/lib/math/int_sqrt.c',
'log':refs/'int_log_locked/lib/math/int_log.c',
'div':refs/'div_u64_locked/include/linux/math64.h'}
blobs={'pow':'0cf426e69bdaae6d26058fb19e5ddf1c3ad3421c','sqrt':'a8170bb9142f396263a4164db4d83ba56665bdef','log':'8f9da3a2ad3901572a3d48e3393065be4d4be612','div':'99189410d4bb73dd8ecaf63f998b87ca47d31506'}
assert all(blob(p.read_bytes())==blobs[k] for k,p in orig.items())
table=[int(v,16) for v in re.findall(r'0x[0-9a-f]+',orig['log'].read_text().split('static const unsigned short logtable[256] = {')[1].split('};')[0])];assert len(table)==256
def log_model(v):
    msb=v.bit_length()-1;normalized=v*(1<<(31-msb));i=(normalized-(1<<31))//(1<<23)
    return msb*(1<<24)+table[i]*256+(normalized%(1<<23))*((table[i+1] if i<255 else 65536)-table[i])//32768
M=(1<<64)-1;N=16384
# Deterministic same corpus each process; mix full range, varying bitwidth and
# exact numerical boundaries. Log excludes zero warning/side-effect profile.
rng=random.Random(442231)
inputs=[[] for _ in range(4)]
for i in range(N):
    a=rng.getrandbits(64);e=[rng.randrange(64),rng.getrandbits(32),[0,1,2,3,63,64,0xffffffff][i%7],rng.randrange(256)][i%4]
    if i%7==0:a=[0,1,2,M,1<<63][i%5]
    inputs[0].append((a,e,pow(a,e,1<<64)))
    n=rng.getrandbits((i%65)) if i%3==0 else rng.getrandbits(64)
    if i%3==1:
        v=rng.getrandbits(32);n=max(0,min(M,v*v+(i%3-1 if i%4 else -1)))
    inputs[1].append((n,0,math.isqrt(n)))
    v=(rng.getrandbits(i%32+1) or 1) if i%2 else rng.getrandbits(32) or 1
    if i%7==0:v=max(1,min((1<<32)-1,(1<<(i%32))+(i%3-1)))
    inputs[2].append((v,0,log_model(v)))
    n=rng.getrandbits(64);den=[rng.getrandbits(64) or 1,rng.getrandbits(32) or 1,1<<(i%64),[1,2,3,M,1<<63][i%5]][i%4]
    inputs[3].append((n,den,n//den))
names=['int_pow','int_sqrt','intlog2','div64_u64'];symbols=['native_linux_int_pow_scalar_v1','native_linux_int_sqrt64_v1','native_linux_intlog2_scalar_v1','native_linux_div64_u64_scalar_v1']
assert all(s in json.loads(catalog)['exports'] for s in symbols)
reps=[32,16,64,128];cpu=min(os.sched_getaffinity(0))
def pinned():os.sched_setaffinity(0,{cpu})
with tempfile.TemporaryDirectory() as tmp:
    d=P(tmp);inc=d/'linux';asm=d/'asm';inc.mkdir();asm.mkdir()
    (inc/'types.h').write_text('#include <stdint.h>\ntypedef uint64_t u64;typedef uint32_t u32;\n_Static_assert(sizeof(unsigned int)==4,"u32");\n')
    (inc/'export.h').write_text('#define EXPORT_SYMBOL_GPL(x)\n#define EXPORT_SYMBOL(x)\n')
    (inc/'math.h').write_text('/* locked original declarations, no dependencies needed by these numeric definitions */\n')
    (inc/'limits.h').write_text('#include <limits.h>\n')
    (inc/'bitops.h').write_text('#include <stdint.h>\nstatic inline int fls(uint32_t x){return x?32-__builtin_clz(x):0;}\nstatic inline unsigned long __fls(unsigned long x){return sizeof(unsigned long)*8-1-__builtin_clzl(x);}\n')
    (inc/'kernel.h').write_text('#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))\n#define unlikely(x) (x)\n')
    header=refs/'int_log_locked/include/linux/int_log.h';(inc/'int_log.h').write_bytes(header.read_bytes())
    (asm/'bug.h').write_text('extern unsigned warnings;\n#define WARN_ON(x) ((x)?++warnings:0)\n')
    lp=orig['div'].read_text().split('#if BITS_PER_LONG == 64',1)[1].split('#elif BITS_PER_LONG == 32',1)[0]
    div=re.search(r'static inline u64 div64_u64\([^\n]*\)\n\{.*?\n\}',lp,re.S).group(0)
    extra=d/'extra.c';extra.write_text('#include <stdint.h>\ntypedef uint64_t u64;\n_Static_assert(sizeof(long)==8,"LP64");\nunsigned warnings;\n'+div+'\nu64 bench_div64(u64 a,u64 b){return div64_u64(a,b);}\nu64 bench_id_pow(u64 a,uint32_t b){return a;}\nu64 bench_id_one(u64 a){return a;}\nuint32_t bench_id_log(uint32_t a){return a;}\nu64 bench_id_two(u64 a,u64 b){return a;}\n')
    sources=[orig[k] for k in ('pow','sqrt','log')]+[extra]
    so={};c_profiles={}
    for name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        out=d/(name+'.so');run('gcc','-std=gnu11','-shared','-fPIC','-DBITS_PER_LONG=64','-I',d,*flags,*sources,'-o',out);so[name]=out
        c_profiles[name]={'flags':flags,'elf_sha256':sha(out.read_bytes())}
    exe=d/'bench';run('gcc','-std=gnu11','-O2',here/'bench.c','-ldl','-o',exe)
    rows=[];all_profiles=[]
    for kind,v in enumerate(inputs):
        data=b''.join(struct.pack('<QQQ',*r) for r in v);inp=d/f'corpus{kind}';inp.write_bytes(data)
        expected=sum(r[2] for r in v)&M
        profile={'function':names[kind],'native_symbol':symbols[kind],'input_rows':N,'input_and_oracle_sha256':sha(data),'oracle_sum_u64':expected,'timed_calls_per_arm':N*reps[kind],'checks':[],'processes':[]}
        for cn in ('O0','UBSan'):
            for i,lib in enumerate(libs):
                text=run(exe,so[cn],lib,inp,kind,0,0,preexec_fn=pinned,text=True).strip()
                assert text==f'CHECK {N} {expected}';profile['checks'].append({'original':cn,'order':i,'actual_rows':N})
        for p in range(4):
            i=p%2
            lines=run(exe,so['O2'],libs[i],inp,kind,reps[kind],p//2,preexec_fn=pinned,text=True).splitlines()
            assert lines[0]==f'CHECK {N} {expected}' and len(lines)==10
            base=lines[1].split();assert base[0]=='BASE' and list(map(int,base[3:]))==[cpu,cpu]
            arms=[]
            for line in lines[2:]:
                label,bl,seq,provider,nanos,checksum,c0,c1=line.split()
                assert label=='ARM' and int(checksum)==(expected*reps[kind])&M and int(c0)==int(c1)==cpu
                arms.append({'block':int(bl),'position':int(seq),'provider':provider,'elapsed_ns':int(nanos),'checksum':int(checksum),'cpu':cpu})
            assert len(arms)==8
            pairs=[]
            for block in range(2):
                z=[q for q in arms if q['block']==block];assert len(z)==4 and z[0]['provider']==z[3]['provider'] and z[1]['provider']==z[2]['provider']!=z[0]['provider']
                c_ns=sum(q['elapsed_ns'] for q in z if q['provider']=='C');h_ns=sum(q['elapsed_ns'] for q in z if q['provider']=='H')
                pairs.append({'block':block,'order':''.join(q['provider'] for q in z),'C_ns_total_two_arms':c_ns,'HIA_ns_total_two_arms':h_ns,'HIA_over_C':h_ns/c_ns})
            profile['processes'].append({'process_ordinal':p,'link_order':'forward' if i==0 else 'reverse','preflight_original_O2_rows':N,'identity_baseline_ns':int(base[1]),'identity_checksum':int(base[2]),'arms':arms,'paired_blocks':pairs})
        ratios=[z['HIA_over_C'] for p in profile['processes'] for z in p['paired_blocks']]
        def med_ns(provider):return statistics.median(q['elapsed_ns'] for p in profile['processes'] for q in p['arms'] if q['provider']==provider)/(N*reps[kind])
        profile.update({'paired_HIA_over_C_median':statistics.median(ratios),'paired_HIA_over_C_min':min(ratios),'paired_HIA_over_C_max':max(ratios),'C_median_ns_per_call':med_ns('C'),'HIA_median_ns_per_call':med_ns('H'),'baseline_median_ns_per_call':statistics.median(p['identity_baseline_ns'] for p in profile['processes'])/(N*reps[kind])})
        all_profiles.append(profile)
    # Negative expected-output control, original and HIA checked per row.
    bad=d/'bad';data=bytearray((d/'corpus0').read_bytes());struct.pack_into('<Q',data,16,inputs[0][0][2]^1);bad.write_bytes(data)
    neg=subprocess.run([str(exe),str(so['O2']),str(libs[0]),str(bad),'0','0','0'],preexec_fn=pinned,capture_output=True);assert neg.returncode==1 and b'mismatch' in neg.stderr
    ref_sources={k:{'git_blob':blob(p.read_bytes()),'sha256':sha(p.read_bytes())} for k,p in orig.items()}
    shim={str(p.relative_to(d)):sha(p.read_bytes()) for p in sorted(list(inc.iterdir())+list(asm.iterdir())+[extra])}
    cpuinfo=next((line.split(':',1)[1].strip() for line in P('/proc/cpuinfo').read_text().splitlines() if line.startswith('model name')), 'unavailable')
    output={'scope':'Actual ordinary v23 four previously qualified pure scalar numerical functions; no broad kernel, production or all-function speed claim. O2 C direct external DSO function call on same ABI and same input. No tuning or replacement. O0 and UBSan checks untimed. Zero divisors and log zero-warning profile not timed. Full C source exact locked LP64 bodies; div64 original inline body extracted under LP64 and exported through a thin C wrapper. Original dependency shims only numeric bit helper and warning counter.','overhead':'Same typed C function-pointer loop for both providers (input row loads, indirect external call, unsigned accumulator, iteration overhead, two CLOCK_MONOTONIC_RAW reads); dlopen/dlsym, verification, one extra warm pass each, corpus generation, process startup, and I/O excluded. Identity DSO call baseline measured separately and NOT subtracted. C O2 shared library no LTO; HIA exact v23 ELF, no compiler rerun. Single CPU affinity per child, no CPU frequency/turbo control. Four independent processes per function, two symmetric ABBA/BAAB blocks per process, forward/reverse linked HIA order, same corpus. Statistical ratios are paired observed host only.','compiler':run('gcc','--version',text=True).splitlines()[0],'cpu':cpu,'cpu_model':cpuinfo,'source_lock_blob':blob(raw),'C_original_sources':ref_sources,'C_dependency_shim_sha256':shim,'C_profile_artifacts':c_profiles,'HIA_forward_sha256':sha(libs[0].read_bytes()),'HIA_reverse_sha256':sha(libs[1].read_bytes()),'bench_C_sha256':sha((here/'bench.c').read_bytes()),'bench_elf_sha256':sha(exe.read_bytes()),'input_seed':442231,'profiles':all_profiles,'wrong_expected_input_control':{'exit':neg.returncode,'stderr_sha256':sha(neg.stderr)}}
print(json.dumps(output,sort_keys=True,indent=2))
