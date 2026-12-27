#!/usr/bin/env python3
"""One fixed-step bit-length alternative, complete exact basic reciprocal ABI only."""
import pathlib,hashlib
here=pathlib.Path(__file__).resolve().parent
prior=here.parent/'native-linux-reciprocal-basic-paired-cost-20261224/run.py'
rawprior=prior.read_bytes();assert hashlib.sha1(b'blob '+str(len(rawprior)).encode()+b'\0'+rawprior).hexdigest()=='ff9d7e645aeb3ee08b534eaf5dfbeb1be5cbe56f'
parts=rawprior.decode().split("with tempfile.TemporaryDirectory(dir='/tmp') as tmp:",1);assert len(parts)==2
# Exact prior pure source extraction, original scalar input sample/row and
# archived object/strict stack identity; no prior native benchmark invoked.
exec(compile(parts[0],str(prior),'exec'),globals())
import resource
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
cc,selected=map(lambda p:P(p).resolve(),sys.argv[3:5]);assert sha(cc.read_bytes())==lock['compiler_sha256']
oldsource=selected/r['source'];assert blob(oldsource.read_bytes())==r['source_blob'] and sha(oldsource.read_bytes())==r['source_sha256']
candidate=(here/'candidate.hepta').read_bytes();assert run(sys.executable,here/'author.py',oldsource)==candidate
oldtext=oldsource.read_bytes()
assert candidate[candidate.index(b'block multiplier('):]==oldtext[oldtext.index(b'block multiplier('):]
assert b'old_count64:u64 = const() {"value":64}\n  jump multiplier(zd,old_count64)' in candidate
oldcost=here.parent/'native-linux-reciprocal-basic-paired-cost-20261224/receipt.json';assert blob(oldcost.read_bytes())=='197089b68a3a1674503d4cbaedcdbae166ff65a5';historical=json.loads(oldcost.read_bytes())
guard_source=here.parent/'native-linux-reciprocal-basic-paired-cost-20261224/guard.c';assert blob(guard_source.read_bytes())=='a5b8c68c680a661245d12a0f8d0169b1d80d783f'
bench_source=here.parent/'native-linux-reciprocal-basic-paired-cost-20261224/bench.c';assert blob(bench_source.read_bytes())=='716cd970b73867f2bc5fdf4c62f19c1a1a6f9117'
# Mathematical independent bit-length check on every valid historical divisor.
def length(d):
    v=d-1
    if not v:return 0
    count=0
    for k in (16,8,4,2,1):
        assert 0 < v < 1<<(2*k)
        if v>=1<<k:v>>=k;count+=k
        assert 0 < v < 1<<k
    assert v==1
    return count+1
for _,d,*_ in gen:assert length(d)==(d-1).bit_length()
def frames(o):
    raw=o.read_bytes();sec=run('readelf','-SW',o,text=True);m=re.search(r'^\s*\[\s*\d+\]\s+\.text\s+PROGBITS\s+[0-9a-f]+\s+([0-9a-f]+)\s+([0-9a-f]+)',sec,re.M);assert m
    off,size=(int(x,16) for x in m.groups());text=raw[off:off+size]
    dis=run('objdump','-d','-w',o,text=True)
    starts=[int(x,16) for x in re.findall(r'^\s*([0-9a-f]+):\t55\s*\tpush\s+%rbp\s*$',dis,re.M)];assert len(starts)==4 and starts[0]==0
    bodies={x:text[x:y] for x,y in zip(starts,starts[1:]+[len(text)])}
    symbols={l.split()[2]:int(l.split()[0],16) for l in run('nm','-n',o,text=True).splitlines() if len(l.split())==3 and l.split()[1]=='T'};assert set(symbols)=={ref.P,ref.Q}
    out={}
    for n,addr in symbols.items():
        limit=starts[starts.index(addr)+1] if starts.index(addr)+1<len(starts) else len(text);calls=[]
        for l in dis.splitlines():
            m=re.match(r'^\s*([0-9a-f]+):.*\tcall\s+([0-9a-f]+)\b',l)
            if m and addr<=int(m[1],16)<limit:calls.append(int(m[2],16))
        assert len(calls)==1 and calls[0] in starts[:2];out[n]=bodies[calls[0]]
    return out
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
    d=P(tmp)
    def compile_one(src,name):
        o=d/(name+'.o');p=subprocess.run([str(cc)],input=src,env={'PATH':''},capture_output=True);assert p.returncode==0 and not p.stderr;o.write_bytes(p.stdout);assert not run('nm','-u',o).strip();return o
    def link(o,name):
        so=d/(name+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o);assert not run('nm','-u',so).strip();return so
    builds=[compile_one(candidate,n) for n in ('new0','new1')];assert builds[0].read_bytes()==builds[1].read_bytes()
    newlibs=[link(o,n) for o,n in zip(builds,('new0','new1'))];assert newlibs[0].read_bytes()==newlibs[1].read_bytes()
    oldsingles=[link(o,n) for o,n in zip(objects,('old0','old1'))];assert oldsingles[0].read_bytes()==oldsingles[1].read_bytes()
    a,b=frames(objects[0]),frames(builds[0]);assert a[ref.Q]==b[ref.Q]
    # Both have checked u64 divide and checked shift width trap machine
    # sequences; original multiplier and zero path shift count unchanged.
    checked_div=bytes.fromhex('4885c975020f0b31d248f7f1')
    shift_guard=bytes.fromhex('4883f94072020f0b')
    assert a[ref.P].count(checked_div)==b[ref.P].count(checked_div)==1
    assert a[ref.P].count(shift_guard)>=1 and b[ref.P].count(shift_guard)>=1
    machine={'direct_divide_private_body_exact':True,'old_divide_body_sha256':sha(a[ref.Q]),'new_divide_body_sha256':sha(b[ref.Q]),'old_value_body_bytes':len(a[ref.P]),'new_value_body_bytes':len(b[ref.P]),'checked_div_guard_hex':checked_div.hex(),'checked_shift_guard_hex':shift_guard.hex(),'invalid_zero_old_count64_preserved_source':True,'invalid_input_executions':0}
    static=[]
    for o,lib in zip(builds,newlibs):
        st=json.loads(run(sys.executable,here/'static.py',lib));assert all(3*(q['conservative_call_stack_bytes']+8)+4096<=16384 for q in st['actual_exports'].values())
        static.append({'object_sha256':sha(o.read_bytes()),'elf_sha256':sha(lib.read_bytes()),'decoder_receipt':st,'original_formula_bounds':{n:3*(q['conservative_call_stack_bytes']+8)+4096 for n,q in st['actual_exports'].items()}})
    cp=d/'ref.c';cp.write_text(source);c_libs=[];c_artifacts={}
    for label,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        so=d/(label+'.so');run('gcc','-shared','-fPIC','-std=gnu11',*flags,cp,'-o',so);c_libs.append(so);c_artifacts[label]=sha(so.read_bytes())
    def bind(p,names):
        l=C.CDLL(str(p));g,q=[getattr(l,n) for n in names];g.argtypes=[C.c_uint32];g.restype=C.c_uint64;q.argtypes=[C.c_uint32,C.c_uint32,C.c_uint8,C.c_uint8];q.restype=C.c_uint32;return l,g,q
    profiles=[bind(p,['generated','quotient']) for p in c_libs]+[bind(p,[ref.P,ref.Q]) for p in libs+oldsingles+newlibs]
    for a,dv,m,s1,s2,q in gen:
        packed=ref.packed(m,s1,s2);assert all(g(dv)==packed and f(a,m,s1,s2)==q for _,g,f in profiles)
    for a,m,s1,s2,q in arb:assert all(f(a,m,s1,s2)==q for _,_,f in profiles)
    full=d/'full.bin'
    with full.open('wb') as f:
        for a,dv,m,s1,s2,q in gen:f.write(struct.pack('<7Q',0,a,dv,m,s1,s2,q))
        for a,m,s1,s2,q in arb:f.write(struct.pack('<7Q',1,a,0,m,s1,s2,q))
    aa,dd,mm,x,y,qq=gen[0];bad=d/'bad.bin';bad.write_bytes(struct.pack('<7Q',0,aa,dd,mm,x,y,qq^1));guards=[]
    for i,so in enumerate(newlibs):
        exe=d/f'guard{i}';run('gcc','-O2','-std=gnu11','-pthread',guard_source,so,'-Wl,-rpath,'+str(d),'-o',exe)
        pos=json.loads(run(exe,full));assert pos=={'calls':1060390,'mismatches':0,'stack_bytes':16384,'caller_reserve_verified':4096,'guard_faults':2,'read_only_corpus':True}
        neg=subprocess.run([str(exe),str(bad)],capture_output=True);assert neg.returncode==1 and json.loads(neg.stdout)['mismatches']==1
        guards.append({'elf_sha256':sha(exe.read_bytes()),'positive':pos,'wrong_expected':json.loads(neg.stdout),'wrong_expected_exit':neg.returncode})
    mutations=[(b'threshold16:u64 = const() {"value":65536}',b'threshold16:u64 = const() {"value":65537}',65537),(b'one_count:u64 = const() {"value":1}',b'one_count:u64 = const() {"value":0}',2)]
    mutants=[]
    for i,(a,b,dv) in enumerate(mutations):
        assert candidate.count(a)==1;o=compile_one(candidate.replace(a,b),f'mut{i}');l,g,q=bind(link(o,f'mut{i}'),[ref.P,ref.Q]);want=ref.packed(*ref.recip(dv));got=g(dv);assert got!=want
        assert q(19,*ref.recip(3))==6
        mutants.append({'divisor':dv,'expected_packed':want,'wrong_actual':got,'direct_divide_still_correct':True,'object_sha256':sha(o.read_bytes())})
    bench=bench_source.read_text().replace('assert(argc==7);int k','assert(argc==9);int k').replace('union fn c=bind(a,k,0,0),h=bind(b,k,1,0),id=bind(a,k,0,1);','void *base=dlopen(argv[7],RTLD_NOW|RTLD_LOCAL);assert(base);\n union fn c=bind(a,k,atoi(argv[8]),0),h=bind(b,k,1,0),id=bind(base,k,0,1);')
    assert 'void *base=' in bench
    bp=d/'bench.c';bp.write_text(bench);exe=d/'bench';run('gcc','-O2','-std=gnu11',bp,'-ldl','-o',exe)
    N=16384;rr=random.Random(442551);samplegen=rr.sample(gen,N)
    qidx=rr.sample(range(len(gen)+len(arb)),N);sampleq=[(gen[i][0],*gen[i][2:]) if i<len(gen) else arb[i-len(gen)] for i in qidx]
    samples=[[(dv,0,0,0,ref.packed(m,s1,s2)) for a,dv,m,s1,s2,q in samplegen],sampleq]
    costs=[]
    for k,sample in enumerate(samples):
        reps=(16,128)[k];data=b''.join(struct.pack('<5Q',*row) for row in sample);inp=d/f'cost{k}.bin';inp.write_bytes(data)
        old=historical['costs'][k];assert sha(data)==old['input_sha256'] and old['timed_calls_per_arm']==N*reps
        expected=old['oracle_sum_u64'];rounds=[]
        for round_id in range(2):
            groups=[]
            for label,firsts,first_native in [('old-full-v23-F/R-to-new',libs,1),('old-exact-singleton-to-new',oldsingles,1),('original-C-O2-to-new',[c_libs[1]],0)]:
                processes=[]
                for p in range(4):
                    i=(p+round_id)%2;first=firsts[i%len(firsts)];second=newlibs[i]
                    lines=run(exe,first,second,inp,k,reps,(p//2+round_id)%2,c_libs[1],first_native,preexec_fn=pin,text=True).splitlines()
                    assert len(lines)==10 and lines[0]==f'CHECK {N} {expected}'
                    base=lines[1].split();assert base[0]=='BASE' and list(map(int,base[3:]))==[cpu,cpu]
                    arms=[]
                    for line in lines[2:]:
                        tag,block,seq,who,t,checksum,c0,c1=line.split();assert tag=='ARM' and int(checksum)==(expected*reps)&M and int(c0)==int(c1)==cpu
                        arms.append({'block':int(block),'position':int(seq),'provider':'first' if who=='C' else 'candidate','elapsed_ns':int(t),'checksum':int(checksum),'cpu':cpu})
                    paired=[]
                    for block in range(2):
                        z=[a for a in arms if a['block']==block];assert z[0]['provider']==z[3]['provider']!=z[1]['provider']==z[2]['provider']
                        a=sum(v['elapsed_ns'] for v in z if v['provider']=='first');b=sum(v['elapsed_ns'] for v in z if v['provider']=='candidate')
                        paired.append({'block':block,'first_total_ns':a,'candidate_total_ns':b,'candidate_over_first':b/a})
                    processes.append({'process':p,'first_elf_sha256':sha(first.read_bytes()),'candidate_elf_sha256':sha(second.read_bytes()),'identity_baseline_ns':int(base[1]),'arms':arms,'paired':paired})
                ratios=[q['candidate_over_first'] for p in processes for q in p['paired']]
                def median(label):return statistics.median(a['elapsed_ns'] for p in processes for a in p['arms'] if a['provider']==label)/(N*reps)
                groups.append({'label':label,'ratio_median':statistics.median(ratios),'ratio_min':min(ratios),'ratio_max':max(ratios),'first_median_ns_per_call':median('first'),'candidate_median_ns_per_call':median('candidate'),'processes':processes})
            rounds.append({'round':round_id,'comparisons':groups})
        costs.append({'function':(ref.P,ref.Q)[k],'input_sha256':sha(data),'oracle_sum_u64':expected,'timed_calls_per_arm':N*reps,'rounds':rounds})
    result={'scope':'Independent complete same-ABI two-export basic reciprocal candidate. Only bit-length count altered by fixed 5 steps, all original multiplier/packing and direct divide code byte-exact. d=0 originally undefined, no invalid input calls; old HIA invalid zero path count64 and checked shift preserved without execution. No advanced/JIT definition compiled or called; no compiler/production/v23 change.',
'fixed_compiler_sha256':sha(cc.read_bytes()),'old_provider_source_blob':blob(oldtext),'candidate_source_sha256':sha(candidate),'unchanged_multiplier_packing_and_divide_suffix_sha256':sha(candidate[candidate.index(b'block multiplier('):]),'machine_evidence':machine,'static':static,'prior_exact_static_bounds':bounds,'original_C_basic_source_sha256':sha(source.encode()),'original_C_profiles':c_artifacts,'original_generated_rows':len(gen),'original_arbitrary_valid_shift_rows':len(arb),'original_transcript_sha256':digest.hexdigest(),'actual_old_native_profiles':4,'actual_new_native_profiles':2,'actual_guard':guards,'mutants':mutants,'old_cost_receipt_blob':blob(oldcost.read_bytes()),'cost_harness_sha256':sha(bp.read_bytes()),'cpu':cpu,'costs':costs,'overhead':'Same previous typed timed loop and exact historical sampled corpus. Original C O2 wrapper, old full F/R and exact old singleton each paired directly against new. Two separate measured rounds, each four process pairs, two symmetric ABBA blocks; alternate order across rounds. Identity baseline separate not subtracted; input loads, indirect call, accumulator and CLOCK_MONOTONIC_RAW included, warmup/verification/I/O excluded. No general kernel speed claim.'}
    print(json.dumps(result,sort_keys=True,indent=2))
budget()
