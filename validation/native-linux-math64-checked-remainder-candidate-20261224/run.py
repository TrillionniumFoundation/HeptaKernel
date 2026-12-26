#!/usr/bin/env python3
"""Actual existing checked remainder primitive, exact original arithmetic domain and paired cost."""
import pathlib,hashlib
here=pathlib.Path(__file__).resolve().parent
prior=here.parent/'native-linux-math64-division-family-paired-cost-20261224/run.py'
b=prior.read_bytes();assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()=='dd100140e4c39ef45990a0916d39505544ce261a'
parts=b.decode().split("with tempfile.TemporaryDirectory(dir='/tmp') as tmp:",1);assert len(parts)==2
# Exact previously qualified corpus, original C scalar wrapper, fixed identity
# and archived cold object checks; avoid executing any prior benchmark calls.
exec(compile(parts[0],str(prior),'exec'),globals())
import re,resource
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
cc,selected=map(lambda p:P(p).resolve(),sys.argv[3:5]);assert sha(cc.read_bytes())==lock['compiler_sha256']
oldsource=selected/r['source'];assert blob(oldsource.read_bytes())==r['source_blob'] and sha(oldsource.read_bytes())==r['source_sha256']
candidate=(here/'candidate.hepta').read_bytes();assert run(sys.executable,here/'author.py',oldsource)==candidate
prior_receipt=here.parent/'native-linux-math64-division-family-paired-cost-20261224/receipt.json';assert blob(prior_receipt.read_bytes())=='58dde46136cb39e64079c60a3b0e6707fb468b91'
historical=json.loads(prior_receipt.read_bytes())
guard_source=here.parent/'native-linux-math64-division-family-paired-cost-20261224/guard.c';assert blob(guard_source.read_bytes())=='32423413e8926b32e2c2220f2ca1fd04e1d0f2eb'
bench_source=here.parent/'native-linux-math64-division-family-paired-cost-20261224/bench.c';assert blob(bench_source.read_bytes())=='bb53319dfac504da31bb66af8d172df6340975e5'
probe=(here/'probe.hepta').read_bytes();assert sha(probe)=='543e2251b870e1e02271d3825b40cab545f2bc43d9fbca460c1f7cea8ea85309'
def frames(o):
    raw=o.read_bytes();sec=run('readelf','-SW',o,text=True);m=re.search(r'^\s*\[\s*\d+\]\s+\.text\s+PROGBITS\s+[0-9a-f]+\s+([0-9a-f]+)\s+([0-9a-f]+)',sec,re.M);assert m
    off,size=(int(x,16) for x in m.groups());text=raw[off:off+size]
    dis=run('objdump','-d','-w',o,text=True)
    starts=[int(x,16) for x in re.findall(r'^\s*([0-9a-f]+):\t55\s*\tpush\s+%rbp\s*$',dis,re.M)]
    assert len(starts)==12 and starts[0]==0
    body={x:text[x:y] for x,y in zip(starts,starts[1:]+[len(text)])}
    symbols={l.split()[2]:int(l.split()[0],16) for l in run('nm','-n',o,text=True).splitlines() if len(l.split())==3 and l.split()[1]=='T'}
    assert set(symbols)==set(ref.NAMES) and set(symbols.values())==set(starts[6:])
    out={}
    for n,addr in symbols.items():
        frame=body[addr]
        # Wrapper has one actual direct near call. Recover its target from
        # the disassembler to avoid guessing a byte amidst immediates.
        limit=starts[starts.index(addr)+1] if starts.index(addr)+1<len(starts) else len(text)
        calls=[]
        for l in dis.splitlines():
            m=re.match(r'^\s*([0-9a-f]+):.*\tcall\s+([0-9a-f]+)\b',l)
            if m and addr<=int(m[1],16)<limit:calls.append(int(m[2],16))
        assert len(calls)==1 and calls[0] in starts[:6]
        out[n]=body[calls[0]]
    return out
# Literal checked division guard/control bytes already in old provider and
# native checked remainder. Never execute invalid operands to inspect traps.
unsigned_guard=bytes.fromhex('4885c975020f0b31d248f7f1')
signed_guard=bytes.fromhex('4885c975020f0b48ba00000000000000804839d075084883f9ff75020f0b489948f7f9')
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
    d=P(tmp)
    def compile_one(src,name):
        o=d/(name+'.o');p=subprocess.run([str(cc)],input=src,env={'PATH':''},capture_output=True);assert p.returncode==0 and not p.stderr;o.write_bytes(p.stdout);assert not run('nm','-u',o).strip();return o
    po=compile_one(probe,'probe');assert sha(po.read_bytes())=='1945992c251a5bbed79d44403004c1587b287466c962a18dffd8ecd41ecf5bba'
    probe_dis=run('objdump','-d','-w',po);assert re.search(rb'\bdiv\s+%rcx',probe_dis) and re.search(rb'\bidiv\s+%rcx',probe_dis) and len(re.findall(rb'mov\s+%rdx,%rax',probe_dis))==2
    def link(o,name):
        so=d/(name+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o);assert not run('nm','-u',so).strip();return so
    newobjects=[compile_one(candidate,n) for n in ('new0','new1')]
    assert newobjects[0].read_bytes()==newobjects[1].read_bytes()
    newlibs=[link(o,n) for o,n in zip(newobjects,('new0','new1'))];assert newlibs[0].read_bytes()==newlibs[1].read_bytes()
    oldsingles=[link(o,n) for o,n in zip(objects,('old0','old1'))];assert oldsingles[0].read_bytes()==oldsingles[1].read_bytes()
    oldframes=frames(objects[0]);newframes=frames(newobjects[0]);machine=[]
    for i,n in enumerate(ref.NAMES):
        a,b=oldframes[n],newframes[n];guard=unsigned_guard if i<2 else signed_guard;assert a.count(guard)==b.count(guard)==1
        if i%2==0:assert a==b
        else:
            assert b.count(guard+bytes.fromhex('4889d0'))==1
            # RDX extraction follows exact checked division; no arithmetic
            # quotient re-multiply/subtract remains in remainder source.
        machine.append({'name':n,'old_body_sha256':sha(a),'candidate_body_sha256':sha(b),'old_body_bytes':len(a),'candidate_body_bytes':len(b),'checked_guard_hex':guard.hex(),'quotient_body_unchanged':i%2==0,'candidate_remainder_uses_RDX':i%2==1})
    st=[]
    for o,lib in zip(newobjects,newlibs):
        x=json.loads(run(sys.executable,here/'static.py',lib));assert len(x['actual_exports'])==6 and all(3*(q['conservative_call_stack_bytes']+8)+4096<=16384 for q in x['actual_exports'].values())
        st.append({'object_sha256':sha(o.read_bytes()),'elf_sha256':sha(lib.read_bytes()),'decoder_receipt':x,'original_bounds':{n:3*(q['conservative_call_stack_bytes']+8)+4096 for n,q in x['actual_exports'].items()}})
    sourcepath=d/'ref.c';sourcepath.write_text(source);c_libs=[];c_artifacts={}
    for label,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        so=d/(label+'.so');run('gcc','-shared','-fPIC','-std=gnu11',*flags,sourcepath,'-o',so);c_libs.append(so);c_artifacts[label]=sha(so.read_bytes())
    def bind(p,names):
        l=C.CDLL(str(p));fs=[]
        for n,(a,b,c) in zip(names,types):
            f=getattr(l,n);f.argtypes=[a,b];f.restype=c;fs.append(f)
        return l,fs
    profiles=[bind(p,c_names) for p in c_libs]+[bind(p,ref.NAMES) for p in libs+oldsingles+newlibs]
    for k,g in enumerate(corpus):
        for n,dv,q,s in g:
            assert valid(k,n,dv)
            assert all(f[2*k](n,dv)==q and f[2*k+1](n,dv)==s for _,f in profiles)
    full=d/'corpus.bin'
    with full.open('wb') as f:
        for k,g in enumerate(corpus):
            for n,dv,q,s in g:f.write(struct.pack('<5Q',k,n&M,dv&M,q&M,s&M))
    assert sha(full.read_bytes())==digest.hexdigest()
    bad=d/'bad.bin';bad.write_bytes(struct.pack('<5Q',0,19,3,7,1));guards=[]
    for i,so in enumerate(newlibs):
        exe=d/f'guard{i}';run('gcc','-O2','-std=gnu11','-pthread',guard_source,so,'-Wl,-rpath,'+str(d),'-o',exe)
        pos=json.loads(run(exe,full));assert pos=={'calls':668826,'mismatches':0,'stack_bytes':16384,'caller_reserve_verified':4096,'guard_faults':2,'read_only_corpus':True}
        neg=subprocess.run([str(exe),str(bad)],capture_output=True);assert neg.returncode==1 and json.loads(neg.stdout)['mismatches']==1
        guards.append({'elf_sha256':sha(exe.read_bytes()),'positive':pos,'wrong_expected':json.loads(neg.stdout),'wrong_expected_exit':neg.returncode})
    mutations=[(b'r:u64 = int.rem.checked(n,d)',b'r:u64 = int.div.checked(n,d)',0,19,3),(b'r:i64 = int.rem.checked(n,wide)',b'r:i64 = int.div.checked(n,wide)',1,-19,3),(b'r:i64 = int.rem.checked(n,d)',b'r:i64 = int.div.checked(n,d)',2,-19,3)]
    mut_results=[]
    for i,(a,b,k,n,dv) in enumerate(mutations):
        assert candidate.count(a)==1;o=compile_one(candidate.replace(a,b),f'mut{i}');l,f=bind(link(o,f'mut{i}'),ref.NAMES)
        q,w=ref.expected(k,n,dv);assert f[2*k](n,dv)==q and f[2*k+1](n,dv)!=w
        mut_results.append({'function':ref.NAMES[2*k+1],'valid_input':[n,dv],'expected_rem':w,'wrong_actual':f[2*k+1](n,dv),'quotient_unchanged':True,'object_sha256':sha(o.read_bytes())})
    # Same historical typed timed loop; allow old HIA as first provider and
    # separately load the same exact C identity baseline. No baseline subtraction.
    bench=bench_source.read_text().replace('assert(argc==7);int kind','assert(argc==9);int kind').replace('union fn c=bind(a,kind,0,0),h=bind(b,kind,1,0),id=bind(a,kind,0,1);','void *base=dlopen(argv[7],RTLD_NOW|RTLD_LOCAL);assert(base);\n union fn c=bind(a,kind,atoi(argv[8]),0),h=bind(b,kind,1,0),id=bind(base,kind,0,1);')
    assert 'void *base=' in bench
    bp=d/'bench.c';bp.write_text(bench);exe=d/'bench';run('gcc','-O2','-std=gnu11',bp,'-ldl','-o',exe)
    rr=random.Random(442640);costs=[];N=16384;reps=64
    for k,g in enumerate(corpus):
        sample=rr.sample(g,N);kind=2*k+1
        data=b''.join(struct.pack('<QQQ',n&M,dv&M,s&M) for n,dv,q,s in sample);inp=d/'cost.bin';inp.write_bytes(data)
        old=historical['costs'][kind];assert sha(data)==old['input_and_expected_sha256'] and old['timed_calls_per_arm']==N*reps
        expected=old['oracle_sum_u64']
        groups=[]
        for label,firsts,first_native in [('old-full-v23-F/R-to-new',libs,1),('old-exact-singleton-to-new',oldsingles,1),('original-C-O2-to-new',[c_libs[1]],0)]:
            processes=[]
            for p in range(4):
                a=firsts[p%len(firsts)];b=newlibs[p%2]
                lines=run(exe,a,b,inp,kind,reps,p//2,c_libs[1],first_native,preexec_fn=pin,text=True).splitlines()
                assert len(lines)==10 and lines[0]==f'CHECK {N} {expected}'
                base=lines[1].split();assert base[0]=='BASE' and list(map(int,base[3:]))==[cpu,cpu]
                arms=[]
                for line in lines[2:]:
                    tag,block,seq,who,tim,checksum,c0,c1=line.split();assert tag=='ARM' and int(checksum)==(expected*reps)&M and int(c0)==int(c1)==cpu
                    arms.append({'block':int(block),'position':int(seq),'provider':'first' if who=='C' else 'candidate','elapsed_ns':int(tim),'checksum':int(checksum),'cpu':cpu})
                pairs=[]
                for block in range(2):
                    z=[a for a in arms if a['block']==block];assert z[0]['provider']==z[3]['provider']!=z[1]['provider']==z[2]['provider']
                    ct=sum(a['elapsed_ns'] for a in z if a['provider']=='first');ht=sum(a['elapsed_ns'] for a in z if a['provider']=='candidate')
                    pairs.append({'block':block,'first_total_ns':ct,'candidate_total_ns':ht,'candidate_over_first':ht/ct})
                processes.append({'process':p,'first_elf_sha256':sha(a.read_bytes()),'candidate_elf_sha256':sha(b.read_bytes()),'identity_baseline_ns':int(base[1]),'arms':arms,'paired':pairs})
            ratios=[q['candidate_over_first'] for p in processes for q in p['paired']]
            def median(provider):return statistics.median(q['elapsed_ns'] for p in processes for q in p['arms'] if q['provider']==provider)/(N*reps)
            groups.append({'label':label,'ratio_median':statistics.median(ratios),'ratio_min':min(ratios),'ratio_max':max(ratios),'first_median_ns_per_call':median('first'),'candidate_median_ns_per_call':median('candidate'),'processes':processes})
        costs.append({'function':ref.NAMES[kind],'input_and_expected_sha256':sha(data),'rows_per_process':N,'timed_calls_per_arm':N*reps,'comparisons':groups})
    result={'scope':'Complete independent six-export ordinary math64 candidate, three quotient functions remain original byte-exact (source and internal machine frames); only three remainder qmulsub expressions replaced by already-supported fixed int.rem.checked. No compiler modification, no real kernel or production, no v23 selection. Zero divisor and signed INT64_MIN/-1 excluded, existing exact machine guards verified, no invalid original or native scalar ever invoked.',
'fixed_compiler_sha256':sha(cc.read_bytes()),'old_provider_source_blob':blob(oldsource.read_bytes()),'candidate_source_sha256':sha(candidate),'checked_remainder_probe':{'source_sha256':sha(probe),'object_sha256':sha(po.read_bytes()),'actual_native_unsigned_and_signed_division_RDX_observed':True,'invalid_input_executions':0},'machine_comparisons':machine,'static':st,'prior_v23_exact_static_bounds':bounds,'original_C_profiles':c_artifacts,'original_valid_rows_by_kind':list(map(len,corpus)),'original_transcript_sha256':digest.hexdigest(),'original_undefined_rows_excluded':rejected,'actual_old_native_profiles':4,'actual_new_native_profiles':2,'actual_guard':guards,'mutants':mut_results,'original_provider_object_sha256':sha(objects[0].read_bytes()),'prior_cost_receipt_blob':blob(prior_receipt.read_bytes()),'cost_harness_sha256':sha(bp.read_bytes()),'cost_cpu':cpu,'costs':costs,'cost_overhead':'Exact same historical 16384 input/expected sample for each remainder, same signature and typed indirect-call loop, row loads/accumulator/CLOCK_MONOTONIC_RAW included, identity baseline separate not subtracted, four independent affined processes and two ABBA blocks each. Direct old full F/R, exact old singleton, and original C O2 against new. Only scoped ordinary scalar timing; no kernel end-to-end comparison.'}
    print(json.dumps(result,sort_keys=True,indent=2))
budget()
