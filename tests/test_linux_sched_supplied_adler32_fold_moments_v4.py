#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent chunk moments with two modular folds numerical Adler32 structural alternative; strict gate unchanged."""
import argparse,ctypes as C,json,os,re,struct,subprocess,sys,time,statistics
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_supplied_adler32_v1_native import ROOT,N,LOCK,PROVIDER_LOCK,DIV,M32,cases,data,model,ccode,call,native
from test_linux_sched_supplied_adler32_stack_alt_v1 import ALT,ALT_IMP
from test_linux_sched_supplied_adler32_stack_v1 import HOST,PRIOR,ENTRY,check_guard
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
from benchmark_linux_sched_supplied_adler32_original_v1 import CURRENT,BASE,HARNESS,prep,original,bench,controls
SRC=ROOT/'src/linux_sched_supplied_adler32_fold_moments_v4.hepta'
V3=ROOT/'src/linux_sched_supplied_adler32_chunk_moments_v3.hepta'
V3_REPORT=ROOT/'validation/native-linux-sched-supplied-adler32-chunk-moments-v3-20261224/receipt.json'
def extra():
    lens=list(range(18))+list(range(5543,5562))+list(range(11095,11114))+list(range(16376,16385))
    return [(n,(i+si*7)%64,m,seed,0) for i,n in enumerate(lens) for si,seed in enumerate((0x0000ffff,0xffff0000,M32,0xfff0fff1,MAX)) for m in (1,3)]
def worker(b,arm):
    keep,rows,total,_,_=prep();ol=C.CDLL(str(b/'original-bench.so'));hl=C.CDLL(str(b/('old.so' if arm=='OLD' else 'v3.so' if arm=='V3' else 'new-0.so')));f=original(ol) if arm=='C' else native(hl);bs=bench(ol);ptr=C.cast(f,C.c_void_p)
    def sweep(loops):
        start=time.perf_counter_ns();v=bs(ptr,rows,len(rows),loops);elapsed=time.perf_counter_ns()-start;assert v==total*loops
        return elapsed/(loops*len(rows))
    cold=sweep(1);warm=sweep(1);hot=[sweep(1) for _ in range(3)]
    assert all(sha(buf.raw)==pin for buf,pin in keep)
    return dict(arm=arm,cold_first_ns_per_call=cold,warmup_ns_per_call=warm,hot_ns_per_call=hot,median_hot_ns_per_call=statistics.median(hot),checked_calls=len(rows)*5)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path);p.add_argument('--qemu-i386',type=Path);p.add_argument('--source-bundle',type=Path);p.add_argument('--provider-bundle',type=Path);p.add_argument('--build',type=Path,required=True);p.add_argument('--worker',choices=('C','OLD','V3','NEW'));a=p.parse_args();b=a.build.resolve()
    if a.worker:print(json.dumps(worker(b,a.worker)));return
    fs=os.statvfs(ROOT);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
    b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());root=a.source_bundle.resolve();pr=a.provider_bundle.resolve();co=a.compiler.resolve();q=a.qemu_i386.resolve()
    lock=json.loads(LOCK.read_text());pl=json.loads(PROVIDER_LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    oldrec=json.loads(CURRENT.read_bytes());originalrec=json.loads(BASE.read_bytes());batchrec=json.loads(V3_REPORT.read_bytes());assert batchrec['status']=='HOLD' and batchrec['historical_rows']==2606;assert oldrec['status']=='PASS' and oldrec['guarded_host_pass'] and oldrec['old_engineering_gate_pass']
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    old=ALT.read_bytes();src=SRC.read_bytes();div=(pr/DIV).read_bytes();assert sha(old)==oldrec['source_sha256'] and (sha(div),blob(div))==(pl['paths'][DIV]['sha256'],pl['paths'][DIV]['blob'])
    pairs=[[compile_hia(co,x,b,name+'-'+k,imp) for k in ('a','b')] for x,name,imp in ((old,'old',ALT_IMP),(src,'new',{}),(div,'div',{}))]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs)
    assert sha(pairs[0][0].read_bytes())==oldrec['native_object_sha256'] and sha(pairs[2][0].read_bytes())==pl['providers'][DIV]['object_sha256']==originalrec['providers'][DIV]
    oldlib=linked([pairs[0][0],pairs[2][0]],b,'old');newlibs=[linked([pairs[1][0]],b,'new-0'),linked([pairs[1][1]],b,'new-1')]
    batchsrc=V3.read_bytes();assert sha(batchsrc)==batchrec['source_sha256'];batchobj=compile_hia(co,batchsrc,b,'prior-v3',ALT_IMP);assert sha(batchobj.read_bytes())==batchrec['native_object_sha256'];batchlib=linked([batchobj,pairs[2][0]],b,'v3')
    ff=[native(l) for l in (oldlib,*newlibs)];batchf=native(batchlib)
    rr=cases();extras=extra();allrows=rr+extras;want=[];split=0
    for j,(n,o,m,seed,mode) in enumerate(allrows):
        d=b'' if mode else data(n,m,seed);v=model(d,seed,mode);want.append(v)
        assert all(call(f,d,seed,mode,n,o)==v for f in (*ff,batchf))
        # Existing poisoned suffix and input/output canaries are checked by call;
        # compare a changed out-of-view suffix via explicit original C wrapper too.
        if not mode and j%17==0:
            k=n//2
            for f in ff[1:]:
                assert call(f,d[k:],call(f,d[:k],seed,0,k,o),0,n-k,o)==v;split+=1
    transcript=struct.pack('<'+'I'*len(want),*want);hist=transcript[:4*len(rr)]
    assert sha(hist)==oldrec['transcript_sha256']==originalrec['transcript_sha256'] and len(rr)==2606
    profiles={};cp=b/'original.c';cp.write_text(ccode(root,allrows))
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            out=run([q,elf] if w==32 else [elf]);assert out==transcript;profiles[f'{w}-{label}']={'rows':len(allrows),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(out)}
    bad=empty=0
    for f in ff[1:]:
        a0,b0=controls(f);bad+=a0;empty+=b0
        assert call(f,b'Wikipedia',1,0,9,3)==0x11e60398
    # Guard poisoned bytes out of view: varied suffix both still identical result.
    poison=0
    for n in (0,1,7,8,9,5551,5552,5553,11103,11104,11105,16384):
        d=data(n,1,M32);v=model(d,M32,0)
        for f in ff[1:]:
            for suffix in (b'\x00'*31,b'\xff'*31):
                x=C.create_string_buffer(d+suffix);y=C.create_string_buffer(b'\x71'*12,12);before=bytes(x)
                assert f(x,n,M32,0,C.addressof(y)+4,4)==0 and struct.unpack_from('<I',bytes(y),4)[0]==v and bytes(x)==before and bytes(y)[:4]==bytes(y)[8:]==b'\x71'*4
                poison+=1
    assert not run(['nm','-u',pairs[1][0]]).strip() and b'There are no relocations' in run(['readelf','-Wr',pairs[1][0]])
    mutations=[]
    for tag,ms,d,seed,n in [('wrong-lane-weight',src.replace(b'c0:u64 = const() {"value":17179869185}',b'c0:u64 = const() {"value":12884901889}'),b'Wikipedia',1,9),('wrong-four-moment-shift',src.replace(b'shift34:u64 = const() {"value":34}',b'shift34:u64 = const() {"value":33}'),b'Wikipedia',1,9),('wrong-seed-moment',src.replace(b'int.mul.wrap(initial_a,count)',b'int.mul.wrap(initial_a,initial_a)'),b'Wikipedia',1,9),('wrong-chunk-bound',src.replace(b'nmax:u64 = const() {"value":5552}',b'nmax:u64 = const() {"value":5553}'),b'\xff'*5553,M32,5553),('wrong-fold-coefficient',src.replace(b'fifteen:u64 = const() {"value":15}',b'fifteen:u64 = const() {"value":14}'),b'\xff'*5552,M32,5552),('wrong-fold-modulus',src.replace(b'base:u64 = const() {"value":65521}',b'base:u64 = const() {"value":65520}'),b'\x00',65521,1)]:
        assert ms!=src;mo=compile_hia(co,ms,b,tag,{});f=native(linked([mo],b,tag));assert call(f,d,seed,0,n)!=model(d,seed,0);mutations.append(tag)
    names,count=names_count([src]);results=[]
    for k in (0,1):
        so=b/f'new-{k}.so';assert b'There are no relocations' in run(['readelf','-Wr',so]);static=analyze(so,count,names);g,eh=check_guard(b,so,k)
        results.append(dict(order=k,static=static,guard=g,library_sha256=sha(so.read_bytes()),consumer_sha256=eh))
    guarded=all(t['guard']['status']=='PASS' for t in results);gate=all(t['static']['entries'][ENTRY]['old_16KiB_engineering_bound_pass'] for t in results)
    # Actual ordinary host timings are explicitly diagnostic when the strict
    # stack gate holds. Same legacy C caller and fixed historical corpus.
    prefix=ccode(root,rr).split('struct row{uInt',1)[0];bc=b/'bench.c';bc.write_text(prefix+HARNESS);run(['gcc','-m64','-O2','-fno-builtin','-fPIC','-shared',bc,'-o',b/'original-bench.so'])
    schedules=[['C','NEW','NEW','C'],['NEW','C','C','NEW'],['OLD','NEW','NEW','OLD'],['NEW','OLD','OLD','NEW'],['V3','NEW','NEW','V3'],['NEW','V3','V3','NEW']];trials=[]
    for block,order in enumerate(schedules):
        for i,arm in enumerate(order):
            out=run([sys.executable,__file__,'--build',b,'--worker',arm],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'})
            trials.append(dict(block=block,position=i,**json.loads(out)))
    groups={}
    for arm in ('C','OLD','V3'):
        blocks=[i for i,s in enumerate(schedules) if arm in s];gt=[t for t in trials if t['block'] in blocks]
        ca=[t for t in gt if t['arm']==arm];na=[t for t in gt if t['arm']=='NEW'];assert len(ca)==len(na)==4
        cold=[statistics.median([t['cold_first_ns_per_call'] for t in r]) for r in (ca,na)];hot=[statistics.median([t['median_hot_ns_per_call'] for t in r]) for r in (ca,na)]
        groups[arm]=dict(cold_ns_per_call_baseline_new=cold,hot_ns_per_call_baseline_new=hot,cold_baseline_over_new=cold[0]/cold[1],hot_baseline_over_new=hot[0]/hot[1])
    # Fold proof: 2^16 = 65521+15. First fold <= 65535*16
    # and second <= 65535+15*15; one subtraction is sufficient.
    assert 65536%65521==15 and 65535*16==1048560 and 1048560>>16==15 and 65535+15*15==65760<2*65521
    proof_rows=0
    for hi in range(65536):
        for lo in (0,1,65520,65521,65535,(-hi*15)%65521):
            x=lo+(hi<<16);f0=lo+hi*15;f1=(f0&65535)+15*(f0>>16);r=f1-65521 if f1>=65521 else f1
            assert 0<=r<65521 and r==x%65521;proof_rows+=1
    nmax=5552;worst_a=65535+255*nmax;worst_b=(nmax+1)*65535+255*nmax*(nmax+1)//2;over=(nmax+2)*65535+255*(nmax+1)*(nmax+2)//2
    assert worst_a<M32 and worst_b<=M32<over
    out=dict(status='PASS' if gate and guarded else 'HOLD',scope='one alternate same-name anonymous numerical checksum value; no actual codec/kernel/file/network/security',historical_rows=len(rr),extra_boundary_rows=len(extras),new_native_calls=2*len(allrows),old_native_calls=len(allrows),v3_native_calls=len(allrows),prior_v3_receipt_sha256=sha(V3_REPORT.read_bytes()),prior_v3_object_sha256=sha(batchobj.read_bytes()),new_split_checks=split,new_original_C_profiles=profiles,transcript_sha256=sha(hist),extra_transcript_sha256=sha(transcript[len(hist):]),full_transcript_sha256=sha(transcript),prior_strict_pass_receipt_sha256=sha(CURRENT.read_bytes()),prior_native_object_sha256=oldrec['native_object_sha256'],source_sha256=sha(src),native_object_sha256=sha(pairs[1][0].read_bytes()),typed_relocations=0,prior_provider_object_sha256=sha(pairs[2][0].read_bytes()),invalid_no_write_calls=bad,null_empty_calls=empty,poison_suffix_calls=poison,compiled_mutants=mutations,standalone_new_no_imports=True,results=results,guarded_host_pass=guarded,old_engineering_gate_pass=gate,modular_fold_mathematics={"identity":"65536 mod 65521 = 15","fold1_max":1048560,"fold2_upper_bound":65760,"one_subtraction":True,"python_boundary_checks":proof_rows,"join_invariant":"A and B each at most 65535; exactly bits0..15 and32..47"},packed_a_max=worst_a,packed_b_max=worst_b,forbidden_NMAX_plus_one_max=over,matched_timed_and_warm_calls=sum(t['checked_calls'] for t in trials),timing_groups=groups,timing_trials=trials,timing_diagnostic_only=not(gate and guarded),timing_corpus_rows=len(rr),timing_harness_sha256=sha(bc.read_bytes()),cold_definition='first corpus sweep in fresh process after dlopen/corpus preparation; not flushed physical cache',live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':out['status'],'rows':len(allrows),'guards':[t['guard'] for t in results],'entries':[t['static']['entries'][ENTRY] for t in results],'timing_groups':groups}))
if __name__=='__main__':main()
