#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One fixed read/write numerical alternative with unchanged stack threshold."""
import argparse,json,subprocess,importlib.util
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_supplied_word_vector_shift_v1_native import ROOT,N,LOCK,UA,IMP,width,extent,valid,model,by,cases,native,call
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
from test_linux_sched_supplied_word_vector_shift_stack_v1 import guard_rows,run_guard,HOST
PRIOR=ROOT/'validation/native-linux-sched-supplied-word-vector-shift-v1-20261224/receipt.json'
GUARD=ROOT/'validation/native-linux-sched-supplied-word-vector-shift-stack-v1-20261224/receipt.json'
DIAG=ROOT/'validation/native-linux-sched-supplied-word-vector-shift-stack-diagnostic-v1-20261224/receipt.json'
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','source-bundle','build'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    lock=json.loads(LOCK.read_text());oldr=json.loads(PRIOR.read_text());oldg=json.loads(GUARD.read_text());diag=json.loads(DIAG.read_text())
    assert oldg['status']=='HOLD' and all(x['actual_guard']['exit']==-11 for x in oldg['results']) and diag['status']=='HOLD' and diag['non_acceptance_diagnostic']
    old=(ROOT/'src'/(N+'.hepta')).read_bytes();alt=(ROOT/'src'/(N.replace('_v1','_stack_alt_v1')+'.hepta')).read_bytes();assert sha(old)==oldr['source_sha256']
    spec=importlib.util.spec_from_file_location('author',ROOT/'tools/author_linux_sched_supplied_word_vector_shift_alt_v1.py');author=importlib.util.module_from_spec(spec);spec.loader.exec_module(author);assert alt==author.generate(old)
    ua=(root/UA).read_bytes();d=lock['paths'][UA];assert (len(ua),sha(ua),blob(ua))==(d['bytes'],d['sha256'],d['blob'])
    pairs=[[compile_hia(co,x,b,k+'-'+z,imp) for z in ('a','b')] for x,k,imp in ((old,'old',IMP),(alt,'alt',{}),(ua,'ua',{}))]
    assert all(a.read_bytes()==c.read_bytes() for a,c in pairs) and sha(pairs[0][0].read_bytes())==oldr['native_object_sha256'] and sha(pairs[2][0].read_bytes())==oldr['provider_object_sha256']
    oldfs=[native(linked([pairs[0][0],pairs[2][0]],b,'old-a')),native(linked([pairs[2][1],pairs[0][1]],b,'old-b'))]
    altfs=[native(linked([pairs[1][0]],b,'alt-a')),native(linked([pairs[1][1]],b,'alt-b'))]
    rr=cases();digests={32:bytearray(),64:bytearray()}
    for j,(n,s,m,p0,k) in enumerate(rr):
        assert valid(n,s,m);v=bytes(by(i,p0,k) for i in range(extent(n,m)));d0=model(v,n,s,m);digests[width(m)]+=d0
        assert all(call(f,v,n,s,m,j%8)==(0,d0) for f in oldfs+altfs)
    digests={str(w):sha(v) for w,v in digests.items()}
    for w,d0 in digests.items():assert d0==oldr['original_profiles'][w+'-O0']['output_sha256']
    invalid=no_read=0
    for f in altfs:
        for m in range(4):
            w=width(m)
            for n in (0,1,w,w+1,32768):
                size=extent(n,m);v=b'\xff'*size;lim=(n+w-1)//w
                for s in ((lim+1)*w,(lim+2)*w,0xffffffff):
                    assert call(f,v,n,s,m)==(ERR,None);invalid+=1
                import ctypes as C
                for s in (lim*w,lim*w+w-1):
                    out=C.create_string_buffer(b'\x83'*(size+16));assert f(None,size,n,(s<<2)|m,C.addressof(out)+8,size)==0 and out.raw[:8]==b'\x83'*8 and out.raw[8:8+size]==b'\0'*size and out.raw[8+size:16+size]==b'\x83'*8;no_read+=1
            for n in (32769,MAX):assert call(f,b'',n,0,m)==(ERR,None);invalid+=1
            assert call(f,b'',0,0,m,config=1<<34)==(ERR,None);invalid+=1
            v=b'\xff'*(w//8)
            for il,ol in ((0,len(v)),(len(v)-1,len(v)),(len(v)+1,len(v)),(MAX,len(v)),(len(v),0),(len(v),len(v)-1),(len(v),len(v)+1),(len(v),MAX)):
                assert f(None,il,w,m,None,ol)==ERR;invalid+=1
                assert call(f,v,w,0,m,il=il,ol=ol)==(ERR,None);invalid+=1
    dup=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'duplicate.so'),str(pairs[0][0]),str(pairs[1][0]),str(pairs[2][0])],capture_output=True);assert dup.returncode and b'multiple definition' in dup.stderr
    muts=[]
    for tag,oldpart,newpart in [('wrong-read-byte-shift',b'eight_read:u64 = const() {"value":8}',b'eight_read:u64 = const() {"value":7}'),('wrong-write-byte-shift',b'eight_write:u64 = const() {"value":8}',b'eight_write:u64 = const() {"value":7}')]:
        ms=alt.replace(oldpart,newpart);assert ms!=alt;mo=compile_hia(co,ms,b,tag,{});f=native(linked([mo],b,tag));v=bytes.fromhex('12345678');assert call(f,v,32,0,0)!=(0,model(v,32,0,0));muts.append(tag)
    rows,header=guard_rows(b);assert sha(header.read_bytes())==oldg['guard_rows_sha256']
    names,count=names_count([alt]);guards=[]
    for k in ('a','b'):
        so=b/f'alt-{k}.so'
        try:static=analyze(so,count,names)
        except AssertionError as e:static={'status':'HOLD','reason':str(e)}
        g,eh=run_guard(b,so,rows,k);gate=static.get('entries',{}).get('native_'+N,{}).get('old_16KiB_engineering_bound_pass',False)
        guards.append(dict(link=k,static=static,old_engineering_gate_pass=gate,actual_guard=g,consumer_sha256=eh,library_sha256=sha(so.read_bytes())))
    rec=dict(status='PASS' if all(g['old_engineering_gate_pass'] and g['actual_guard']['status']=='PASS' for g in guards) else 'HOLD',scope='one same-ABI anonymous numerical disjoint copied word-vector structural read/write alternative; no actual bitmap, resource, permission, hardware or state',comparison_rows=len(rr),old_native_calls=2*len(rr),alt_native_calls=2*len(rr),original_C_transcript_digests=digests,new_original_C_rows=0,new_unique_provider_rows=0,old_numerical_receipt_sha256=sha(PRIOR.read_bytes()),old_16KiB_guard_receipt_sha256=sha(GUARD.read_bytes()),old_non_acceptance_diagnostic_receipt_sha256=sha(DIAG.read_bytes()),old_source_sha256=sha(old),old_object_sha256=sha(pairs[0][0].read_bytes()),alt_source_sha256=sha(alt),alt_object_sha256=sha(pairs[1][0].read_bytes()),alt_relocations=0,old_graph_HOLD_retained=True,duplicate_same_ABI_link_refused=True,invalid_alt_no_write_calls=invalid,valid_off_eq_lim_null_input_no_read_calls=no_read,compiled_mutants=muts,guard_rows_sha256=sha(header.read_bytes()),guards=guards,live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':rec['status'],'rows':len(rr),'guards':[(g['actual_guard'],g['static'].get('entries',{}).get('native_'+N),g['static'].get('reason')) for g in guards]},sort_keys=True))
if __name__=='__main__':main()
