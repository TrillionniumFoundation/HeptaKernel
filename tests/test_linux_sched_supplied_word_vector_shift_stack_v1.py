#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual guarded ordinary word-vector arithmetic on exact original candidate."""
import argparse,json,re,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_supplied_word_vector_shift_v1_native import ROOT,N,LOCK,UA,IMP,valid,width,extent,model
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
HOST=ROOT/'tests/fixtures/linux_sched_supplied_word_vector_shift_stack_v1/guard.c'
PRIOR=ROOT/'validation/native-linux-sched-supplied-word-vector-shift-v1-20261224/receipt.json'
def guard_rows(b):
    base=bytes((i*73+(i>>3)*17+17)&255 for i in range(4096));rr=[];expected=bytearray()
    for m in range(4):
        w=width(m)
        for n in (0,1,w-1,w,w+1,2*w+1,32767,32768):
            size=extent(n,m);lim=(n+w-1)//w
            for s in sorted({0,1,w-1,w,max(0,n-1),n,lim*w,lim*w+w-1}):
                if not valid(n,s,m):continue
                off=s//w;v=model(base[4096-size:],n,s,m);pos=len(expected);expected.extend(v)
                rr.append((n,(s<<2)|m,size,size,size,pos,0,int(off==lim)))
            rr.append((n,(((lim+1)*w)<<2)|m,size,size,size,0,ERR,1))
        size=w//8
        rr.extend([(w,m,size-1,size,size,0,ERR,1),(w,m,size,size+1,size,0,ERR,1)])
    p=b/'rows.h';p.write_text('static const struct row rows[]={'+','.join('{'+','.join(str(x)+'ULL' for x in r)+'}' for r in rr)+'};\nstatic const unsigned char expected[]={'+','.join(map(str,expected))+'};\n');return rr,p
def run_guard(b,so,rows,tag):
    exe=b/f'guard-{tag}';run(['gcc','-O2','-pthread','-Wall','-Wextra','-I'+str(b),HOST,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe]);assert re.search(rb'\bU native_'+N.encode()+rb'$',run(['nm','-D',exe]),re.M)
    proc=subprocess.run([str(exe)],capture_output=True,timeout=30)
    if proc.returncode:g={'status':'ACTUAL_HOST_GUARD_HOLD','exit':proc.returncode,'stderr':proc.stderr.decode(errors='replace')}
    else:g=json.loads(proc.stdout);assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'read_only_input_bytes':4096,'actual_calls':len(rows),'stack_guard_faults':2,'input_guard_faults':2,'read_only_input_write_faults':1}
    return g,sha(exe.read_bytes())
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','source-bundle','build'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    lock=json.loads(LOCK.read_text());prior=json.loads(PRIOR.read_text());s=(ROOT/'src'/(N+'.hepta')).read_bytes();assert sha(s)==prior['source_sha256']
    ua=(root/UA).read_bytes();d=lock['paths'][UA];assert (len(ua),sha(ua),blob(ua))==(d['bytes'],d['sha256'],d['blob'])
    pairs=[[compile_hia(co,x,b,k+'-'+z,imp) for z in ('a','b')] for x,k,imp in ((s,'caller',IMP),(ua,'ua',{}))]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and [sha(p[0].read_bytes()) for p in pairs]==[prior['native_object_sha256'],prior['provider_object_sha256']]
    names,nfn=names_count([s,ua]);rows,header=guard_rows(b);results=[]
    for order in (0,1):
        so=b/f'native-{order}.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*[p[order] for p in (pairs if order==0 else pairs[::-1])]])
        assert b'There are no relocations' in run(['readelf','-Wr',so])
        try:static=analyze(so,nfn,names)
        except AssertionError as e:static={'status':'HOLD','reason':str(e)}
        guard,consumer=run_guard(b,so,rows,str(order));gate=static.get('entries',{}).get('native_'+N,{}).get('old_16KiB_engineering_bound_pass',False)
        results.append(dict(order=order,static=static,old_engineering_gate_pass=gate,actual_guard=guard,consumer_sha256=consumer,library_sha256=sha(so.read_bytes())))
    rec=dict(status='PASS' if all(r['old_engineering_gate_pass'] and r['actual_guard']['status']=='PASS' for r in results) else 'HOLD',scope='exact existing anonymous disjoint word-vector mathematical values, isolated guarded host; no actual bitmap/resource/permissions/system or live state',prior_receipt_sha256=sha(PRIOR.read_bytes()),guard_source_sha256=sha(HOST.read_bytes()),guard_rows_sha256=sha(header.read_bytes()),new_original_C_rows=0,results=results,deployment=False,live_kernel_calls=0)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':rec['status'],'results':[(r['actual_guard'],r['static'].get('entries',{}).get('native_'+N),r['static'].get('reason')) for r in results]},sort_keys=True))
if __name__=='__main__':main()
