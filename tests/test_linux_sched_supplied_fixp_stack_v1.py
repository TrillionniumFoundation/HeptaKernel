#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual host stack checks only for explicitly supplied integer math."""
import argparse,json,re,subprocess,importlib.util,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,ERR,MAX
from test_linux_sched_supplied_fixp_degree_v1_native import ROOT,N as DEG,H,DIV,UA,LOCK as DEG_LOCK,IMP as DEG_IMP,model as degree_model,LO,HI
from test_linux_sched_supplied_fixp_rad_v1_native import N as RAD,LOCK as RAD_LOCK,SDIV,IMP as RAD_IMP,math_model
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
HOST=ROOT/'tests/fixtures/linux_sched_supplied_fixp_stack_v1/guard.c'
def receipt(n):return ROOT/('validation/native-linux-sched-supplied-fixp-'+n+'-v1-20261224/receipt.json')
def mkrows(tab):
    ds=[];rs=[]
    for d in [LO,LO+1,-721,-360,-270,-180,-90,-1,0,1,30,89,90,179,180,270,359,360,721,HI-90,HI-89,HI,LO-1,HI+1]:
        for m in range(4):
            good=LO<=d<=HI and not(m&1 and d>HI-90)
            ds.append((d,m,4,0 if good else ERR,degree_model(tab,d,m)&0xffffffff if good else 0))
    ds.extend([(0,4,4,ERR,0),(0,MAX,4,ERR,0),(0,0,3,ERR,0),(0,0,5,ERR,0)])
    triples=[(r,tp,m) for tp in (360,719,720,721,1024,262144) for r in (0,1,tp//4,tp-1,tp,2*tp,0xffffffff,11930465) for m in (0,1)]
    triples.extend([(0,359,0),(0,0,0),(0,262145,0),(0,360,2),(1<<32,360,1),(0,1<<32,0),(0,360,MAX)])
    for x,tp,m in triples:
        if 0<=x<=0xffffffff and 360<=tp<=262144 and m<=1:
            v,n,v1,v2,*_=math_model(tab,x,tp,m);good=LO<=v<=HI
            rs.append((x,tp,m,24,8,4,0 if good else ERR,1,v1&0xffffffff,v2&0xffffffff,n&0xffffffff))
        else:rs.append((x,tp,m,24,8,4,ERR,0,0,0,0))
    rs.extend([(0,360,0,23,8,4,ERR,0,0,0,0),(0,360,0,24,7,4,ERR,0,0,0,0),(0,360,0,24,8,3,ERR,0,0,0,0)])
    assert len(rs)*24<=4096
    return ds,rs
def emit(b,ds,rs):
    d='struct degree{int64_t x;uint64_t mode;size_t len;uint64_t rc;uint32_t value;};\nstatic const struct degree degrees[]={'+','.join('{%d,%dULL,%d,%dULL,%dU}'%x for x in ds)+'};\n'
    d+='struct radrow{uint64_t x,tp,mode;size_t il,sl,ol;uint64_t rc;unsigned written;uint32_t v1,v2,value;};\nstatic const struct radrow rad[]={'+','.join('{%dULL,%dULL,%dULL,%d,%d,%d,%dULL,%d,%dU,%dU,%dU}'%x for x in rs)+'};\n'
    p=b/'rows.h';p.write_text(d);return p
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','degree-bundle','rad-bundle','build'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    dr=a.degree_bundle.resolve();rr=a.rad_bundle.resolve();ld=json.loads(DEG_LOCK.read_text());lr=json.loads(RAD_LOCK.read_text())
    for root,names in ((dr,ld['paths']),(rr,lr['paths'])):
        for n,d in names.items():
            x=(root/n).read_bytes();assert(len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    spec=importlib.util.spec_from_file_location('author',ROOT/'tools/author_linux_sched_supplied_fixp_degree_v1.py');author=importlib.util.module_from_spec(spec);spec.loader.exec_module(author);tab=author.values((dr/H).read_bytes())
    ds,rs=mkrows(tab);header=emit(b,ds,rs)
    pd,pr=[json.loads(receipt(n).read_text()) for n in ('degree','rad')]
    deg=(ROOT/'src'/(DEG+'.hepta')).read_bytes();rad=(ROOT/'src'/(RAD+'.hepta')).read_bytes()
    assert sha(deg)==pd['source_sha256'] and sha(rad)==pr['source_sha256']
    div=(dr/DIV).read_bytes();ua=(dr/UA).read_bytes();sd=(rr/SDIV).read_bytes()
    raw=[(deg,'degree',DEG_IMP,pd['native_object_sha256']),(rad,'rad',RAD_IMP,pr['native_object_sha256']),(div,'div',{},pd['providers'][DIV]),(ua,'unaligned',{},pd['providers'][UA]),(sd,'signeddiv',{},lr['provider']['object_sha256'])]
    pairs=[]
    for s,k,imp,obj in raw:
        q=[compile_hia(co,s,b,k+'-'+z,imp) for z in ('a','b')]
        assert q[0].read_bytes()==q[1].read_bytes() and sha(q[0].read_bytes())==obj;pairs.append(q)
    results=[]
    for n,indices,extra in [('degree',[0,2,3],[]),('rad',[1,0,2,4,3],['-DRAD'])]:
        names,count=names_count([raw[j][0] for j in indices])
        for order in (0,1):
            ids=indices if order==0 else indices[::-1];so=b/f'{n}-{order}.so'
            run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*[pairs[j][order] for j in ids]])
            assert b'There are no relocations' in run(['readelf','-Wr',so])
            try:static=analyze(so,count,names)
            except AssertionError as e:static={'status':'HOLD','reason':str(e)}
            exe=b/f'guard-{n}-{order}';run(['gcc','-O2','-pthread','-Wall','-Wextra','-I'+str(b),*extra,HOST,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe])
            for entry in ([DEG] if n=='degree' else [DEG,RAD]):assert re.search(rb'\bU native_'+entry.encode()+rb'$',run(['nm','-D',exe]),re.M)
            proc=subprocess.run([str(exe)],capture_output=True,timeout=30)
            if proc.returncode:guard={'status':'ACTUAL_HOST_GUARD_HOLD','exit':proc.returncode,'stderr_sha256':sha(proc.stderr),'stderr':proc.stderr.decode(errors='replace')}
            else:
                guard=json.loads(proc.stdout);assert guard=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'degree_calls':len(ds),'rad_calls':len(rs) if n=='rad' else 0,'stack_guard_faults':2,'input_guard_faults':2}
            results.append(dict(group=n,order=order,static=static,guard=guard,library_sha256=sha(so.read_bytes()),consumer_sha256=sha(exe.read_bytes())))
    out=dict(status='HOLD',guarded_host_pass=all(r['guard']['status']=='PASS' for r in results),old_engineering_gate_pass=False,scope='anonymous supplied integer fixed-point values only, isolated user mode host guard; no signal/navigation/device/control or live state',results=results,degree_rows=len(ds),rad_rows=len(rs),generated_guard_rows_sha256=sha(header.read_bytes()),guard_source_sha256=sha(HOST.read_bytes()),prior_receipts={n:sha(receipt(n).read_bytes()) for n in ('degree','rad')},live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps(out,sort_keys=True))
if __name__=='__main__':main()
