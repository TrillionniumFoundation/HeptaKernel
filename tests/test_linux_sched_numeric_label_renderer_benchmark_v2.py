#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small counterbalanced ordinary user-space native formatter benchmark; no kernel runtime."""
import argparse,ctypes as C,itertools,json,random,statistics,struct,time
from pathlib import Path
from test_linux_sched_nice_values_v1_native import PIN,MAX,sha,blob,run
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from test_linux_sched_stat_tick_line_v1_native import LOCK
from test_linux_sched_meminfo_category_summary_v2_native import ROOT,LABELS,LABELS4,LABELS5,LITERALS,LITERALS4,LITERALS5,line_model,line4,line5
V3='linux_sched_meminfo_decimal_lines_v3';V4='linux_sched_meminfo_decimal_lines_v4';V5='linux_sched_meminfo_decimal_lines_v5'
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True);p.add_argument('--iterations',type=int,default=4096);p.add_argument('--rounds',type=int,default=12);a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED';ids={};dep=[]
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);obj=compile_hia(co,z,b,n,e['relocs']);assert sha(obj.read_bytes())==e['object_sha256'];dep.append(obj);ids[n]={'source':sha(z),'object':sha(obj.read_bytes())}
    libs=[];fs=[]
    for n,v in ((V3,1),(V4,2),(V5,3)):
        src=(ROOT/'src'/(n+'.hepta')).read_bytes();o=compile_hia(co,src,b,n,{'native_linux_seq_put_decimal_ull_width_v1':1,'native_linux_seq_write_values_v1':1});ids[n]={'source':sha(src),'object':sha(o.read_bytes())};r=json.loads((ROOT/'validation'/f'native-linux-sched-meminfo-category-summary-v{v}-20261224'/'receipt.json').read_text());assert ids[n]==r['provider_identities'][n]
        lib=linked([o,*dep],b,n);libs.append(lib);f=getattr(lib,'native_'+n);f.argtypes=[C.c_void_p,C.c_size_t]*2;f.restype=C.c_uint64;fs.append(f)
    wrapper=b/'loop.c';wrapper.write_text("""
#include <stdint.h>
#include <stddef.h>
typedef uint64_t (*fn)(const void*,size_t,void*,size_t);
uint64_t repeat(fn f,const unsigned char*rows,size_t stride,size_t n,unsigned char*out,size_t cap,size_t times) {
 uint64_t sum=0; size_t j=0;
 for(size_t i=0;i<times;i++){
  sum+=f(rows+j*stride,stride,out,cap);
  if(++j==n)j=0;
 }
 return sum;
}
""");so=b/'loop.so';run(['cc','-shared','-fPIC','-O2',wrapper,'-o',so]);repeat=C.CDLL(str(so)).repeat;repeat.argtypes=[C.c_void_p,C.c_void_p,C.c_size_t,C.c_size_t,C.c_void_p,C.c_size_t,C.c_size_t];repeat.restype=C.c_uint64
    rng=random.Random(0x2322);cells=[];nrows=32;iterations=a.iterations;rounds=a.rounds;assert iterations%32==0 and iterations>0 and rounds>=6 and rounds%6==0;checks=0
    for labels,literal,reference in ((LABELS4,LITERALS4,line4),(LABELS5,LITERALS5,line5),(LABELS,LITERALS,line_model)):
        n=len(labels);rows=[(0,)*n,(MAX,)*n]+[tuple(rng.randrange(1<<64) for _ in labels) for _ in range(nrows-2)];raw=[struct.pack('<'+'Q'*n,*z)+literal for z in rows];stride=len(raw[0]);input=C.create_string_buffer(b''.join(raw));i0=bytes(input)
        for cap in (0,64,40*n+1):
            out=C.create_string_buffer(b'\x91'*cap+b'\x61'*16);expected=[]
            for z,r in zip(rows,raw):
                want=reference(z,cap);expected.append(want[0]);i=C.create_string_buffer(r)
                for f in fs:
                    C.memset(C.addressof(out),0x91,cap);assert f(C.addressof(i),stride,C.addressof(out),cap)==want[0] and bytes(out)[:cap]==want[1] and bytes(out)[cap:cap+16]==b'\x61'*16
                checks+=1
            expected_sum=sum(expected)*(iterations//nrows)
            def runone(k):
                C.memset(C.addressof(out),0x91,cap);t=time.perf_counter_ns();x=repeat(C.cast(fs[k],C.c_void_p),C.addressof(input),stride,nrows,C.addressof(out),cap,iterations);dt=time.perf_counter_ns()-t
                assert x==expected_sum and bytes(input)==i0 and bytes(out)[cap:cap+16]==b'\x61'*16;return dt
            runone(0);runone(1);runone(2)
            paired=[]
            orders=list(itertools.permutations(range(3)))
            for j in range(rounds):
                order=orders[(j+n+cap)%6];d={}
                for k in order:d[k]=runone(k)
                paired.append({'order':[[V3,V4,V5][k] for k in order],'v3_ns':d[0],'v4_ns':d[1],'v5_ns':d[2]})
            ratios4=[v['v4_ns']/v['v3_ns'] for v in paired];ratios5=[v['v5_ns']/v['v3_ns'] for v in paired];ratios54=[v['v5_ns']/v['v4_ns'] for v in paired];cells.append(dict(fields=n,capacity=cap,median_v4_over_v3=statistics.median(ratios4),median_v5_over_v3=statistics.median(ratios5),median_v5_over_v4=statistics.median(ratios54),pairs=paired))
    summary=dict(status='PASS',scope='ordinary fixed native formatter same-host benchmark; no live kernel or deployment',compiler_sha256=PIN,provider_identities=ids,iterations_per_round=iterations,rounds=rounds,rows=nrows,output_checks=checks,cells=cells,live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in summary.items() if k!='cells'}));print([(x['fields'],x['capacity'],round(x['median_v4_over_v3'],4),round(x['median_v5_over_v3'],4),round(x['median_v5_over_v4'],4)) for x in cells])
if __name__=='__main__':main()
