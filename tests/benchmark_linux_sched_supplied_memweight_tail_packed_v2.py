#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first anonymous supplied byte bitcount common-caller cost."""
import argparse,ctypes as C,json,os,statistics,struct,sys,time,hashlib
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,MAX
from test_linux_sched_supplied_memweight_tail_packed_v2 import N,rows,byte,native
HARNESS=r'''
#include <stdint.h>
typedef uint64_t (*fptr)(const void*,size_t);
typedef struct{const void *p;size_t n;uint64_t want;} bench_row;
uint64_t original_value(const void*p,size_t n){return memweight(p,n);}
uint64_t bench(fptr f,const bench_row*rows,size_t count){
 uint64_t sum=0;for(size_t j=0;j<count;j++){const bench_row*r=&rows[j];uint64_t x=f(r->p,r->n);if(x!=r->want)__builtin_trap();sum+=x;}return sum;
}
'''
class Row(C.Structure):_fields_=[('p',C.c_void_p),('n',C.c_size_t),('want',C.c_uint64)]
def prep():
 rr=[];keep=[];total=0;h=hashlib.sha256()
 for n,o,m,s in rows():
  d=bytes(byte(n,i,m,s) for i in range(n));v=sum(x.bit_count() for x in d);x=C.create_string_buffer(b'\x91'*(8+o)+d+b'\xf5'*16);keep.append((x,sha(bytes(x))));rr.append(Row(C.addressof(x)+8+o,n,v));total=(total+v)&MAX;h.update(struct.pack('<I',v))
 return keep,(Row*len(rr))(*rr),total,h.hexdigest()
def worker(b,label):
 keep,rr,total,tr=prep();lib=C.CDLL(str(b/'bench.so'))
 if label=='C':f=lib.original_value
 else:f=native(C.CDLL(str(b/({'OLD':'old-0','NEW':'new-0'}[label]+'.so'))))
 bench=lib.bench;bench.argtypes=[C.c_void_p,C.POINTER(Row),C.c_size_t];bench.restype=C.c_uint64;p=C.cast(f,C.c_void_p);vals=[]
 for _ in range(3):
  t=time.perf_counter_ns();z=bench(p,rr,len(rr));dt=time.perf_counter_ns()-t;assert z==total;vals.append(dt/len(rr))
 assert all(sha(bytes(x))==v for x,v in keep)
 return dict(label=label,first_ns_per_call=vals[0],hot_ns_per_call=vals[1:],median_hot_ns_per_call=statistics.median(vals[1:]),checked_calls=len(rr)*3,rows=len(rr),transcript_sha256=tr)
def main():
 p=argparse.ArgumentParser();p.add_argument('--build',type=Path,required=True);p.add_argument('--worker',choices=('C','OLD','NEW'));a=p.parse_args();b=a.build.resolve()
 rec=json.loads((b/'receipt.json').read_bytes());assert rec['status']=='PASS' and rec['strict_first'] and all(all(z['old_16KiB_engineering_bound_pass'] for z in x['static']['entries'].values()) and sha((b/f'{n}-{i}.so').read_bytes())==x['library_sha256'] for n,v in rec['static'].items() for i,x in enumerate(v))
 if a.worker:print(json.dumps(worker(b,a.worker)));return
 cp=(b/'original.c').read_text();prefix=cp.split('struct row {unsigned n,off,mode,seed;};',1)[0];bc=b/'bench.c';bc.write_text(prefix+HARNESS);run(['gcc','-m64','-O2','-fno-builtin','-fno-strict-aliasing','-fPIC','-shared',bc,'-o',b/'bench.so'])
 trials=[];groups={}
 for X in ('C','OLD'):
  tt=[]
  for j,n in enumerate([X,'NEW','NEW',X,'NEW',X,X,'NEW']):
   t=json.loads(run([sys.executable,__file__,'--build',b,'--worker',n],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'}));assert t['transcript_sha256']==rec['full_transcript_sha256'];tt.append(dict(pair=X,position=j,**t))
  trials+=tt;a0=[t for t in tt if t['label']==X];a1=[t for t in tt if t['label']=='NEW']
  groups[X]={k:[statistics.median([x[k] for x in ar]) for ar in (a0,a1)] for k in ('first_ns_per_call','median_hot_ns_per_call')}
 rec.update(timing_groups=groups,timing_trials=trials,matched_timed_calls=sum(t['checked_calls'] for t in trials),timing_harness_sha256=sha(bc.read_bytes()),timing_rows=trials[0]['rows'],timing_scope='all original anonymous bytes; real original LP64 C valid domain, native checks retained; actual i386 original correctness separate; common checked caller, first pass fresh process not physical cache flush')
 (b/'receipt-with-cost.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n');print(json.dumps(groups))
if __name__=='__main__':main()
