#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-qualified anonymous numerical recurrence cost only."""
import argparse,ctypes as C,json,os,statistics,struct,sys,time,hashlib
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,MAX
from test_linux_sched_calc_load_n_scalar_const_frac_v2 import NAME,rows,model,typed
from test_linux_sched_loadavg_values_lp64_v1_native import FIX
HARNESS=r'''
typedef uint64_t (*fptr)(uint64_t,uint64_t,uint64_t,uint32_t);
typedef struct{uint64_t load,exp,active;uint32_t count;uint64_t want;} bench_row;
uint64_t original_value(uint64_t a,uint64_t e,uint64_t b,uint32_t n){return calc_load_n(a,e,b,n);}
uint64_t bench(fptr f,const bench_row*rows,size_t count){
 uint64_t sum=0;
 for(size_t j=0;j<count;j++){
  const bench_row*r=&rows[j];uint64_t x=f(r->load,r->exp,r->active,r->count);
  if(x!=r->want)__builtin_trap();sum+=x;
 }
 return sum;
}
'''
class Row(C.Structure):_fields_=[('load',C.c_uint64),('exp',C.c_uint64),('active',C.c_uint64),('count',C.c_uint32),('want',C.c_uint64)]
def prep():
 rr=[];total=0;h=hashlib.sha256()
 for r in rows():
  v=model(*r);rr.append(Row(*r,v));total=(total+v)&MAX;h.update(struct.pack('<5Q',*r,v))
 return (Row*len(rr))(*rr),total,h.hexdigest()
def worker(b,label):
 rr,total,tr=prep();lib=C.CDLL(str(b/'bench.so'))
 if label=='C':f=lib.original_value
 else:h=C.CDLL(str(b/({'OLD':'old-0','NEW':'new-0'}[label]+'.so')));f=typed(h)
 bench=lib.bench;bench.argtypes=[C.c_void_p,C.POINTER(Row),C.c_size_t];bench.restype=C.c_uint64;p=C.cast(f,C.c_void_p);vals=[]
 for _ in range(5):
  t=time.perf_counter_ns();r=bench(p,rr,len(rr));dt=time.perf_counter_ns()-t;assert r==total;vals.append(dt/len(rr))
 return dict(label=label,first_ns_per_call=vals[0],hot_ns_per_call=vals[1:],median_hot_ns_per_call=statistics.median(vals[1:]),checked_calls=len(rr)*5,rows=len(rr),transcript_sha256=tr)
def main():
 p=argparse.ArgumentParser();p.add_argument('--build',type=Path,required=True);p.add_argument('--worker',choices=('C','OLD','NEW'));a=p.parse_args();b=a.build.resolve()
 rec=json.loads((b/'receipt.json').read_bytes());assert rec['status']=='PASS' and rec['strict_first'] and all(all(z['old_16KiB_engineering_bound_pass'] for z in x['static']['entries'].values()) and sha((b/f'{n}-{i}.so').read_bytes())==x['library_sha256'] for n,v in rec['static'].items() for i,x in enumerate(v))
 if a.worker:print(json.dumps(worker(b,a.worker)));return
 c=b'#include <stdint.h>\n#include <stddef.h>\ntypedef uint64_t u64;\n_Static_assert(sizeof(unsigned long)==8 && sizeof(unsigned int)==4,"LP64 only");\n'+(FIX/'loadavg.h').read_bytes()+(FIX/'functions.c').read_bytes()+HARNESS.encode()
 bc=b/'bench.c';bc.write_bytes(c);run(['gcc','-m64','-O2','-fno-builtin','-fPIC','-shared',bc,'-o',b/'bench.so'])
 trials=[];groups={}
 for X in ('C','OLD'):
  tt=[]
  for j,n in enumerate([X,'NEW','NEW',X,'NEW',X,X,'NEW']):
   t=json.loads(run([sys.executable,__file__,'--build',b,'--worker',n],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'}));assert t['transcript_sha256']==rec['transcript_sha256'];tt.append(dict(pair=X,position=j,**t))
  trials+=tt;a0=[t for t in tt if t['label']==X];a1=[t for t in tt if t['label']=='NEW']
  groups[X]={k:[statistics.median([x[k] for x in ar]) for ar in (a0,a1)] for k in ('first_ns_per_call','median_hot_ns_per_call')}
 rec.update(timing_groups=groups,timing_trials=trials,matched_timed_calls=sum(t['checked_calls'] for t in trials),timing_harness_sha256=sha(bc.read_bytes()),timing_rows=trials[0]['rows'],timing_scope='all original LP64 anonymous input rows; identical actual C caller and fixed native two-object typed graph; each result checked; first pass fresh process after load, not physical cache flush')
 (b/'receipt-with-cost.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n');print(json.dumps(groups))
if __name__=='__main__':main()
