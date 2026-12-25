#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Only strictly qualified anonymous numerical rebind versus original local C."""
import argparse,ctypes as C,json,os,statistics,struct,sys,time,hashlib
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,MAX
from test_linux_sched_loadavg_n_three_horizon_const_frac_rebind_v1 import NAME,rows,model,original_source
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import export
HARNESS=r'''
typedef uint64_t (*fptr)(const void*,size_t,void*,size_t);
typedef struct {uint64_t in[5],want[3];} bench_row;
uint64_t original_value(const void*raw,size_t il,void*out,size_t ol){
 uint64_t x[5],y[3];memcpy(x,raw,40);oracle(x,y);memcpy(out,y,24);return 0;
}
uint64_t bench(fptr f,const bench_row*rows,size_t count){
 uint64_t sum=0;
 for(size_t j=0;j<count;j++){
  const bench_row*r=&rows[j];unsigned char y[40];for(unsigned k=0;k<8;k++)y[k]=y[k+32]=0x91;
  if(f(r->in,40,y+8,24)||memcmp(y+8,r->want,24))__builtin_trap();
  for(unsigned k=0;k<8;k++)if(y[k]!=0x91||y[k+32]!=0x91)__builtin_trap();
  sum+=r->want[0]+r->want[1]+r->want[2];
 }
 return sum;
}
'''
class Row(C.Structure):_fields_=[('inp',C.c_uint64*5),('want',C.c_uint64*3)]
def prep():
 rr=[];total=0;h=hashlib.sha256()
 for r in rows():
  v=model(r)[1];rr.append(Row((C.c_uint64*5)(*r),(C.c_uint64*3)(*v)));total=(total+sum(v))&MAX;h.update(struct.pack('<8Q',*r,*v))
 return (Row*len(rr))(*rr),total,h.hexdigest()
def worker(b,label):
 rr,total,tr=prep();lib=C.CDLL(str(b/'bench.so'))
 if label=='C':f=lib.original_value
 else:h=C.CDLL(str(b/'new-0.so'));f=export(h,NAME)
 bench=lib.bench;bench.argtypes=[C.c_void_p,C.POINTER(Row),C.c_size_t];bench.restype=C.c_uint64;p=C.cast(f,C.c_void_p);vals=[]
 for _ in range(5):
  t=time.perf_counter_ns();z=bench(p,rr,len(rr));dt=time.perf_counter_ns()-t;assert z==total;vals.append(dt/len(rr))
 return dict(label=label,first_ns_per_call=vals[0],hot_ns_per_call=vals[1:],median_hot_ns_per_call=statistics.median(vals[1:]),checked_calls=len(rr)*5,rows=len(rr),transcript_sha256=tr)
def main():
 p=argparse.ArgumentParser();p.add_argument('--build',type=Path,required=True);p.add_argument('--worker',choices=('C','NEW'));a=p.parse_args();b=a.build.resolve()
 rec=json.loads((b/'receipt.json').read_bytes());assert rec['status']=='PASS' and rec['strict_first'] and rec['old_graph_HOLD_not_executed'] and all(all(z['old_16KiB_engineering_bound_pass'] for z in x['static']['entries'].values()) and sha((b/f'new-{i}.so').read_bytes())==x['library_sha256'] for i,x in enumerate(rec['static']['new']))
 if a.worker:print(json.dumps(worker(b,a.worker)));return
 code=original_source();assert sha(code)==rec['original_local_c_sha256'];bc=b/'bench.c';bc.write_bytes(code+HARNESS.encode());run(['gcc','-m64','-O2','-fno-builtin','-fPIC','-shared',bc,'-o',b/'bench.so'])
 trials=[]
 for j,n in enumerate(['C','NEW','NEW','C','NEW','C','C','NEW']):
  t=json.loads(run([sys.executable,__file__,'--build',b,'--worker',n],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'}));assert t['transcript_sha256']==rec['transcript_sha256'];trials.append(dict(position=j,**t))
 a0=[t for t in trials if t['label']=='C'];a1=[t for t in trials if t['label']=='NEW']
 group={k:[statistics.median([x[k] for x in ar]) for ar in (a0,a1)] for k in ('first_ns_per_call','median_hot_ns_per_call')}
 rec.update(timing_groups={'C':group},timing_trials=trials,matched_timed_calls=sum(t['checked_calls'] for t in trials),timing_harness_sha256=sha(bc.read_bytes()),timing_rows=trials[0]['rows'],timing_scope='all original anonymous supplied input rows; only C/new strict graph; old graph HOLD never executed. Identical caller checks every result and guard; C assumes legal domain, HIA preflight retained; fresh first pass after load, not physical cache flush.')
 (b/'receipt-with-cost.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n');print(json.dumps(group))
if __name__=='__main__':main()
