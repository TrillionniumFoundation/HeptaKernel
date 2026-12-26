#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous derived capacity oracle versus strict standalone HIA candidates."""
import argparse,ctypes as C,json,os,statistics,sys,time,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,MAX
from test_linux_sched_supplied_numeric_lines_capacity_grouped_v2 import N,groups,model,native
HARNESS=r'''
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint64_t (*fptr)(const void*,size_t,void*,size_t);
typedef struct{uint64_t x[6],want[2];size_t n;} bench_row;
/* Derived ordinary capacity oracle only, not an independent original kernel function.
 * Exact original formatting is tested separately on each historical threshold. */
uint64_t derived_capacity(const void*in,size_t len,void*out,size_t ol){
 uint64_t total=0;const uint64_t*p=in;
 for(size_t j=0;j<len/8;j++){uint64_t v=p[j],d=1;while(v>=10){v/=10;d++;}total+=20+(d>8?d:8);}
 uint64_t y[2]={total,total+1};memcpy(out,y,16);return 0;
}
uint64_t bench(fptr f,const bench_row*rows,size_t count){
 uint64_t sum=0;for(size_t j=0;j<count;j++){const bench_row*r=rows+j;unsigned char y[32];for(unsigned k=0;k<8;k++)y[k]=y[k+24]=0x91;
 if(f(r->x,r->n,y+8,16)||memcmp(y+8,r->want,16))__builtin_trap();
 for(unsigned k=0;k<8;k++)if(y[k]!=0x91||y[k+24]!=0x91)__builtin_trap();sum+=r->want[0]+r->want[1];}return sum;
}
'''
class Row(C.Structure):_fields_=[('x',C.c_uint64*6),('want',C.c_uint64*2),('n',C.c_size_t)]
def prep():
 rr=[];total=0
 for labels,literal,ref,rows in groups():
  for x in rows:
   want=model(x);rr.append(Row((C.c_uint64*6)(*x,*([0]*(6-len(x)))),(C.c_uint64*2)(*want),8*len(x)));total=(total+sum(want))&MAX
 return (Row*len(rr))(*rr),total
def worker(b,label):
 rr,total=prep();before=bytes(rr);lib=C.CDLL(str(b/'bench.so'));f=lib.derived_capacity if label=='C' else native(b/({'OLD':'old-0','NEW':'new-0'}[label]+'.so'))
 bench=lib.bench;bench.argtypes=[C.c_void_p,C.POINTER(Row),C.c_size_t];bench.restype=C.c_uint64;p=C.cast(f,C.c_void_p);vals=[]
 # Enough repetitions to reduce very-small-corpus timer noise; identical work in all arms.
 for _ in range(5):
  t=time.perf_counter_ns()
  for i in range(16):assert bench(p,rr,len(rr))==total
  dt=time.perf_counter_ns()-t;vals.append(dt/(len(rr)*16))
 assert bytes(rr)==before;return dict(label=label,first_ns_per_call=vals[0],hot_ns_per_call=vals[1:],median_hot_ns_per_call=statistics.median(vals[1:]),checked_calls=len(rr)*5*16,rows=len(rr),corpus_sha256=sha(before))
def main():
 p=argparse.ArgumentParser();p.add_argument('--build',type=Path,required=True);p.add_argument('--worker',choices=('C','OLD','NEW'));a=p.parse_args();b=a.build.resolve()
 rec=json.loads((b/'receipt.json').read_bytes());assert rec['status']=='PASS_STANDALONE_DERIVED_ONLY' and rec['strict_first'] and rec['full_native_formatter_HOLD'] and not rec['actual_full_native_formatter_calls'] and all(all(z['old_16KiB_engineering_bound_pass'] for z in x['static']['entries'].values()) and sha((b/f'{n}-{i}.so').read_bytes())==x['library_sha256'] for n,v in rec['standalone_static'].items() for i,x in enumerate(v))
 if a.worker:print(json.dumps(worker(b,a.worker)));return
 bc=b/'bench.c';bc.write_text(HARNESS);run(['gcc','-m64','-O2','-fno-builtin','-fPIC','-shared',bc,'-o',b/'bench.so'])
 trials=[];pairs={}
 for X in ('C','OLD'):
  tt=[]
  for j,n in enumerate([X,'NEW','NEW',X,'NEW',X,X,'NEW']):
   t=json.loads(run([sys.executable,__file__,'--build',b,'--worker',n],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'}));assert t['rows']==rec['historical_capacity_rows'];tt.append(dict(pair=X,position=j,**t))
  assert len({x['corpus_sha256'] for x in tt})==1;trials+=tt;a0=[t for t in tt if t['label']==X];a1=[t for t in tt if t['label']=='NEW']
  pairs[X]={k:[statistics.median([x[k] for x in ar]) for ar in (a0,a1)] for k in ('first_ns_per_call','median_hot_ns_per_call')}
 rec.update(timing_groups=pairs,timing_trials=trials,matched_timed_calls=sum(t['checked_calls'] for t in trials),timing_harness_sha256=sha(bc.read_bytes()),timing_rows=trials[0]['rows'],timing_scope='all original anonymous derived capacity profiles; C direct derived mathematical oracle, not original independent Linux C function; original actual formatter C correctness tested separately; no actual native full formatter graph; common checked caller, fresh process first 16 sweeps not physical cache flush')
 (b/'receipt-with-cost.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n');print(json.dumps(pairs))
if __name__=='__main__':main()
