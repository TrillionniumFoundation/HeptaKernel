#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-qualified anonymous numeric scalar masks: identical caller full LP64 formula corpus."""
import argparse,ctypes as C,json,os,statistics,struct,sys,time
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,MAX
import test_linux_sched_supplied_word_zero_masks_v1_native as word
WRAP=r'''
#include <stdint.h>
#include <string.h>
uint64_t original_value(uint64_t x,uint64_t mode,void*out,size_t len){
 const struct word_at_a_time c=WORD_AT_A_TIME_CONSTANTS;unsigned long data;
 unsigned long raw=has_zero(x,&data,&c),prep=(unsigned long)prep_zero_mask(x,data,&c);
 uint64_t vals[5]={raw,data,prep,0,UINT64_MAX};if(raw){unsigned long created=create_zero_mask(prep);vals[3]=created;vals[4]=find_zero(created);}
 memcpy(out,vals,40);return 0;
}
'''
BENCH=r'''
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint64_t (*fptr)(uint64_t,uint64_t,void*,size_t);
typedef struct{uint64_t x,mode,want[5];} bench_row;
uint64_t bench(fptr le,fptr be,const bench_row*rows,size_t count){
 uint64_t sum=0;fptr fs[2]={le,be};
 for(size_t j=0;j<count;j++){
  unsigned char y[56];for(unsigned k=0;k<8;k++)y[k]=y[k+48]=0x91;
  const bench_row*r=&rows[j];if(fs[r->mode>>1](r->x,r->mode,y+8,40))__builtin_trap();
  if(memcmp(y+8,r->want,40))__builtin_trap();
  for(unsigned k=0;k<8;k++)if(y[k]!=0x91||y[k+48]!=0x91)__builtin_trap();
  sum+=r->want[0]+r->want[4];
 }
 return sum;
}
'''
class Row(C.Structure):_fields_=[('x',C.c_uint64),('mode',C.c_uint64),('want',C.c_uint64*5)]
def prep():
 rr=[];total=0;dig={}
 for mode,key in [(1,'LE-64'),(3,'BE-64')]:
  stream=bytearray()
  for x in word.cases(64):
   v=word.model(x,mode);rr.append(Row(x,mode,(C.c_uint64*5)(*v)));stream.extend(struct.pack('<5Q',*v));total=(total+v[0]+v[4])&MAX
  dig[key]=sha(stream)
 return (Row*len(rr))(*rr),total,dig
def worker(b,label):
 rows,total,dig=prep();lib=C.CDLL(str(b/'bench.so'))
 if label=='C':
  le=C.CDLL(str(b/'original-bench-LE.so'));be=C.CDLL(str(b/'original-bench-BE.so'));f,g=le.original_value,be.original_value
 else:
  h=C.CDLL(str(b/({'OLD':'old-0','NEW':'new-0'}[label]+'.so')));f=g=word.native(h)
 bench=lib.bench;bench.argtypes=[C.c_void_p,C.c_void_p,C.POINTER(Row),C.c_size_t];bench.restype=C.c_uint64;p,q=C.cast(f,C.c_void_p),C.cast(g,C.c_void_p);vals=[]
 for _ in range(4):
  t=time.perf_counter_ns();r=bench(p,q,rows,len(rows));dt=time.perf_counter_ns()-t;assert r==total;vals.append(dt/len(rows))
 return dict(label=label,first_ns_per_call=vals[0],hot_ns_per_call=vals[1:],median_hot_ns_per_call=statistics.median(vals[1:]),checked_calls=len(rows)*4,rows=len(rows),transcript_sha256=dig)
def main():
 p=argparse.ArgumentParser();p.add_argument('--build',type=Path,required=True);p.add_argument('--worker',choices=('C','OLD','NEW'));a=p.parse_args();b=a.build.resolve()
 rec=json.loads((b/'receipt.json').read_bytes());assert rec['status']=='PASS' and rec['strict_first'] and all(x['static']['entries']['native_'+word.N]['old_16KiB_engineering_bound_pass'] and sha((b/f'{n}-{i}.so').read_bytes())==x['library_sha256'] for n,v in rec['static'].items() for i,x in enumerate(v))
 if a.worker:print(json.dumps(worker(b,a.worker)));return
 for e in ('LE','BE'):
  cp=(b/f'original-{e}-64.c').read_text();prefix=cp.split('_Static_assert(sizeof(unsigned long)',1)[0];c=b/f'original-bench-{e}.c';c.write_text(prefix+WRAP)
  flags=['-D__BIG_ENDIAN'] if e=='BE' else [];run(['gcc','-m64','-DCONFIG_64BIT',*flags,'-O2','-fno-builtin','-fPIC','-shared',c,'-o',b/f'original-bench-{e}.so'])
 bc=b/'bench.c';bc.write_text(BENCH);run(['gcc','-m64','-O2','-fno-builtin','-fPIC','-shared',bc,'-o',b/'bench.so'])
 trials=[];groups={}
 for X in ('C','OLD'):
  tt=[]
  for j,n in enumerate([X,'NEW','NEW',X,'NEW',X,X,'NEW']):
   t=json.loads(run([sys.executable,__file__,'--build',b,'--worker',n],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'}));assert all(t['transcript_sha256'][k]==rec['groups'][k]['transcript_sha256'] for k in ('LE-64','BE-64'));tt.append(dict(pair=X,position=j,**t))
  trials+=tt;a0=[t for t in tt if t['label']==X];a1=[t for t in tt if t['label']=='NEW']
  groups[X]={k:[statistics.median([x[k] for x in ar]) for ar in (a0,a1)] for k in ('first_ns_per_call','median_hot_ns_per_call')}
 rec.update(timing_groups=groups,timing_trials=trials,matched_timed_calls=sum(t['checked_calls'] for t in trials),timing_harness_sha256=sha(bc.read_bytes()),timing_original_wrappers={e:sha((b/f'original-bench-{e}.c').read_bytes()) for e in ('LE','BE')},timing_rows=trials[0]['rows'],timing_scope='All LP64 original LE/BE macro profiles, BE preprocessor formula not actual BE machine; true i386 correctness separate. C direct defined domain, HIA preflight unchanged. Timed caller compares result and guards; fresh first pass, not physical cache flush.')
 (b/'receipt-with-cost.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n');print(json.dumps(groups))
if __name__=='__main__':main()
