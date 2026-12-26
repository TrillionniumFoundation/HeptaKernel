#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same caller cost on complete fixed LP64 anonymous numerical copied word corpus, strict PASS only."""
import argparse,ctypes as C,json,os,statistics,sys,time
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,MAX
from test_linux_sched_supplied_word_vector_not_blend_v1_native import cases,data,model,extent,width,native
HARN=r'''
#include <stdint.h>
#include <string.h>
typedef uint64_t (*fptr)(const void*,size_t,uint64_t,uint64_t,void*,size_t);
typedef struct {const void *p; size_t n; uint64_t nbits,mode; size_t outlen; const void *want;} bench_row;
uint64_t original_supplied(const void*p,size_t n,uint64_t nbits,uint64_t mode,void*out,size_t outlen){
 const unsigned long *a=p;unsigned long *o=out;size_t words=outlen/sizeof(unsigned long);
 if(mode&2)__bitmap_replace(o,a,a+words,a+2*words,nbits);else __bitmap_complement(o,a,nbits);return 0;
}
uint64_t bench(fptr f,const bench_row*rows,size_t count){
 uint64_t sum=0;union {unsigned long align;unsigned char b[4112];} y;
 for(size_t j=0;j<count;j++){
  const bench_row*r=rows+j;size_t n=r->outlen;
  for(size_t k=0;k<8;k++)y.b[k]=y.b[n+8+k]=0x91;
  if(f(r->p,r->n,r->nbits,r->mode,y.b+8,n))__builtin_trap();
  if(memcmp(y.b+8,r->want,n))__builtin_trap();
  for(size_t k=0;k<8;k++)if(y.b[k]!=0x91||y.b[n+8+k]!=0x91)__builtin_trap();
  if(n)sum+=y.b[8]+y.b[n+7];
 }
 return sum;
}
'''
class Row(C.Structure):_fields_=[('p',C.c_void_p),('n',C.c_size_t),('nbits',C.c_uint64),('mode',C.c_uint64),('outlen',C.c_size_t),('want',C.c_void_p)]
def prep():
 keep=[];rows=[];total=0;stream=bytearray()
 for n,m,p,s in cases():
  if width(m)!=64:continue
  d=data(n,m,p,s);want=model(d,n,m);x=C.create_string_buffer(b'\x57'*8+d+b'\xa9'*16);y=C.create_string_buffer(want);keep.append((x,sha(bytes(x)),y,sha(bytes(y))))
  rows.append(Row(C.addressof(x)+8,len(d),n,m,len(want),C.addressof(y)));stream.extend(want)
  if want:total+=want[0]+want[-1]
 return keep,(Row*len(rows))(*rows),total,sha(stream)
def worker(b,label):
 keep,rows,total,tr=prep();lib=C.CDLL(str(b/'original-bench.so'))
 if label=='C':f=lib.original_supplied
 else:
  n={'NEW':'new-0','OLD':'old-0'}[label];h=C.CDLL(str(b/(n+'.so')));f=native(h)
 bench=lib.bench;bench.argtypes=[C.c_void_p,C.POINTER(Row),C.c_size_t];bench.restype=C.c_uint64;p=C.cast(f,C.c_void_p);vals=[]
 for _ in range(4):
  t=time.perf_counter_ns();r=bench(p,rows,len(rows));dt=time.perf_counter_ns()-t;assert r==total;vals.append(dt/len(rows))
 assert all(sha(bytes(x))==a and sha(bytes(y))==v for x,a,y,v in keep)
 return dict(label=label,first_ns_per_call=vals[0],hot_ns_per_call=vals[1:],median_hot_ns_per_call=statistics.median(vals[1:]),checked_calls=len(rows)*4,rows=len(rows),transcript_sha256=tr)
def main():
 p=argparse.ArgumentParser();p.add_argument('--build',type=Path,required=True);p.add_argument('--worker',choices=('C','OLD','NEW'));a=p.parse_args();b=a.build.resolve()
 rec=json.loads((b/'receipt.json').read_bytes());assert rec['status']=='PASS' and rec['strict_first'] and all(x['static']['entries']['native_linux_sched_supplied_word_vector_not_blend_v1']['old_16KiB_engineering_bound_pass'] and sha((b/f'{n}-{i}.so').read_bytes())==x['library_sha256'] for n,v in rec['static'].items() for i,x in enumerate(v))
 if a.worker:print(json.dumps(worker(b,a.worker)));return
 cp=(b/'original-64.c').read_text();prefix=cp.split('struct row{unsigned n,m,p,s;};',1)[0];bc=b/'bench.c';bc.write_text(prefix+HARN);run(['gcc','-m64','-O2','-fno-builtin','-fPIC','-shared',bc,'-o',b/'original-bench.so'])
 trials=[];groups={}
 for X in ('C','OLD'):
  tt=[]
  for j,n in enumerate([X,'NEW','NEW',X,'NEW',X,X,'NEW']):
   t=json.loads(run([sys.executable,__file__,'--build',b,'--worker',n],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'}));assert t['transcript_sha256']==rec['original_C_profiles']['64-O2']['output_sha256'];tt.append(dict(pair=X,position=j,**t))
  trials+=tt;a0=[t for t in tt if t['label']==X];a1=[t for t in tt if t['label']=='NEW']
  groups[X]={k:[statistics.median([x[k] for x in ar]) for ar in (a0,a1)] for k in ('first_ns_per_call','median_hot_ns_per_call')}
 rec.update(timing_groups=groups,timing_trials=trials,matched_timed_calls=sum(t['checked_calls'] for t in trials),timing_harness_sha256=sha(bc.read_bytes()),timing_rows=trials[0]['rows'],timing_scope='all LP64 corpus rows only, true i386 correctness separately; cannot equate QEMU i386 environment cost with x86-64 HIA; original C valid domain inferred, HIA retains preflight; common caller output/canary checks; first pass fresh process after load, not physical cache flush')
 (b/'receipt-with-cost.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n');print(json.dumps(groups))
if __name__=='__main__':main()
