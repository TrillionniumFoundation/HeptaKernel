#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same fixed anonymous numerical feedback rows, exact old and existing alt, original C cost."""
import argparse,ctypes as C,hashlib,json,os,random,statistics,struct,subprocess,sys,time,tempfile
from pathlib import Path
from test_linux_min_heap_s32_values_stack_v1 import ROOT,REFS,REF_COMMIT,sha,blob,run,PIN,compile_hia,decoder,names_count
OPS=('heapify','pop','push','pop_push','del');BAD=1<<63
ALT='src/linux_min_heap_s32_stack_alt_v1.hepta';ALTREPORT='validation/native-linux-priority-arrays-stack-alt-v1-20261224/report.json'
ALTPINS={ALT:('eced652c17f790d5a93a0f69f1e647dee2898162','ce5d645ae9bfef10c22b9a8af313f673f2c61c5e70513dd7759179e41038a6ea'),ALTREPORT:('cfb174ad523f6a43d6febd0dfa0e3ecc5d960b6f','0fe8ccfbb0a6d57bc1120314a5c6ebb638bf6faf28eadd5620af05853f7eea86')}
FIX=ROOT/'tests/fixtures/linux_min_heap_s32_values_stack_v1'
class Row(C.Structure):
 _fields_=[('initial',C.c_void_p),('expected',C.c_void_p)]+[(n,C.c_uint64) for n in ('n','cap','mode','arg','result','op')]
def fns(lib,pre):
 fs=[]
 for i,n in enumerate(OPS):
  f=getattr(lib,pre+n+('_values_v1' if pre.startswith('native_') else ''));f.argtypes=[C.c_void_p]+[C.c_uint64]*(4+(i>=2));f.restype=C.c_uint64;fs.append(f)
 return fs
def corpus(c,expected_digest):
 fs=fns(c,'orig_');rng=random.Random(20261224);seed=[-(1<<31),-3,-1,0,1,3,(1<<31)-1];records=[];keep=[];stream=hashlib.sha256();counts={o:0 for o in OPS}
 def row(op,data,n,cap,mode,arg=None):
  i=OPS.index(op);before=C.create_string_buffer(data,len(data));after=C.create_string_buffer(data,len(data));args=[n,cap,mode]+([] if arg is None else [arg]);ret=fs[i](after,len(data),*args);out=after.raw
  keep.extend((before,after));records.append(Row(C.addressof(before),C.addressof(after),n,cap,mode,arg or 0,ret,i));counts[op]+=1
  stream.update(struct.pack('<6Q',i,n,cap,mode,arg or 0,ret));stream.update(data+out)
  return out,n if ret==BAD else ret
 for mode in (0,1):
  for i in range(128):
   cap=(i%32)+1;n=rng.randrange(cap+1);data=struct.pack('<'+'i'*cap,*[rng.choice(seed) if i%2 else rng.randint(-(1<<31),(1<<31)-1) for j in range(cap)])
   data,n=row('heapify',data,n,cap,mode)
   for k in range(24):
    op=rng.choice(OPS if n else ('heapify','pop','push'));arg=None
    if op in ('push','pop_push'):arg=rng.getrandbits(32)
    elif op=='del':arg=rng.randrange(n)
    data,n=row(op,data,n,cap,mode,arg)
 assert len(records)==6400 and stream.hexdigest()==expected_digest
 return keep,(Row*len(records))(*records),counts
def worker(b,arm,digest):
 c=C.CDLL(str(b/'bench.so'));l=C.CDLL(str(b/('old.so' if arm=='OLD' else 'alt.so'))) if arm!='C' else c
 fs=fns(l,'orig_' if arm=='C' else 'native_linux_min_heap_s32_');fp=(C.c_void_p*5)(*[C.cast(f,C.c_void_p).value for f in fs]);keep,rows,_=corpus(c,digest)
 bfn=c.bench_sweep;bfn.argtypes=[C.POINTER(C.c_void_p),C.POINTER(Row),C.c_uint64,C.c_uint64];bfn.restype=C.c_uint64
 def sweep(n):
  start=time.perf_counter_ns();r=bfn(fp,rows,len(rows),n);t=time.perf_counter_ns()-start;assert r==n*len(rows);return t/r
 cold=sweep(1);warm=sweep(2);hot=[sweep(8) for _ in range(5)]
 return dict(arm=arm,cold_ns=cold,warmup_ns=warm,hot_ns=hot,median_hot=statistics.median(hot),calls=len(rows)*43)
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path);p.add_argument('--reference-root',type=Path);p.add_argument('--alternate-root',type=Path);p.add_argument('--report',type=Path);p.add_argument('--worker',choices=('C','OLD','ALT'));p.add_argument('--build',type=Path);p.add_argument('--digest');a=p.parse_args()
 if a.worker:print(json.dumps(worker(a.build,a.worker,a.digest)));return
 root=a.reference_root.resolve();ar=a.alternate_root.resolve();co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
 for base,pins in ((root,REFS),(ar,ALTPINS)):
  for n,(bl,sh) in pins.items():b=(base/n).read_bytes();assert (blob(b),sha(b))==(bl,sh)
 prior=json.loads((root/list(REFS)[2]).read_bytes());altprior=json.loads((ar/ALTREPORT).read_bytes());digest=prior['additional_transcript_sha256'];assert altprior['replay']['heap']['same_additional_transcript_sha256']==digest and altprior['replay']['stack']['new_engineering_hold']==0
 with tempfile.TemporaryDirectory(dir='/tmp') as t:
  b=Path(t);sh=b/'linux';sh.mkdir();(sh/'min_heap.h').write_bytes((root/list(REFS)[4]).read_bytes())
  (sh/'types.h').write_text('''#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
typedef uint32_t u32;typedef uint64_t u64;
#define __attribute_const__ __attribute__((const))
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#define __always_unused __attribute__((unused))
#define container_of(ptr,type,member) ((type *)((char *)(ptr)-offsetof(type,member)))
''')
  (sh/'bug.h').write_text('#define WARN_ONCE(cond,...) (!!(cond))\n');(sh/'string.h').write_text('#include <string.h>\n')
  run(['gcc','-O2','-std=gnu11','-fPIC','-fno-builtin','-fno-strict-aliasing','-DCONFIG_64BIT=1','-I'+str(b),'-c',root/list(REFS)[3],'-o',b/'oracle.o'])
  run(['gcc','-O2','-std=gnu11','-fPIC','-shared',FIX/'bench.c',b/'oracle.o','-o',b/'bench.so'])
  cost=[];dec=decoder(ar)
  for k,src,want in (('old',(root/list(REFS)[0]).read_bytes(),prior['native']['object_sha256']),('alt',(ar/ALT).read_bytes(),altprior['new_sources_and_objects']['heap'][1])):
   o=compile_hia(co,src,b,k,{});assert sha(o.read_bytes())==want
   so=b/f'{k}.so';run(['ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so]);ns,nfn=names_count([src]);dec.NAMES=ns;st=dec.analyze(so,nfn)
   gx=b/f'guard-{k}';run(['gcc','-O2','-std=gnu11','-pthread',FIX/'guard.c',b/'oracle.o','-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx]);p=subprocess.run([gx],capture_output=True,timeout=30);g=json.loads(p.stdout) if not p.returncode else dict(status='HOLD',exit=p.returncode);cost.append(dict(arm=k,object_sha256=want,static=st,guard=g))
  orders=[['C','ALT','ALT','C'],['ALT','C','C','ALT'],['OLD','ALT','ALT','OLD'],['ALT','OLD','OLD','ALT']];trials=[]
  for i,seq in enumerate(orders):
   for j,arm in enumerate(seq):
    z=json.loads(run([sys.executable,__file__,'--worker',arm,'--build',b,'--digest',digest],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'}));trials.append(dict(block=i,position=j,**z))
  groups={}
  for arm in ('C','OLD'):
   gt=[x for x in trials if arm in orders[x['block']]];aa=[x for x in gt if x['arm']==arm];bb=[x for x in gt if x['arm']=='ALT'];cold=[statistics.median([x['cold_ns'] for x in y]) for y in (aa,bb)];hot=[statistics.median([x['median_hot'] for x in y]) for y in (aa,bb)];groups[arm]=dict(cold_baseline_alt_ns=cold,hot_baseline_alt_ns=hot,hot_baseline_over_alt=hot[0]/hot[1])
  out=dict(status='MEASURED',scope='anonymous supplied numeric arrays only, no actual scheduler/kernel/system',root_reference_commit=REF_COMMIT,reference_files=REFS,existing_alt_files=ALTPINS,original_transcript_sha256=digest,rows=6400,static_and_guard=cost,groups=groups,trials=trials,checked_calls=sum(x['calls'] for x in trials),new_candidate_sources=0,actual_kernel_calls=0,production=False)
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'groups':groups,'calls':out['checked_calls'],'guards':[x['guard'] for x in cost]}))
if __name__=='__main__':main()
