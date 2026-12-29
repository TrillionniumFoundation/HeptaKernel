#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual identical-caller full fixed LP64 value corpus cold-image/hot ABBA measurement."""
import argparse,ctypes as C,hashlib,json,os,random,statistics,struct,subprocess,sys,time
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
from test_linux_sched_supplied_closest_index_profiles_v4_native import ROOT,SRC,NEW_NAMES
from test_linux_sched_supplied_closest_index_lp64_v1_native import LOCK,extract,public_rows,domain,model,code,I32_MIN,I32_MAX,U32
from test_linux_sched_supplied_closest_index_profiles_v2_native import ilp_model,getfn
CURRENT=ROOT/'validation/native-linux-sched-supplied-closest-index-profiles-v4-20261224/receipt.json'
C_HARNESS=r'''
#include <stdint.h>
typedef uint64_t (*numeric_scan)(const void*,uint64_t,int64_t,uint64_t);
struct row { const void *data; uint64_t len; int64_t query; uint64_t mode; uint64_t expected; };
uint64_t bench_sweep(numeric_scan f,const struct row *rows,uint64_t count,uint64_t loops){
 uint64_t total=0;
 for(uint64_t i=0;i<loops;i++)for(uint64_t j=0;j<count;j++){
  const struct row *r=rows+j;uint64_t value=f(r->data,r->len,r->query,r->mode);
  if(value!=r->expected)return UINT64_MAX;
  total+=value;
 }
 return total;
}
/* Same valid, aligned representation. Corresponding signed/unsigned C types
 * may alias. No extra domain validation in this original macro baseline. */
uint64_t original_direct(const void *raw,uint64_t len,int64_t q,uint64_t mode){
 const int *sa=raw;const u32 *ua=raw;unsigned long n=len/4;int x=(int)q;
 switch(mode){
 case 0:return find_closest(x,sa,n);
 case 1:return find_closest_descending(x,sa,n);
 case 2:return find_closest(x,ua,n);
 default:return find_closest_descending(x,ua,n);
 }
}
/* Exact previous oracle including its local signed/unsigned value copies. */
uint64_t original_copy(const void *raw,uint64_t len,int64_t q,uint64_t mode){
 return oracle(raw,len/4,(int)q,(unsigned)mode);
}
'''
def source_and_rows(root):
    lock=json.loads(LOCK.read_bytes())
    for path,id in lock['paths'].items():
        d=(root/path).read_bytes();assert sha(d)==id['sha256'] and blob(d)==id['blob']
    macros,test=extract((root/'include/linux/util_macros.h').read_text(),(root/'lib/tests/util_macros_kunit.c').read_text())
    public=public_rows(test);rows=[]
    for m,arr,x,want in public:assert model(arr,x,m)==ilp_model(arr,x,m)==want;rows.append((m,arr,x,want,want))
    candidates=[(0,(0,2,4),-1),(1,(4,2,0),-1),(2,(0,U32),0),(3,(U32,0),0),(0,(0,1),I32_MIN),(1,(1,0),I32_MIN)]
    rng=random.Random(0xc105e3)
    for n in range(1,257):
        m=0 if n%2 else 2;arr=tuple(sorted(rng.randrange(-1000000000,1000000000) if m==0 else rng.randrange(1<<32) for _ in range(n)))
        for x in (I32_MIN,I32_MAX,0,min(I32_MAX,max(I32_MIN,arr[n//2])),rng.randrange(I32_MIN,I32_MAX+1)):candidates.extend(((m,arr,x),(m+1,arr[::-1],x)))
    for m,arr,x in candidates:
        assert domain(arr,x,m);lp=model(arr,x,m);il=ilp_model(arr,x,m);assert lp!=ERR;rows.append((m,arr,x,il,lp))
    digest=hashlib.sha256()
    for m,arr,x,il,lp in rows:digest.update(struct.pack('<BHiQQ',m,len(arr),x,il,lp)+struct.pack('<'+'I'*len(arr),*(v&U32 for v in arr)))
    prior=json.loads(CURRENT.read_bytes());assert len(rows)==prior['comparison_cases']==7770 and digest.hexdigest()==prior['transcript_sha256']
    return code(macros,test).split('static unsigned int result[3];',1)[0]+C_HARNESS,rows,prior
class Row(C.Structure):
    _fields_=[('data',C.c_void_p),('length',C.c_uint64),('query',C.c_int64),('mode',C.c_uint64),('expected',C.c_uint64)]
def buffers(rows):
    arrays={};rr=[];total=0
    for mode,arr,q,il,want in rows:
        if arr not in arrays:arrays[arr]=(C.c_uint32*len(arr))(*(v&U32 for v in arr))
        rr.append(Row(C.addressof(arrays[arr]),4*len(arr),q,mode,want));total+=want
    return arrays,(Row*len(rr))(*rr),total
def worker(root,b,arm):
    _,rows,_=source_and_rows(root);arrays,rr,total=buffers(rows);orig=C.CDLL(str(b/'bench.so'));hia=C.CDLL(str(b/'hia.so'))
    funcs={'original_direct':orig.original_direct,'original_copy':orig.original_copy,'hia':getfn(hia,NEW_NAMES[0])}
    bench=orig.bench_sweep;bench.argtypes=[C.c_void_p,C.POINTER(Row),C.c_uint64,C.c_uint64];bench.restype=C.c_uint64
    f=C.cast(funcs[arm],C.c_void_p)
    def sweep(loops):
        start=time.perf_counter_ns();v=bench(f,rr,len(rows),loops);elapsed=time.perf_counter_ns()-start;assert v==total*loops
        return elapsed/(loops*len(rows))
    # New Python process + dlopen; no prior call of this function in process.
    # Not a promise of physically cold CPU or OS caches.
    cold=sweep(1)
    warmup=sweep(2);hot=[sweep(8) for _ in range(5)]
    return dict(arm=arm,rows=len(rows),cold_first_ns_per_call=cold,hot_ns_per_call=hot,median_hot_ns_per_call=statistics.median(hot),warmup_ns=warmup,checked_calls=len(rows)*(1+2+5*8))
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',type=Path);ap.add_argument('--original',type=Path,required=True);ap.add_argument('--build',type=Path,required=True);ap.add_argument('--worker',choices=('original_direct','original_copy','hia'));a=ap.parse_args();b=a.build.resolve();root=a.original.resolve()
    if a.worker:
        print(json.dumps(worker(root,b,a.worker)));return
    # Only tiny new stage. Include margin for other lanes currently running.
    fs=os.statvfs(b.parent);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
    b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    c,rows,prior=source_and_rows(root);source=SRC.read_bytes();assert sha(source)==prior['source_sha256']
    obj=objbuild(co,source,b,'v4');assert sha(obj.read_bytes())==prior['native_object_sha256'];linked([obj],b,'hia')
    cp=b/'bench.c';cp.write_text(c);run(['gcc','-m64','-O2','-fno-builtin','-fPIC','-shared',cp,'-o',b/'bench.so'])
    # Direct LP64 macro and exact existing copying oracle, both in shared
    # C benchmark DSO. Correctness outside timing for the complete valid corpus
    # is also checked in fresh processes on every actual timed call.
    schedules=[['original_direct','hia','hia','original_direct'],['hia','original_direct','original_direct','hia'],['original_copy','hia','hia','original_copy'],['hia','original_copy','original_copy','hia']]
    trials=[]
    for block,order in enumerate(schedules):
        for i,arm in enumerate(order):
            out=run([sys.executable,__file__,'--original',root,'--build',b,'--worker',arm],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'})
            trials.append(dict(block=block,position=i,**json.loads(out)))
    groups={}
    for arm in ('original_direct','original_copy'):
        blocks=[i for i,seq in enumerate(schedules) if arm in seq]
        group=[t for t in trials if t['block'] in blocks]
        ca=[t for t in group if t['arm']==arm];ha=[t for t in group if t['arm']=='hia']
        assert len(ca)==len(ha)==4
        cold=[statistics.median([t['cold_first_ns_per_call'] for t in v]) for v in (ca,ha)]
        hot=[statistics.median([t['median_hot_ns_per_call'] for t in v]) for v in (ca,ha)]
        groups[arm]=dict(cold_ns_per_call=cold,hot_ns_per_call=hot,cold_C_over_HIA=cold[0]/cold[1],hot_C_over_HIA=hot[0]/hot[1],HIA_faster_cold=cold[1]<cold[0],HIA_faster_hot=hot[1]<hot[0])
    out=dict(status='MEASURED',scope='anonymous valid aligned LP64 full fixed numeric corpus, same C function-pointer sweep checks all values; no actual kernel/system performance',source_sha256=sha(source),candidate_object_sha256=sha(obj.read_bytes()),candidate_so_sha256=sha((b/'hia.so').read_bytes()),original_c_harness_sha256=sha(cp.read_bytes()),original_c_so_sha256=sha((b/'bench.so').read_bytes()),original_macro_lock_sha256=sha(LOCK.read_bytes()),prior_receipt_sha256=sha(CURRENT.read_bytes()),transcript_sha256=prior['transcript_sha256'],rows=len(rows),trials=trials,groups=groups,checked_calls=sum(t['checked_calls'] for t in trials),cold_definition='fresh process first corpus sweep after dlopen; no physical cache eviction or cold OS page-cache claim',hot_definition='five timed sweeps of eight passes after first sweep and two warmup passes',cpu_affinity=list(os.sched_getaffinity(0)),compiler_info=run(['gcc','--version']).decode().splitlines()[0],live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':out['status'],'rows':len(rows),'checked_calls':out['checked_calls'],'groups':groups}))
if __name__=='__main__':main()
