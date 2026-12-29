#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Matched original C anonymous one-shot Adler32 value cost; no actual codec or security."""
import argparse,ctypes as C,json,os,statistics,struct,sys,time
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_supplied_adler32_v1_native import ROOT,N,LOCK,PROVIDER_LOCK,DIV,M32,cases,data,model,ccode,native
from test_linux_sched_supplied_adler32_stack_alt_v1 import ALT,ALT_IMP
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
CURRENT=ROOT/'validation/native-linux-sched-supplied-adler32-stack-alt-v1-20261224/receipt.json'
BASE=ROOT/'validation/native-linux-sched-supplied-adler32-v1-20261224/receipt.json'
HARNESS=r'''
#include <stdint.h>
/* Match the public copied-value adapter, before touching input or output. */
uint64_t original_value(const void *p,uint64_t n,uint64_t seed,uint64_t mode,void *out,uint64_t olen){
 if(olen!=4||mode>1)return (uint64_t)-22;
 if(mode? n>UINT32_MAX : n>16384)return (uint64_t)-22;
 static const Byte empty=0;
 const Byte *in=mode?NULL:(!n?&empty:(const Byte*)p);
 uint32_t value=(uint32_t)zlib_adler32((uLong)seed,in,(uInt)n);
 unsigned char *o=out;
 for(unsigned i=0;i<4;i++)o[i]=(unsigned char)(value>>(i*8));
 return 0;
}
typedef uint64_t (*value_fn)(const void*,uint64_t,uint64_t,uint64_t,void*,uint64_t);
struct row {const void *data;uint64_t n,seed,mode,expected;};
uint64_t bench_sweep(value_fn f,const struct row *rows,uint64_t count,uint64_t loops){
 uint64_t total=0;
 for(uint64_t k=0;k<loops;k++)for(uint64_t i=0;i<count;i++){
  const struct row *r=rows+i;unsigned char o[12];
  for(unsigned j=0;j<12;j++)o[j]=0xa5;
  uint64_t rc=f(r->data,r->n,r->seed,r->mode,o+4,4);
  uint64_t got=0;for(unsigned j=0;j<4;j++)got|=(uint64_t)o[4+j]<<(8*j);
  if(rc||got!=r->expected)return UINT64_MAX;
  for(unsigned j=0;j<4;j++)if(o[j]!=0xa5||o[8+j]!=0xa5)return UINT64_MAX;
  total+=got;
 }
 return total;
}
'''
class Row(C.Structure):
    _fields_=[('data',C.c_void_p),('n',C.c_uint64),('seed',C.c_uint64),('mode',C.c_uint64),('expected',C.c_uint64)]
def prep():
    rr=cases();rows=[];keep=[];want=[]
    for n,o,m,seed,mode in rr:
        d=b'' if mode else data(n,m,seed);v=model(d,seed,mode);want.append(v)
        buf=C.create_string_buffer(b'\xa7'*(8+o)+d+b'\xf5'*16);ptr=C.addressof(buf)+8+o
        keep.append((buf,sha(buf.raw)));rows.append(Row(None if mode else ptr,n,seed,mode,v))
    transient=struct.pack('<'+'I'*len(want),*want)
    prior=json.loads(CURRENT.read_bytes());old=json.loads(BASE.read_bytes())
    assert len(rows)==2606==prior['historical_rows']==old['comparison_rows'] and sha(transient)==prior['transcript_sha256']==old['transcript_sha256']
    return keep,(Row*len(rows))(*rows),sum(want),prior,old
def original(lib):
    f=lib.original_value;f.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64,C.c_uint64,C.c_void_p,C.c_uint64];f.restype=C.c_uint64;return f
def bench(lib):
    f=lib.bench_sweep;f.argtypes=[C.c_void_p,C.POINTER(Row),C.c_uint64,C.c_uint64];f.restype=C.c_uint64;return f
def controls(f):
    y=C.create_string_buffer(b'\x91'*24);before=bytes(y);bad=0
    for n,m,ol in ((16385,0,4),(MAX,0,4),(M32+1,1,4),(MAX,1,4),(0,2,4),(0,MAX,4),(0,0,3),(0,1,5)):
        assert f(None,n,MAX,m,C.addressof(y)+8,ol)==ERR and bytes(y)==before;bad+=1
    for seed in (0,M32,MAX):
        assert f(None,0,seed,0,C.addressof(y)+8,4)==0 and struct.unpack_from('<I',bytes(y),8)[0]==seed&M32
        assert bytes(y)[:8]==before[:8] and bytes(y)[12:]==before[12:]
    return bad,3
def worker(b,arm):
    keep,rows,total,_,_=prep();ol=C.CDLL(str(b/'original-O2.so'));hl=C.CDLL(str(b/'hia.so'));f=original(ol) if arm=='C' else native(hl);bs=bench(ol);ptr=C.cast(f,C.c_void_p)
    def sweep(loops):
        start=time.perf_counter_ns();v=bs(ptr,rows,len(rows),loops);elapsed=time.perf_counter_ns()-start;assert v==total*loops
        return elapsed/(loops*len(rows))
    cold=sweep(1);warm=sweep(1);hot=[sweep(1) for _ in range(3)]
    assert all(sha(buf.raw)==pin for buf,pin in keep)
    return dict(arm=arm,cold_first_ns_per_call=cold,warmup_ns_per_call=warm,hot_ns_per_call=hot,median_hot_ns_per_call=statistics.median(hot),checked_calls=len(rows)*5)
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',type=Path);ap.add_argument('--source-bundle',type=Path);ap.add_argument('--provider-bundle',type=Path);ap.add_argument('--build',type=Path,required=True);ap.add_argument('--worker',choices=('C','HIA'));a=ap.parse_args();b=a.build.resolve()
    if a.worker:print(json.dumps(worker(b,a.worker)));return
    fs=os.statvfs(b.parent);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
    b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    root=a.source_bundle.resolve();pr=a.provider_bundle.resolve();lock=json.loads(LOCK.read_bytes());pl=json.loads(PROVIDER_LOCK.read_bytes())
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    div=(pr/DIV).read_bytes();assert (sha(div),blob(div))==(pl['paths'][DIV]['sha256'],pl['paths'][DIV]['blob'])
    keep,rows,total,prior,old=prep();assert prior['status']=='PASS' and prior['guarded_host_pass'] and prior['old_engineering_gate_pass']
    src=ALT.read_bytes();assert sha(src)==prior['source_sha256'];oa=compile_hia(co,src,b,'alt',ALT_IMP);od=compile_hia(co,div,b,'div',{});assert sha(oa.read_bytes())==prior['native_object_sha256'] and sha(od.read_bytes())==pl['providers'][DIV]['object_sha256']==old['providers'][DIV];linked([oa,od],b,'hia')
    # Original source extraction is precisely the existing verifier's prefix.
    prefix=ccode(root,cases()).split('struct row{uInt',1)[0];cp=b/'original.c';cp.write_text(prefix+HARNESS)
    profiles={}
    for name,opt,flags in [('O0','-O0',[]),('O2','-O2',[]),('UBtrap','-O2',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
        so=b/f'original-{name}.so';run(['gcc','-m64',opt,'-fno-builtin','-fPIC','-shared',*flags,cp,'-o',so]);lib=C.CDLL(str(so));f=original(lib);assert bench(lib)(C.cast(f,C.c_void_p),rows,len(rows),1)==total
        bad,empty=controls(f);profiles[name]=dict(so_sha256=sha(so.read_bytes()),checked_calls=len(rows),malformed_no_write=bad,ordinary_null_empty=empty)
    hf=native(C.CDLL(str(b/'hia.so')));bad,empty=controls(hf);assert all(sha(buf.raw)==pin for buf,pin in keep)
    schedules=[['C','HIA','HIA','C'],['HIA','C','C','HIA']];trials=[]
    for block,order in enumerate(schedules):
        for i,arm in enumerate(order):
            out=run([sys.executable,__file__,'--build',b,'--worker',arm],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'})
            trials.append(dict(block=block,position=i,**json.loads(out)))
    cc=[t for t in trials if t['arm']=='C'];hh=[t for t in trials if t['arm']=='HIA'];assert len(cc)==len(hh)==4
    cold=[statistics.median([t['cold_first_ns_per_call'] for t in r]) for r in (cc,hh)];hot=[statistics.median([t['median_hot_ns_per_call'] for t in r]) for r in (cc,hh)]
    group=dict(cold_ns_per_call_C_HIA=cold,hot_ns_per_call_C_HIA=hot,cold_C_over_HIA=cold[0]/cold[1],hot_C_over_HIA=hot[0]/hot[1],HIA_faster_cold=cold[1]<cold[0],HIA_faster_hot=hot[1]<hot[0])
    out=dict(status='MEASURED',scope='supplied anonymous one-shot numerical values only; no actual codec, compression state, file, security, device, kernel or production',source_sha256=sha(src),object_sha256=sha(oa.read_bytes()),provider_object_sha256=sha(od.read_bytes()),provider_lock_sha256=sha(PROVIDER_LOCK.read_bytes()),compiler_sha256=PIN,compiler_info=run(['gcc','--version']).decode().splitlines()[0],prior_receipt_sha256=sha(CURRENT.read_bytes()),baseline_receipt_sha256=sha(BASE.read_bytes()),original_lock_sha256=sha(LOCK.read_bytes()),original_excerpt_sha256=sha(prefix.encode()),original_harness_sha256=sha(cp.read_bytes()),historical_transcript_sha256=prior['transcript_sha256'],rows=len(rows),nonnull_data_bytes_per_sweep=sum(n for n,o,m,s,mode in cases() if not mode),original_C_profiles=profiles,original_new_correctness_calls=3*len(rows),HIA_malformed_no_write=bad,HIA_null_empty_controls=empty,matched_timed_and_warm_calls=sum(t['checked_calls'] for t in trials),trials=trials,group=group,cold_definition='first corpus sweep in fresh process after dlopen and corpus preparation; no physically cold cache claim',hot_definition='median of three complete passes after first and one warmup sweep',cpu_affinity=list(os.sched_getaffinity(0)),live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':out['status'],'matched_timed_and_warm_calls':out['matched_timed_and_warm_calls'],'group':group}))
if __name__=='__main__':main()
