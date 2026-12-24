#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Supplied uptime/idle numeric field projection, no clock or system read."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_psi_avgs_lp64_v1_native import FIX as AVG_FIX,LOCK as AVG_LOCK
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_proc_uptime_fields_lp64_v1';SRC=ROOT/'src'/(NAME+'.hepta')
LOCK=ROOT/'compatibility/native-linux-sched-proc-uptime-fields-v1-source-lock.json';FIX=ROOT/'tests/linux_reference/sched_proc_uptime_fields_locked'
P='linux_div_u64_scalar_v1';REM='native_linux_div_u64_remainder_scalar_v1'
SEC=1000000000;CENTI=10000000
def model(row):
    s,n,idle=row
    if n>=SEC:return ERR,None
    q,r=divmod(idle,SEC);return 0,(s,n//CENTI,q,r//CENTI)
def check(a):
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def ident(p,e):
        data=p.read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    for e in l['fixtures']:ident(ROOT/e['path'],e)
    base=json.loads(AVG_LOCK.read_text())
    for e in base['fixtures']:ident(ROOT/e['path'],e)
    if a.proc_original:
        p=a.proc_original/'uptime.c';h=a.time_original/'vdso-time64.h';t=a.proc_original/'time64.h'
        ident(p,l['originals']['fs/proc/uptime.c']);ident(h,l['originals']['include/vdso/time64.h']);ident(t,l['originals']['include/linux/time64.h'])
        d=p.read_bytes()
        assert re.search(rb'\tidle.tv_sec = div_u64_rem\(idle_nsec, NSEC_PER_SEC, &rem\);\n\tidle.tv_nsec = rem;',d).group(0)+b'\n'==(FIX/'idle-statements.c').read_bytes()
        assert re.search(rb'\t\t\t\(unsigned long\) uptime.tv_sec,\n\t\t\t\(uptime.tv_nsec / \(NSEC_PER_SEC / 100\)\),\n\t\t\t\(unsigned long\) idle.tv_sec,\n\t\t\t\(idle.tv_nsec / \(NSEC_PER_SEC / 100\)\)',d).group(0)+b'\n'==(FIX/'numeric-fields.c').read_bytes()
        assert re.search(rb'#define NSEC_PER_SEC[^\n]*',h.read_bytes()).group(0)+b'\n'==(FIX/'time-macro.h').read_bytes()
        assert re.search(rb'typedef __s64 time64_t;',t.read_bytes()) and re.search(rb'struct timespec64 \{\s*time64_t\s+tv_sec;[^\n]*\n\s*long\s+tv_nsec;',t.read_bytes())
        ident(a.math_original/'math64.h',base['originals']['include/linux/math64.h'])
    ext=base['external_div_provider'];p=ROOT/ext['source_path'];r=ROOT/ext['receipt_path']
    assert blob(p.read_bytes())==ext['source_blob'] and sha(p.read_bytes())==ext['source_sha256'] and blob(r.read_bytes())==ext['receipt_blob']
    return ext
def caller(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert {l.split()[-1] for l in run(['nm','-u',obj]).decode().splitlines()}=={'native_'+P,REM}
    rel=[l for l in run(['readelf','-Wr',obj]).decode().splitlines() if 'R_X86_64_' in l]
    assert len(rel)==4 and all('R_X86_64_PLT32' in l for l in rel)
    assert sum(('native_'+P+' -') in l for l in rel)==3 and sum((REM+' -') in l for l in rel)==1
    return obj
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <string.h>
typedef uint64_t u64;typedef uint32_t u32;typedef int64_t time64_t;
_Static_assert(sizeof(long)==8,"LP64 only");
struct timespec64 {time64_t tv_sec;long tv_nsec;};
'''+(AVG_FIX/'div-u64.c').read_bytes()+(FIX/'time-macro.h').read_bytes()+b'''
void oracle(const u64 *in,u64*out){
 struct timespec64 uptime={.tv_nsec=(long)in[1]},idle;
 memcpy(&uptime.tv_sec,&in[0],8);u64 idle_nsec=in[2];u32 rem;
'''+(FIX/'idle-statements.c').read_bytes()+b'''
 u64 fields[]={
'''+(FIX/'numeric-fields.c').read_bytes()+b'''
 };
 for(int i=0;i<4;i++)out[i]=fields[i];
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*3)(*row);o=(C.c_uint64*4)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    for n in ('proc','time','math'):p.add_argument('--'+n+'-original',type=Path)
    a=p.parse_args();vs=[getattr(a,n+'_original') for n in ('proc','time','math')];assert all(vs) or not any(vs)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;ext=check(a)
    src=SRC.read_bytes();pb=(ROOT/ext['source_path']).read_bytes()
    ps=[objbuild(compiler,pb,b,'provider-'+v) for v in ('a','b')];xs=[caller(compiler,src,b,'caller-'+v) for v in ('a','b')]
    assert ps[0].read_bytes()==ps[1].read_bytes() and xs[0].read_bytes()==xs[1].read_bytes() and sha(ps[0].read_bytes())==ext['object_sha256']
    missing=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(xs[0])],capture_output=True)
    assert missing.returncode and P in missing.stderr.decode()
    libs=[linked([xs[i],ps[i]],b,'linked-'+str(i)) for i in range(2)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[export(v,NAME) for v in libs];cs=[oracle(b,opt,san) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    rng=random.Random(0x0717)
    rows=[(s,n,idle) for s in (0,1,1<<63,MAX) for n in (0,1,CENTI-1,CENTI,CENTI+1,SEC-1)
          for idle in (0,1,CENTI-1,CENTI,SEC-1,SEC,SEC+1,MAX)]
    rows.extend((1,n,SEC+n) for cent in range(100) for n in (cent*CENTI,min(SEC-1,(cent+1)*CENTI-1)))
    rows.extend((rng.randrange(1<<64),rng.randrange(SEC),rng.randrange(1<<64)) for _ in range(4096))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(row)
        assert all(cref(c,row)==want[1] for c in cs) and all(call(f,row,4,skew=i%8)==want for f in fs)
        digest.update(struct.pack('<7Q',*row,*want[1]))
    bad=[(0,n,0) for n in (SEC,SEC+1,1<<63,MAX)]
    for row in bad:assert all(call(f,row,4)==(ERR,None) for f in fs)
    shapes=0
    for il in (0,1,23,24,25,80):
        for ol in (0,1,31,32,33,64):
            if (il,ol)!=(24,32):assert call(fs[0],rows[0],4,il,ol)==(ERR,None);shapes+=1
    muts={
      'normalized_bound':(b'valid:bool = compare.le(nanos,maximum)',b'valid:bool = compare.lt(nanos,maximum)',(0,SEC-1,0)),
      'centisecond':(b'centi:u32 = const() {"value":10000000}',b'centi:u32 = const() {"value":9999999}',(0,CENTI-1,0)),
      'idle_second':(b'second:u32 = const() {"value":1000000000}',b'second:u32 = const() {"value":999999999}',(0,0,SEC-1)),
      'idle_fraction':(b'i_frac:u64 = call(wide,centi)',b'i_frac:u64 = call(ci,centi)',(0,0,SEC+1))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=caller(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo,ps[0]],b,'mut-'+label),NAME);assert call(mut,row,4)!=model(row),label;detected.append(label)
    report={'status':'PASS','scope':'supplied normalized uptime/idle numeric fields only, no actual clock, CPU, namespace, proc or state',
      'comparison_cases':len(rows),'domain_refusals':len(bad),'shape_refusals':shapes,'compiled_mutants_detected':detected,
      'typed_relocations':4,'missing_provider_link_rejected':True,'native_cold_objects_identical':True,'linked_shared_cold_identical':True,
      'provider_identities':{'div_u64_and_rem':{'source':sha(pb),'object':sha(ps[0].read_bytes()),'remote_commit':ext['commit'],'remote_blob':ext['source_blob']}},
      'source_sha256':sha(src),'native_object_sha256':sha(xs[0].read_bytes()),'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.proc_original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
