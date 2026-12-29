#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""PSI numeric display of supplied averages/total, no actual PSI or proc access."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_values_lp64_v1_native import check as check_base,FIX as BASE_FIX
from test_linux_sched_psi_avgs_lp64_v1_native import FIX as AVG_FIX,LOCK as AVG_LOCK
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_psi_fields_lp64_v1';SRC=ROOT/'src'/(NAME+'.hepta')
LOCK=ROOT/'compatibility/native-linux-sched-psi-fields-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/sched_psi_fields_locked';PROVIDER='linux_div_u64_scalar_v1'
def model(row):
    return tuple(v for x in row[:3] for v in (x//2048,((x%2048)*100)//2048))+(row[3]//1000,)
def check(a):
    check_base(a.loadavg_original);l=json.loads(LOCK.read_text())
    assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def ident(p,e):
        d=p.read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    for e in l['fixtures']:ident(ROOT/e['path'],e)
    base=json.loads(AVG_LOCK.read_text())
    for e in base['fixtures']:ident(ROOT/e['path'],e)
    if a.psi_original:
        p=a.psi_original/'psi.c';h=a.time_original/'vdso-time64.h'
        ident(p,l['originals']['kernel/sched/psi.c']);ident(h,l['originals']['include/vdso/time64.h'])
        d=p.read_bytes()
        assert re.search(rb'\t\t\t   LOAD_INT\(avg\[0\]\), LOAD_FRAC\(avg\[0\]\),\n\t\t\t   LOAD_INT\(avg\[1\]\), LOAD_FRAC\(avg\[1\]\),\n\t\t\t   LOAD_INT\(avg\[2\]\), LOAD_FRAC\(avg\[2\]\),\n\t\t\t   total',d).group(0)+b'\n'==(FIX/'numeric-fields.c').read_bytes()
        assert re.search(rb'\t\t\ttotal = div_u64\(group->total\[PSI_AVGS\]\[res \* 2 \+ full\],[\s\S]*?NSEC_PER_USEC\);',d).group(0)+b'\n'==(FIX/'total-statement.c').read_bytes()
        assert re.search(rb'#define NSEC_PER_USEC[^\n]*',h.read_bytes()).group(0)+b'\n'==(FIX/'time-macro.h').read_bytes()
        mp=a.math_original/'math64.h';ident(mp,base['originals']['include/linux/math64.h'])
    ext=base['external_div_provider'];p=ROOT/ext['source_path'];r=ROOT/ext['receipt_path']
    assert blob(p.read_bytes())==ext['source_blob'] and sha(p.read_bytes())==ext['source_sha256'] and blob(r.read_bytes())==ext['receipt_blob']
    return ext
def caller(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert run(['nm','-u',obj]).decode().split()==['U','native_'+PROVIDER]
    rel=[l for l in run(['readelf','-Wr',obj]).decode().splitlines() if 'R_X86_64_' in l]
    assert len(rel)==1 and 'R_X86_64_PLT32' in rel[0] and 'native_'+PROVIDER in rel[0];return obj
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;typedef uint32_t u32;
_Static_assert(sizeof(long)==8,"LP64 only");
'''+(BASE_FIX/'loadavg.h').read_bytes()+(AVG_FIX/'div-u64.c').read_bytes()+(FIX/'time-macro.h').read_bytes()+b'''
#define PSI_AVGS 0
struct copied_group {u64 total[1][1];};
void oracle(const u64 *in,u64 *out){
 unsigned long avg[3]={in[0],in[1],in[2]};u64 total;
 struct copied_group local={.total={{in[3]}}};struct copied_group *group=&local;int res=0,full=0;
'''+(FIX/'total-statement.c').read_bytes()+b'''
 u64 fields[]={
'''+(FIX/'numeric-fields.c').read_bytes()+b'''
 };
 for(int i=0;i<7;i++)out[i]=fields[i];
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*4)(*row);o=(C.c_uint64*7)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    for n in ('psi','time','math','loadavg'):p.add_argument('--'+n+'-original',type=Path)
    a=p.parse_args();vs=[getattr(a,n+'_original') for n in ('psi','time','math','loadavg')];assert all(vs) or not any(vs)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;ext=check(a)
    src=SRC.read_bytes();pb=(ROOT/ext['source_path']).read_bytes()
    ps=[objbuild(compiler,pb,b,'provider-'+v) for v in ('a','b')];xs=[caller(compiler,src,b,'caller-'+v) for v in ('a','b')]
    assert ps[0].read_bytes()==ps[1].read_bytes() and xs[0].read_bytes()==xs[1].read_bytes()
    assert sha(ps[0].read_bytes())==ext['object_sha256']
    missing=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(xs[0])],capture_output=True)
    assert missing.returncode and PROVIDER in missing.stderr.decode()
    libs=[linked([xs[i],ps[i]],b,'linked-'+str(i)) for i in range(2)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[export(v,NAME) for v in libs];cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    rng=random.Random(0x7152)
    rows=[(a,b,c,t) for a,b,c in [(0,1,2),(2047,2048,2049),(MAX,MAX-1,MAX-2)]
        for t in (0,1,999,1000,1001,1<<32,1<<63,MAX)]
    rows.extend((v,2048+v,MAX-2047+v,1000*v+999) for v in range(2048))
    rows.extend(tuple(rng.randrange(1<<64) for _ in range(4)) for _ in range(4096))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(row);assert all(cref(c,row)==want for c in cs) and all(call(f,row,7,skew=i%8)==(0,want) for f in fs)
        digest.update(struct.pack('<11Q',*row,*want))
    shapes=0
    for il in (0,1,31,32,33,80):
        for ol in (0,1,55,56,57,64):
            if (il,ol)!=(32,56):assert call(fs[0],rows[0],7,il,ol)==(ERR,None);shapes+=1
    muts={
       'ns_unit':(b'unit:u32 = const() {"value":1000}',b'unit:u32 = const() {"value":999}',(0,0,0,999)),
       'decimal_scale':(b'hundred:u64 = const() {"value":100}',b'hundred:u64 = const() {"value":99}',(2047,0,0,0)),
       'frac_mask':(b'mask:u64 = const() {"value":2047}',b'mask:u64 = const() {"value":2046}',(21,0,0,0)),
       'lane_order':(b'ci2:u64 = call(c)',b'ci2:u64 = call(b)',(0,0,2048,0))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=caller(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo,ps[0]],b,'mut-'+label),NAME);assert call(mut,row,7)!=(0,model(row)),label;detected.append(label)
    report={'status':'PASS','scope':'pure supplied PSI display numeric fields only, no actual PSI, process, proc or state',
      'comparison_cases':len(rows),'shape_refusals':shapes,'compiled_mutants_detected':detected,'typed_relocations':1,'missing_provider_link_rejected':True,
      'native_cold_objects_identical':True,'linked_shared_cold_identical':True,
      'provider_identities':{'div_u64':{'source':sha(pb),'object':sha(ps[0].read_bytes()),'remote_commit':ext['commit'],'remote_blob':ext['source_blob']}},
      'source_sha256':sha(src),'native_object_sha256':sha(xs[0].read_bytes()),'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.psi_original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
