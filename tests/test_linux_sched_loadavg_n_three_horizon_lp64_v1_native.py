#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Direct two-level typed imports for copied multi-step loadavg assignments."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_values_lp64_v1_native import check,FIX as BASE_FIX
from test_linux_sched_calc_load_n_scalar_lp64_v1_native import caller as n_caller,model as n_model
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_loadavg_n_three_horizon_lp64_v1'
SRC=ROOT/'src'/(NAME+'.hepta')
P1='linux_sched_calc_load_scalar_lp64_v1';P2='linux_sched_calc_load_n_scalar_lp64_v1'
R1=ROOT/'validation/native-linux-sched-calc-load-scalar-v1-20261224/receipt.json'
R2=ROOT/'validation/native-linux-sched-calc-load-n-scalar-v1-20261224/receipt.json'
LOCK=ROOT/'compatibility/native-linux-sched-loadavg-n-three-horizon-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/sched_loadavg_n_three_horizon_locked/update-statements.c'
M32=(1<<32)-1
def model(row):
    if row[4]>M32:return ERR,None
    return 0,tuple(n_model(row[j],n,row[3],row[4]) for j,n in enumerate((1884,2014,2037)))
def verified_sources(orig):
    check(orig);l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def ident(p,e):
        data=p.read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    ident(FIX,l['fixture'])
    if orig:
        p=orig/'loadavg.c';ident(p,l['originals']['kernel/sched/loadavg.c']);ident(orig/'loadavg.h',l['originals']['include/linux/sched/loadavg.h'])
        assert re.search(rb'\t\tavenrun\[0\] = calc_load_n\(avenrun\[0\], EXP_1, active, n\);\n\t\tavenrun\[1\] = calc_load_n\(avenrun\[1\], EXP_5, active, n\);\n\t\tavenrun\[2\] = calc_load_n\(avenrun\[2\], EXP_15, active, n\);',p.read_bytes()).group(0)+b'\n'==FIX.read_bytes()
def caller(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert 'REL (Relocatable file)' in run(['readelf','-Wh',obj]).decode()
    assert run(['nm','-u',obj]).decode().split()==['U','native_'+P2]
    reloc=[l for l in run(['readelf','-Wr',obj]).decode().splitlines() if 'R_X86_64_' in l]
    assert len(reloc)==3 and all('R_X86_64_PLT32' in l and 'native_'+P2 in l for l in reloc);return obj
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
_Static_assert(sizeof(long)==8,"LP64 only");
'''+(BASE_FIX/'loadavg.h').read_bytes()+(BASE_FIX/'functions.c').read_bytes()+b'''
unsigned long avenrun[3];
void oracle(const u64 *in,u64 *out){
 for(int i=0;i<3;i++)avenrun[i]=in[i];
 unsigned long active=in[3];long n=(long)in[4];
'''+FIX.read_bytes()+b'''
 for(int i=0;i<3;i++)out[i]=avenrun[i];
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*5)(*row);o=(C.c_uint64*3)();f(i,o);return tuple(o)
def identity(s,o,r):
    r=json.loads(r.read_text())
    if r['status']!='PASS' or sha(s)!=r['source_sha256'] or sha(o.read_bytes())!=r['native_object_sha256']:raise ValueError('provider identity')
    return {'source':sha(s),'object':sha(o.read_bytes())}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;verified_sources(a.original)
    src=SRC.read_bytes();s1=(ROOT/'src'/(P1+'.hepta')).read_bytes();s2=(ROOT/'src'/(P2+'.hepta')).read_bytes()
    p1=[objbuild(compiler,s1,b,'p1-'+v) for v in ('a','b')]
    p2=[n_caller(compiler,s2,b,'p2-'+v) for v in ('a','b')]
    xs=[caller(compiler,src,b,'caller-'+v) for v in ('a','b')]
    assert all(q[0].read_bytes()==q[1].read_bytes() for q in (p1,p2,xs))
    providers={'calc_load':identity(s1,p1[0],R1),'calc_load_n':identity(s2,p2[0],R2)}
    for missing,objs in [(P1,[xs[0],p2[0]]),(P2,[xs[0],p1[0]])]:
        r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/('missing-'+missing+'.so')),*map(str,objs)],capture_output=True)
        assert r.returncode and missing in r.stderr.decode()
    bad=src.replace(b'(u64,u64,u64,u32) -> (u64) effects(trap)',b'(u64,u64,u64,u64) -> (u64) effects(trap)',1)
    mismatch=subprocess.run([str(compiler)],input=bad,env={'PATH':''},capture_output=True);assert mismatch.returncode!=0
    libs=[linked([xs[i],p2[i],p1[i]],b,'linked-'+str(i)) for i in range(2)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[export(v,NAME) for v in libs];cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    rng=random.Random(0x315f)
    edge=[0,1,1884,2014,2037,2047,2048,2049,1<<32,1<<63,MAX]
    rows=[(a,b,c,active,n) for a,b,c in [(0,1,2),(MAX,MAX-1,MAX-2),(2047,2048,2049)]
        for active in edge for n in (0,1,2,3,31,32,1<<31,M32)]
    rows.extend(tuple(rng.randrange(1<<64) for _ in range(4))+(rng.randrange(1<<32),) for _ in range(4096))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(row);assert all(cref(c,row)==want[1] for c in cs)
        assert all(call(f,row,3,skew=i%8)==want for f in fs)
        digest.update(struct.pack('<8Q',*row,*want[1]))
    badrows=[(0,1,2,3,n) for n in (M32+1,1<<63,MAX)]
    for row in badrows:assert call(fs[0],row,3)==(ERR,None)
    shapes=0
    for il in (0,1,39,40,41,80):
        for ol in (0,1,23,24,25,48):
            if (il,ol)!=(40,24):assert call(fs[0],rows[0],3,il,ol)==(ERR,None);shapes+=1
    swap=src.replace(b'exp5:u64 = const() {"value":2014}',b'exp5:u64 = const() {"value":1884}',1)
    mo=caller(compiler,swap,b,'mut-exp');mf=export(linked([mo,p2[0],p1[0]],b,'mut-exp'),NAME);row=(0,0,0,2048,1)
    assert call(mf,row,3)!=model(row)
    mutated=s2.replace(b'frac:u64 = const() {"value":11}',b'frac:u64 = const() {"value":10}',1)
    mp=n_caller(compiler,mutated,b,'mut-provider')
    try:identity(mutated,mp,R2);raise AssertionError('identity guard failed')
    except ValueError:pass
    wrong=export(linked([xs[0],mp,p1[0]],b,'wrong-provider'),NAME);row2=(0,0,0,1,0)
    assert call(wrong,row2,3)!=model(row2)
    report={'status':'PASS','scope':'direct two-level typed HIA import for three copied calc_global_nohz assignment statements only; no real nohz, clock, global access or publication',
      'comparison_cases':len(rows),'domain_refusals':len(badrows),'shape_refusals':shapes,'typed_relocations':3,'transitive_typed_relocations':1,
      'compiled_mutants_detected':['horizon_exponent','same_name_provider_fraction'],
      'provider_refusals':['missing_calc_load_link','missing_calc_load_n_link','typed_width_mismatch_compile','wrong_provider_identity'],
      'native_cold_objects_identical':True,'linked_shared_cold_identical':True,'provider_identities':providers,
      'source_sha256':sha(src),'native_object_sha256':sha(xs[0].read_bytes()),'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
