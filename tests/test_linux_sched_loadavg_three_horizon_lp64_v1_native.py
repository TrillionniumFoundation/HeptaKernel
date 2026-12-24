#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual typed HIA import for copied original three-horizon updates, then display."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_values_lp64_v1_native import check,average,FIX as BASE_FIX
from test_linux_sched_avenrun_values_lp64_v1_native import check as check_avenrun,model as display_model,FIX as AVR_FIX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_loadavg_three_horizon_lp64_v1'
SRC=ROOT/'src'/(NAME+'.hepta')
PROVIDER='linux_sched_calc_load_scalar_lp64_v1'
DISPLAY='linux_sched_avenrun_values_lp64_v1'
LOCK=ROOT/'compatibility/native-linux-sched-loadavg-three-horizon-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/sched_loadavg_three_horizon_locked/update-statements.c'
PN=ROOT/'validation/native-linux-sched-calc-load-scalar-v1-20261224/receipt.json'
DN=ROOT/'validation/native-linux-sched-avenrun-values-v1-20261224/receipt.json'
def verified_sources(orig):
    check(orig);check_avenrun(orig)
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def ident(p,e):
        data=p.read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    ident(FIX,l['fixture'])
    if orig:
        p=orig/'loadavg.c';ident(p,l['originals']['kernel/sched/loadavg.c']);ident(orig/'loadavg.h',l['originals']['include/linux/sched/loadavg.h'])
        assert re.search(rb'\tavenrun\[0\] = calc_load\(avenrun\[0\], EXP_1, active\);\n\tavenrun\[1\] = calc_load\(avenrun\[1\], EXP_5, active\);\n\tavenrun\[2\] = calc_load\(avenrun\[2\], EXP_15, active\);',p.read_bytes()).group(0)+b'\n'==FIX.read_bytes()
def caller_build(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert 'REL (Relocatable file)' in run(['readelf','-Wh',obj]).decode()
    assert run(['nm','-u',obj]).decode().split()==['U','native_'+PROVIDER]
    reloc=[l for l in run(['readelf','-Wr',obj]).decode().splitlines() if 'R_X86_64_' in l]
    assert len(reloc)==3 and all('R_X86_64_PLT32' in l and 'native_'+PROVIDER in l for l in reloc)
    return obj
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
_Static_assert(sizeof(long)==8,"LP64 only");
'''+(BASE_FIX/'loadavg.h').read_bytes()+b'''
unsigned long avenrun[3];
'''+AVR_FIX.read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
 for(int i=0;i<3;i++)avenrun[i]=in[i];
 unsigned long active=in[3];
'''+FIX.read_bytes()+b'''
 for(int i=0;i<3;i++)out[i]=avenrun[i];
 unsigned long presented[3];get_avenrun(presented,in[4],(int)in[5]);
 for(int i=0;i<3;i++)out[3+i]=presented[i];
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*6)(*row);o=(C.c_uint64*6)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;verified_sources(a.original)
    src=SRC.read_bytes();pb=(ROOT/'src'/(PROVIDER+'.hepta')).read_bytes();db=(ROOT/'src'/(DISPLAY+'.hepta')).read_bytes()
    def provider_validate(src,obj,receipt):
        r=json.loads(receipt.read_text());assert r['status']=='PASS'
        if sha(src)!=r['source_sha256'] or sha(obj.read_bytes())!=r['native_object_sha256']:raise ValueError('provider identity')
        return {'source':sha(src),'object':sha(obj.read_bytes())}
    ps=[objbuild(compiler,pb,b,'provider-'+v) for v in ('a','b')]
    ds=[objbuild(compiler,db,b,'display-'+v) for v in ('a','b')]
    xs=[caller_build(compiler,src,b,'caller-'+v) for v in ('a','b')]
    assert all(q[0].read_bytes()==q[1].read_bytes() for q in (ps,ds,xs))
    providers={'calc_load':provider_validate(pb,ps[0],PN),'display':provider_validate(db,ds[0],DN)}
    missing=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(xs[0]),str(ds[0])],capture_output=True)
    assert missing.returncode and PROVIDER in missing.stderr.decode()
    bad=src.replace(b'(u64,u64,u64) -> (u64) effects(trap)',b'(u64,u32,u64) -> (u64) effects(trap)',1)
    mismatch=subprocess.run([str(compiler)],input=bad,env={'PATH':''},capture_output=True)
    assert mismatch.returncode!=0
    libs=[linked([xs[i],ps[i],ds[i]],b,'linked-'+str(i)) for i in range(2)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[export(v,NAME) for v in libs];displays=[export(v,DISPLAY) for v in libs];cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    rng=random.Random(0x315)
    edge=[0,1,1884,2014,2037,2047,2048,2049,1<<32,1<<63,MAX]
    rows=[(a,b,c,active,offset,shift) for a,b,c in [(0,1,2),(MAX,MAX-1,MAX-2),(2047,2048,2049)]
        for active in edge for offset in (0,1,MAX) for shift in (0,1,11,63)]
    rows.extend(tuple(rng.randrange(1<<64) for _ in range(5))+(rng.randrange(64),) for _ in range(4096))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        av=tuple(average(row[j],n,row[3]) for j,n in enumerate((1884,2014,2037)))
        want=av+display_model(*av,*row[4:])[1]
        assert all(cref(c,row)==want for c in cs)
        for f,d in zip(fs,displays):
            rc,out=call(f,row[:4],3,skew=i%8);assert rc==0 and out==av
            assert call(d,out+row[4:],3,skew=i%8)==(0,want[3:])
        digest.update(struct.pack('<12Q',*row,*want))
    shapes=0
    for il in (0,1,31,32,33,80):
        for ol in (0,1,23,24,25,48):
            if (il,ol)!=(32,24):assert call(fs[0],rows[0][:4],3,il,ol)==(ERR,None);shapes+=1
    # Actual changed native caller and same-name changed typed provider.
    swap=src.replace(b'exp5:u64 = const() {"value":2014}',b'exp5:u64 = const() {"value":1884}',1)
    mo=caller_build(compiler,swap,b,'mut-exp');mf=export(linked([mo,ps[0],ds[0]],b,'mut-exp'),NAME)
    row=(0,0,0,2048);want=tuple(average(row[j],n,row[3]) for j,n in enumerate((1884,2014,2037)))
    assert call(mf,row,3)!=(0,want)
    mutated=pb.replace(b'increasing:bool = compare.le(load,active)',b'increasing:bool = compare.gt(load,active)',1)
    mp=objbuild(compiler,mutated,b,'mut-provider')
    try:provider_validate(mutated,mp,PN);raise AssertionError('mutated provider accepted')
    except ValueError:pass
    wrong=export(linked([xs[0],mp,ds[0]],b,'wrong-provider'),NAME)
    row2=(0,0,0,1);want2=tuple(average(row2[j],n,row2[3]) for j,n in enumerate((1884,2014,2037)))
    assert call(wrong,row2,3)!=(0,want2)
    report={'status':'PASS','scope':'direct typed HIA import for three copied calc_global_load assignment statements followed by separate linked copied display; no actual global access/publication',
      'comparison_cases':len(rows),'shape_refusals':shapes,'typed_relocations':3,'typed_import':'native_'+PROVIDER,
      'compiled_mutants_detected':['horizon_exponent','same_name_provider_rounding'],
      'provider_refusals':['missing_provider_link','typed_width_mismatch_compile','wrong_provider_identity'],
      'native_cold_objects_identical':True,'linked_shared_cold_identical':True,'provider_identities':providers,
      'source_sha256':sha(src),'native_object_sha256':sha(xs[0].read_bytes()),'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
