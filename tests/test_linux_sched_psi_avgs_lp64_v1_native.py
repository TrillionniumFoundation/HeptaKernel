#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure supplied PSI statistics recurrence through typed native arithmetic providers."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_values_lp64_v1_native import check as check_base,FIX as BASE_FIX,average,power
from test_linux_sched_calc_load_n_scalar_lp64_v1_native import caller as n_caller
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_psi_avgs_lp64_v1';SRC=ROOT/'src'/(NAME+'.hepta')
P1='linux_sched_calc_load_scalar_lp64_v1';P2='linux_sched_calc_load_n_scalar_lp64_v1';P3='linux_div_u64_scalar_v1'
R1=ROOT/'validation/native-linux-sched-calc-load-scalar-v1-20261224/receipt.json'
R2=ROOT/'validation/native-linux-sched-calc-load-n-scalar-v1-20261224/receipt.json'
LOCK=ROOT/'compatibility/native-linux-sched-psi-avgs-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/sched_psi_avgs_locked';M32=(1<<32)-1;EXPS=(1677,1981,2034)
def model(row):
    a,b,c,n,time,period=row;d=period&M32
    if n>M32 or not d:return ERR,None
    prior=(a,b,c)
    if n:prior=tuple(average(v,power(exp,11,n),0) for v,exp in zip(prior,EXPS))
    pct=(((time*100&MAX)//d)*2048)&MAX
    return 0,tuple(average(v,exp,pct) for v,exp in zip(prior,EXPS))
def check(a):
    check_base(a.loadavg_original)
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def ident(p,e):
        data=p.read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    for e in l['fixtures']:ident(ROOT/e['path'],e)
    if a.psi_original:
        p=a.psi_original/'psi.c';m=a.math_original/'math64.h'
        ident(p,l['originals']['kernel/sched/psi.c']);ident(m,l['originals']['include/linux/math64.h'])
        d=p.read_bytes();math=m.read_bytes()
        assert re.search(rb'static void calc_avgs[\s\S]*?\n\}',d).group(0)+b'\n'==(FIX/'functions.c').read_bytes()
        assert b'\n'.join(re.search(rb'#define '+n+rb'[^\n]*',d).group(0) for n in (b'EXP_10s',b'EXP_60s',b'EXP_300s'))+b'\n'==(FIX/'macros.h').read_bytes()
        assert re.search(rb'static inline u64 div_u64_rem[\s\S]*?\n\}',math).group(0)+b'\n\n'+re.search(rb'static inline u64 div_u64\([\s\S]*?\n\}',math).group(0)+b'\n'==(FIX/'div-u64.c').read_bytes()
    ext=l['external_div_provider'];p=ROOT/ext['source_path'];r=ROOT/ext['receipt_path']
    assert blob(p.read_bytes())==ext['source_blob'] and sha(p.read_bytes())==ext['source_sha256']
    assert blob(r.read_bytes())==ext['receipt_blob']
    j=json.loads(r.read_bytes());assert j['status']=='PASS' and j['provider_source_sha256']==ext['source_sha256'] and j['provider_object_sha256']==ext['object_sha256']
    return ext
def caller(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert 'REL (Relocatable file)' in run(['readelf','-Wh',obj]).decode()
    assert {l.split()[-1] for l in run(['nm','-u',obj]).decode().splitlines()}=={'native_'+P1,'native_'+P2,'native_'+P3}
    rel=[l for l in run(['readelf','-Wr',obj]).decode().splitlines() if 'R_X86_64_' in l]
    assert len(rel)==7 and all('R_X86_64_PLT32' in l for l in rel)
    assert {n:sum(('native_'+n+' -') in l for l in rel) for n in (P1,P2,P3)}=={P1:3,P2:3,P3:1}
    return obj
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <string.h>
typedef uint64_t u64;typedef uint32_t u32;
_Static_assert(sizeof(long)==8 && sizeof(int)==4,"LP64 only");
'''+(BASE_FIX/'loadavg.h').read_bytes()+(BASE_FIX/'functions.c').read_bytes()+
    (FIX/'macros.h').read_bytes()+(FIX/'div-u64.c').read_bytes()+(FIX/'functions.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
 unsigned long avg[3]={in[0],in[1],in[2]};
 u32 raw=(u32)in[3];int missed;memcpy(&missed,&raw,4);
 calc_avgs(avg,missed,in[4],in[5]);
 for(int i=0;i<3;i++)out[i]=avg[i];
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*6)(*row);o=(C.c_uint64*3)();f(i,o);return tuple(o)
def identity(s,o,r):
    r=json.loads(r.read_text())
    if r['status']!='PASS' or sha(s)!=r['source_sha256'] or sha(o.read_bytes())!=r['native_object_sha256']:raise ValueError('provider identity')
    return {'source':sha(s),'object':sha(o.read_bytes())}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    for n in ('psi','math','loadavg'):p.add_argument('--'+n+'-original',type=Path)
    a=p.parse_args();vs=[getattr(a,n+'_original') for n in ('psi','math','loadavg')];assert all(vs) or not any(vs)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;ext=check(a)
    src=SRC.read_bytes();s1=(ROOT/'src'/(P1+'.hepta')).read_bytes();s2=(ROOT/'src'/(P2+'.hepta')).read_bytes();s3=(ROOT/ext['source_path']).read_bytes()
    p1=[objbuild(compiler,s1,b,'p1-'+v) for v in ('a','b')]
    p2=[n_caller(compiler,s2,b,'p2-'+v) for v in ('a','b')]
    p3=[objbuild(compiler,s3,b,'p3-'+v) for v in ('a','b')]
    xs=[caller(compiler,src,b,'caller-'+v) for v in ('a','b')]
    assert all(q[0].read_bytes()==q[1].read_bytes() for q in (p1,p2,p3,xs))
    assert sha(p3[0].read_bytes())==ext['object_sha256']
    providers={'calc_load':identity(s1,p1[0],R1),'calc_load_n':identity(s2,p2[0],R2),
               'div_u64':{'source':sha(s3),'object':sha(p3[0].read_bytes()),'remote_commit':ext['commit'],'remote_blob':ext['source_blob']}}
    allobjs=[p1[0],p2[0],p3[0]]
    for j,missing in enumerate((P1,P2,P3)):
        objs=[xs[0]]+[x for i,x in enumerate(allobjs) if i!=j]
        r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/('missing-'+missing+'.so')),*map(str,objs)],capture_output=True)
        assert r.returncode and missing in r.stderr.decode()
    bad=src.replace(b'import native_linux_div_u64_scalar_v1(u64,u32)',b'import native_linux_div_u64_scalar_v1(u64,u64)',1)
    mismatch=subprocess.run([str(compiler)],input=bad,env={'PATH':''},capture_output=True);assert mismatch.returncode!=0
    libs=[linked([xs[i],p2[i],p1[i],p3[i]],b,'linked-'+str(i)) for i in range(2)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[export(v,NAME) for v in libs];cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    rng=random.Random(0x7151)
    rows=[(a,b,c,n,t,d) for a,b,c in [(0,0,0),(0,2048,4096),(MAX,MAX-1,MAX-2)]
          for n in (0,1,2,31,1<<31,M32) for t in (0,1,100,1<<32,MAX//100,MAX//100+1,MAX)
          for d in (1,100,M32,1<<32,(1<<32)+1,MAX)]
    rows.extend(tuple(rng.randrange(1<<64) for _ in range(3))+(rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<64)) for _ in range(4096))
    rows.extend([(0,1,2,M32+1,1,1),(0,1,2,MAX,1,1),(0,1,2,0,1,0),(0,1,2,0,1,1<<32)])
    digest=hashlib.sha256();valid=invalid=narrow=wrapped=negative=0
    for i,row in enumerate(rows):
        want=model(row)
        if want[0]==0:
            valid+=1;narrow+=int(row[5]>M32);wrapped+=int(row[4]*100>MAX);negative+=int(row[3]>=1<<31)
            assert all(cref(c,row)==want[1] for c in cs)
        else:invalid+=1
        assert all(call(f,row,3,skew=i%8)==want for f in fs)
        digest.update(struct.pack('<10Q',*row,want[0],*(want[1] if want[1] is not None else (0,0,0))))
    shapes=0
    for il in (0,1,47,48,49,80):
        for ol in (0,1,23,24,25,48):
            if (il,ol)!=(48,24):assert call(fs[0],rows[0],3,il,ol)==(ERR,None);shapes+=1
    muts={
      'missed_path':(b'hasmissed:bool = compare.ne(vm,p0)',b'hasmissed:bool = compare.eq(vm,p0)',(204800,0,0,2,0,1)),
      'percent_scale':(b'fixed1:u64 = const() {"value":2048}',b'fixed1:u64 = const() {"value":2047}',(0,0,0,0,1,1)),
      'horizon':(b'ex60:u64 = const() {"value":1981}',b'ex60:u64 = const() {"value":1677}',(0,0,0,0,1,1)),
      'missed_width':(b'width:bool = compare.le(missed,max32)',b'width:bool = compare.lt(missed,max32)',(0,1,2,M32,1,1))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=caller(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo,p2[0],p1[0],p3[0]],b,'mut-'+label),NAME);assert call(mut,row,3)!=model(row),label;detected.append(label)
    mut=s3.replace(b'q:u64 = int.div.checked(dividend,d)',b'q:u64 = int.add.wrap(dividend,d)',1)
    mp=objbuild(compiler,mut,b,'wrong-div');assert sha(mut)!=ext['source_sha256'] and sha(mp.read_bytes())!=ext['object_sha256']
    wrong=export(linked([xs[0],p2[0],p1[0],mp],b,'wrong-div'),NAME);row=(0,0,0,0,1,2)
    assert call(wrong,row,3)!=model(row);detected.append('same_name_div_provider')
    report={'status':'PASS','scope':'pure supplied PSI statistics calc_avgs arithmetic, no actual PSI, CPU, task, clock or kernel access',
      'comparison_cases':len(rows),'valid_original_c_cases':valid,'domain_refusals':invalid,'narrowed_nonzero_period_cases':narrow,
      'time100_wrap_cases':wrapped,'negative_missed_bit_cases':negative,'shape_refusals':shapes,
      'compiled_mutants_detected':detected,'typed_relocations':7,'transitive_typed_relocations':1,
      'provider_refusals':['missing_calc_load_link','missing_calc_load_n_link','missing_div_u64_link','typed_width_mismatch_compile','wrong_provider_identity'],
      'native_cold_objects_identical':True,'linked_shared_cold_identical':True,'provider_identities':providers,
      'source_sha256':sha(src),'native_object_sha256':sha(xs[0].read_bytes()),'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.psi_original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
