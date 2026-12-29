#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Standalone supplied weighted→EMA→numeric PSI statistics, no live state."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_values_lp64_v1_native import FIX as BASE_FIX
from test_linux_sched_psi_weighted_sample_lp64_v1_native import check as weighted_check,model as weighted_model,pack,caller as weighted_caller,FIX as W_FIX
from test_linux_sched_psi_avgs_lp64_v1_native import check as avgs_check,model as avgs_model,caller as avgs_caller,FIX as A_FIX
from test_linux_sched_psi_avgs_lp64_v2_native import native_import as typed_import,LOCK as V2_LOCK
from test_linux_sched_psi_fields_lp64_v1_native import check as fields_check,model as fields_model,caller as fields_caller,FIX as F_FIX
from test_linux_sched_calc_load_n_scalar_lp64_v1_native import caller as n_caller
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1];M32=(1<<32)-1
W='linux_sched_psi_weighted_sample_lp64_v1';A='linux_sched_psi_avgs_lp64_v2';AO='linux_sched_psi_avgs_lp64_v1';F='linux_sched_psi_fields_lp64_v1'
P1='linux_sched_calc_load_scalar_lp64_v1';P2='linux_sched_calc_load_n_scalar_lp64_v1';P3='linux_div_u64_scalar_v1';P4='linux_psi_sample_value_v1'
def data(n):return (ROOT/'src'/(n+'.hepta')).read_bytes()
def receipt(n):return ROOT/'validation'/('native-linux-sched-'+n+'-20261224')/'receipt.json'
def model(row):
    rc,w=weighted_model(row[:17])
    if rc:return rc,None
    rc,v=avgs_model(row[17:21]+(w[2],row[21]))
    if rc:return rc,None
    return 0,w+v+fields_model(v+(row[22],))
def chain(fs,row):
    wf,af,ff=fs
    rc,w=call(wf,row[:17],3)
    if rc:return rc,None
    rc,v=call(af,row[17:21]+(w[2],row[21]),3)
    if rc:return rc,None
    rc,f=call(ff,v+(row[22],),7);assert rc==0
    return 0,w+v+f
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <string.h>
typedef uint64_t u64;typedef uint32_t u32;
_Static_assert(sizeof(long)==8 && sizeof(int)==4,"LP64 only");
#define PSI_NONIDLE 1
#define PSI_AVGS 0
#define max(a,b) ({__typeof__(a) _a=(a);__typeof__(b) _b=(b);_a>_b?_a:_b;})
'''+(BASE_FIX/'loadavg.h').read_bytes()+(BASE_FIX/'functions.c').read_bytes()+
    (A_FIX/'macros.h').read_bytes()+(A_FIX/'div-u64.c').read_bytes()+(A_FIX/'functions.c').read_bytes()+
    (F_FIX/'time-macro.h').read_bytes()+b'''
struct copied_group {u64 total[1][1];};
void oracle(const u64 *in,u64 *out){
 unsigned long nonidle_total=0;u64 deltas[1]={0};int s;
 for(u64 i=0;i<in[0];i++){
   u32 times[1]={(u32)in[1+2*i]},nonidle=(u32)in[2+2*i];
'''+(W_FIX/'weighted-statements.c').read_bytes()+b'''
 }
 s=0;out[0]=deltas[0];out[1]=nonidle_total;out[2]=
'''+(W_FIX/'normalize-expression.c').read_bytes()+b''';
 unsigned long avg[3]={in[17],in[18],in[19]};
 u32 raw=(u32)in[20];int missed;memcpy(&missed,&raw,4);
 calc_avgs(avg,missed,out[2],in[21]);
 for(int i=0;i<3;i++)out[3+i]=avg[i];
 struct copied_group local={.total={{in[22]}}};struct copied_group *group=&local;int full=0,res=0;u64 total;
'''+(F_FIX/'total-statement.c').read_bytes()+b'''
 u64 fields[]={
'''+(F_FIX/'numeric-fields.c').read_bytes()+b'''
 };
 for(int i=0;i<7;i++)out[6+i]=fields[i];
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*23)(*row);o=(C.c_uint64*13)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    for n in ('psi','minmax','math','time','loadavg'):p.add_argument('--'+n+'-original',type=Path)
    a=p.parse_args();vs=[getattr(a,n+'_original') for n in ('psi','minmax','math','time','loadavg')];assert all(vs) or not any(vs)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    ext=weighted_check(a);assert avgs_check(a)==ext and fields_check(a)==ext
    lock=json.loads(V2_LOCK.read_text());samp=lock['sample'];sb=data(P4)
    assert blob(sb)==samp['source_blob'] and sha(sb)==samp['source_sha256']
    assert blob((ROOT/samp['source_lock_path']).read_bytes())==samp['source_lock_blob']
    sources={n:data(n) for n in (W,A,AO,F,P1,P2,P3,P4)}
    build={W:weighted_caller,A:lambda c,s,b,l:typed_import(c,s,b,l,{P1:3,P2:3,P4:1}),AO:avgs_caller,F:fields_caller,
           P1:objbuild,P2:n_caller,P3:objbuild,P4:lambda c,s,b,l:typed_import(c,s,b,l,{P3:1})}
    expected={W:'psi-weighted-sample-v1',A:'psi-avgs-v2',AO:'psi-avgs-v1',F:'psi-fields-v1',P1:'calc-load-scalar-v1',P2:'calc-load-n-scalar-v1'}
    objs={};ids={}
    for n,s in sources.items():
        pair=[build[n](compiler,s,b,n+'-'+v) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair
        if n in (P3,P4):
            pin=ext if n==P3 else samp
            assert sha(pair[0].read_bytes())==pin['object_sha256'] and sha(s)==pin['source_sha256']
            ids[n]={'source':sha(s),'object':sha(pair[0].read_bytes()),'remote_commit':pin['commit'],'remote_blob':pin['source_blob']}
        else:
            r=json.loads(receipt(expected[n]).read_bytes());assert r['status']=='PASS' and sha(s)==r['source_sha256'] and sha(pair[0].read_bytes())==r['native_object_sha256']
            ids[n]={'source':sha(s),'object':sha(pair[0].read_bytes())}
    order=(W,A,AO,F,P2,P1,P4,P3);libs=[linked([objs[n][i] for n in order],b,'linked-'+str(i)) for i in range(2)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[(export(v,W),export(v,A),export(v,F)) for v in libs];olds=[(export(v,W),export(v,AO),export(v,F)) for v in libs]
    cs=[oracle(b,opt,san) for opt,san in [('O0',False),('O2',False),('O1',True)]];rng=random.Random(0x7154)
    rows=[]
    for pairs in [[],[(1,0)],[(M32,M32)]*8,[(1,M32),(1,1)],[(1,M32),(1,2)],[(1024,1),(0,1)]]:
        for n in (0,1,31,1<<31,M32):
            for p in (0,1,1024,M32,(1<<32)+1,1<<32,MAX):
                rows.append(pack(pairs)+(0,2048,MAX,n,p,MAX))
    rows.extend(pack([(rng.randrange(1<<32),rng.randrange(1<<32)) for _ in range(rng.randrange(9))])+
       tuple(rng.randrange(1<<64) for _ in range(3))+(rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<64)) for _ in range(4096))
    rows.extend([pack([],9)+(0,0,0,0,1,1),pack([(M32+1,1)])+(0,0,0,0,1,1),pack([])+(0,0,0,M32+1,1,1)])
    digest=hashlib.sha256();valid=invalid=0
    for row in rows:
        want=model(row)
        if want[0]==0:valid+=1;assert all(cref(c,row)==want[1] for c in cs)
        else:invalid+=1
        assert all(chain(f,row)==want for f in fs+olds)
        digest.update(struct.pack('<37Q',*row,want[0],*(want[1] or (0,)*13)))
    refused=[]
    for missing in (P4,P3,P2,P1):
        o=[objs[n][0] for n in order if n!=missing]
        r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/('missing-'+missing+'.so')),*map(str,o)],capture_output=True)
        assert r.returncode and missing in r.stderr.decode();refused.append('missing_'+missing)
    mut=sb.replace(b'fixed:u64 = const() {"value":2048}',b'fixed:u64 = const() {"value":2047}',1)
    mo=typed_import(compiler,mut,b,'wrong-sample',{P3:1});assert sha(mut)!=samp['source_sha256'] and sha(mo.read_bytes())!=samp['object_sha256']
    ml=linked([mo if n==P4 else objs[n][0] for n in order],b,'wrong-sample');mr=(export(ml,W),export(ml,A),export(ml,F))
    row=pack([(1,1)])+(0,0,0,0,1,0);assert chain(mr,row)!=model(row)
    report={'status':'PASS','scope':'pure supplied one-lane weighted sample to averages to numeric fields host ABI chain; no actual PSI, total update or clock',
      'comparison_cases':len(rows),'valid_original_c_cases':valid,'domain_refusals':invalid,'historical_overlap_explicit':True,
      'provider_identities':ids,'provider_refusals':refused+['wrong_sample_provider_identity'],'compiled_mutants_detected':['same_name_sample_provider'],
      'native_cold_objects_identical':True,'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),
      'compiler_sha256':PIN,'full_upstream_verified':bool(a.psi_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
