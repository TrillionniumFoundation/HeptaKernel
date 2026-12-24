#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent supplied idle statistics→uptime numeric presentation ABI chain."""
import argparse,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_proc_stat_sum_lp64_v1_native import check as sum_check,oracle as sum_oracle,cref as sum_cref,model as sum_model,pack
from test_linux_sched_proc_uptime_fields_lp64_v1_native import check as up_check,oracle as up_oracle,cref as up_cref,model as up_model,caller as up_caller
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
S='linux_sched_proc_stat_sum_lp64_v1';U='linux_sched_proc_uptime_fields_lp64_v1';D='linux_div_u64_scalar_v1'
SR=ROOT/'validation/native-linux-sched-proc-stat-sum-v1-20261224/receipt.json'
UR=ROOT/'validation/native-linux-sched-proc-uptime-fields-v1-20261224/receipt.json'
def model(row):
    rc,v=sum_model(row[:41])
    if rc:return rc,None
    rc,u=up_model(row[41:]+(v[3],))
    if rc:return rc,None
    return 0,v+u
def chain(f,g,row):
    rc,v=call(f,row[:41],10)
    if rc:return rc,None
    rc,u=call(g,row[41:]+(v[3],),4)
    if rc:return rc,None
    return 0,v+u
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    for n in ('proc','time','math'):p.add_argument('--'+n+'-original',type=Path)
    a=p.parse_args();vs=[getattr(a,n+'_original') for n in ('proc','time','math')];assert all(vs) or not any(vs)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;sum_check(a.proc_original);ext=up_check(a)
    sources={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (S,U,D)}
    ids={};objs={}
    for n in sources:
        build=up_caller if n==U else objbuild
        pair=[build(compiler,sources[n],b,n+'-'+v) for v in ('a','b')]
        assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair
        if n==D:
            assert sha(sources[n])==ext['source_sha256'] and blob(sources[n])==ext['source_blob'] and sha(pair[0].read_bytes())==ext['object_sha256']
            ids[n]={'source':sha(sources[n]),'object':sha(pair[0].read_bytes()),'remote_commit':ext['commit'],'remote_blob':ext['source_blob']}
        else:
            r=json.loads((SR if n==S else UR).read_text());assert r['status']=='PASS' and sha(sources[n])==r['source_sha256'] and sha(pair[0].read_bytes())==r['native_object_sha256']
            ids[n]={'source':sha(sources[n]),'object':sha(pair[0].read_bytes())}
    order=(S,U,D);libs=[linked([objs[n][i] for n in order],b,'linked-'+str(i)) for i in range(2)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[(export(v,S),export(v,U)) for v in libs]
    cs=[sum_oracle(b,opt,core,san) for core in (False,True) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    # Separate build directory prevents identical C fixture label collisions.
    ub=b/'uptime-c';ub.mkdir()
    us=[up_oracle(ub,opt,san) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    rng=random.Random(0x71e)
    rows=[]
    for values in ([0]*10,[MAX]*10,[1,2,3,4,5,6,7,8,9,10]):
        for n in range(5):
            for sec,ns in ((0,0),(1,999999999),(MAX,9999999)):rows.append(pack([tuple(values)]*n)+(sec,ns))
    rows.extend(pack([tuple(rng.randrange(1<<64) for _ in range(10)) for _ in range(rng.randrange(5))])+(rng.randrange(1<<64),rng.randrange(1000000000)) for _ in range(2048))
    rows.extend([pack([],5)+(0,0),pack([])+(0,1000000000),pack([])+(1,MAX)])
    digest=hashlib.sha256();valid=invalid=0;raw_idle_wrap=0
    for row in rows:
        want=model(row)
        if want[0]==0:
            valid+=1;s=want[1][:10];assert all(sum_cref(c,row[:41])==s for c in cs)
            assert all(up_cref(c,row[41:]+(s[3],))==want[1][10:] for c in us)
            raw_idle_wrap+=int(sum(row[1+10*i+5] for i in range(row[0]))>MAX)
        else:invalid+=1
        assert all(chain(f,g,row)==want for f,g in fs)
        digest.update(struct.pack('<58Q',*row,want[0],*(want[1] or (0,)*14)))
    missing=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(objs[S][0]),str(objs[U][0])],capture_output=True)
    assert missing.returncode and D in missing.stderr.decode()
    altered=sources[D].replace(b'q:u64 = int.div.checked(dividend,d)',b'q:u64 = int.add.wrap(dividend,d)',1)
    mo=objbuild(compiler,altered,b,'wrong-div');assert sha(altered)!=ext['source_sha256'] and sha(mo.read_bytes())!=ext['object_sha256']
    mf=linked([objs[S][0],objs[U][0],mo],b,'wrong-div');row=pack([(0,)*5+(1000000000,)+(0,)*4])+(0,0)
    assert chain(export(mf,S),export(mf,U),row)!=model(row)
    report={'status':'PASS','scope':'ordinary supplied raw idle numeric sum→uptime field ABI host composition, no actual CPU or clock',
      'comparison_cases':len(rows),'valid_original_c_cases':valid,'domain_refusals':invalid,'wrapped_idle_sum_rows':raw_idle_wrap,
      'provider_identities':ids,'provider_refusals':['missing_div_link','wrong_div_identity'],'compiled_mutants_detected':['same_name_div_provider'],
      'native_cold_objects_identical':True,'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),
      'compiler_sha256':PIN,'full_upstream_verified':bool(a.proc_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
