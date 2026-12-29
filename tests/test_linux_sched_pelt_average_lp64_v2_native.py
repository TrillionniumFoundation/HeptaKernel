#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied PELT averages V2 canonical div_u64 plus original u32 util division."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_average_lp64_v1_native import check,oracle,cref,model,MIN,M32,LOCK
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_pelt_average_lp64_v2';OLD='linux_sched_pelt_average_lp64_v1';PROVIDER='linux_div_u64_scalar_v1'
SRC=ROOT/'src'/(NAME+'.hepta')
R=ROOT/'validation/native-linux-sched-pelt-average-v1-20261224/receipt.json'
EXT=ROOT/'compatibility/native-linux-sched-psi-avgs-v1-source-lock.json'
def caller(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert run(['nm','-u',obj]).decode().split()==['U','native_'+PROVIDER]
    rel=[l for l in run(['readelf','-Wr',obj]).decode().splitlines() if 'R_X86_64_' in l]
    assert len(rel)==2 and all('R_X86_64_PLT32' in l and 'native_'+PROVIDER in l for l in rel);return obj
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--pelt-original',type=Path);p.add_argument('--fair-original',type=Path);a=p.parse_args()
    assert bool(a.pelt_original)==bool(a.fair_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.pelt_original,a.fair_original)
    src=SRC.read_bytes();old=(ROOT/'src'/(OLD+'.hepta')).read_bytes()
    r=json.loads(R.read_text());assert r['status']=='PASS' and sha(old)==r['source_sha256'] and sha(LOCK.read_bytes())==r['source_lock_sha256']
    assert b'fn delta_quotient(' not in src and b'utilavg32:u32 = int.div.checked(util32,divisor)' in src
    ext=json.loads(EXT.read_text())['external_div_provider'];pb=(ROOT/ext['source_path']).read_bytes();pr=(ROOT/ext['receipt_path']).read_bytes()
    assert sha(pb)==ext['source_sha256'] and blob(pb)==ext['source_blob'] and blob(pr)==ext['receipt_blob']
    ps=[objbuild(compiler,pb,b,'provider-'+v) for v in ('a','b')];xs=[caller(compiler,src,b,'caller-'+v) for v in ('a','b')]
    assert ps[0].read_bytes()==ps[1].read_bytes() and xs[0].read_bytes()==xs[1].read_bytes() and sha(ps[0].read_bytes())==ext['object_sha256']
    oldobj=objbuild(compiler,old,b,'base');assert sha(oldobj.read_bytes())==r['native_object_sha256']
    missing=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(xs[0])],capture_output=True)
    assert missing.returncode and PROVIDER in missing.stderr.decode()
    bad=src.replace(b'import native_linux_div_u64_scalar_v1(u64,u32)',b'import native_linux_div_u64_scalar_v1(u64,u64)',1)
    mismatch=subprocess.run([str(compiler)],input=bad,env={'PATH':''},capture_output=True);assert mismatch.returncode!=0
    libs=[linked([xs[i],ps[i],oldobj],b,'linked-'+str(i)) for i in range(2)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[export(v,NAME) for v in libs];olds=[export(v,OLD) for v in libs];cs=[oracle(b,opt) for opt in ('O0','O2')]
    ub=b/'ubsan.so';run(['gcc','-Wall','-Wextra','-Werror','-O1','-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC',b/'O0.c','-o',ub])
    uf=C.CDLL(str(ub)).oracle;uf.argtypes=cs[0].argtypes;uf.restype=None;cs.append(uf)
    rows=[]
    for period in range(1024):
        d=MIN+period
        rows.extend((w,l,r,u,period) for w,l,r,u in [(0,0,0,0),(1,d-1,d,d+1),(1,d,d+1,d-1),
            (1,d+1,MAX,M32),(MAX,MAX,0,0),(1<<63,2,d-1,d+1),(1,d*1024,d*2048,d*1024),(1024,MAX,MAX,M32)])
    rng=random.Random(0x9a7)
    rows.extend((rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1024)) for _ in range(8192))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(*row);assert all(cref(c,row)==want[1] for c in cs)
        assert all(call(f,row,4,skew=i%8)==want for f in fs+olds);digest.update(struct.pack('<9Q',*row,*want[1]))
    assert len(rows)==r['comparison_cases'] and digest.hexdigest()==r['transcript_sha256']
    # Guard checks for all original width boundary values without executing invalid original C.
    widths=0
    for u in (0,M32,M32+1,MAX):
        for p in (0,1023,1024,M32,MAX):
            if u>M32 or p>1023:
                row=(MAX,MAX,MAX,u,p);assert all(call(f,row,4)==(ERR,None) for f in fs+olds);widths+=1
    shapes=0
    for row in [(0,0,0,0,0),(MAX,MAX,MAX,M32,1023)]:
        for il in [0,1,39,40,41,64]:
            for ol in [0,1,31,32,33,64]:
                if (il,ol)!=(40,32):assert all(call(f,row,4,il,ol)==(ERR,None) for f in fs+olds);shapes+=1
    assert widths==r["width_refusals"] and shapes==r["shape_refusals"]
    muts={
       'divider_min':(b'minimum:u64 = const() {"value":46718}',b'minimum:u64 = const() {"value":46717}',(1,1,1,1,0)),
       'runnable_source':(b'runavg:u64 = call(cr,divisor)',b'runavg:u64 = call(cl,divisor)',(0,0,MIN,0,0)),
       'util_u32_div':(b'utilavg32:u32 = int.div.checked(util32,divisor)',b'utilavg32:u32 = int.add.wrap(util32,divisor)',(0,0,0,MIN,0)),
       'period_limit':(b'period_limit:u64 = const() {"value":1023}',b'period_limit:u64 = const() {"value":1022}',(0,0,0,0,1023))}
    detected=[]
    for label,(prev,new,row) in muts.items():
        assert src.count(prev)==1;mo=caller(compiler,src.replace(prev,new),b,'mut-'+label)
        f=export(linked([mo,ps[0]],b,'mut-'+label),NAME);assert call(f,row,4)!=model(*row),label;detected.append(label)
    corrupt=pb.replace(b'q:u64 = int.div.checked(dividend,d)',b'q:u64 = int.add.wrap(dividend,d)',1)
    mp=objbuild(compiler,corrupt,b,'wrong-provider');assert sha(corrupt)!=ext['source_sha256'] and sha(mp.read_bytes())!=ext['object_sha256']
    f=export(linked([xs[0],mp],b,'wrong-provider'),NAME);row=(1,MIN,MIN,MIN,0);assert call(f,row,4)!=model(*row);detected.append('same_name_div_provider')
    report={'status':'PASS','scope':'pure copied PELT stat averages V2 canonical typed division plus original u32 util division, no actual state',
      'comparison_cases':len(rows),'width_refusals':widths,'shape_refusals':shapes,'historical_exact_corpus_repeat':True,
      'historical_transcript_byte_equivalent':True,'historical_v1_source_unchanged':True,
      'compiled_mutants_detected':detected,'typed_relocations':2,
      'provider_refusals':['missing_provider_link','typed_width_mismatch_compile','wrong_provider_identity'],
      'provider_identities':{'div_u64':{'source':sha(pb),'object':sha(ps[0].read_bytes()),'remote_commit':ext['commit'],'remote_blob':ext['source_blob']}},
      'native_cold_objects_identical':True,'linked_shared_cold_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(xs[0].read_bytes()),
      'base_source_sha256':sha(old),'base_object_sha256':sha(oldobj.read_bytes()),'base_receipt_sha256':sha(R.read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.pelt_original),
      'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
