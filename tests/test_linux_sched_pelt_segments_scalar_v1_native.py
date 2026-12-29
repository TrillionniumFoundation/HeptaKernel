#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Typed copied PELT segment u32 result through canonical decay import."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_pelt_segments_v1_native import verify,oracle,predict,FIX,LOCK
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_pelt_segments_scalar_v1';PROVIDER='linux_sched_pelt_decay_scalar_v1'
SRC=ROOT/'src'/(NAME+'.hepta')
OLD=ROOT/'src/linux_sched_pelt_segments_v1.hepta'
R=ROOT/'validation/native-linux-sched-pelt-segments-v1-20261224/receipt.json'
PR=ROOT/'validation/native-linux-sched-pelt-decay-scalar-v1-20261224/receipt.json'
M32=(1<<32)-1
def typed(lib):
    f=getattr(lib,'native_'+NAME);f.argtypes=[C.c_uint64,C.c_uint32,C.c_uint32];f.restype=C.c_uint32;return f
def caller(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert run(['nm','-u',obj]).decode().split()==['U','native_'+PROVIDER]
    rel=[l for l in run(['readelf','-Wr',obj]).decode().splitlines() if 'R_X86_64_' in l]
    assert len(rel)==2 and all('R_X86_64_PLT32' in l and 'native_'+PROVIDER in l for l in rel);return obj
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;verify(a.original)
    lock=json.loads(LOCK.read_text());raw=(FIX/'segments.c').read_bytes()
    assert (len(raw),sha(raw),blob(raw))==(lock['bytes'],lock['sha256'],lock['blob'])
    if a.original:assert re.search(rb'static u32 __accumulate_pelt_segments[\s\S]*?\n\}',(a.original/'pelt.c').read_bytes()).group(0)+b'\n'==raw
    src=SRC.read_bytes();old=OLD.read_bytes();pb=(ROOT/'src'/(PROVIDER+'.hepta')).read_bytes()
    r=json.loads(R.read_text());pr=json.loads(PR.read_text())
    assert r['status']==pr['status']=='PASS' and sha(old)==r['source_sha256'] and sha(pb)==pr['source_sha256']
    oldobj=objbuild(compiler,old,b,'base');assert sha(oldobj.read_bytes())==r['native_object_sha256']
    ps=[objbuild(compiler,pb,b,'provider-'+v) for v in ('a','b')];assert ps[0].read_bytes()==ps[1].read_bytes() and sha(ps[0].read_bytes())==pr['native_object_sha256']
    xs=[caller(compiler,src,b,'caller-'+v) for v in ('a','b')];assert xs[0].read_bytes()==xs[1].read_bytes()
    missing=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(xs[0])],capture_output=True)
    assert missing.returncode and PROVIDER in missing.stderr.decode()
    bad=src.replace(b'import native_linux_sched_pelt_decay_scalar_v1(u64,u64)',b'import native_linux_sched_pelt_decay_scalar_v1(u64,u32)',1)
    mismatch=subprocess.run([str(compiler)],input=bad,env={'PATH':''},capture_output=True);assert mismatch.returncode!=0
    libs=[linked([xs[i],ps[i],oldobj],b,'linked-'+str(i)) for i in range(2)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[typed(v) for v in libs];of=export(libs[0],'linux_sched_pelt_segments_v1')
    cs=[oracle(b,opt) for opt in ('O0','O2')]
    ub=b/'ubsan.so';run(['gcc','-Wall','-Wextra','-Werror','-O1','-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC',b/'O0.c','-o',ub])
    uf=C.CDLL(str(ub)).oracle;uf.argtypes=[C.c_uint64,C.c_uint32,C.c_uint32];uf.restype=C.c_uint32;cs.append(uf)
    alln=list(range(2020))+[1<<32,1<<63,MAX]
    rows=[(n,d1,d3) for n in alln for d1,d3 in [(0,0),(1,M32),(47742,1024),(M32,1)]]
    rng=random.Random(0x5e6c);rows.extend((rng.choice(alln),rng.randrange(1<<32),rng.randrange(1<<32)) for _ in range(4096))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=predict(*row)[1];assert all(c(*row)==want for c in cs) and call(of,row,1,skew=i%8)==(0,(want,))
        assert all(f(*row)==want for f in fs);digest.update(struct.pack('<4Q',*row,want))
    muts={
       'unit':(b'unit:u64 = const() {"value":1024}',b'unit:u64 = const() {"value":1023}',(0,0,0)),
       'first_decay':(b'call(d1wide,n)',b'call(d3wide,n)',(32,47742,0)),
       'max_decay':(b'call(maximum,n)',b'call(d1wide,n)',(32,0,0))}
    detected=[]
    for label,(prev,new,row) in muts.items():
        assert src.count(prev)==1;mo=caller(compiler,src.replace(prev,new),b,'mut-'+label)
        mut=typed(linked([mo,ps[0]],b,'mut-'+label));assert mut(*row)!=predict(*row)[1],label;detected.append(label)
    provider_mut=pb.replace(b'limit:u64 = const() {"value":2016}',b'limit:u64 = const() {"value":31}',1)
    mp=objbuild(compiler,provider_mut,b,'wrong-provider');assert sha(provider_mut)!=pr['source_sha256'] and sha(mp.read_bytes())!=pr['native_object_sha256']
    mf=typed(linked([xs[0],mp],b,'wrong-provider'));row=(32,0,0);assert mf(*row)!=predict(*row)[1];detected.append('same_name_decay_provider')
    report={'status':'PASS','scope':'pure typed copied PELT segment arithmetic, canonical decay import; no actual scheduler state',
      'comparison_cases':len(rows),'historical_corpus_overlap_explicit':True,'compiled_mutants_detected':detected,
      'provider_refusals':['missing_provider_link','typed_width_mismatch_compile','wrong_provider_identity'],'typed_relocations':2,
      'typed_scalar_export':'native_'+NAME,'native_cold_objects_identical':True,'linked_shared_cold_identical':True,
      'provider_identities':{'decay':{'source':sha(pb),'object':sha(ps[0].read_bytes())}},'source_sha256':sha(src),
      'native_object_sha256':sha(xs[0].read_bytes()),'base_source_sha256':sha(old),'base_object_sha256':sha(oldobj.read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),
      'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
