#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact typed scalar extraction of copied PELT decay math and shared coefficient table."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,PIN,MAX
from test_linux_sched_pelt_decay_v1_native import verify,oracle,model
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_pelt_decay_scalar_v1';SRC=ROOT/'src'/(NAME+'.hepta')
OLD=ROOT/'src/linux_sched_pelt_decay_v1.hepta'
SEG=ROOT/'src/linux_sched_pelt_segments_v1.hepta'
ACC=ROOT/'src/linux_sched_pelt_accumulate_values_lp64_v1.hepta'
RECEIPT=ROOT/'validation/native-linux-sched-pelt-v1-20261224/receipt.json'
LOCK=ROOT/'compatibility/native-linux-sched-pelt-v1-source-lock.json'
def typed(lib,n='native_'+NAME):
    f=getattr(lib,n);f.argtypes=[C.c_uint64]*2;f.restype=C.c_uint64;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;verify(a.original)
    src=SRC.read_bytes();old=OLD.read_bytes();seg=SEG.read_bytes();acc=ACC.read_bytes();r=json.loads(RECEIPT.read_text())
    assert r['status']=='PASS' and r['source_sha256']==sha(old) and r['source_lock_sha256']==sha(LOCK.read_bytes())
    pat=rb'^fn segment_decay\([\s\S]*?^end$';fn=re.search(pat,seg,re.M).group(0);assert re.search(pat,acc,re.M).group(0)==fn
    tablepat=rb'^fn decay_factor\([\s\S]*?^end$';table=re.search(tablepat,seg,re.M).group(0)
    assert all(re.search(tablepat,v,re.M).group(0)==table for v in (acc,old))
    expected=b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_'+NAME.encode()+b')\n'+fn.replace(b'fn segment_decay(',b'fn native_'+NAME.encode()+b'(',1)+b'\n'+table+b'\n'
    assert src==expected
    xs=[objbuild(compiler,src,b,'typed-'+v) for v in ('a','b')]
    assert xs[0].read_bytes()==xs[1].read_bytes() and 'There are no relocations' in run(['readelf','-Wr',xs[0]]).decode()
    oldobj=objbuild(compiler,old,b,'base');assert sha(oldobj.read_bytes())==r['native_object_sha256']
    c=b/'consumer.c';c.write_text(f'''#include <stdint.h>
extern uint64_t native_{NAME}(uint64_t,uint64_t);
uint64_t call_typed(uint64_t v,uint64_t n){{return native_{NAME}(v,n);}}
''')
    co=b/'consumer.o';run(['gcc','-O2','-ffreestanding','-fPIC','-c',c,'-o',co])
    assert run(['nm','-u',co]).decode().split()[-1]=='native_'+NAME
    missing=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(co)],capture_output=True)
    assert missing.returncode and NAME in missing.stderr.decode()
    libs=[linked([co,x,oldobj],b,'linked-'+str(i)) for i,x in enumerate(xs)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[typed(l) for l in libs];consumers=[typed(l,'call_typed') for l in libs];of=export(libs[0],'linux_sched_pelt_decay_v1')
    cs=[oracle(b,opt) for opt in ('O0','O2')]
    ub=b/'ubsan.so';run(['gcc','-Wall','-Wextra','-Werror','-O1','-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC',b/'O0.c','-o',ub])
    uf=C.CDLL(str(ub)).oracle;uf.argtypes=[C.c_uint64,C.c_uint64];uf.restype=C.c_uint64;cs.append(uf)
    values=[0,1,2,47742,0xffff,0xfffffffe,0xffffffff,0x100000000,0x100000001,0x7fffffffffffffff,0x8000000000000000,MAX-1,MAX]
    rows=[(v,n) for n in range(2020) for v in values]
    rows.extend((v,n) for v in values for n in [1<<32,1<<63,MAX])
    rng=random.Random(0x9e117);rows.extend((rng.randrange(1<<64),rng.randrange(2048) if j%2 else rng.randrange(1<<64)) for j in range(4096))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(*row);assert all(c(*row)==want for c in cs)
        assert call(of,row,1,skew=i%8)==(0,(want,))
        assert all(f(*row)==want for f in fs+consumers);digest.update(struct.pack('<3Q',*row,want))
    assert len(rows)==r['comparison_cases'] and digest.hexdigest()==r['transcript_sha256']
    muts={
       'coefficient':(b'v0:u64 = const() {"value":4294967295}',b'v0:u64 = const() {"value":4294967294}',(MAX,0)),
       'period':(b'five:u64 = const() {"value":5}',b'five:u64 = const() {"value":4}',(MAX,32)),
       'high_word':(b'prod_hi:u64 = int.mul.wrap(hi,factor)',b'prod_hi:u64 = int.mul.wrap(lo,factor)',(MAX-0xffffffff,0)),
       'cutoff':(b'limit:u64 = const() {"value":2016}',b'limit:u64 = const() {"value":31}',(MAX,32))}
    detected=[]
    for label,(prev,new,row) in muts.items():
        assert src.count(prev)==1;mo=objbuild(compiler,src.replace(prev,new),b,'mut-'+label)
        mf=typed(linked([co,mo],b,'mut-'+label),'call_typed');assert mf(*row)!=model(*row);detected.append(label)
    report={'status':'PASS','scope':'pure typed copied PELT decay scalar exact extraction of previously qualified statistical arithmetic',
      'comparison_cases':len(rows),'historical_exact_corpus_repeat':True,'historical_transcript_byte_equivalent':True,
      'compiled_mutants_detected':detected,'missing_provider_link_rejected':True,'typed_scalar_export':'native_'+NAME,
      'native_cold_objects_identical':True,'linked_shared_cold_identical':True,
      'source_sha256':sha(src),'native_object_sha256':sha(xs[0].read_bytes()),'base_source_sha256':sha(old),'base_object_sha256':sha(oldobj.read_bytes()),
      'base_receipt_sha256':sha(RECEIPT.read_bytes()),'segments_source_sha256':sha(seg),'accumulate_source_sha256':sha(acc),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),
      'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
