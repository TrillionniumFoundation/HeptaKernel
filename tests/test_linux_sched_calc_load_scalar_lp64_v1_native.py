#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Typed ordinary scalar calc_load provider, exact extraction from qualified buffer candidate."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,PIN,MAX
from test_linux_sched_loadavg_values_lp64_v1_native import check,oracle,cref,average
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_calc_load_scalar_lp64_v1'
SRC=ROOT/'src'/(NAME+'.hepta')
BASE=ROOT/'src/linux_sched_loadavg_values_lp64_v1.hepta'
BASE_RECEIPT=ROOT/'validation/native-linux-sched-loadavg-values-v1-20261224/receipt.json'
BASE_LOCK=ROOT/'compatibility/native-linux-sched-loadavg-values-v1-source-lock.json'
def typed(lib,name='native_'+NAME):
    f=getattr(lib,name);f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.original)
    src=SRC.read_bytes();base=BASE.read_bytes();receipt=json.loads(BASE_RECEIPT.read_text())
    assert receipt['status']=='PASS' and receipt['source_sha256']==sha(base) and receipt['source_lock_sha256']==sha(BASE_LOCK.read_bytes())
    body=re.search(rb'^fn calc_load_value\([\s\S]*?^end$',base,re.M).group(0).replace(b'fn calc_load_value(',b'fn native_'+NAME.encode()+b'(',1)
    expected=b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_'+NAME.encode()+b')\n'+body+b'\n'
    assert src==expected
    x=objbuild(compiler,src,b,'typed-cold-a');y=objbuild(compiler,src,b,'typed-cold-b')
    assert x.read_bytes()==y.read_bytes()
    orig=objbuild(compiler,base,b,'base-cold');assert sha(orig.read_bytes())==receipt['native_object_sha256']
    assert 'There are no relocations' in run(['readelf','-Wr',x]).decode()
    c=b/'consumer.c';c.write_text(f'''#include <stdint.h>
extern uint64_t native_{NAME}(uint64_t,uint64_t,uint64_t);
uint64_t call_typed(uint64_t a,uint64_t b,uint64_t c){{return native_{NAME}(a,b,c);}}
''')
    co=b/'consumer.o';run(['gcc','-O2','-ffreestanding','-fPIC','-c',c,'-o',co])
    assert run(['nm','-u',co]).decode().split()[-1]=='native_'+NAME
    missing=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(co)],capture_output=True)
    assert missing.returncode and NAME in missing.stderr.decode()
    lib=linked([co,x,orig],b,'linked-a');lib2=linked([co,y,orig],b,'linked-b')
    assert (b/'linked-a.so').read_bytes()==(b/'linked-b.so').read_bytes()
    fn=typed(lib);consumer=typed(lib,'call_typed');consumer2=typed(lib2,'call_typed')
    base_fn=export(lib,'linux_sched_loadavg_values_lp64_v1')
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    edges=[0,1,1023,1024,1884,2014,2037,2047,2048,2049,1<<32,1<<63,MAX-1,MAX]
    rows=[(load,exp,active) for load in edges for exp in edges for active in edges]
    rng=random.Random(0xc1c);rows.extend(tuple(rng.randrange(1<<64) for _ in range(3)) for _ in range(8192))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=average(*row);extended=row+(0,0)
        assert all(cref(cf,extended)[2]==want for cf in cs)
        assert call(base_fn,extended,6,skew=i%8)[1][2]==want
        assert fn(*row)==consumer(*row)==consumer2(*row)==want
        digest.update(struct.pack('<4Q',*row,want))
    muts={
      'round':(b'increasing:bool = compare.le(load,active)',b'increasing:bool = compare.gt(load,active)',(0,1884,1)),
      'fixed_point':(b'fixed:u64 = const() {"value":2048}',b'fixed:u64 = const() {"value":2047}',(0,0,MAX)),
      'direction':(b'diff:u64 = int.sub.wrap(fixed,exp)',b'diff:u64 = int.add.wrap(fixed,exp)',(0,1884,2048))}
    detected=[]
    for n,(old,new,row) in muts.items():
        assert src.count(old)==1;mut=objbuild(compiler,src.replace(old,new),b,'mut-'+n)
        assert sha(mut.read_bytes())!=sha(x.read_bytes())
        mutated=typed(linked([co,mut],b,'mut-'+n),'call_typed')
        assert mutated(*row)!=average(*row);detected.append(n)
    report={'status':'PASS','scope':'ordinary typed calc_load scalar exact extraction and linked consumer; no actual scheduler or I/O state',
      'comparison_cases':len(rows),'compiled_mutants_detected':detected,'missing_provider_link_rejected':True,
      'native_cold_objects_identical':True,'linked_shared_cold_identical':True,'typed_scalar_export':'native_'+NAME,
      'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'linked_shared_sha256':sha((b/'linked-a.so').read_bytes()),
      'base_source_sha256':sha(base),'base_object_sha256':sha(orig.read_bytes()),'base_receipt_sha256':sha(BASE_RECEIPT.read_bytes()),
      'source_lock_sha256':sha(BASE_LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
