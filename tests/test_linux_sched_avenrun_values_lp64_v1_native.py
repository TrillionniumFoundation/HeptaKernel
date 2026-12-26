#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied three-value get_avenrun presentation; no actual global loads."""
import argparse,ctypes as C,hashlib,json,random,re,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_avenrun_values_lp64_v1'
SRC=ROOT/'src'/(NAME+'.hepta')
LOCK=ROOT/'compatibility/native-linux-sched-avenrun-values-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/sched_avenrun_locked/get-avenrun.c'
def model(a,b,c,offset,shift):
    if shift>63:return ERR,None
    return 0,tuple(((v+offset)<<shift)&MAX for v in (a,b,c))
def check(orig):
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def identity(p,e):
        data=p.read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    identity(FIX,l['fixture'])
    if orig:
        p=orig/'loadavg.c';identity(p,l['originals']['kernel/sched/loadavg.c'])
        assert re.search(rb'void get_avenrun[\s\S]*?\n\}',p.read_bytes()).group(0)+b'\n'==FIX.read_bytes()
        assert re.search(rb'unsigned long avenrun\[3\];',p.read_bytes())
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
_Static_assert(sizeof(long)==8 && sizeof(int)==4,"LP64 only");
static unsigned long avenrun[3];
'''+FIX.read_bytes()+b'''
void oracle(const uint64_t *in,uint64_t *out){
 for(int i=0;i<3;i++)avenrun[i]=in[i];
 unsigned long copied[3];get_avenrun(copied,in[3],(int)in[4]);
 for(int i=0;i<3;i++)out[i]=copied[i];
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*5)(*row);o=(C.c_uint64*3)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--loadavg-original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.loadavg_original)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'avenrun'),NAME);rng=random.Random(0xa73)
    rows=[(a,b,c,offset,shift) for a,b,c in [(0,1,2),(MAX,MAX-1,MAX-2),(1<<63,1<<32,1),(2047,2048,2049)]
          for offset in (0,1,2,1024,MAX,(1<<63)) for shift in range(64)]
    rows.extend(tuple(rng.randrange(1<<64) for _ in range(4))+(rng.randrange(64),) for _ in range(4096))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(*row);assert all(cref(c,row)==want[1] for c in cs)
        assert call(f,row,3,skew=i%8)==want
        digest.update(struct.pack('<8Q',*row,*want[1]))
    bad=[(0,1,2,3,s) for s in (64,65,(1<<31)-1,1<<31,1<<32,MAX)]
    for row in bad:assert call(f,row,3)==(ERR,None)
    shapes=0
    for il in (0,1,39,40,41,80):
        for ol in (0,1,23,24,25,48):
            if (il,ol)!=(40,24):assert call(f,rows[0],3,il,ol)==(ERR,None);shapes+=1
    muts={
       'first_offset':(b'aadd:u64 = int.add.wrap(a,offsetv)',b'aadd:u64 = int.sub.wrap(a,offsetv)',(0,1,2,1,0)),
       'second_shift':(b'br:u64 = int.shl.checked(badd,shiftv)',b'br:u64 = int.shr.checked(badd,shiftv)',(0,1,2,0,1)),
       'third_lane':(b'cadd:u64 = int.add.wrap(c,offsetv)',b'cadd:u64 = int.add.wrap(b,offsetv)',(0,1,2,0,0)),
       'shift_guard':(b'shift_ok:bool = compare.le(shift,bound)',b'shift_ok:bool = compare.lt(shift,bound)',(0,1,2,0,63))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),NAME);assert call(mut,row,3)!=model(*row);detected.append(label)
    receipt={'status':'PASS','scope':'pure supplied three-value avenrun offset and shift presentation, no actual global read',
      'comparison_cases':len(rows),'domain_refusals':len(bad),'shape_refusals':shapes,'compiled_mutants_detected':detected,
      'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.loadavg_original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
