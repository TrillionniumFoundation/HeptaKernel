#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied entity reweight lag and relative deadline/protection arithmetic."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_average_lp64_v1_native import check
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_lag_locked'
SRC=ROOT/'src/linux_sched_rescale_entity_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-rescale-entity-v1-source-lock.json'
SMAX=(1<<63)-1
def signed(v):return v if v<=SMAX else v-(1<<64)
def quotient(v,d):
    x=signed(v&MAX);return ((-1 if x<0 else 1)*(abs(x)//d))&MAX
def model(row):
    old,w,lag,d,v,rd,rv=row
    if old>SMAX or not 0<w<=SMAX or max(rd,rv)>1:return ERR,None
    product=signed(lag)*old
    if not -(1<<63)<=product<=SMAX:return ERR,None
    return 0,(quotient(product,w),quotient(d*old,w) if rd else d,quotient(v*old,w) if rv else v)
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
_Static_assert(sizeof(long)==8,"LP64 only");
'''+(ROOT/'tests/linux_reference/sched_fair_locked/include-sched-types.h').read_bytes()+b'''
struct sched_entity {struct load_weight h_load;s64 vlag;u64 deadline,vprot;unsigned char rel_deadline;};
'''+(FIX/'rescale-entity.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct sched_entity se={.h_load={.weight=in[0]},.deadline=in[3],.vprot=in[4],.rel_deadline=in[5]};
    memcpy(&se.vlag,&in[2],8);rescale_entity(&se,in[1],in[6]);
    out[0]=(u64)se.vlag;out[1]=se.deadline;out[2]=se.vprot;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path);a=p.parse_args();assert bool(a.fair_original)==bool(a.pelt_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.pelt_original,a.fair_original)
    lock=json.loads(LOCK.read_text())
    for e in lock['fixtures']:
        d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    if a.fair_original:
        f=(a.fair_original/'fair.c').read_bytes();m=(a.pelt_original/'math64.h').read_bytes()
        assert re.search(rb'#define div64_long\(x, y\)[^\n]*',m).group(0)+b'\n\n'+re.search(rb'static inline s64 div64_s64\([\s\S]*?\n\}',m).group(0)+b'\n\n'+re.search(rb'static void\nrescale_entity\([\s\S]*?\n\}',f).group(0)+b'\n'==d
        hdr=(a.fair_original/'include-sched.h').read_bytes();assert re.search(rb's64\s+vlag;',hdr) and re.search(rb'u64\s+vprot;',hdr) and re.search(rb'u64\s+deadline;',hdr)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'rescale'),'linux_sched_rescale_entity_values_lp64_v1')
    edges=[0,1,2,1024,SMAX,SMAX+1,MAX-1,MAX]
    rows=[(old,w,lag,d,v,rd,rv) for old in edges for w in edges for lag in edges for d,v in [(0,0),(MAX,SMAX),(SMAX+1,1),(MAX-1,MAX)] for rd in range(2) for rv in range(2)]
    rng=random.Random(0x551a);rows.extend((rng.randrange(1<<32),rng.randrange(1,1<<32),rng.choice([rng.randrange(1<<32),(-rng.randrange(1<<32))&MAX]),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(2),rng.randrange(2)) for _ in range(8192))
    rows.extend([(1,1,0,0,0,2,0),(1,1,0,0,0,0,2)])
    digest=hashlib.sha256();valid=invalid=neg=0
    for k,row in enumerate(rows):
        want=model(row);got=call(f,row,3,skew=k%8);assert got==want,(row,got,want)
        if got[0]:invalid+=1;continue
        valid+=1;neg+=signed(got[1][0])<0
        for c in cs:
            o=(C.c_uint64*3)();c((C.c_uint64*7)(*row),o);assert tuple(o)==got[1],(row,tuple(o),got)
        digest.update(struct.pack('<10Q',*row,*got[1]))
    shapes=0
    for row in ((1,1,0,0,0,0,0),(1,2,MAX,MAX,MAX,1,1)):
        for il in (0,1,55,56,57,64):
            for ol in (0,1,23,24,25,64):
                if (il,ol)!=(56,24):assert call(f,row,3,il,ol)==(ERR,None);shapes+=1
    muts={'signed':(b'result:u64 = call(neg,nq,q)',b'result:u64 = call(neg,q,nq)'),
          'guard':(b'fits:bool = compare.le(nw,max_weight)',b'fits:bool = compare.lt(nw,max_weight)'),
          'relative_deadline':(b'deadline_new:u64 = call(d_on,dq,cd)',b'deadline_new:u64 = call(d_on,cd,dq)'),
          'relative_protect':(b'vprot_new:u64 = call(v_on,vq,cp)',b'vprot_new:u64 = call(v_on,cp,vq)')}
    detected=[]
    for label,(old,new) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label);mf=export(linked([mo],b,'mut-'+label),'linux_sched_rescale_entity_values_lp64_v1')
        for row in rows:
            if call(mf,row,3)!=model(row):detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'ordinary copied signed lag and relative deadline/protect reweight values','comparison_cases':valid,
      'negative_lag_output_cases':neg,'invalid_domain_refusals':invalid,'shape_refusals':shapes,'compiled_mutants_detected':detected,
      'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),
      'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
