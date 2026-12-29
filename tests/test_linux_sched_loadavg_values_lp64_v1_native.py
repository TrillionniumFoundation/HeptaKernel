#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure original Linux fixed-point loadavg recurrence and exponent values."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_loadavg_locked'
SRC=ROOT/'src/linux_sched_loadavg_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-loadavg-values-v1-source-lock.json'
M32=(1<<32)-1
def power(x,f,n):
    if not n:return 1<<f
    rnd=1<<(f-1);base=1<<f
    powers=[x]
    for i in range(1,n.bit_length()):
        powers.append(((powers[-1]**2+rnd)&MAX)//base)
    result=base
    for i,p in enumerate(powers):
        if n&(1<<i):result=((result*p+rnd)&MAX)//base
    return result
def average(load,exp,active):
    return ((load*exp+active*(2048-exp)+(2047 if active>=load else 0))&MAX)//2048
def model(load,exp,active,n,f):
    if n>M32 or f>63 or (n and not f):return ERR,None
    e=power(exp,11,n)
    return 0,(power(exp,f,n),e,average(load,exp,active),average(load,e,active),load//2048,((load%2048)*100)//2048)
def check(original):
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        data=(ROOT/e['path']).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if original:
        for n,e in lock['original'].items():
            d=(original/n).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
        c=(original/'loadavg.c').read_bytes()
        f=re.search(rb'static unsigned long\nfixed_power_int[\s\S]*?\n\}',c).group(0)+b'\n\n'+re.search(rb'unsigned long\ncalc_load_n[\s\S]*?\n\}',c).group(0)+b'\n'
        assert f==(FIX/'functions.c').read_bytes() and (original/'loadavg.h').read_bytes()==(FIX/'loadavg.h').read_bytes()
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
_Static_assert(sizeof(unsigned long)==8 && sizeof(unsigned int)==4,"LP64 only");
'''+(FIX/'loadavg.h').read_bytes()+(FIX/'functions.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    out[0]=fixed_power_int(in[1],in[4],in[3]);out[1]=fixed_power_int(in[1],FSHIFT,in[3]);
    out[2]=calc_load(in[0],in[1],in[2]);out[3]=calc_load_n(in[0],in[1],in[2],in[3]);
    out[4]=LOAD_INT(in[0]);out[5]=LOAD_FRAC(in[0]);
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*5)(*row);o=(C.c_uint64*6)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.original)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'loadavg'),'linux_sched_loadavg_values_lp64_v1')
    edges=[0,1,1023,1024,1884,2014,2037,2047,2048,2049,1<<32,1<<63,MAX-1,MAX]
    rows=[(load,exp,active,n,frac) for load in edges for exp in edges for active in [0,1,load,MAX] for n,frac in [(0,0),(1,1),(1,11),(31,11),(M32,63)]]
    for frac in range(1,64):
        for n in (0,1,2,3,31,32,M32-1,M32):
            for exp in (0,1,1884,2014,2037,2048,MAX):
                rows.append((MAX,exp,1,n,frac))
    rng=random.Random(0x10a)
    rows.extend((rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1,64)) for _ in range(4096))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(*row);assert all(cref(c,row)==want[1] for c in cs),(row,want,[cref(c,row) for c in cs])
        assert call(f,row,6,skew=i%8)==want
        digest.update(struct.pack('<11Q',*row,*want[1]))
    invalid=0
    for n in (0,1,M32,M32+1,MAX):
        for frac in (0,1,63,64,MAX):
            row=(0,0,0,n,frac)
            if model(*row)[0]:assert call(f,row,6)==(ERR,None);invalid+=1
    shapes=0
    for row in ((0,0,0,0,0),(MAX,MAX,MAX,M32,63)):
        for il in (0,1,39,40,41,64):
            for ol in (0,1,47,48,49,64):
                if (il,ol)!=(40,48):assert call(f,row,6,il,ol)==(ERR,None);shapes+=1
    muts={
       'load_round':(b'increasing:bool = compare.le(load,active)',b'increasing:bool = compare.gt(load,active)',(0,1884,1,0,0)),
       'load_fixed':(b'fixed:u64 = const() {"value":2048}',b'fixed:u64 = const() {"value":2047}',(0,0,MAX,0,0)),
       'power_round':(b'rounded:u64 = int.add.wrap(prod,half)',b'rounded:u64 = int.sub.wrap(prod,half)',(0,2014,0,2,11)),
       'power_square':(b'squared:u64 = call(sx,sx,sf,sh)',b'squared:u64 = call(sr,sx,sf,sh)',(0,1884,0,2,11)),
       'fraction_display':(b'hundred:u64 = const() {"value":100}',b'hundred:u64 = const() {"value":99}',(2047,1,0,0,0)),
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),'linux_sched_loadavg_values_lp64_v1')
        assert call(mut,row,6)!=model(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure Linux LP64 fixed-point load-average scalar math and display projections',
       'comparison_cases':len(rows),'invalid_domain_refusals':invalid,'shape_refusals':shapes,'compiled_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),
       'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),
       'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
