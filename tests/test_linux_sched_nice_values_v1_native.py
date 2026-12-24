#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure user-mode scheduler nice arithmetic; not runtime scheduler adoption."""
import argparse
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import random
import re
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'src/linux_sched_nice_values_v1.hepta'
FIX = ROOT / 'tests/linux_reference/sched_nice_locked'
LOCK = ROOT / 'compatibility/native-linux-sched-nice-v1-source-lock.json'
PIN = 'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
NAME = 'native_linux_sched_nice_values_v1'
MAX = (1 << 64)-1
ERR = (1 << 64)-22
WEIGHT = (88761,71755,56483,46273,36291,29154,23254,18705,14949,11916,
          9548,7620,6100,4904,3906,3121,2501,1991,1586,1277,
          1024,820,655,526,423,335,272,215,172,137,110,87,70,56,45,36,29,23,18,15)
WMULT = (48388,59856,76040,92818,118348,147320,184698,229616,287308,360437,
         449829,563644,704093,875809,1099582,1376151,1717300,2157191,2708050,3363326,
         4194304,5237765,6557202,8165337,10153587,12820798,15790321,19976592,24970740,31350126,
         39045157,49367440,61356676,76695844,95443717,119304647,148102320,186737708,238609294,286331153)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def blob(b):
    return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\x00'+b).hexdigest()

def run(args, **kw):
    return subprocess.run(list(map(str,args)), check=True, capture_output=True,timeout=120,**kw).stdout

def checked_source(original):
    lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for row in lock['fixtures']:
        data=(ROOT/row['path']).read_bytes()
        assert (len(data),sha(data),blob(data))==(row['bytes'],row['sha256'],row['blob'])
    tables=(FIX/'core-tables.c').read_bytes()
    if original:
        for name, row in lock['original'].items():
            data=(original/name).read_bytes()
            assert (len(data),sha(data),blob(data))==(row['bytes'],row['sha256'],row['blob'])
        core=(original/'core.c').read_bytes()
        got=b'\n\n'.join(re.search(expr,core).group(0) for expr in
            (rb'const int sched_prio_to_weight\[40\] = \{[\s\S]*?\};',
             rb'const u32 sched_prio_to_wmult\[40\] = \{[\s\S]*?\};'))+b'\n'
        assert got==tables and (original/'prio.h').read_bytes()==(FIX/'prio.h').read_bytes()
    return tables

def model(mode,raw):
    signed=raw if raw < 1<<63 else raw-(1<<64)
    if mode==0 and -20<=signed<=19:
        nice=signed
    elif mode==1 and 100<=raw<=139:
        nice=raw-120
    elif mode==2 and 1<=raw<=40:
        nice=20-raw
    else:
        return ERR, None
    i=nice+20
    return 0,(nice&MAX,nice+120,20-nice,WEIGHT[i],WMULT[i])

def oracle(build,tables,optimization):
    source=build/('original-'+optimization+'.c')
    source.write_bytes(b'''
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "prio.h"
typedef uint32_t u32;
_Static_assert(sizeof(long)==8 && sizeof(int)==4,"x86-64 LP64 reference only");
'''+tables+b'''
uint64_t original(uint64_t mode, uint64_t raw, uint64_t *out) {
    long nice;
    int64_t signed_raw;
    memcpy(&signed_raw,&raw,sizeof raw);
    if (mode==0 && signed_raw>=MIN_NICE && signed_raw<=MAX_NICE)
        nice=signed_raw;
    else if (mode==1 && raw>=MAX_RT_PRIO && raw<MAX_PRIO)
        nice=PRIO_TO_NICE((long)raw);
    else if (mode==2 && raw>=1 && raw<=NICE_WIDTH)
        nice=rlimit_to_nice((long)raw);
    else
        return (uint64_t)-22;
    out[0]=(uint64_t)nice;
    out[1]=NICE_TO_PRIO(nice);
    out[2]=nice_to_rlimit(nice);
    out[3]=sched_prio_to_weight[nice-MIN_NICE];
    out[4]=sched_prio_to_wmult[nice-MIN_NICE];
    return 0;
}
''')
    lib=build/('oracle-'+optimization+'.so')
    run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-fPIC','-shared','-'+optimization,'-I',FIX,source,'-o',lib])
    fn=C.CDLL(str(lib)).original
    fn.argtypes=[C.c_uint64,C.c_uint64,C.POINTER(C.c_uint64)]
    fn.restype=C.c_uint64
    return fn

def native(compiler,source,build,label):
    obj=build/(label+'.o')
    obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    header=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in header and 'Advanced Micro Devices X86-64' in header
    assert not run(['nm','-u',obj]).strip()
    lib=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',lib]).decode()
    fn=getattr(C.CDLL(str(lib)),NAME)
    fn.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t]
    fn.restype=C.c_uint64
    return fn,obj

def call(fn,mode,value,ilen=16,olen=40,skew=0):
    payload=struct.pack('<2Q',mode,value)
    i=C.create_string_buffer(b'\x95'*(16+skew)+payload+b'\xe2'*96)
    o=C.create_string_buffer(b'\x71'*(16+skew)+b'\xa5'*128+b'\x36'*16)
    oi=bytes(o); ii=bytes(i)
    offset=16+skew
    rc=fn(C.addressof(i)+offset,ilen,C.addressof(o)+offset,olen)
    changed=bytes(o)
    assert bytes(i)==ii
    assert changed[:offset]==oi[:offset] and changed[offset+40:]==oi[offset+40:]
    if rc != 0:
        assert changed==oi
        return rc,None
    return rc,struct.unpack('<5Q',changed[offset:offset+40])

def main():
    a=argparse.ArgumentParser()
    a.add_argument('--compiler',type=Path,required=True)
    a.add_argument('--build',type=Path,required=True)
    a.add_argument('--original',type=Path,help='directory with exact upstream core.c and prio.h')
    args=a.parse_args()
    b=args.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=args.compiler.resolve()
    assert sha(compiler.read_bytes())==PIN
    tables=checked_source(args.original)
    oracles=[oracle(b,tables,opt) for opt in ('O0','O2')]
    source=SRC.read_bytes()
    n,obj=native(compiler,source,b,'cold-a')
    _,o2=native(compiler,source,b,'cold-b')
    assert obj.read_bytes()==o2.read_bytes()
    rng=random.Random(0x5CED)
    rows=[(mode,value&MAX) for mode in range(5) for value in range(-512,513)]
    rows += [(rng.randrange(1<<64) if i%3==0 else i%5,rng.randrange(1<<64)) for i in range(4096)]
    rows += [(mode,v) for mode in range(3) for v in (0,MAX,1<<63,(1<<63)-1)]
    valid=invalid=0
    digest=hashlib.sha256()
    for idx,(mode,value) in enumerate(rows):
        want=model(mode,value)
        for c in oracles:
            out=(C.c_uint64*5)(*[0xa5a5a5a5a5a5a5a5]*5)
            rc=c(mode,value,out)
            if rc:
                assert tuple(out)==(0xa5a5a5a5a5a5a5a5,)*5
            assert (rc,None if rc else tuple(out))==want
        assert call(n,mode,value,skew=idx%8)==want,(mode,value,want)
        digest.update(struct.pack('<3Q',mode,value,want[0]))
        if want[1] is not None:
            valid+=1;digest.update(struct.pack('<5Q',*want[1]))
        else:
            invalid+=1
    shapes=0
    for mode,val in ((0,0),(1,139),(2,40),(3,MAX)):
        for i in (0,1,15,16,17,32,112):
            for o in (0,1,39,40,41,128):
                if (i,o)!=(16,40):
                    assert call(n,mode,val,i,o,(i+o)%8)==(ERR,None)
                    shapes+=1
    mutations={
        'upper_bound':(b'last:u64 = const() {"value":39}',b'last:u64 = const() {"value":38}', (0,19)),
        'weight':(re.search(rb'v20:u64 = const\(\) \{"value":\d+\}',source).group(0),
                  b'v20:u64 = const() {"value":18014398509483009}',(0,0)),
        'prio':(b'hundred_e:u64 = const() {"value":100}',b'hundred_e:u64 = const() {"value":101}',(1,120)),
        'rlimit':(b'forty_e:u64 = const() {"value":40}',b'forty_e:u64 = const() {"value":39}',(2,1)),
    }
    detected=[]
    for label,(old,new,row) in mutations.items():
        assert source.count(old)==1 and old!=new
        fn,_=native(compiler,source.replace(old,new),b,'mutant-'+label)
        assert call(fn,*row)!=model(*row),label
        detected.append(label)
    result={'status':'PASS','scope':'userspace pure nice values','native_cold_objects_identical':True,
         'native_object_sha256':sha(obj.read_bytes()),'native_source_sha256':sha(source),
         'compiler_sha256':PIN,'upstream_full_blob_verified':args.original is not None,
         'source_lock_sha256':sha(LOCK.read_bytes()),'comparison_cases':len(rows),'valid':valid,'invalid':invalid,
         'shape_refusals':shapes,'guarded_inputs_and_outputs':len(rows)+shapes,
         'C_oracles':['GCC -O0','GCC -O2'],'compiled_mutants_detected':detected,
         'result_transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(result,sort_keys=True))

if __name__=='__main__':
    main()
