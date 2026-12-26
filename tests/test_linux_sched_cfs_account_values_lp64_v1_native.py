#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied CFS amount debit and explicit test-only decision intent."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_entity_lag_values_lp64_v1_native import check,FIX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_sched_cfs_account_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-cfs-account-v1-source-lock.json'
def model(row):
    rem,delta,bw,en,th,ret=row
    if max(bw,en,th,ret)>1:return ERR,None
    if not bw or not en:return 0,(rem,0,0)
    rem=(rem-delta)&MAX
    if 0<rem<1<<63:return 0,(rem,0,0)
    if th:return 0,(rem,0,1)
    return 0,(rem,1,ret)
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define likely(x) (x)
struct cfs_rq {s64 runtime_remaining;int runtime_enabled;bool throttled;};
static bool bw_mock,return_mock;
static int intent;
static bool cfs_bandwidth_used(void){return bw_mock;}
static bool throttle_cfs_rq(struct cfs_rq *unused){(void)unused;intent++;return return_mock;}
'''+(FIX/'cfs-account.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct cfs_rq rq={.runtime_enabled=in[3],.throttled=in[4]};memcpy(&rq.runtime_remaining,&in[0],8);
    bw_mock=in[2];return_mock=in[5];intent=0;
    out[2]=account_cfs_rq_runtime(&rq,in[1]);out[0]=(u64)rq.runtime_remaining;out[1]=intent;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--lag-original',type=Path);a=p.parse_args();assert bool(a.fair_original)==bool(a.lag_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.fair_original,a.lag_original)
    lock=json.loads(LOCK.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    if a.fair_original:
        raw=(a.fair_original/'fair.c').read_bytes();assert b'\n\n'.join(re.search(e,raw).group(0) for e in (rb'static bool __account_cfs_rq_runtime\([^;\n]*\)\n\{[\s\S]*?\n\}',rb'static __always_inline\nbool account_cfs_rq_runtime\([^;\n]*\)\n\{[\s\S]*?\n\}'))+b'\n'==d
        hdr=(a.fair_original/'sched.h').read_bytes();assert re.search(rb's64\s+runtime_remaining;',hdr) and re.search(rb'int\s+runtime_enabled;',hdr)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'account'),'linux_sched_cfs_account_values_lp64_v1')
    edges=[0,1,2,(1<<63)-1,1<<63,MAX-1,MAX]
    rows=[(r,d,bw,en,th,ret) for r in edges for d in edges for bw in range(2) for en in range(2) for th in range(2) for ret in range(2)]
    rng=random.Random(0xcf52);rows.extend((rng.randrange(1<<64),rng.randrange(1<<64),*(rng.randrange(2) for _ in range(4))) for _ in range(8192))
    digest=hashlib.sha256();intent=result=disabled=0
    for k,row in enumerate(rows):
        expected=model(row);got=call(f,row,3,skew=k%8);assert got==expected,(row,got,expected)
        intent+=got[1][1];result+=got[1][2];disabled+=not row[2] or not row[3]
        for c in cs:
            o=(C.c_uint64*3)();c((C.c_uint64*6)(*row),o);assert tuple(o)==got[1],(row,tuple(o),got)
        digest.update(struct.pack('<9Q',*row,*got[1]))
    invalid=0
    for i in range(2,6):
        for v in (2,MAX):
            row=list(rows[0]);row[i]=v;assert call(f,row,3)==(ERR,None);invalid+=1
    shapes=0
    for row in (rows[0],rows[-1]):
        for il in (0,1,47,48,49,64):
            for ol in (0,1,23,24,25,64):
                if (il,ol)!=(48,24):assert call(f,row,3,il,ol)==(ERR,None);shapes+=1
    muts={'enable':(b'active:bool = bool.and(b_on,e_on)',b'active:bool = bool.or(b_on,e_on)'),
          'dock':(b'new_rem:u64 = int.sub.wrap(cr,cdelta)',b'new_rem:u64 = int.add.wrap(cr,cdelta)'),
          'positive':(b'positive:bool = bool.and(nonzero,below)',b'positive:bool = bool.or(nonzero,below)'),
          'existing':(b'branch existing finish(to,tr,zero_t,one_t) finish(to,tr,one_t,tm)',b'branch existing finish(to,tr,one_t,tm) finish(to,tr,zero_t,one_t)')}
    detected=[]
    for label,(old,new) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label);mf=export(linked([mo],b,'mut-'+label),'linux_sched_cfs_account_values_lp64_v1')
        for row in rows:
            if call(mf,row,3)!=model(row):detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'copied CFS amount debit and test-supplied decision intent, no actual throttle operation','comparison_cases':len(rows),
      'disabled_cases':disabled,'intent_cases':intent,'true_result_cases':result,'invalid_domain_refusals':invalid,'shape_refusals':shapes,'compiled_mutants_detected':detected,
      'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),
      'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
