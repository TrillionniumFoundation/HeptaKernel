#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Supplied scalar CFS slack threshold and test-only timer intent."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_entity_lag_values_lp64_v1_native import check,FIX,signed
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_sched_cfs_slack_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-cfs-slack-v1-source-lock.json'
def model(row):
    callback,remaining,started,exp=row
    if max(callback,started)>1:return ERR,None
    a=int(callback or signed(remaining)<signed(exp))
    near=int(callback or signed(remaining)<7000000)
    intent=int(not near and not started)
    return 0,(a,near,int(started or intent),intent,5000000 if intent else 0)
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
#define NSEC_PER_MSEC 1000000L
#define HRTIMER_MODE_REL 1
struct hrtimer {int dummy;};
struct cfs_bandwidth {struct hrtimer period_timer,slack_timer;bool slack_started;};
static bool callback_mock;
static s64 remaining_mock;
static int intent;
static u64 delay;
static int hrtimer_callback_running(struct hrtimer *unused){(void)unused;return callback_mock;}
static s64 hrtimer_expires_remaining(struct hrtimer *unused){(void)unused;return remaining_mock;}
#define ktime_to_ns(x) (x)
#define ns_to_ktime(x) (x)
static void hrtimer_start(struct hrtimer *unused,u64 t,int mode){(void)unused;(void)mode;intent++;delay=t;}
'''+(FIX/'cfs-slack.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct cfs_bandwidth bw={.slack_started=in[2]};callback_mock=in[0];memcpy(&remaining_mock,&in[1],8);intent=0;delay=0;
    out[0]=runtime_refresh_within(&bw,in[3]);out[1]=runtime_refresh_within(&bw,cfs_bandwidth_slack_period+min_bandwidth_expiration);
    start_cfs_slack_bandwidth(&bw);out[2]=bw.slack_started;out[3]=intent;out[4]=delay;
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
        raw=(a.fair_original/'fair.c').read_bytes();assert b'\n\n'.join(re.search(e,raw).group(0) for e in (rb'static const u64 min_bandwidth_expiration[^\n]*',rb'static const u64 cfs_bandwidth_slack_period[^\n]*',rb'static int runtime_refresh_within\([^;\n]*\)\n\{[\s\S]*?\n\}',rb'static void start_cfs_slack_bandwidth\([^;\n]*\)\n\{[\s\S]*?\n\}'))+b'\n'==d
        assert re.search(rb'#define NSEC_PER_MSEC\s+1000000L',(a.lag_original/'vdso-time64.h').read_bytes())
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'slack'),'linux_sched_cfs_slack_values_lp64_v1')
    edges=[0,1,4999999,5000000,5000001,6999999,7000000,7000001,(1<<63)-1,1<<63,MAX]
    rows=[(cr,r,s,x) for cr in range(2) for r in edges for s in range(2) for x in edges]
    rng=random.Random(0xcf55);rows.extend((rng.randrange(2),rng.randrange(1<<64),rng.randrange(2),rng.randrange(1<<64)) for _ in range(8192))
    digest=hashlib.sha256();near=intents=0
    for k,row in enumerate(rows):
        expected=model(row);got=call(f,row,5,skew=k%8);assert got==expected,(row,got,expected)
        near+=got[1][1];intents+=got[1][3]
        for c in cs:
            o=(C.c_uint64*5)();c((C.c_uint64*4)(*row),o);assert tuple(o)==got[1],(row,tuple(o),got)
        digest.update(struct.pack('<9Q',*row,*got[1]))
    invalid=0
    for i in (0,2):
        for v in (2,MAX):
            row=list(rows[0]);row[i]=v;assert call(f,row,5)==(ERR,None);invalid+=1
    shapes=0
    for row in (rows[0],rows[-1]):
        for il in (0,1,31,32,33,64):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(32,40):assert call(f,row,5,il,ol)==(ERR,None);shapes+=1
    muts={'callback':(b'result:bool = bool.or(running,closer)',b'result:bool = bool.and(running,closer)'),
          'threshold':(b'closer:bool = compare.lt(biased_a,biased_b)',b'closer:bool = compare.le(biased_a,biased_b)'),
          'signed':(b'biased_a:u64 = bit.xor(num,sign)',b'biased_a:u64 = bit.or(num,sign)'),
          'near':(b'min_left:u64 = const() {"value":7000000}',b'min_left:u64 = const() {"value":6999999}'),
          'delay':(b'delay:u64 = const() {"value":5000000}',b'delay:u64 = const() {"value":5000001}')}
    detected=[]
    for label,(old,new) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label);mf=export(linked([mo],b,'mut-'+label),'linux_sched_cfs_slack_values_lp64_v1')
        for row in rows:
            if call(mf,row,5)!=model(row):detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'copied CFS signed threshold and test-only timer intent','comparison_cases':len(rows),
      'near_cases':near,'timer_intent_cases':intents,'invalid_domain_refusals':invalid,'shape_refusals':shapes,'compiled_mutants_detected':detected,
      'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),
      'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
