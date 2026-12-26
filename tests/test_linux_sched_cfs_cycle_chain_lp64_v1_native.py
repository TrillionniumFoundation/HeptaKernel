#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One explicitly ordered copied CFS scalar cycle, five linked providers."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_entity_lag_values_lp64_v1_native import check,FIX
from test_linux_sched_cfs_refill_values_lp64_v1_native import model as refill_model,LOCK as REFILL_LOCK
from test_linux_sched_cfs_assign_values_lp64_v1_native import model as assign_model,LOCK as ASSIGN_LOCK
from test_linux_sched_cfs_account_values_lp64_v1_native import model as account_model,LOCK as ACCOUNT_LOCK
from test_linux_sched_cfs_return_values_lp64_v1_native import model as return_model,LOCK as RETURN_LOCK
from test_linux_sched_cfs_slack_values_lp64_v1_native import model as slack_model,LOCK as SLACK_LOCK
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_eevdf_chain_lp64_v1_native import verify_provider
ROOT=Path(__file__).resolve().parents[1]
PRIMITIVES={
 'refill':('linux_sched_cfs_refill_values_lp64_v1','native-linux-sched-cfs-refill-v1-20261224'),
 'assign':('linux_sched_cfs_assign_values_lp64_v1','native-linux-sched-cfs-assign-v1-20261224'),
 'account':('linux_sched_cfs_account_values_lp64_v1','native-linux-sched-cfs-account-v1-20261224'),
 'return':('linux_sched_cfs_return_values_lp64_v1','native-linux-sched-cfs-return-v1-20261224'),
 'slack':('linux_sched_cfs_slack_values_lp64_v1','native-linux-sched-cfs-slack-v1-20261224'),
}
MODELS={'refill':refill_model,'assign':assign_model,'account':account_model,'return':return_model,'slack':slack_model}
def chain(fs,row,counts=None):
    def invoke(role,params,n):
        if counts is not None:counts[role]+=1
        if fs:return call(fs[role],params,n)
        return MODELS[role](params)
    quota=row[0];slice_us=row[6];idle,rem,delta,bw,en,th,cb,queued,nonempty,timer_cb,timer_rem,started=row[7:]
    if max(timer_cb,started)>1:return 'domain',None
    rc,r=invoke('refill',row[:7],5)
    if rc:return 'refill',None
    rc,a=invoke('assign',(quota,r[0],rem,r[4],idle),7)
    if rc:return 'assign',None
    rc,d=invoke('account',(a[3],delta,bw,en,th,cb),3)
    if rc:return 'account',None
    rc,t=invoke('return',(quota,a[2],d[0],slice_us,bw,en,queued,nonempty),4)
    if rc:return 'return',None
    s=(started,0,0)
    if t[3]:
        rc,v=invoke('slack',(timer_cb,timer_rem,started,7000000),5)
        if rc:return 'slack',None
        s=v[2:]
    return 'accepted',r+a+d+t+s
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
typedef uint8_t u8;
#define RUNTIME_INF ((u64)~0ULL)
#define NSEC_PER_MSEC 1000000L
#define NSEC_PER_USEC 1000L
#define HRTIMER_MODE_REL 1
#define unlikely(x) (x)
#define likely(x) (x)
#define min(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a<__b?__a:__b;})
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define lockdep_assert_held(x) ((void)(x))
struct hrtimer {int dummy;};
struct cfs_bandwidth {u64 quota,runtime,burst,runtime_snap,burst_time;int nr_burst;u8 idle;int lock;bool throttled_cfs_rq;struct hrtimer period_timer,slack_timer;bool slack_started;};
struct task_group {struct cfs_bandwidth copied;};
struct cfs_rq {struct task_group *tg;s64 runtime_remaining;int runtime_enabled;unsigned int nr_queued;bool throttled;};
static struct cfs_bandwidth *tg_cfs_bandwidth(struct task_group *tg){return &tg->copied;}
static bool bw_mock,return_mock,callback_mock;
static unsigned int sysctl_sched_cfs_bandwidth_slice;
static int assign_intent,account_intent,return_intent,timer_intent;
static u64 delay;
static s64 remaining_mock;
static bool cfs_bandwidth_used(void){return bw_mock;}
static bool list_empty(bool *nonempty){return !*nonempty;}
static void guard_mock(int *unused){(void)unused;}
#define guard(x) guard_mock
static int hrtimer_callback_running(struct hrtimer *unused){(void)unused;return callback_mock;}
static s64 hrtimer_expires_remaining(struct hrtimer *unused){(void)unused;return remaining_mock;}
#define ktime_to_ns(x) (x)
#define ns_to_ktime(x) (x)
static void hrtimer_start(struct hrtimer *unused,u64 t,int mode){(void)unused;(void)mode;timer_intent++;delay=t;}
static void start_cfs_bandwidth(struct cfs_bandwidth *unused){(void)unused;assign_intent++;}
static bool throttle_cfs_rq(struct cfs_rq *unused){(void)unused;account_intent++;return return_mock;}
'''+(FIX/'cfs-refill.c').read_bytes()+(FIX/'cfs-assign.c').read_bytes()+(FIX/'cfs-account.c').read_bytes()+b'''
#define start_cfs_slack_bandwidth original_slack
'''+(FIX/'cfs-slack.c').read_bytes()+b'''
#undef start_cfs_slack_bandwidth
static void start_cfs_slack_bandwidth(struct cfs_bandwidth *bw){return_intent++;original_slack(bw);}
'''+(FIX/'cfs-return.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct task_group tg={.copied={.quota=in[0],.runtime=in[1],.burst=in[2],.runtime_snap=in[3],.burst_time=in[4],.idle=in[7],.throttled_cfs_rq=in[15],.slack_started=in[18]}};
    struct cfs_bandwidth *bw=&tg.copied;
    struct cfs_rq rq={.tg=&tg,.runtime_enabled=in[11],.nr_queued=in[14],.throttled=in[12]};memcpy(&rq.runtime_remaining,&in[8],8);
    u32 count=in[5];memcpy(&bw->nr_burst,&count,4);
    bw_mock=in[10];return_mock=in[13];sysctl_sched_cfs_bandwidth_slice=in[6];callback_mock=in[16];memcpy(&remaining_mock,&in[17],8);
    assign_intent=account_intent=return_intent=timer_intent=0;delay=0;
    __refill_cfs_bandwidth_runtime(bw);
    out[0]=bw->runtime;out[1]=bw->runtime_snap;out[2]=bw->burst_time;out[3]=(u32)bw->nr_burst;out[4]=sched_cfs_bandwidth_slice();
    out[5]=out[4]-rq.runtime_remaining;out[11]=__assign_cfs_rq_runtime(bw,&rq,out[4]);
    out[6]=(u64)rq.runtime_remaining-in[8];out[7]=bw->runtime;out[8]=(u64)rq.runtime_remaining;out[9]=bw->idle;out[10]=assign_intent;
    out[14]=account_cfs_rq_runtime(&rq,in[9]);out[12]=(u64)rq.runtime_remaining;out[13]=account_intent;
    return_cfs_rq_runtime(&rq);out[15]=(u64)rq.runtime_remaining;out[16]=bw->runtime;out[17]=out[12]-out[15];out[18]=return_intent;
    out[19]=bw->slack_started;out[20]=timer_intent;out[21]=delay;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def funcs(lib):return {role:export(lib,name) for role,(name,_) in PRIMITIVES.items()}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--lag-original',type=Path);a=p.parse_args();assert bool(a.fair_original)==bool(a.lag_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.fair_original,a.lag_original)
    fixtures={
      REFILL_LOCK:(rb'static inline u64 sched_cfs_bandwidth_slice\([\s\S]*?\n\}',rb'void __refill_cfs_bandwidth_runtime\([\s\S]*?\n\}'),
      ASSIGN_LOCK:(rb'static int __assign_cfs_rq_runtime\([\s\S]*?\n\}',),
      ACCOUNT_LOCK:(rb'static bool __account_cfs_rq_runtime\([^;\n]*\)\n\{[\s\S]*?\n\}',rb'static __always_inline\nbool account_cfs_rq_runtime\([^;\n]*\)\n\{[\s\S]*?\n\}'),
      RETURN_LOCK:(rb'static const u64 min_cfs_rq_runtime[^\n]*',rb'static void __return_cfs_rq_runtime\([^;\n]*\)\n\{[\s\S]*?\n\}',rb'static __always_inline void return_cfs_rq_runtime\([^;\n]*\)\n\{[\s\S]*?\n\}'),
      SLACK_LOCK:(rb'static const u64 min_bandwidth_expiration[^\n]*',rb'static const u64 cfs_bandwidth_slack_period[^\n]*',rb'static int runtime_refresh_within\([^;\n]*\)\n\{[\s\S]*?\n\}',rb'static void start_cfs_slack_bandwidth\([^;\n]*\)\n\{[\s\S]*?\n\}'),
    }
    for lk,patterns in fixtures.items():
        lock=json.loads(lk.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
        if a.fair_original:
            raw=(a.fair_original/'fair.c').read_bytes()
            assert b'\n\n'.join(re.search(p,raw).group(0) for p in patterns)+b'\n'==d
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    objs=[];cold=[];sources={};hashes={}
    for role,(name,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b');assert x.read_bytes()==y.read_bytes()
        saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text());hashes[role]=verify_provider(role,src,x,{'source':saved['source_sha256'],'object':saved['native_object_sha256']})
        objs.append(x);cold.append(y)
    fs=funcs(linked(objs,b,'cycle-chain'));linked(cold,b,'cycle-chain-cold-b')
    assert (b/'cycle-chain.so').read_bytes()==(b/'cycle-chain-cold-b.so').read_bytes()
    rng=random.Random(0xcfc5);rows=[]
    for k in range(8192):
        if k%2:
            quota=rng.randrange(1<<26);pool=rng.randrange(1<<26);burst=rng.randrange(1<<26);snap=rng.randrange(1<<26);slice_us=rng.randrange(2000,20000)
            rem=(-rng.randrange(1<<20))&MAX;delta=rng.randrange(1<<20);n=0;bw=en=nonempty=1
        else:
            quota=rng.choice([MAX,rng.randrange(1<<64)]);pool=rng.randrange(1<<64);burst=rng.randrange(1<<64);snap=rng.randrange(1<<64);slice_us=rng.randrange(1<<32)
            rem=rng.choice([0,rng.randrange(1<<63,1<<64)]);delta=rng.randrange(1<<64);n=rng.choice([0,1]);bw,en,nonempty=(rng.randrange(2) for _ in range(3))
        rows.append((quota,pool,burst,snap,rng.randrange(1<<64),rng.randrange(1<<32),slice_us,rng.randrange(256),rem,delta,bw,en,rng.randrange(2),rng.randrange(2),n,nonempty,rng.randrange(2),rng.choice([6999999,7000000,7000001,rng.randrange(1<<64)]),rng.randrange(2)))
    base=(100000000,0,0,0,0,0,5000,1,0,0,1,1,0,0,0,1,0,7000000,0)
    rows.append(base)
    for j,v in ((5,1<<32),(7,256),(12,2),(14,1<<32),(16,2)):
        r=list(base);r[j]=v;rows.append(tuple(r))
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];digest=hashlib.sha256();return_intent=timer_intent=0
    for row in rows:
        want=chain(None,row);got=chain(fs,row,counts);assert want==got,(row,want,got)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);return_intent+=values[18];timer_intent+=values[20]
            for c in cs:
                out=(C.c_uint64*22)();c((C.c_uint64*19)(*row),out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<41Q',*row,*values))
    assert return_intent>timer_intent>0 and all(stages.get(s,0)>0 for s in ('accepted','domain','refill','assign','account','return'))
    rejected=[]
    for idx,role in enumerate(PRIMITIVES):
        try:funcs(linked([o for i,o in enumerate(objs) if i!=idx],b,'missing-'+role))
        except AttributeError:rejected.append('missing_'+role)
        else:raise AssertionError(role)
    try:verify_provider('refill',sources['assign'],objs[1],hashes['refill'])
    except ValueError:rejected.append('wrong_refill_identity')
    else:raise AssertionError('wrong provider')
    muts={'refill':(b'smaller:bool = compare.lt(new_runtime,bound)',b'smaller:bool = compare.gt(new_runtime,bound)'),
      'assign':(b'limited_by_pool:bool = compare.lt(sp,sn)',b'limited_by_pool:bool = compare.gt(sp,sn)'),
      'account':(b'new_rem:u64 = int.sub.wrap(cr,cdelta)',b'new_rem:u64 = int.add.wrap(cr,cdelta)'),
      'return':(b'both_f:bool = bool.and(greater,nonempty_f)',b'both_f:bool = bool.or(greater,nonempty_f)'),
      'slack':(b'closer:bool = compare.lt(biased_a,biased_b)',b'closer:bool = compare.le(biased_a,biased_b)')}
    detected=[]
    for role,(old,new) in muts.items():
        s=sources[role];assert s.count(old)==1
        mo=objbuild(compiler,s.replace(old,new),b,'mut-'+role);mixed=[mo if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+role))
        for row in accepted:
            if chain(ms,row)!=chain(None,row):detected.append(role);break
        else:raise AssertionError(role)
    receipt={'status':'PASS','scope':'ordinary explicit copied refill-assign-debit-return-slack numeric cycle, no kernel execution order claim','comparison_cases':len(accepted),
        'return_intents':return_intent,'timer_intents':timer_intent,'stage_counts':stages,'native_calls':counts,'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,
        'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'cycle-chain.so').read_bytes()),'provider_identities':hashes,
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
