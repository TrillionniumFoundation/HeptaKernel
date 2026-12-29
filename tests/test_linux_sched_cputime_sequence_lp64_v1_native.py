#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Sequential copied CPU-time counter arithmetic; no real task/lock/scheduler."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import struct
from test_linux_sched_nice_values_v1_native import sha,PIN,MAX,ERR
from test_linux_sched_cputime_adjust_values_lp64_v1_native import SRC,model,check,oracle,cref
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-sched-cputime-sequence-v1-source-lock.json'
def run_sequence(f,cs,streams,compare=True):
    digest=hashlib.sha256();wide=updates=early=invalid=valid=0
    for stream in streams:
        prior_st,prior_ut=stream[0]
        for k,(st,ut,rtime) in enumerate(stream[1]):
            row=(st,ut,rtime,prior_st,prior_ut)
            want=model(*row)
            got=call(f,row,2,skew=k%8)
            if got!=want:
                if not compare:return None
                raise AssertionError((row,got,want))
            if want[0]:
                invalid+=1
                digest.update(struct.pack('<6Q',*row,want[0]));continue
            valid+=1
            if compare:
                assert all(cref(c,row)==want[1] for c in cs)
            u,s=got[1]
            assert u>=prior_ut and s>=prior_st
            if prior_st+prior_ut<rtime:
                updates+=1;assert u+s==rtime
                if st and ut and st*rtime>MAX:wide+=1
            else:
                early+=1;assert (u,s)==(prior_ut,prior_st)
            prior_st,prior_ut=s,u
            digest.update(struct.pack('<7Q',*row,u,s))
    return {'valid':valid,'invalid':invalid,'updates':updates,'early_unchanged':early,'wide_updates':wide,'digest':digest.hexdigest()}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--cputime-original',type=Path);p.add_argument('--pelt-original',type=Path);p.add_argument('--fair-original',type=Path);a=p.parse_args()
    assert bool(a.cputime_original)==bool(a.pelt_original)==bool(a.fair_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    check(a.cputime_original,a.pelt_original,a.fair_original)
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    old=json.loads((ROOT/'validation/native-linux-sched-cputime-values-v1-20261224/receipt.json').read_text())
    assert sha(src)==old['source_sha256'] and sha(x.read_bytes())==old['native_object_sha256']
    f=export(linked([x],b,'cputime-sequence'),'linux_sched_cputime_adjust_values_lp64_v1')
    linked([y],b,'cputime-sequence-cold-b')
    assert (b/'cputime-sequence.so').read_bytes()==(b/'cputime-sequence-cold-b.so').read_bytes()
    rng=random.Random(0x71c);streams=[]
    for i in range(128):
        start=0 if i%2 else rng.randrange(1<<63)
        ps=rng.randrange(start+1);pu=start-ps;now=start;steps=[]
        for k in range(128):
            if k%7:
                step=rng.randrange(1,1<<48) if i%2 else rng.randrange(1,1<<24)
                now=min(MAX,now+step)
                rtime=now
            else:
                rtime=max(0,now-rng.randrange(1<<48))
            if k%11==0:st,ut=0,rng.randrange(1<<64)
            elif k%11==1:st,ut=rng.randrange(1<<64),0
            elif k%11==2:st,ut=MAX,MAX
            else:
                st=rng.randrange(1<<64);ut=rng.randrange(MAX-st+1)
            steps.append((st,ut,rtime))
        streams.append(((ps,pu),steps))
    # Specifically force alternating monotonic user/system clamping and exact wide updates.
    streams.append(((0,0),[(0,1,10),(1,0,11),(1,0,12),(0,1,13),(MAX-1,1,MAX-1),(MAX,MAX,MAX),(0,0,1)]))
    result=run_sequence(f,cs,streams)
    assert result['updates'] and result['early_unchanged'] and result['invalid'] and result['wide_updates']
    muts={
        'monotonic_system':(b'old_st_higher:bool = compare.lt(up_s,up_ps)',b'old_st_higher:bool = compare.gt(up_s,up_ps)'),
        'monotonic_user':(b'old_ut_higher:bool = compare.lt(candidate_ut,up_pu)',b'old_ut_higher:bool = compare.gt(candidate_ut,up_pu)'),
        'wide_bit':(b'top:u64 = const() {"value":63}',b'top:u64 = const() {"value":62}'),
    }
    detected=[]
    for label,(old,new) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),'linux_sched_cputime_adjust_values_lp64_v1')
        assert run_sequence(mut,[],streams,compare=False) is None;detected.append(label)
    receipt={'status':'PASS','scope':'sequential copied cputime numeric projection; no actual locks or task state',
       'stream_count':len(streams),'comparison_cases':result['valid'],'invalid_refusals':result['invalid'],
       'monotonic_updates':result['updates'],'early_unchanged':result['early_unchanged'],'wide_updates':result['wide_updates'],
       'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'linked_shared_cold_identical':True,
       'linked_shared_sha256':sha((b/'cputime-sequence.so').read_bytes()),'source_sha256':sha(src),
       'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
       'full_upstream_verified':bool(a.cputime_original),'transcript_sha256':result['digest'],'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
