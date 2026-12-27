#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Insert two-task HIA service accounting into the validated AP callback."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_smp_user_lapic as lapic

SOURCE = lapic.SOURCE.with_name('x86_smp_user_weighted_v1.inc.hepta')
HISTORY = 0x55a000
STRIDE = 2048
WEIGHTS = {1: (1024, 110), 2: (110, 1024)}


def compose(cpu, ready, user, timer, callback, weights):
    baseline = lapic.compose(cpu, ready, user, timer, callback)
    marker = b'  branch mapped dispatch(fp,at,old,unit,z,endtick,current,nextid,out,incoming) fail()\n'
    if baseline.count(marker) != 1:
        raise ValueError('unexpected AP dispatch boundary')
    wa, wb = WEIGHTS[cpu]
    policy = f'''  branch mapped weighted(fp,at,old,unit,z,endtick,current,nextid,out,incoming) fail()
block weighted(wf:u64,wat:u64,wn:u64,wi:u64,wz:u64,we:u64,wc:u64,wt:u64,wsave:u64,wload:u64)
  accounting:u64 = const() {{"value":{HISTORY+(cpu-1)*STRIDE}}}
  owner_id:u64 = const() {{"value":{(cpu+1)*65536}}}
  weight_a:u64 = const() {{"value":{wa}}}
  weight_b:u64 = const() {{"value":{wb}}}
  owner_ticket:u64 = x86.atomic.cmpxchg64(wc,wz,wz)
  action:u64 = call(accounting,wn,owner_ticket,owner_id,weight_a,weight_b) {{"function":"f16"}}
  change:bool = compare.eq(action,wi)
  branch change dispatch(wf,wat,wn,wi,wz,we,wc,wt,wsave,wload) continue_task(wf,action,wi,wz)
block continue_task(wframe:u64,decision:u64,yes:u64,blank:u64)
  again:u64 = const() {{"value":2}}
  allowed:bool = compare.eq(decision,again)
  running:bool = compare.eq(yes,blank)
  branch allowed complete(wframe,running) fail()
'''
    return baseline.replace(marker, policy.encode())+weights
