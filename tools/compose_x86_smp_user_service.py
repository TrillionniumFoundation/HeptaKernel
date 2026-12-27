#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind B's nice weight and its accumulated service to its original identity."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_smp_user_peer as peer

SOURCE = peer.SOURCE.with_name('x86_smp_user_service_v1.inc.hepta')


def compose(cpu, ready, user, timer, timed, paired, service, callback):
    source = peer.compose(cpu, ready, user, timer, timed, paired, callback)

    def once(before, after):
        nonlocal source
        if source.count(before) != 1:
            raise ValueError('service transfer boundary '+str(before))
        source = source.replace(before, after)

    # Both B tasks are suspended after the eighth and 24th switches.
    # Rendezvous at the first A sample there, before comparing either
    # B's service. Later samples of the same A can reuse the receipt.
    once(b'branch mapped weighted(', b'branch mapped crossing(')
    once(b'branch change crossing(', b'branch change dispatch(')
    once(b'going) dispatch(xf,', b'going) weighted(xf,')
    start = source.index(b'  old_task:u64 = call(notice,')
    end = source.index(b'block dispatch(df:', start)
    once(source[start:end], b'''  local_stamp:u64 = x86.atomic.cmpxchg64(notice,yz,yz)
  posted:bool = compare.eq(local_stamp,parked)
  branch posted resume_pair(yf,ya,yn,yi,yz,ye,yc,yt,ys,yl,partner,parked) arrive(yf,ya,yn,yi,ye,yc,yt,ys,yl,notice,partner,out_slot,out_frame,parked,identity)
block resume_pair(rf1:u64,ra1:u64,rn1:u64,ri1:u64,rz1:u64,re1:u64,rc1:u64,rt1:u64,rs1:u64,rl1:u64,at1:u64,stamp1:u64)
  remote_stamp:u64 = x86.atomic.cmpxchg64(at1,rz1,rz1)
  agreed:bool = compare.eq(remote_stamp,stamp1)
  branch agreed weighted(rf1,ra1,rn1,ri1,rz1,re1,rc1,rt1,rs1,rl1) fail()
block arrive(yf_new:u64,ya_new:u64,yn_new:u64,yi_new:u64,ye_new:u64,yc_new:u64,yt_new:u64,ys_new:u64,yl_new:u64,notice_new:u64,partner_new:u64,out_slot_new:u64,out_frame_new:u64,parked_new:u64,identity_new:u64)
  yz_new:u64 = const() {"value":0}
  old_task:u64 = call(notice_new,partner_new,out_slot_new,out_frame_new,yz_new,identity_new) {"function":"f17"}
  bad_frame:u64 = call(notice_new,partner_new,out_slot_new,out_frame_new,parked_new,yz_new) {"function":"f17"}
  errors_peer:u64 = bit.or(old_task,bad_frame)
  blocked:bool = compare.eq(errors_peer,yz_new)
  confirmed_peer:u64 = call(notice_new,partner_new,out_slot_new,out_frame_new,parked_new,identity_new) {"function":"f17"}
  admitted_peer:bool = compare.eq(confirmed_peer,yi_new)
  released_peer:bool = bool.and(blocked,admitted_peer)
  branch released_peer weighted(yf_new,ya_new,yn_new,yi_new,yz_new,ye_new,yc_new,yt_new,ys_new,yl_new) fail()
''')
    once(b'  branch ready choose(cell,old,prior,wa,wb,a,b,age,charged,slot,one,zero,due,delay,pos) fail()',
         b'''  branch ready identify(cell,old,prior,wa,wb,a,b,age,charged,slot,one,zero,due,delay,pos) fail()
block identify(c:u64,o:u64,turns:u64,xw:u64,yw:u64,ta:u64,tb:u64,delay1:u64,count:u64,active_id:u64,i1:u64,z1:u64,deadline1:u64,wake1:u64,shift1:u64)
  limit1:u64 = const() {"value":1024}
  receipt:u64 = call(c,turns,active_id) {"function":"f18"}
  service_ok:bool = compare.lt(receipt,limit1)
  actual_b:u64 = int.shr.checked(receipt,i1)
  moving:u64 = bit.and(receipt,i1)
  guest:bool = compare.eq(moving,i1)
  service_weight:u64 = select(guest,xw,yw)
  branch service_ok choose(c,o,turns,xw,service_weight,ta,tb,delay1,count,active_id,z1,deadline1,wake1,shift1,actual_b) fail()''')
    once(b'current:u64,unit:u64,nil:u64,deadline:u64,alarm:u64,where:u64)',
         b'''current:u64,nil:u64,deadline:u64,alarm:u64,where:u64,identity_b:u64)
  unit:u64 = const() {"value":1}''')
    once(b'int.mul.wrap(used_b,left_w)', b'int.mul.wrap(identity_b,left_w)')
    once(b'compare.gt(left_w,right_w)', b'compare.ge(left_w,right_w)')
    once(b'  state:u64 = bit.or(basic,timed)', b'''  physical:u64 = bit.or(basic,timed)
  service_at:u64 = const() {"value":42}
  per_job:u64 = int.shl.checked(identity_b,service_at)
  state:u64 = bit.or(physical,per_job)''')
    return source+service
