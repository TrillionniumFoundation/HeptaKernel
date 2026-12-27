#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Specialize the two AP-local callbacks for one round trip of the B tasks."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_smp_user_weighted as policy

SOURCE = policy.SOURCE.with_name('x86_smp_user_peer_v1.inc.hepta')
BARRIER = 1536


def compose(cpu, ready, user, timer, timed, peer, callback):
    data = policy.compose(cpu, ready, user, timer, callback, timed).decode()
    other = 3-cpu
    local = policy.lapic.BASE+(cpu-1)*policy.lapic.STRIDE
    away = policy.lapic.BASE+(other-1)*policy.lapic.STRIDE
    local_mark = policy.HISTORY+(cpu-1)*policy.STRIDE+BARRIER
    away_mark = policy.HISTORY+(other-1)*policy.STRIDE+BARRIER

    def once(before, after):
        nonlocal data
        if data.count(before) != 1:
            raise ValueError('peer dispatch boundary '+before)
        data = data.replace(before, after)

    def constant(name, value):
        return f'  {name}:u64 = const() {{"value":{value}}}\n'

    # A stays on its original CPU. Only B's task words, saved frame and
    # address space follow its new owner between switches 8 and 24.
    route = constant('first_move', 8)+constant('last_move', 24)+'''  passed:bool = compare.ge(old,first_move)
  before_last:bool = compare.lt(old,last_move)
  visiting:bool = bool.and(passed,before_last)
'''
    for label, offset in (('b', 8), ('second', 672), ('wb', 8192)):
        once(constant(label, local+offset), '')
        route += constant(label+'_here', local+offset)+constant(label+'_there', away+offset)
        route += f'  {label}:u64 = select(visiting,{label}_there,{label}_here)\n'
    once('  bit:u64 = bit.and(old,unit)\n', route+'  bit:u64 = bit.and(old,unit)\n')
    # Rendezvous on a real A -> B change, after the choice and before
    # claiming the incoming ready ticket. Each CPU tests its outgoing B.
    once('  branch change dispatch(', '  branch change crossing(')
    gate = '''block crossing(xf:u64,xa:u64,xn:u64,xi:u64,xz:u64,xe:u64,xc:u64,xt:u64,xs:u64,xl:u64)
'''+constant('outward', 8)+constant('inward', 24)+'''  going:bool = compare.eq(xn,outward)
  returning:bool = compare.eq(xn,inward)
  meet:bool = bool.or(going,returning)
  branch meet exchange(xf,xa,xn,xi,xz,xe,xc,xt,xs,xl,going) dispatch(xf,xa,xn,xi,xz,xe,xc,xt,xs,xl)
block exchange(yf:u64,ya:u64,yn:u64,yi:u64,yz:u64,ye:u64,yc:u64,yt:u64,ys:u64,yl:u64,leaving:bool)
'''
    for name, forward, reverse in (
            ('notice', local_mark, local_mark+8), ('partner', away_mark, away_mark+8),
            ('out_slot', local+8, away+8), ('out_frame', local+672, away+672),
            ('parked', (5 << 24)+512, (13 << 24)+512), ('identity', cpu*256+2, other*256+2)):
        gate += constant(name+'_0', forward)+constant(name+'_1', reverse)
        gate += f'  {name}:u64 = select(leaving,{name}_0,{name}_1)\n'
    gate += '''  old_task:u64 = call(notice,partner,out_slot,out_frame,yz,identity) {"function":"f17"}
  bad_frame:u64 = call(notice,partner,out_slot,out_frame,parked,yz) {"function":"f17"}
  errors_peer:u64 = bit.or(old_task,bad_frame)
  blocked:bool = compare.eq(errors_peer,yz)
  confirmed_peer:u64 = call(notice,partner,out_slot,out_frame,parked,identity) {"function":"f17"}
  admitted_peer:bool = compare.eq(confirmed_peer,yi)
  released_peer:bool = bool.and(blocked,admitted_peer)
  branch released_peer dispatch(yf,ya,yn,yi,yz,ye,yc,yt,ys,yl) fail()
'''
    once('block dispatch(df:', gate+'block dispatch(df:')
    dispatch = constant('foreign', away)+constant('foreign_b', away+8)+constant('foreign_saved', away+672)
    dispatch += '''  from_peer:bool = compare.eq(dc,foreign_b)
  to_peer:bool = compare.eq(loadptr,foreign_saved)
  outgoing_queue:u64 = select(from_peer,foreign,basem)
  incoming_queue:u64 = select(to_peer,foreign,basem)
'''
    once('  released:u64 = call(basem,bytes,ticket,commit)',
         dispatch+'  released:u64 = call(outgoing_queue,bytes,ticket,commit)')
    once('call(basem,bytes,ap_cpu,dt)', 'call(incoming_queue,bytes,ap_cpu,dt)')
    once('  target:u64 = select(primary,first_root,second_root)\n',
         constant('visiting_frame', away+672)+constant('visiting_root', away+8192)+
         '''  guest_b:bool = compare.eq(rf,visiting_frame)
  b_root:u64 = select(guest_b,visiting_root,second_root)
  target:u64 = select(primary,first_root,b_root)
''')
    return data.encode()+peer
