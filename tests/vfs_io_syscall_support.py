#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact inherited validators, scalar admission and I/O arithmetic bindings."""
from __future__ import annotations
import hashlib
from pathlib import Path
from vfs_scalar_syscall_support import bodies,exact
from vfs_lifecycle_syscall_support import binding as lifecycle_binding

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/x86_vfs_io_syscalls.hepta'
LIFECYCLE=ROOT/'src/x86_vfs_lifecycle_syscalls.hepta'
OWNER=ROOT/'src/vfs_open_owner.hepta'
ROUTE=ROOT/'src/vfs_fd_route.hepta'
ADMIT=ROOT/'src/x86_guest_io_admit.hepta'
LIFECYCLE_SHA='f51734d4dfca90a4302460a3d6b2da5b9728b434764ebb4d3abbb9a3beb44f3a'


def route_adapter():
    original=bodies(ROUTE.read_text())['fd_route']
    fragment=original[original.index('block decode_slot('):original.rindex('\nend')]
    edits=(
      ('decode_slot(tr:mutbuf,tt:mutbuf,tf:u64,tg:u64,top:u64)','decode_slot(tt:mutbuf,tf:u64,top:u64)'),
      ('active(tr,tg,top,generation,object,mode) malformed(tr)','active(generation,top,generation,object,mode) malformed()'),
      ('active(ar:mutbuf,ag:u64,aop:u64,av:u64,ao:u64,am:u64)','active(ag:u64,aop:u64,av:u64,ao:u64,am:u64)'),
      ('permission(ar,aop,av,ao,am) bad_fd(ar)','permission(aop,av,ao,am) bad_fd()'),
      ('permission(pr:mutbuf,pop:u64,pv:u64,po:u64,pm:u64)','permission(pop:u64,pv:u64,po:u64,pm:u64)'),
      ('success(pr,pv,po,pm) bad_fd(pr)','success(pv,po,pm) bad_fd()'),
      ('success(yr:mutbuf,yv:u64,yo:u64,ym:u64)','success(yv:u64,yo:u64,ym:u64)'),
      ('  yret:u32 = call(yr,yc,yz,yo,yv,ym) {"function":"write_result"}\n  ret(yret)','  ret(yz)'),
    )
    for old,new in edits:fragment=exact(fragment,old,new)
    header='''fn io_fd_route(start_s:mutbuf,start_fd:u64,start_nr:u64) -> (u64) effects(read,trap) entry(start)
block start(start_s:mutbuf,start_fd:u64,start_nr:u64)
  limit:u64 = const() {"value":8}
  inside:bool = compare.lt(start_fd,limit)
  branch inside decode_slot(start_s,start_fd,start_nr) bad_fd()
'''
    errors='''
block bad_fd()
  bad_fd_value:u64 = const() {"value":18446744073709551607}
  ret(bad_fd_value)
block malformed()
  malformed_value:u64 = const() {"value":18446744073709551611}
  ret(malformed_value)
end
'''
    return header+fragment+errors,edits


def amount_adapter():
    original=bodies(OWNER.read_text())['io_headers']
    fragment=original[original.index('block result('):original.index('block normal_headers(')]
    edits=(
      ('result(result_q:readbuf,','result('),
      ('full_headers(result_q,result_og,result_size,result_start)','full()'),
      ('generation(result_q,','generation('),
      ('generation(generation_q:readbuf,','generation('),
      ('normal_headers(generation_q,generation_n,generation_ng,generation_ns,generation_np,generation_zero) bad()',
       'done(generation_n) bad()'),
    )
    for old,new in edits:fragment=exact(fragment,old,new)
    header='fn io_amount(result_op:u64,result_n:u64,result_og:u64,result_ig:u64,result_size:u64,result_cursor:u64,result_flags:u64) -> (u64) effects() entry(result)\n'
    endings='''block full()
  full_value:u64 = const() {"value":18446744073709551588}
  ret(full_value)
block done(done_n:u64)
  ret(done_n)
block bad()
  bad_value:u64 = const() {"value":18446744073709551611}
  ret(bad_value)
end
'''
    return header+fragment+endings,edits


def inherited():
    data=LIFECYCLE.read_bytes();assert hashlib.sha256(data).hexdigest()==LIFECYCLE_SHA
    route=bodies(ROUTE.read_text());owner=bodies(OWNER.read_text());admit=bodies(ADMIT.read_text())
    inode=exact(owner['inode_base'],'fn inode_base(','fn io_inode_base(')
    return data.decode().split('\n',1)[1]+route['read_request_u64']+route['read_table_u64']+admit['guest_io_admit']+inode


def binding():
    source=SOURCE.read_bytes();functions=bodies(source.decode());prior=bodies(inherited())
    assert all(functions[name]==body for name,body in prior.items())
    assert source.decode().count(LIFECYCLE.read_text().split('\n',1)[1])==1
    route,route_edits=route_adapter();amount,amount_edits=amount_adapter()
    assert functions['io_fd_route']==route and functions['io_amount']==amount
    new={'vfs_io_syscalls','io_decide','io_publish_direct','io_copy','io_zero_gap','io_fd_route','io_amount'}
    assert set(functions)==set(prior)|new
    return dict(source_sha256=hashlib.sha256(source).hexdigest(),source_bytes=len(source),function_count=len(functions),
        block_count=source.count(b'\nblock '),lifecycle_binding=lifecycle_binding(),lifecycle_source_sha256=LIFECYCLE_SHA,
        original_source_hashes={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest()for p in(OWNER,ROUTE,ADMIT)},
        original_helpers_unchanged=True,route_edits=[dict(old=a,new=b)for a,b in route_edits],
        amount_edits=[dict(old=a,new=b)for a,b in amount_edits],public_result='signed 32-bit errno or count 0..4096; no Core status success encoding')
