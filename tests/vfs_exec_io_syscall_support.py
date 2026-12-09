#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bindings for native I/O with the complete execution-pin state."""
from __future__ import annotations
import hashlib
from pathlib import Path
import re
from vfs_scalar_syscall_support import bodies,exact
import vfs_io_syscall_support as prior

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/x86_vfs_exec_io_syscalls.hepta'
EXEC=ROOT/'src/vfs_exec_image.hepta'
IO_SHA='c101100a72daa4ac443206ae33aa50f0a377383ff8bfc30b72eb9d76f720cbf1'
EXEC_SHA='1e70fed7eb3f7709f26a43e1a3d90e5a22d15ffd43ea0a41199dcc98faded39f'
sha=lambda data:hashlib.sha256(data).hexdigest()


def entry_adapter():
    body=bodies(prior.SOURCE.read_text())['vfs_io_syscalls']
    old_admit=body[body.index('block admit('):body.index('block state(')]
    numeric='''block numeric(numeric_q:readbuf,numeric_u:mutbuf,numeric_s:mutbuf,numeric_nr:u64,numeric_fd:u64)
  numeric_address_at:usize = const() {"value":32}
  numeric_count_at:usize = const() {"value":40}
  numeric_address:u64 = call(numeric_q,numeric_address_at) {"function":"read_request_u64"}
  numeric_count:u64 = call(numeric_q,numeric_count_at) {"function":"read_request_u64"}
  numeric_good:bool = call(numeric_address,numeric_count) {"function":"eio_user_range"}
  branch numeric_good bounded(numeric_u,numeric_s,numeric_nr,numeric_fd,numeric_address,numeric_count) fault()
block bounded(bounded_u:mutbuf,bounded_s:mutbuf,bounded_nr:u64,bounded_fd:u64,bounded_address:u64,bounded_count:u64)
  bounded_limit:u64 = const() {"value":4096}
  bounded_good:bool = compare.le(bounded_count,bounded_limit)
  branch bounded_good state(bounded_u,bounded_s,bounded_nr,bounded_fd,bounded_address,bounded_count) invalid()
'''
    extra='''block pin(pin_u:mutbuf,pin_s:mutbuf,pin_nr:u64,pin_fd:u64,pin_address:u64,pin_count:u64)
  pin_good:bool = call(pin_s) {"function":"eio_pin_valid"}
  branch pin_good writers(pin_u,pin_s,pin_nr,pin_fd,pin_address,pin_count) internal()
block writers(writers_u:mutbuf,writers_s:mutbuf,writers_nr:u64,writers_fd:u64,writers_address:u64,writers_count:u64)
  writers_at:u64 = const() {"value":9008}
  writers_inode:u64 = call(writers_s,writers_at) {"function":"lc_state_at"}
  writers_busy:bool = call(writers_s,writers_inode) {"function":"eio_writable"}
  branch writers_busy internal() position(writers_u,writers_s,writers_nr,writers_fd,writers_address,writers_count)
block position(position_u:mutbuf,position_s:mutbuf,position_nr:u64,position_fd:u64,position_address:u64,position_count:u64)
  position_good:bool = call(position_s,position_fd,position_count) {"function":"eio_cursor_headroom"}
  branch position_good admit(position_u,position_s,position_nr,position_fd,position_address,position_count) invalid()
block admit(admit_u:mutbuf,admit_s:mutbuf,admit_nr:u64,admit_fd:u64,admit_address:u64,admit_count:u64)
  admit_base:u64 = const() {"value":6291456}
  admit_span:u64 = const() {"value":4096}
  admit_result:u64 = call(admit_nr,admit_address,admit_count,admit_base,admit_span) {"function":"guest_io_admit"}
  admit_good:bool = compare.le(admit_result,admit_span)
  branch admit_good decide(admit_u,admit_s,admit_nr,admit_fd,admit_address,admit_count) refused(admit_result)
'''
    errors='''block fault()
  fault_result:u32 = const() {"value":4294967282}
  ret(fault_result)
block invalid()
  invalid_result:u32 = const() {"value":4294967274}
  ret(invalid_result)
'''
    edits=(
      ('fn vfs_io_syscalls(','fn vfs_exec_io_syscalls('),
      ('start_sn:usize = const() {"value":8992}','start_sn:usize = const() {"value":9024}'),
      ('branch route_good admit(route_q,route_u,route_s,route_nr,route_fd) refused(route_error)',
       'branch route_good numeric(route_q,route_u,route_s,route_nr,route_fd) refused(route_error)'),
      (old_admit,numeric),
      ('branch state_valid decide(state_u,state_s,state_nr,state_fd,state_address,state_count) internal()',
       'branch state_valid pin(state_u,state_s,state_nr,state_fd,state_address,state_count) internal()'),
      ('block decide(decide_u:mutbuf,',extra+'block decide(decide_u:mutbuf,'),
      ('end\n',errors+'end\n'),
    )
    for old,new in edits:body=exact(body,old,new)
    return body,edits


def numeric_source():
    """Dynamic-count access_ok for the explicit fixed 48-bit user profile."""
    return '''fn eio_user_range(address:u64,count:u64) -> (bool) effects() entry(start)
block start(address:u64,count:u64)
  limit:u64 = const() {"value":140737488351232}
  inside:bool = compare.le(address,limit)
  room:u64 = int.sub.wrap(limit,address)
  fits:bool = compare.le(count,room)
  valid:bool = bool.and(inside,fits)
  ret(valid)
end
'''


def cursor_source():
    """Read-only preflight; caller has already validated the complete graph."""
    return '''fn eio_cursor_headroom(start_s:mutbuf,start_fd:u64,start_count:u64) -> (bool) effects(read,trap) entry(start)
block start(start_s:mutbuf,start_fd:u64,start_count:u64)
  start_width:u64 = const() {"value":32}
  start_eight:u64 = const() {"value":8}
  start_sixteen:u64 = const() {"value":16}
  start_fd_base:u64 = int.mul.wrap(start_fd,start_width)
  start_obj:u64 = call(start_s,start_fd_base,start_eight) {"function":"lc_field"}
  start_ob:u64 = call(start_obj) {"function":"lc_ofd_base"}
  start_cursor:u64 = call(start_s,start_ob,start_sixteen) {"function":"lc_field"}
  start_limit:u64 = const() {"value":9223372036854775807}
  start_remaining:u64 = int.sub.wrap(start_limit,start_cursor)
  start_fits:bool = compare.le(start_count,start_remaining)
  ret(start_fits)
end
'''


def pin_adapter(name):
    assert name in ('exec_pin_valid','exec_writable')
    body=bodies(EXEC.read_text())[name]
    renamed={'exec_pin_valid':'eio_pin_valid','exec_writable':'eio_writable'}[name]
    edits=[('fn '+name+'(','fn '+renamed+'('),
      ('effects(privilege,atomic,read,write,trap)','effects(read,trap)')]
    for old,new in edits:body=exact(body,old,new)
    conversions=[]
    def typed(match):
        old=match.group(0);new=old[:-3]+'mutbuf';conversions.append((old,new));return new
    body=re.sub(r'\b[A-Za-z0-9_]+_s:u64\b',typed,body)
    assert conversions
    targets={'state_at':'lc_state_at','field':'lc_field','inode_base':'io_inode_base','ofd_base':'lc_ofd_base'}
    for old,new in targets.items():
        a='"function":"'+old+'"';b='"function":"'+new+'"'
        if a in body:
            edits.extend([(a,b)]*body.count(a));body=body.replace(a,b)
    return body,dict(edits=[dict(old=a,new=b)for a,b in edits],typed_state_parameters=[dict(old=a,new=b)for a,b in conversions])


def source_bytes():
    data=prior.SOURCE.read_bytes();assert sha(data)==IO_SHA
    assert sha(EXEC.read_bytes())==EXEC_SHA
    header,closure=data.decode().split('\n',1)
    entry,_=entry_adapter();pin,_=pin_adapter('exec_pin_valid');writers,_=pin_adapter('exec_writable')
    return (header+'\n'+entry+numeric_source()+cursor_source()+pin+writers+closure).encode()


def binding():
    data=SOURCE.read_bytes();assert data==source_bytes()
    closure=prior.SOURCE.read_bytes().split(b'\n',1)[1]
    assert data.count(closure)==1
    functions=bodies(data.decode());previous=bodies(closure.decode())
    assert all(functions[n]==body for n,body in previous.items())
    assert functions['eio_user_range']==numeric_source() and functions['eio_cursor_headroom']==cursor_source()
    assert set(functions)==set(previous)|{'vfs_exec_io_syscalls','eio_pin_valid','eio_writable','eio_user_range','eio_cursor_headroom'}
    return dict(source_sha256=sha(data),source_bytes=len(data),function_count=len(functions),
      block_count=data.count(b'\nblock '),io_closure_sha256=IO_SHA,io_binding=prior.binding(),
      exec_source_sha256=EXEC_SHA,entry_edits=[dict(old=a,new=b)for a,b in entry_adapter()[1]],
      pin_adapters={name:pin_adapter(name)[1]for name in('exec_pin_valid','exec_writable')},
      contract='heptakernel.native-vfs-exec-io-order.v2',
      order=['shape','number','fd','numeric-user-range','profile-count-bound','canonical-graph','pin','active-writer','cursor-headroom','mapped-window','io-decide'],
      numeric_user_max=(1<<47)-4096,profile_max_count=4096,
      new_helpers={'eio_user_range':{'effects':[]},'eio_cursor_headroom':{'effects':['read','trap'],'requires':'complete validated canonical graph'}},
      malformed_graph_or_pin_precedes_numerically_valid_unmapped_window=True,
      no_active_writer_is_explicit_additional_profile_invariant=True,
      inconsistent_pin_or_active_writer_result='u32(-EIO)',pin_bytes_are_read_only=True)


def original_pin_source():
    """Original raw-pointer helpers; no predicate or memory-read adaptation."""
    functions=bodies(EXEC.read_text())
    names=('exec_pin_valid','exec_writable','ofd_base','inode_base','state_at','field','read_table_u64','exec_byte')
    wrapper='''hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf
exports(f0)
fn f0(start_s:u64,start_unused1:u64,start_unused2:u64,start_unused3:u64,start_unused4:u64,start_unused5:u64) -> (u32) effects(privilege,atomic,read,write,trap) entry(start)
block start(start_s:u64,start_unused1:u64,start_unused2:u64,start_unused3:u64,start_unused4:u64,start_unused5:u64)
  start_pin:bool = call(start_s) {"function":"exec_pin_valid"}
  start_at:u64 = const() {"value":9008}
  start_inode:u64 = call(start_s,start_at) {"function":"state_at"}
  start_writer:bool = call(start_s,start_inode) {"function":"exec_writable"}
  start_zero:u32 = const() {"value":0}
  start_one:u32 = const() {"value":1}
  start_two:u32 = const() {"value":2}
  start_p:u32 = select(start_pin,start_one,start_zero)
  start_w:u32 = select(start_writer,start_two,start_zero)
  start_result:u32 = bit.or(start_p,start_w)
  ret(start_result)
end
'''
    return (wrapper+''.join(functions[n]for n in names)).encode(),names


def original_graph_source():
    """Expose the original canonical owner's validator without publication."""
    wrapper='''hia-asm.v1 hepta.hia.program.v8 selfhost_elf
fn graph_probe(start_q:readbuf,start_r:mutbuf,start_s:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(start_q:readbuf,start_r:mutbuf,start_s:mutbuf)
  start_valid:bool = call(start_s) {"function":"state_valid"}
  start_yes:u32 = const() {"value":1}
  start_no:u32 = const() {"value":0}
  start_result:u32 = select(start_valid,start_yes,start_no)
  ret(start_result)
end
'''
    return (wrapper+prior.OWNER.read_text().split('\n',1)[1]).encode()
