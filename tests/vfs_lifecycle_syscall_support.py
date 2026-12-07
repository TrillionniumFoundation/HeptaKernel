#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind native dup/close planning and publication to the original VFS owner."""
from __future__ import annotations
import hashlib
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/x86_vfs_lifecycle_syscalls.hepta'
MARKER='fn lc_state_valid('


def bodies(text):
    return {name:body for body,name in re.findall(r'^(fn ([A-Za-z_0-9]+)\(.*?^end\n)',text,re.M|re.S)}


def owner_adapters():
    source=(ROOT/'src/vfs_open_owner.hepta').read_text();available=bodies(source)
    wanted={'state_valid','plan_existing','publish_owner','clear_reply','request_at','state_at','put'}
    while True:
        calls={name for parent in wanted for name in re.findall(r'"function":"([A-Za-z_0-9]+)"',available[parent])}
        if calls<=wanted:break
        wanted|=calls
    pub=available['publish_owner'];fields=pub[pub.index('block fields('):]
    old='fields_op:u64 = call(fields_q,fields_o8) {"function":"request_at"}'
    assert fields.count(old)==1
    fields=fields.replace(old,'fields_op:u64 = call(fields_q) {"function":"lc_operation"}')
    publisher='''fn publish_owner(start_q:readbuf,start_p:mutbuf,start_s:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(start_q:readbuf,start_p:mutbuf,start_s:mutbuf)
  start_o24:u64 = const() {"value":24}
  start_o32:u64 = const() {"value":32}
  start_o40:u64 = const() {"value":40}
  start_o64:u64 = const() {"value":64}
  start_fd:u64 = call(start_p,start_o24) {"function":"state_at"}
  start_gen:u64 = call(start_p,start_o32) {"function":"state_at"}
  start_obj:u64 = call(start_p,start_o40) {"function":"state_at"}
  start_mode:u64 = call(start_p,start_o64) {"function":"state_at"}
  start_op:u64 = call(start_q) {"function":"lc_operation"}
  start_two:u64 = const() {"value":2}
  start_zero:u64 = const() {"value":0}
  start_one:u64 = const() {"value":1}
  start_closing:bool = compare.eq(start_op,start_two)
  start_newobj:u64 = select(start_closing,start_zero,start_obj)
  start_newmode:u64 = select(start_closing,start_zero,start_mode)
  start_nextgen:u64 = int.add.wrap(start_gen,start_one)
  start_row:u64 = int.mul.wrap(start_fd,start_o32)
  start_eight:u64 = const() {"value":8}
  start_sixteen:u64 = const() {"value":16}
  start_objat:u64 = int.add.wrap(start_row,start_eight)
  start_modeat:u64 = int.add.wrap(start_row,start_sixteen)
  start_gen_written:u32 = call(start_s,start_row,start_nextgen) {"function":"put"}
  start_obj_written:u32 = call(start_s,start_objat,start_newobj) {"function":"put"}
  start_mode_written:u32 = call(start_s,start_modeat,start_newmode) {"function":"put"}
  jump fields(start_q,start_p,start_s)
'''+fields
    chunks=[]
    for name,body in available.items():
        if name not in wanted:continue
        if name=='publish_owner':body=publisher
        for oldname in sorted(available,key=len,reverse=True):
            body=body.replace('fn '+oldname+'(','fn lc_'+oldname+'(')
            body=body.replace('"function":"'+oldname+'"','"function":"lc_'+oldname+'"')
        chunks.append(body)
    result=''.join(chunks)
    return result,dict(owner_source_sha256=hashlib.sha256(source.encode()).hexdigest(),
        owner_functions=[name for name in available if name in wanted],
        unchanged_functions=[name for name in available if name in wanted and name!='publish_owner'],
        publisher_changes=['copying an external staged descriptor table is replaced with publishing the three planned descriptor fields',
                           'the retained sidecar/OFD field block decodes op from the saved syscall number'],
        adapters_sha256=hashlib.sha256(result.encode()).hexdigest())


def binding():
    source=SOURCE.read_text();adapters,record=owner_adapters()
    assert source.count(MARKER)==1 and source[source.index(MARKER):]==adapters
    record.update(source_sha256=hashlib.sha256(source.encode()).hexdigest(),source_bytes=len(source.encode()),
        function_count=len(bodies(source)),blocks=len(re.findall(r'^block ',source,re.M)),
        operation_and_terminator_lines=len(re.findall(r'^  ',source,re.M)))
    assert record['function_count']<128 and record['blocks']<1536 and record['operation_and_terminator_lines']<8192
    return record
