#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute sequential-I/O v2 against native owners and real Linux syscalls."""
from __future__ import annotations
import argparse
import contextlib
import ctypes as C
import io as streams
import itertools
import json
import mmap
import os
from pathlib import Path
import resource
import shutil
import struct
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import test_x86_vfs_io_syscalls as prior
from test_pmm_multi_arena import compile_hia,text_bytes
from vfs_exec_io_syscall_support import SOURCE,EXEC,binding,bodies,exact,original_pin_source,original_graph_source
import vfs_io_syscall_support as io_binding
import linux_io_matrix_reference as linux_matrix
from test_x86_vfs_fcntl_syscalls import raw_syscall

BASE,HIGH,U64,PAGE=prior.BASE,prior.HIGH,prior.U64,prior.PAGE
PIN_MAGIC=3544385981132393288
USER_MAX=(1<<47)-4096
POSITION_MAX=(1<<63)-1
invoke,words,get,saved,layout,load,sha=prior.invoke,prior.words,prior.get,prior.saved,prior.layout,prior.load,prior.sha


def state_of(model,active=0,epoch=1,version=None):
    if version is None:version=model.inodes[active-1][0]if active else 0
    return model.encode()+words(PIN_MAGIC,epoch,active,version)


def with_word(state,at,value):
    value=value&U64;changed=bytearray(state);struct.pack_into('<Q',changed,at,value);return bytes(changed)


def writer_state(writer_ofd=7,writer_mode=3,active=1):
    target_ofd=0 if writer_ofd else 7
    model=layout(mode=3,ofd=target_ofd,inode=2-active,fd=0,alias=None)
    model.fds[7]=[model.fds[7][0],writer_ofd,False]
    model.ofds[writer_ofd]=[model.ofds[writer_ofd][0],active-1,0,writer_mode,0,1]
    return state_of(model,active)


def pin_bits(function,state):
    data=b'\xd3'*32+bytes(state)+b'\x9b'*32
    memory=C.create_string_buffer(data,len(data))
    result=int(function(C.addressof(memory)+32,0,0,0,0,0))
    assert memory.raw==data
    return result


def model_pin_bits(state):
    magic,epoch,inode,version=struct.unpack_from('<4Q',state,8992)
    valid=magic==PIN_MAGIC and epoch>0 and inode<=2
    if valid:valid=version==(0 if inode==0 else get(state,768+4112*(inode-1)))
    writer=any(get(state,384+48*i+8)==inode and get(state,384+48*i+24)&2 for i in range(8))
    return int(valid)|(2 if writer else 0)


def reference(functions,q,user,state,counters,scalar):
    if(len(q),len(user),len(state))!=(128,4096,9024):return -5,user,state
    nr,rawfd,address,count=(get(q,at)for at in(0,24,32,40));fd=rawfd&0xffffffff
    if nr>1:return -38,user,state
    generation=get(state,32*fd)if fd<8 else 0
    counters['route']+=1
    code,reply,after=invoke(functions['route'],words(fd,generation,nr),b'?'*40,state[:256])
    assert after==state[:256]
    if code:return -5,user,state
    if get(reply,8):return prior.original.signed(get(reply,8)),user,state
    # Independent unbounded Python arithmetic models the fixed address profile,
    # not the former mapped-window helper or a host-dependent LA57 constant.
    scalar['numeric_range']+=1
    if address+count>USER_MAX:return -14,user,state
    scalar['profile_count_bound']+=1
    if count>4096:return -22,user,state
    counters['graph']+=1
    valid,empty,prefix=invoke(functions['graph'],b'',b'',state[:8992])
    assert empty==b'' and prefix==state[:8992] and valid in(0,1)
    if not valid:return -5,user,state
    counters['pin']+=1;bits=pin_bits(functions['pin'],state)
    assert bits==model_pin_bits(state)
    if bits!=1:return -5,user,state
    scalar['validated_cursor_headroom']+=1
    obj=get(state,32*fd+8);assert 1<=obj<=8
    cursor=get(state,384+48*(obj-1)+16);assert cursor<=POSITION_MAX
    if cursor+count>POSITION_MAX:return -22,user,state
    counters['admit']+=1
    admitted=functions['admit'](nr,address,count,BASE,4096)
    if admitted>4096:return prior.original.signed(admitted),user,state
    counters['io']+=1
    value,after_user,after_prefix=invoke(functions['io'],q,user,state[:8992])
    return value,after_user,after_prefix+state[8992:]


def campaign(fn,functions):
    groups={};counters={name:0 for name in functions};calls=0;results={}
    scalar={name:0 for name in('numeric_range','profile_count_bound','validated_cursor_headroom')}
    def check(q,state,group,user=PAGE):
        nonlocal calls
        expected=reference(functions,q,user,state,counters,scalar);actual=invoke(fn,q,user,state)
        assert actual==expected,(group,[get(q,i)for i in(0,24,32,40)]if len(q)>=48 else len(q),expected[0],actual[0])
        result,after_user,after_state=actual
        assert after_state[8992:]==state[8992:]
        if result<=0:assert(after_user,after_state)==(user,state)
        calls+=1;groups[group]=groups.get(group,0)+1;results[str(result)]=results.get(str(result),0)+1
    for mode,append,inode,active,cursor,nr,count,offset in itertools.product(
        (1,2,3),(0,1024),(0,1),(0,1,2),(0,5,4095,4096),(0,1),(0,1,4096),(0,17)):
        model=layout(mode,append,cursor,6,inode=inode)
        check(saved(nr,HIGH,BASE+offset,count),state_of(model,active),'pin-and-io-matrix')
    for fd,ofd,inode,active,nr in itertools.product(range(8),(0,3,7),(0,1),(0,1,2),(0,1)):
        model=layout(1 if active==inode+1 else 3,1024 if ofd==3 else 0,2,6,ofd,inode,fd,(fd+3)%8)
        check(saved(nr,HIGH|fd,BASE+137,7),state_of(model,active),'all-descriptor-ofd-inode-identities')
    for writer,mode,active,nr,count in itertools.product(range(8),(1,2,3),(1,2),(0,1),(0,1)):
        check(saved(nr,0,BASE+17,count),writer_state(writer,mode,active),'entire-active-writer-graph')
    good=state_of(layout(mode=1),1)
    for at,value,nr,address,count in itertools.product((8992,9000,9008,9016),
        (0,1,2,3,5,PIN_MAGIC,U64),(0,1),(BASE+17,1<<47),(0,3)):
        check(saved(nr,0,address,count),with_word(good,at,value),'pin-fields-and-error-order')
    for state,nr,fd,address,count in itertools.product(
        (state_of(layout(),0),state_of(layout(),1),state_of(layout(mode=1),1),with_word(good,8992,0)),
        (0,1),(0,HIGH,3,8,U64),(0,BASE,BASE+4095,1<<47),(0,1,4097)):
        check(saved(nr,fd,address,count),state,'register-window-permission-order')
    for at,xor,nr,address in itertools.product((0,8,16,24,256,264,304,312,384,392,400,408,416,424,432,440,768,776,4880,4888),
        (1,128),(0,1),(BASE+17,1<<47)):
        changed=bytearray(good);changed[at]^=xor
        check(saved(nr,0,address,3),changed,'canonical-validation-before-pin')
    for active,epoch,version,nr,count in itertools.product((0,1,2),(0,1,U64),(0,1,U64),(0,1),(0,1)):
        model=layout(mode=1 if active==1 else 3,cursor=(1<<63)-1)
        check(saved(nr,0,BASE,count),state_of(model,active,epoch,version),'pin-epoch-and-cursor-order')
    for nr,mode,fd,cursor,address,count in itertools.product((0,1),(1,2,3),(0,U64),
        (0,POSITION_MAX-4095,POSITION_MAX),(0,BASE,USER_MAX-4096,USER_MAX-4095,USER_MAX,USER_MAX+1,U64-2),
        (0,1,4096,4097,U64)):
        check(saved(nr,fd,address,count),state_of(layout(mode=mode,cursor=cursor)),
              'numeric-count-cursor-crossed-boundaries')
    maximum=state_of(layout(cursor=POSITION_MAX))
    damaged=(maximum,with_word(maximum,8992,0),state_of(layout(cursor=POSITION_MAX),1),
        with_word(maximum,424,9),with_word(maximum,8,9),with_word(maximum,8,U64),with_word(maximum,24,1))
    for state,nr,address,count in itertools.product(damaged,(0,1),(0,1,BASE,USER_MAX+1,U64),(0,1,4096,4097)):
        check(saved(nr,0,address,count),state,'v2-malformed-graph-pin-error-precedence')
    for nr in(2,3,8,72,U64,HIGH,HIGH|1,0x40000000):check(saved(nr),good,'unsupported-full-number')
    for q,u,s in((saved()[:-1],PAGE,good),(saved()+b'x',PAGE,good),(saved(),PAGE[:-1],good),
        (saved(),PAGE+b'x',good),(saved(),PAGE,good[:-1]),(saved(),PAGE,good+b'x'),(saved(),PAGE,good[:8992])):
        check(q,s,'view-shapes',u)
    return dict(calls=calls,groups=groups,results=results,native_oracle_calls=counters,scalar_model_stage_calls=scalar,
      original_pin_model_comparisons_within_campaign=counters['pin'],all_pin_bytes_unchanged=True,
      full_state_bytes=9024,user_bytes=4096)


def mutations(source):
    good=state_of(layout(mode=1),1);other=state_of(layout(),2)
    badmagic=with_word(good,8992,0);writer=writer_state();functions=bodies(source.decode())
    specs={
      'skip-pin-validation':('vfs_exec_io_syscalls','pin_good:bool = call(pin_s) {"function":"eio_pin_valid"}',
        'pin_good:bool = const() {"value":true}',saved(),badmagic),
      'skip-active-writer':('vfs_exec_io_syscalls','writers_busy:bool = call(writers_s,writers_inode) {"function":"eio_writable"}',
        'writers_busy:bool = const() {"value":false}',saved(),writer),
      'miss-eighth-ofd':('eio_writable','loop_eight:u64 = const() {"value":8}',
        'loop_eight:u64 = const() {"value":7}',saved(),writer),
      'wrong-active-field':('vfs_exec_io_syscalls','writers_at:u64 = const() {"value":9008}',
        'writers_at:u64 = const() {"value":9000}',saved(1),state_of(layout(),1,2)),
      'skip-active-version':('eio_pin_valid','active_good:bool = compare.eq(active_epoch,active_version)',
        'active_good:bool = const() {"value":true}',saved(),with_word(good,9016,99)),
      'skip-inactive-version':('eio_pin_valid','vacant_good:bool = compare.eq(vacant_version,vacant_zero)',
        'vacant_good:bool = const() {"value":true}',saved(),state_of(layout(),0,1,99)),
      'internal-is-not-textbusy':('vfs_exec_io_syscalls','internal_result:u32 = const() {"value":4294967291}',
        'internal_result:u32 = const() {"value":4294967270}',saved(),badmagic),
      'mutate-pin-on-publication':('io_publish_direct','block cursor(cursor_s:mutbuf,cursor_n:u64,cursor_ob:u64,cursor_og:u64,cursor_end:u64)\n',
        'block cursor(cursor_s:mutbuf,cursor_n:u64,cursor_ob:u64,cursor_og:u64,cursor_end:u64)\n  pin_at:u64 = const() {"value":9000}\n  pin_zero:u64 = const() {"value":0}\n  pin_bad:u32 = call(cursor_s,pin_at,pin_zero) {"function":"lc_put"}\n',saved(1),other),
      'zero-count-skips-writer-invariant':('vfs_exec_io_syscalls',
        'writers_busy:bool = call(writers_s,writers_inode) {"function":"eio_writable"}',
        'writers_found:bool = call(writers_s,writers_inode) {"function":"eio_writable"}\n  writers_zero:u64 = const() {"value":0}\n  writers_nonempty:bool = compare.ne(writers_count,writers_zero)\n  writers_busy:bool = bool.and(writers_found,writers_nonempty)',saved(0,0,0,0),writer),
      'skip-numeric-range':('vfs_exec_io_syscalls',
        'numeric_good:bool = call(numeric_address,numeric_count) {"function":"eio_user_range"}',
        'numeric_good:bool = const() {"value":true}',saved(0,0,USER_MAX+1,0),good),
      'numeric-limit-includes-top-page':('eio_user_range',
        'limit:u64 = const() {"value":140737488351232}',
        'limit:u64 = const() {"value":140737488355328}',saved(0,0,USER_MAX+1,0),good),
      'numeric-limit-is-exclusive':('eio_user_range',
        'inside:bool = compare.le(address,limit)',
        'inside:bool = compare.lt(address,limit)',saved(0,0,USER_MAX,0),good),
      'numeric-range-ignores-count':('eio_user_range',
        'fits:bool = compare.le(count,room)',
        'fits:bool = const() {"value":true}',saved(0,0,BASE,U64),good),
      'numeric-range-ignores-wrap':('eio_user_range',
        'inside:bool = compare.le(address,limit)',
        'inside:bool = const() {"value":true}',saved(0,0,U64,1),badmagic),
      'skip-cursor-headroom':('vfs_exec_io_syscalls',
        'position_good:bool = call(position_s,position_fd,position_count) {"function":"eio_cursor_headroom"}',
        'position_good:bool = const() {"value":true}',saved(0,0,0,1),state_of(layout(cursor=POSITION_MAX))),
      'cursor-headroom-reads-mode':('eio_cursor_headroom',
        'start_sixteen:u64 = const() {"value":16}',
        'start_sixteen:u64 = const() {"value":24}',saved(0,0,0,1),state_of(layout(cursor=POSITION_MAX))),
    }
    # These controls preserve native error returns while moving the pin read
    # ahead of an established Linux-facing admission stage.
    for name,stage,q in(('pin-before-fd','route',saved(0,8)),('pin-before-user','numeric',saved(0,0,1<<47,0))):
        body=functions['vfs_exec_io_syscalls'];line=next(s for s in body.splitlines(True)if s.startswith('block '+stage+'('))
        args=line[line.index('(')+1:line.index(')')]
        early_args=','.join('early_'+p for p in args.split(','));names=','.join('early_'+p.split(':')[0]for p in args.split(','))
        insert='block '+stage+'('+early_args+')\n  early_valid:bool = call(early_'+stage+'_s) {"function":"eio_pin_valid"}\n  branch early_valid '+stage+'_after('+names+') internal()\nblock '+stage+'_after('+args+')\n'
        specs[name]=('vfs_exec_io_syscalls',line,insert,q,badmagic)
    # A normal-return control demonstrates why mapped admission cannot move
    # ahead of graph/pin validation or the read-only position preflight.
    body=functions['vfs_exec_io_syscalls']
    line=next(s for s in body.splitlines(True)if s.startswith('block state('))
    args=line[line.index('(')+1:line.index(')')]
    early_args=','.join('early_'+p for p in args.split(','))
    names=','.join('early_'+p.split(':')[0]for p in args.split(','))
    insert='block state('+early_args+')\n'
    insert+='  early_base:u64 = const() {"value":6291456}\n  early_span:u64 = const() {"value":4096}\n'
    insert+='  early_result:u64 = call(early_state_nr,early_state_address,early_state_count,early_base,early_span) {"function":"guest_io_admit"}\n'
    insert+='  early_good:bool = compare.le(early_result,early_span)\n'
    insert+='  branch early_good state_after('+names+') refused(early_result)\nblock state_after('+args+')\n'
    specs['mapped-window-before-graph']=('vfs_exec_io_syscalls',line,insert,saved(0,0,0,1),badmagic)
    specs['mapped-window-before-cursor']=('vfs_exec_io_syscalls',line,insert,saved(0,0,0,1),state_of(layout(cursor=POSITION_MAX)))
    result={}
    for name,(function,old,new,q,state)in specs.items():
        body=functions[function];changed=exact(body,old,new);assert source.decode().count(body)==1
        result[name]=(source.decode().replace(body,changed).encode(),q,state)
    return result


def guards(fn):
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));page=mmap.PAGESIZE;libc=C.CDLL(None,use_errno=True)
    libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
    class Buffer:
        def __init__(self,data,readonly=False,start=False):
            self.size=len(data);pages=max(1,(self.size+page-1)//page);self.extent=(pages+2)*page
            self.map=mmap.mmap(-1,self.extent);self.base=C.addressof(C.c_char.from_buffer(self.map))
            self.ptr=self.base+page if start else self.base+(pages+1)*page-self.size
            assert libc.mprotect(self.base,page,0)==0 and libc.mprotect(self.base+(pages+1)*page,page,0)==0
            if data:C.memmove(self.ptr,bytes(data),len(data))
            if readonly:assert libc.mprotect(self.base+page,pages*page,mmap.PROT_READ)==0
        def read(self):return C.string_at(self.ptr,self.size)
        def close(self):
            assert libc.mprotect(self.base,self.extent,mmap.PROT_READ|mmap.PROT_WRITE)==0;self.map.close()
    rows=[]
    cases=((0,1,1,0,1),(1,3,2,0,3),(1,1,1,0,1),(0,3,1,0,1),(0,1,1,6,1),(1,3,2,4096,1))
    for start in(False,True):
        for nr,mode,active,cursor,count in cases:
            model=layout(mode=mode,cursor=cursor);state=state_of(model,active);q=saved(nr,0,BASE+17,count)
            wanted=-9 if nr==1 and mode==1 else -5 if active==1 and mode&2 else None
            if wanted is None:
                wanted,part=model.operate(nr+3,0,count,user=PAGE[17:17+count]);after_user=PAGE[:17]+part+PAGE[17+count:];after_state=state_of(model,active)
            else:after_user=PAGE;after_state=state
            qs=Buffer(q,True,start);us=Buffer(PAGE,nr==1 or wanted<=0,start);ss=Buffer(state,wanted<=0,start)
            try:
                assert C.c_int32(fn(qs.ptr,128,us.ptr,4096,ss.ptr,9024)).value==wanted
                assert(qs.read(),us.read(),ss.read())==(q,after_user,after_state)
                rows.append(dict(kind='exact-start'if start else'exact-end',nr=nr,active=active,mode=mode,result=wanted))
            finally:qs.close();us.close();ss.close()
    dead=Buffer(b'',True)
    try:
        for lengths in((127,4096,9024),(128,4095,9024),(128,4096,9023),(128,4096,8992),(128,4096,9025)):
            assert C.c_int32(fn(*(part for n in lengths for part in(dead.ptr,n)))).value==-5
            rows.append(dict(kind='inaccessible-shape',lengths=lengths,result=-5))
        for q,length,wanted in((saved(HIGH)[:8],128,-38),(saved(0,8),128,-9)):
            qs=Buffer(q,True)
            try:
                assert C.c_int32(fn(qs.ptr,length,dead.ptr,4096,dead.ptr,9024)).value==wanted
                assert qs.read()==q;rows.append(dict(kind='inaccessible-state',result=wanted))
            finally:qs.close()
        for state,q,wanted in((state_of(layout(mode=1),1),saved(0,0,0,0),0),
            (state_of(layout(mode=1,cursor=6),1),saved(),0),
            (writer_state(),saved(0,0,0,0),-5),
            (with_word(state_of(layout(mode=1),1),9016,9),saved(),-5),
            (state_of(layout(mode=1),1),saved(1),-9),
            (state_of(layout(cursor=POSITION_MAX)),saved(0,0,0,1),-22),
            (state_of(layout(cursor=POSITION_MAX)),saved(1,0,1,4096),-22),
            (state_of(layout(cursor=POSITION_MAX)),saved(0,0,U64,1),-14),
            (state_of(layout()),saved(0,0,USER_MAX+1,0),-14),
            (with_word(state_of(layout(cursor=POSITION_MAX)),424,9),saved(0,0,0,1),-5),
            (with_word(state_of(layout(cursor=POSITION_MAX)),8,U64),saved(0,0,0,1),-5)):
            qs=Buffer(q,True);ss=Buffer(state,True)
            try:
                assert C.c_int32(fn(qs.ptr,128,dead.ptr,4096,ss.ptr,9024)).value==wanted
                assert qs.read()==q and ss.read()==state;rows.append(dict(kind='inaccessible-user',result=wanted))
            finally:qs.close();ss.close()
        # Position the complete pin at a page boundary. Earlier refusals must
        # not read it; successful I/O must work with the pin page read-only.
        scenarios=[('invalid-fd',state_of(layout(mode=1),1),saved(0,8),0,-9),
          ('readonly-permission',state_of(layout(mode=1),1),saved(1,0,1<<47,3),0,-9),
          ('user-admission',state_of(layout(mode=1),1),saved(0,0,1<<47,0),0,-14),
          ('canonical-refusal',with_word(state_of(layout(mode=1),1),424,9),saved(),0,-5),
          ('readonly-pin-active-read',state_of(layout(mode=1),1),saved(),mmap.PROT_READ,3),
          ('readonly-pin-other-write',state_of(layout(),2),saved(1),mmap.PROT_READ,3)]
        for name,state,q,protection,wanted in scenarios:
            extent=5*page;mapping=mmap.mmap(-1,extent);base=C.addressof(C.c_char.from_buffer(mapping))
            ptr=base+page+(page-8992%page);pin=ptr+8992;assert pin%page==0
            C.memmove(ptr,state,len(state));assert libc.mprotect(pin,page,protection)==0
            qs=Buffer(q,True);us=Buffer(PAGE,get(q,0)==1 or wanted<=0)
            try:
                assert C.c_int32(fn(qs.ptr,128,us.ptr,4096,ptr,9024)).value==wanted
                assert qs.read()==q
                if wanted<=0:assert C.string_at(ptr,8992)==state[:8992]and us.read()==PAGE
                else:assert C.string_at(pin,32)==state[8992:]
                rows.append(dict(kind=name,result=wanted,pin_protection=protection))
            finally:
                assert libc.mprotect(base,extent,mmap.PROT_READ|mmap.PROT_WRITE)==0;mapping.close();qs.close();us.close()
    finally:dead.close()
    return dict(status='PASS',calls=len(rows),rows=rows,all_refusals_atomic=True,pin_never_written=True)


def linux_child(shared):
    fn=load(shared);calls=0
    def bridge(q,qn,user,un,state,sn):
        nonlocal calls
        assert sn==8992
        prefix=C.string_at(state,sn);full=prefix+words(PIN_MAGIC,1,0,0)
        data=C.create_string_buffer(full,len(full));result=fn(q,qn,user,un,C.addressof(data),9024)
        assert data.raw[8992:]==full[8992:];C.memmove(state,data,sn);calls+=1;return result
    before=prior.load;captured=streams.StringIO()
    try:
        prior.load=lambda ignored:bridge
        with contextlib.redirect_stdout(captured):prior.linux_child(shared)
    finally:prior.load=before
    report=json.loads(captured.getvalue());assert calls==report['matching_raw_io_calls']
    report.update(actual_9024_native_calls=calls,inactive_pin_only=True,all_pin_bytes_observed_unchanged=True,
      transport='same saved/user pointers; append a real owned inactive pin to the canonical state view')
    print(json.dumps(report,sort_keys=True))


def linux_order_child(shared):
    """Re-run every historical disagreement and crossed boundary on Linux.

    The historical audit remains unchanged and continues to require its old
    native-text hash. Here only its input generator is reused; actual Linux
    syscalls, complete before/after states and the new object decide success.
    """
    from audit_vfs_io_error_order import cases as historical_cases
    fn,raw=load(shared),raw_syscall()
    cases=list(historical_cases());historical_count=len(cases)
    assert historical_count==76
    for nr,append,span,address in itertools.product((0,1),(0,1024),
        ((POSITION_MAX,1),(POSITION_MAX-4095,4096)),
        (USER_MAX-4096,USER_MAX-4095,USER_MAX-1,USER_MAX)):
        cursor,count=span
        cases.append(dict(group='inclusive-numeric-end-before-cursor-overflow',nr=nr,
          append=append,cursor=cursor,address=address,count=count,mode=3,badfd=False))
    if linux_matrix.configured():
        linux_order_vm(fn, shared, cases, historical_count)
        return
    rows=[]
    for index,case in enumerate(cases):
        # The signed-limit cases need shmem's full loff_t seek range.  An
        # arbitrary TMPDIR filesystem can reject the setup lseek at its own
        # s_maxbytes before either I/O implementation is reached.  Reopen the
        # memfd to give the oracle its actual read/write mode and O_APPEND;
        # dup alone would retain the creation descriptor's O_RDWR access.
        with contextlib.ExitStack() as descriptors:
            model=layout(mode=case['mode'],append=case['append'],cursor=case['cursor'])
            state=state_of(model);backing=bytes(model.inodes[0][2][:model.inodes[0][1]])
            backing_fd=os.memfd_create('hepta-io-order-v2',os.MFD_CLOEXEC)
            descriptors.callback(os.close,backing_fd)
            assert os.pwrite(backing_fd,backing,0)==len(backing)
            flags=(case['mode']-1)|case['append']
            fd=os.open('/proc/self/fd/'+str(backing_fd),flags|os.O_CLOEXEC)
            descriptors.callback(os.close,fd)
            alias=os.dup(fd);descriptors.callback(os.close,alias)
            observed_flags=raw(72,fd,3,0)
            assert observed_flags>=0 and observed_flags&(os.O_ACCMODE|os.O_APPEND)==flags
            assert raw(8,fd,case['cursor'],0)==case['cursor'],(index,case,'memfd cursor setup')
            logical_fd=U64 if case['badfd']else 0
            request=saved(case['nr'],logical_fd,case['address'],case['count'])
            native,after_user,after_state=invoke(fn,request,PAGE,state)
            memory=C.create_string_buffer(PAGE,4096)
            address=C.addressof(memory)if case['address']==BASE else case['address']
            linux=raw(case['nr'],U64 if case['badfd']else fd,address,case['count'])
            assert native==linux,(index,case,native,linux)
            assert native<=0 and(after_user,after_state)==(PAGE,state)
            assert memory.raw==PAGE and os.pread(backing_fd,len(backing)+1,0)==backing
            assert os.fstat(backing_fd).st_size==len(backing)
            assert raw(8,fd,0,1)==raw(8,alias,0,1)==case['cursor']
            rows.append(dict(case,origin='historical-audit'if index<historical_count else'new-boundary',
              request_hex=request.hex(),hia_result=native,linux_result=linux,
              state_before_sha256=sha(state),state_after_sha256=sha(after_state),
              user_before_sha256=sha(PAGE),user_after_sha256=sha(after_user),
              raw_linux_user_sha256=sha(memory.raw),backing_sha256=sha(backing),
              linux_access_mode=observed_flags&os.O_ACCMODE,linux_append=bool(observed_flags&os.O_APPEND),
              shared_cursor_after=case['cursor'],pin32_unchanged=True))
    print(json.dumps(dict(status='PASS',linux_release=os.uname().release,
      linux_backing='memfd-shmem',descriptor_access_and_append_verified=True,
      actual_native_calls=len(rows),actual_linux_io_calls=len(rows),differential_mismatches=0,
      historical_audit_cases=historical_count,new_inclusive_end_cases=len(rows)-historical_count,
      rows=rows,complete_before_after_hashes=True,all_file_user_state_and_cursor_bytes_unchanged=True,
      scope='fixed four-level numerical range and signed shared-cursor error precedence; not general faultable copying'),sort_keys=True))


def linux_order_vm(fn, shared, cases, historical_count):
    """Keep the original native matrix; compare both pinned Linux boards."""
    inputs, expected = [], []
    for case in cases:
        model = layout(mode=case['mode'], append=case['append'], cursor=case['cursor'])
        before = state_of(model)
        backing = bytes(model.inodes[0][2][:model.inodes[0][1]])
        logical = U64 if case['badfd'] else 0
        request = saved(case['nr'], logical, case['address'], case['count'])
        native, user, after = invoke(fn, request, PAGE, before)
        assert native <= 0 and (user, after) == (PAGE, before)
        expected.append((request, native, before, backing))
        inputs.append(dict(nr=case['nr'], mode=case['mode'], append=case['append'],
                           cursor=case['cursor'], logical_fd=logical, address=case['address'],
                           count=case['count'], offset=0,
                           mapped_offset=0 if case['address'] == BASE else U64, backing=backing))
    path = Path(shared).resolve().parent / 'linux-error-order-vm'
    reference = linux_matrix.collect(inputs, PAGE, path)
    rows = []
    for index, (case, (request, native, before, backing)) in enumerate(zip(cases, expected)):
        observations = {}
        for board in reference['boards']:
            actual = board['rows'][index]
            assert actual['result'] == native, (board['board'], index, case, native, actual['result'])
            assert linux_matrix.user_bytes(actual, PAGE) == PAGE
            assert bytes.fromhex(actual['file_hex']) == backing and actual['file_size'] == len(backing)
            assert actual['cursor'] == actual['alias_cursor'] == case['cursor']
            assert actual['flags'] & (os.O_ACCMODE | os.O_APPEND) == (case['mode'] - 1) | case['append']
            observations[board['board']] = actual['result']
        rows.append(dict(case, origin='historical-audit' if index < historical_count else 'new-boundary',
                         request_hex=request.hex(), hia_result=native, linux_result=native,
                         linux_board_results=observations, state_before_sha256=sha(before),
                         state_after_sha256=sha(before), user_before_sha256=sha(PAGE), user_after_sha256=sha(PAGE),
                         raw_linux_user_sha256=sha(PAGE), backing_sha256=sha(backing),
                         linux_access_mode=case['mode'] - 1, linux_append=bool(case['append']),
                         shared_cursor_after=case['cursor'], pin32_unchanged=True))
    print(json.dumps(dict(status='PASS', linux_release=reference['boards'][0]['environment']['kernel']['release'],
                         linux_backing='memfd-shmem', linux_reference_backend='pinned-linux-vm',
                         linux_reference_report=str(path / 'report.json'),
                         linux_reference_report_sha256=sha((path / 'report.json').read_bytes()),
                         linux_reference_boards=[board['board'] for board in reference['boards']],
                         descriptor_access_and_append_verified=True, actual_native_calls=len(rows),
                         actual_linux_io_calls=reference['actual_linux_io_calls'], differential_mismatches=0,
                         historical_audit_cases=historical_count, new_inclusive_end_cases=len(rows)-historical_count,
                         rows=rows, complete_before_after_hashes=True,
                         all_file_user_state_and_cursor_bytes_unchanged=True,
                         scope='fixed four-level numerical range and signed shared-cursor error precedence; not general faultable copying'), sort_keys=True))


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--compiler',type=Path);ap.add_argument('--kernel-compiler-dir',type=Path)
    ap.add_argument('--output',type=Path);ap.add_argument('--guard-worker',type=Path);ap.add_argument('--linux-child',type=Path)
    ap.add_argument('--linux-order-child',type=Path);args=ap.parse_args()
    if args.guard_worker:print(json.dumps(guards(load(args.guard_worker))));return
    if args.linux_child:linux_child(args.linux_child);return
    if args.linux_order_child:linux_order_child(args.linux_order_child);return
    if not args.compiler or not args.kernel_compiler_dir or not args.output:ap.error('compiler, kernel compiler directory and output required')
    compiler=args.compiler.resolve();kernel=args.kernel_compiler_dir.resolve()/'compiler-rebuilt-2';out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    for path,lock in((compiler,'hia-toolchain-lock.json'),(kernel,'hia-kernel-toolchain-lock.json')):
        assert sha(path.read_bytes())==json.loads((ROOT/'compatibility'/lock).read_bytes())['compiler_sha256']
    paths={SOURCE,EXEC,io_binding.SOURCE,io_binding.OWNER,io_binding.ROUTE,io_binding.ADMIT,io_binding.LIFECYCLE,compiler,kernel,
      ROOT/'compatibility/hia-toolchain-lock.json',ROOT/'compatibility/hia-kernel-toolchain-lock.json',ROOT/'tests/audit_vfs_io_error_order.py'}
    paths.update(linux_matrix.source_paths())
    paths.update(Path(m.__file__).resolve()for m in tuple(sys.modules.values())if getattr(m,'__file__',None)and Path(m.__file__).resolve().is_relative_to(ROOT))
    frozen={str(p):sha(p.read_bytes())for p in sorted(paths)}
    for path in paths:
        if path.is_relative_to(ROOT):
            target=out/'inputs'/path.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(path.read_bytes())
    def tools():
        found={'python':Path(sys.executable).resolve(),**{name:Path(shutil.which(name)).resolve()for name in('ld','nm','objcopy')}}
        return{name:dict(path=str(p),sha256=sha(p.read_bytes()))for name,p in found.items()}
    execution=tools();report=dict(schema='heptakernel.native-vfs-exec-io-syscalls.v2',status='FAIL',inputs=frozen,
      source_binding=binding(),execution_tools=execution,controls={},full_linux_acceptance='HOLD',
      active_writer_invariant_is_explicit_profile_strengthening=True,faultable_user_copy=False)
    def build(data,name,cc=compiler,symbol='f0',raw=False):
        obj=out/(name+'.o');lib=out/(name+'.so');native=compile_hia(cc,data);assert native==compile_hia(cc,data)
        obj.write_bytes(native);(out/(name+'.hepta')).write_bytes(data)
        subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','-o',str(lib),str(obj)],check=True)
        assert not subprocess.check_output(['nm','-u',obj]).strip()and text_bytes(obj)==text_bytes(lib)
        function=load(lib,symbol)
        if raw:function.argtypes=[C.c_uint64]*6
        return function,dict(source_sha256=sha(data),object_sha256=sha(native),shared_sha256=sha(lib.read_bytes()),
          text_sha256=sha(text_bytes(obj)),text_bytes=len(text_bytes(obj)),compiler_sha256=sha(cc.read_bytes()),
          empty_PATH_identical_compiles=2,shared_text_identical=True)
    try:
        source=SOURCE.read_bytes();fn,meta=build(source,'exec-io');functions={};originals={}
        pin_source,pin_names=original_pin_source()
        subjects={'io':(io_binding.SOURCE.read_bytes(),compiler,'f0',False),
          'route':(io_binding.ROUTE.read_bytes(),compiler,'f0',False),
          'admit':(io_binding.ADMIT.read_bytes(),compiler,'guest_io_admit',False),
          'graph':(original_graph_source(),compiler,'f0',False),'pin':(pin_source,kernel,'f0',True)}
        for name,(data,cc,symbol,raw)in subjects.items():
            functions[name],originals[name]=build(data,'original-'+name,cc,symbol,raw)
            if name=='admit':functions[name].argtypes=[C.c_uint64]*5;functions[name].restype=C.c_uint64
        report.update(native=meta,originals=originals,original_pin_helpers=list(pin_names),campaign=campaign(fn,functions))
        print('native full state/user and original raw-pointer pin comparison PASS',flush=True)
        for name,command in(('guards',[sys.executable,'-I','-S','-B',__file__,'--guard-worker',str(out/'exec-io.so')]),
            ('linux_reference',[sys.executable,'-I','-S','-B',__file__,'--linux-child',str(out/'exec-io.so')]),
            ('linux_error_order',[sys.executable,'-I','-S','-B',__file__,'--linux-order-child',str(out/'exec-io.so')])):
            timeout=240 if name=='linux_error_order' and linux_matrix.configured() else 60
            result=subprocess.run(command,capture_output=True,text=True,timeout=timeout)
            (out/(name+'.stdout')).write_text(result.stdout);(out/(name+'.stderr')).write_text(result.stderr)
            assert result.returncode==0,(name,result.returncode,result.stderr);report[name]=json.loads(result.stdout)
        for name,(changed,q,state)in mutations(source).items():
            mutant,meta=build(changed,'control-'+name);assert meta['text_sha256']!=report['native']['text_sha256']
            expected=invoke(fn,q,PAGE,state);actual=invoke(mutant,q,PAGE,state);assert actual!=expected,name
            report['controls'][name]=dict(status='DETECTED',normal_native_return=True,native=meta,expected_result=expected[0],actual_result=actual[0],
              expected_user_sha256=sha(expected[1]),actual_user_sha256=sha(actual[1]),expected_state_sha256=sha(expected[2]),actual_state_sha256=sha(actual[2]))
        assert frozen=={str(p):sha(p.read_bytes())for p in sorted(paths)}and execution==tools()
        report.update(status='PASS',all_inputs_reread=True)
    finally:(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=report['status'],campaign=report['campaign'],guard_calls=report['guards']['calls'],
      compiled_controls=len(report['controls']),linux_io_calls=report['linux_reference']['matching_raw_io_calls'],
      linux_error_order_calls=report['linux_error_order']['actual_linux_io_calls'])),flush=True)

if __name__=='__main__':main()
