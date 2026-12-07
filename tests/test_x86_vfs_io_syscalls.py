#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual native read/write coordination versus original native owners and Linux."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import itertools
import json
import mmap
import os
from pathlib import Path
import random
import resource
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import test_guest_open_native as original
from test_pmm_multi_arena import compile_hia,text_bytes
from test_x86_vfs_fcntl_syscalls import raw_syscall
from vfs_io_syscall_support import SOURCE,LIFECYCLE,OWNER,ROUTE,ADMIT,binding,bodies,exact

BASE=0x600000
HIGH=0xaabbccdd00000000
U64=(1<<64)-1
PAGE=bytes((19*i+7)&255 for i in range(4096))
sha=lambda data:__import__('hashlib').sha256(data).hexdigest()
invoke,words,get=original.invoke,original.words,original.get


def load(path,name='f0'):
    lib=C.CDLL(str(path));fn=getattr(lib,name);fn.restype=C.c_uint32
    fn.argtypes=[C.c_void_p,C.c_size_t]*3
    return fn


def saved(nr=0,fd=0,address=BASE+17,count=3):
    data=bytearray(b'\xa5'*128)
    for at,value in((0,nr),(24,fd),(32,address),(40,count)):struct.pack_into('<Q',data,at,value&U64)
    return bytes(data)


def layout(mode=3,append=0,cursor=0,size=6,ofd=0,inode=0,fd=0,alias=3):
    model=original.Model();model.fds[fd]=[model.fds[fd][0],ofd,True]
    refs=1
    if alias is not None:
        assert alias!=fd;model.fds[alias]=[model.fds[alias][0],ofd,False];refs+=1
    model.ofds[ofd]=[model.ofds[ofd][0],inode,cursor,mode,append,refs]
    model.inodes[inode][1]=size
    model.inodes[inode][2]=bytearray((17*i+3)&255 for i in range(4096))
    return model


def reference(functions,q,user,state):
    if(len(q),len(user),len(state))!=(128,4096,8992):return -5,user,state
    nr,rawfd,address,count=(get(q,at)for at in(0,24,32,40));fd=rawfd&0xffffffff
    if nr>1:return -38,user,state
    generation=get(state,32*fd)if fd<8 else 0
    code,reply,after=invoke(functions['route'],words(fd,generation,nr),b'?'*40,state[:256])
    assert after==state[:256]
    if code:return -5,user,state
    if get(reply,8):return original.signed(get(reply,8)),user,state
    admitted=functions['admit'](nr,address,count,BASE,4096)
    if admitted>4096:return original.signed(admitted),user,state
    offset=address-BASE if count else 0
    result,after,part,_=original.compose(functions,state,nr+3,rawfd,count,user=user[offset:offset+count])
    return result,user[:offset]+part+user[offset+count:],after


def campaign(fn,functions):
    calls=0;groups={};model_calls=0
    native_calls={name:0 for name in functions}
    def counted(name,function):
        def call(*args):
            native_calls[name]+=1
            return function(*args)
        return call
    oracles={name:counted(name,function)for name,function in functions.items()}
    def check(q,user,state,kind,model=None):
        nonlocal calls,model_calls
        wanted=reference(oracles,q,user,state);actual=invoke(fn,q,user,state)
        assert actual==wanted,(kind,[get(q,at)for at in(0,24,32,40)],wanted[0],actual[0])
        value,after_user,after_state=actual
        if value<=0:assert(after_user,after_state)==(user,state)
        if value>0:
            nr,fd,address,count=(get(q,at)for at in(0,24,32,40));fd&=0xffffffff
            obj=get(state,32*fd+8)-1;ob=384+48*obj;inode=get(state,ob+8)-1;ib=768+4112*inode
            allowed=set(range(ob,ob+8))|set(range(ob+16,ob+24))
            if nr==1:
                allowed|=set(range(ib,ib+4112));assert after_user==user
            else:
                offset=address-BASE
                assert after_user[:offset]==user[:offset]and after_user[offset+value:]==user[offset+value:]
            assert all(i in allowed for i,(a,b)in enumerate(zip(state,after_state))if a!=b)
        if model is not None:
            nr,fd,address,count=(get(q,at)for at in(0,24,32,40));offset=address-BASE if count else 0
            result,part=model.operate(nr+3,fd,count,user=user[offset:offset+count])
            assert(value,after_user,after_state)==(result,user[:offset]+part+user[offset+count:],model.encode())
            model_calls+=1
        calls+=1;groups[kind]=groups.get(kind,0)+1
    for mode,append,size,cursor,nr,count,offset in itertools.product(
        (1,2,3),(0,1024),(0,6,4095,4096),(0,5,6,4095,4096,5000,(1<<63)-1),
        (0,1),(0,1,7,4096),(0,17)):
        model=layout(mode,append,cursor,size);q=saved(nr,HIGH,BASE+offset,count)
        comparable=(count==0 or offset+count<=4096)
        check(q,PAGE,model.encode(),'native-state-matrix',copy.deepcopy(model)if comparable else None)
    for fd,ofd,inode in itertools.product(range(8),(0,3,7),(0,1)):
        alias=(fd+3)%8
        for nr in(0,1):
            model=layout(3,1024 if ofd==3 else 0,2,6,ofd,inode,fd,alias)
            check(saved(nr,HIGH|fd,BASE+137,7),PAGE,model.encode(),'all-descriptor-ofd-inode-identities',copy.deepcopy(model))
    for which,version,cursor,nr,count in itertools.product(('ofd','inode'),(0,U64-1,U64),(0,6,4096),(0,1),(0,1)):
        model=layout(cursor=cursor)
        if which=='ofd':model.ofds[0][0]=version
        else:model.inodes[0][0]=version
        check(saved(nr,0,BASE+13,count),PAGE,model.encode(),'generation-boundaries')
    state=layout().encode()
    for nr,fd,address,count in itertools.product((0,1),(0,HIGH,3,7,8,U64),(0,BASE-1,BASE,BASE+4095,BASE+4096,1<<47,U64),(0,1,4096,4097,U64)):
        check(saved(nr,fd,address,count),PAGE,state,'register-and-window-boundaries')
    for at,xor,nr,address in itertools.product((0,8,16,24,32,40,48,56,96,104,112,120,256,264,304,312,384,392,400,408,416,424,432,440,768,776,4880,4888),(1,128),(0,1),(BASE+17,1<<47)):
        changed=bytearray(state);changed[at]^=xor
        check(saved(nr,0,address,3),PAGE,changed,'canonical-field-perturbations')
    for nr in(2,3,8,72,U64,HIGH,HIGH|1,0x40000000):check(saved(nr),PAGE,state,'unsupported-full-number')
    for q,u,s in((saved()[:-1],PAGE,state),(saved()+b'x',PAGE,state),(saved(),PAGE[:-1],state),
        (saved(),PAGE+b'x',state),(saved(),PAGE,state[:-1]),(saved(),PAGE,state+bytes(32))):check(q,u,s,'view-shapes')
    return dict(calls=calls,groups=groups,native_oracle_calls=native_calls,
        reference_shape_or_unknown_number_cases=groups['view-shapes']+groups['unsupported-full-number'],
        independent_model_calls=model_calls)


def history(fn,functions):
    model=original.Model();state=model.encode();rows=[]
    def metadata(op,arg,extra=0,append=0,clo=0):
        nonlocal state
        before=state;value,state,user,_=original.compose(functions,state,op,arg,extra,append,clo)
        wanted,_=model.operate(op,arg,extra,append,clo);assert value==wanted and state==model.encode()
        rows.append(dict(kind='original-native-owner',operation=op,argument=arg,result=value,before_sha256=sha(before),after_sha256=sha(state)))
        return value
    def io(nr,fd,count,payload=b'',offset=37):
        nonlocal state
        user=bytearray(PAGE)
        if nr==1:user[offset:offset+len(payload)]=payload
        q=saved(nr,fd,BASE+offset,count);before=state
        value,after_user,state=invoke(fn,q,user,state);wanted=reference(functions,q,user,before)
        assert(value,after_user,state)==wanted
        answer,part=model.operate(nr+3,fd,count,user=bytes(user[offset:offset+count]))
        assert answer==value and model.encode()==state and after_user==bytes(user[:offset])+part+bytes(user[offset+count:])
        rows.append(dict(kind='native-syscall',syscall=nr,fd=fd,count=count,result=value,
            before_sha256=sha(before),after_sha256=sha(state),user_before_sha256=sha(user),user_after_sha256=sha(after_user)))
        return value
    assert metadata(0,1,3,0,1)==0;assert io(0,HIGH,2)==2;assert metadata(1,0)==1
    assert io(0,1,2)==2;assert io(1,1,2,b'XY')==2
    assert metadata(0,1,1)==2;assert io(0,2,9)==6;assert io(1,2,0)==-9
    assert metadata(0,1,3,1024)==3;assert io(0,3,1)==1;assert io(1,3,2,b'++')==2
    assert io(0,0,4)==2;assert metadata(2,0)==0;assert metadata(0,2,3)==0
    assert io(0,0,2)==2;assert io(0,1,3)==0;assert io(1,3,0)==0
    assert io(1,3,4096,bytes((i*11)&255 for i in range(4096)),0)==4088
    assert io(1,3,1,b'!')==-28;assert io(0,1,9)==9
    for fd in(0,1,2,3):assert metadata(2,fd)==0
    assert io(0,0,0)==-9
    assert all(row[1]is None for row in model.fds+model.ofds)
    return dict(calls=len(rows),final_state_sha256=sha(state),history=rows)


def mutations(source):
    live=layout().encode();hole=layout(cursor=11).encode();eof=layout(cursor=5000).encode()
    ofd=layout();ofd.ofds[0][0]=U64
    inode=layout();inode.inodes[0][0]=U64
    specs={
      'wrong-fd-register':('vfs_io_syscalls','route_at:usize = const() {"value":24}','route_at:usize = const() {"value":32}',saved(),live),
      'full-width-fd':('vfs_io_syscalls','route_fd:u64 = bit.and(route_raw,route_mask)','route_fd:u64 = bit.or(route_raw,route_raw)',saved(0,HIGH),live),
      'wrong-address-register':('vfs_io_syscalls','admit_address_at:usize = const() {"value":32}','admit_address_at:usize = const() {"value":40}',saved(),live),
      'wrong-count-register':('vfs_io_syscalls','admit_count_at:usize = const() {"value":40}','admit_count_at:usize = const() {"value":32}',saved(),live),
      'skip-fd-permission':('io_fd_route','allowed:bool = bool.or(stat,enabled)','allowed:bool = const() {"value":true}',saved(1),layout(mode=1).encode()),
      'skip-user-admission':('vfs_io_syscalls','admit_result:u64 = call(admit_nr,admit_address,admit_count,admit_base,admit_span) {"function":"guest_io_admit"}','admit_result:u64 = bit.or(admit_count,admit_count)',saved(0,0,1<<47,0),live),
      'omit-ofd-epoch':('io_publish_direct','cursor_next:u64 = int.add.wrap(cursor_og,cursor_one)','cursor_next:u64 = bit.or(cursor_og,cursor_og)',saved(),live),
      'ignore-append':('io_publish_direct','start_appending:bool = bool.and(start_writing,start_append)','start_appending:bool = const() {"value":false}',saved(1),layout(3,1024,2).encode()),
      'omit-zero-hole':('io_publish_direct','gap_written:u32 = call(gap_s,gap_ib,gap_size,gap_position) {"function":"io_zero_gap"}','gap_written:u32 = const() {"value":0}',saved(1),hole),
      'ignore-user-offset':('io_publish_direct','start_user_offset:u64 = int.sub.wrap(start_address,start_user_base)','start_user_offset:u64 = const() {"value":0}',saved(),live),
      'ignore-ofd-headroom':('io_amount','generation_ogok:bool = compare.lt(generation_og,generation_max)','generation_ogok:bool = const() {"value":true}',saved(),ofd.encode()),
      'ignore-inode-headroom':('io_amount','generation_igok:bool = compare.lt(generation_ig,generation_max)','generation_igok:bool = const() {"value":true}',saved(1),inode.encode()),
      'publish-empty-eof':('io_decide','empty_none:bool = compare.eq(empty_n,empty_zero)','empty_none:bool = const() {"value":false}',saved(),eof),
      'status-one-is-not-errno':('vfs_io_syscalls','internal_result:u32 = const() {"value":4294967291}','internal_result:u32 = const() {"value":1}',saved()[:-1],live),
    }
    # This control adds a user store before the exact zero/EOF decision, so a
    # normal native return still exposes the otherwise unnecessary mutation.
    specs['touch-zero-count-user']=('io_decide',
      'block empty(empty_u:mutbuf,empty_s:mutbuf,empty_nr:u64,empty_fd:u64,empty_address:u64,empty_n:u64)\n',
      'block empty(empty_u:mutbuf,empty_s:mutbuf,empty_nr:u64,empty_fd:u64,empty_address:u64,empty_n:u64)\n  bad_at:usize = const() {"value":0}\n  bad_value:u8 = const() {"value":0}\n  _ = buffer.store(empty_u,bad_at,bad_value)\n',saved(0,0,BASE,0),live)
    functions=bodies(source.decode());result={}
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
            if data:C.memmove(self.ptr,data,len(data))
            if readonly:assert libc.mprotect(self.base+page,pages*page,mmap.PROT_READ)==0
        def read(self):return C.string_at(self.ptr,self.size)
        def close(self):
            assert libc.mprotect(self.base,self.extent,mmap.PROT_READ|mmap.PROT_WRITE)==0;self.map.close()
    cases=((0,0,0,1),(1,0,17,3),(0,6,4095,1),(1,4096,0,1),(0,0,4095,2),(1,0,0,0))
    boundary=0;protected=0
    for start in(False,True):
        for nr,cursor,offset,count in cases:
            model=layout(cursor=cursor);state=model.encode();q=saved(nr,0,BASE+offset,count)
            if offset+count>4096:wanted=-14;after_user=PAGE;after_state=state
            else:
                wanted,part=model.operate(nr+3,0,count,user=PAGE[offset:offset+count]);after_user=PAGE[:offset]+part+PAGE[offset+count:];after_state=model.encode()
            qs=Buffer(q,True,start);us=Buffer(PAGE,nr==1 or wanted<=0,start);ss=Buffer(state,wanted<=0,start)
            try:
                assert C.c_int32(fn(qs.ptr,128,us.ptr,4096,ss.ptr,8992)).value==wanted
                assert qs.read()==q and us.read()==after_user and ss.read()==after_state;boundary+=1
            finally:qs.close();us.close();ss.close()
    dead=Buffer(b'',True)
    try:
        for nr,cursor,address,count,wanted in((0,0,0,0,0),(1,0,0,0,0),(0,6,BASE,1,0),
            (0,5000,BASE,3,0),(1,4096,BASE,1,-28),(0,0,1<<47,0,-14)):
            state=layout(cursor=cursor).encode();q=saved(nr,0,address,count);qs=Buffer(q,True);ss=Buffer(state,True)
            try:
                assert C.c_int32(fn(qs.ptr,128,dead.ptr,4096,ss.ptr,8992)).value==wanted
                assert qs.read()==q and ss.read()==state;protected+=1
            finally:qs.close();ss.close()
        for lengths in((127,4096,8992),(128,4095,8992),(128,4096,8991),(128,4096,9024)):
            assert C.c_int32(fn(*(part for n in lengths for part in(dead.ptr,n)))).value==-5;protected+=1
        qs=Buffer(saved(HIGH)[:8],True)
        try:assert C.c_int32(fn(qs.ptr,128,dead.ptr,4096,dead.ptr,8992)).value==-38;protected+=1
        finally:qs.close()
        qs=Buffer(saved(0,8),True)
        try:assert C.c_int32(fn(qs.ptr,128,dead.ptr,4096,dead.ptr,8992)).value==-9;protected+=1
        finally:qs.close()
        qs=Buffer(saved(0,0,1<<47,0),True);ss=Buffer(layout().encode()[:32],True)
        try:assert C.c_int32(fn(qs.ptr,128,dead.ptr,4096,ss.ptr,8992)).value==-14;protected+=1
        finally:qs.close();ss.close()
    finally:dead.close()
    # A positive read changes its OFD in the writable prefix while the entire
    # inode suffix is physically read-only. A write must never touch inode 1.
    for nr in(0,1):
        state=layout().encode();model=layout();q=saved(nr,0,BASE+17,3)
        wanted,part=model.operate(nr+3,0,3,user=PAGE[17:20]);after=PAGE[:17]+part+PAGE[20:]
        extent=7*page;mapping=mmap.mmap(-1,extent);base=C.addressof(C.c_char.from_buffer(mapping))
        offset=page-768 if nr==0 else 2*page-4880;ptr=base+offset;C.memmove(ptr,state,len(state))
        boundary_page=base+page if nr==0 else base+2*page
        assert libc.mprotect(boundary_page,extent-(boundary_page-base),mmap.PROT_READ)==0
        qs=Buffer(q,True);us=Buffer(PAGE,nr==1)
        try:
            assert C.c_int32(fn(qs.ptr,128,us.ptr,4096,ptr,8992)).value==wanted
            assert C.string_at(ptr,8992)==model.encode()and us.read()==after;protected+=1
        finally:
            assert libc.mprotect(base,extent,mmap.PROT_READ|mmap.PROT_WRITE)==0;mapping.close();qs.close();us.close()
    return dict(status='PASS',exact_start_end_calls=boundary,protected_calls=protected,total=boundary+protected,
        zero_eof_error_user_inaccessible_calls=6,read_only_inode_suffix_positive_read=True,read_only_other_inode_positive_write=True)


def linux_child(shared):
    assert sys.platform=='linux'and os.uname().machine=='x86_64';fn=load(shared);raw=raw_syscall();rows=[]
    with tempfile.TemporaryDirectory(prefix='hepta-native-io-linux-')as directory:
        path=Path(directory)/'file'
        for mode,nr,append,cursor,count,variant in itertools.product((1,2,3),(0,1),(0,1024),(0,5,6),(0,1,4),('plain','high','bad')):
            for null in((False,True)if count==0 else(False,)):
                path.write_bytes(b'abcdef');fd=os.open(path,(mode-1)|append)
                try:
                    assert raw(8,fd,cursor,0)==cursor
                    realfd=fd if variant=='plain'else HIGH|fd if variant=='high'else U64
                    logicalfd=0 if variant=='plain'else HIGH if variant=='high'else U64
                    model=layout(mode,append,cursor);model.fds[3]=[40,None,False];model.ofds[0][5]=1
                    model.inodes[0][2]=bytearray(b'abcdef'+bytes(4090))
                    q=saved(nr,logicalfd,0 if null else BASE+17,count)
                    expected,user,state=invoke(fn,q,PAGE,model.encode())
                    memory=C.create_string_buffer(PAGE,4096)
                    actual=raw(nr,realfd,0 if null else C.addressof(memory)+17,count)
                    assert actual==expected and memory.raw==user,(mode,nr,append,cursor,count,variant,null,actual,expected)
                    size=get(state,776);assert path.read_bytes()==state[784:784+size]
                    position=raw(8,fd,0,1);assert position==get(state,400)
                    rows.append(dict(mode=mode,syscall=nr,append=append,cursor=cursor,count=count,fd_variant=variant,
                        actual_fd=fd,null_zero_count=null,result=actual,final_cursor=position,file_sha256=sha(path.read_bytes())))
                finally:os.close(fd)
    print(json.dumps(dict(status='PASS',linux_release=os.uname().release,matching_raw_io_calls=len(rows),
        native_calls_compared=len(rows),whole_user_page_observed=True,actual_file_and_cursor_observed=True,
        bounded_capacity_and_whole_window_policies_not_claimed_as_linux=True,rows=rows,full_linux_acceptance='HOLD'),sort_keys=True))


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--compiler',type=Path);ap.add_argument('--output',type=Path)
    ap.add_argument('--guard-worker',type=Path);ap.add_argument('--linux-child',type=Path);args=ap.parse_args()
    if args.guard_worker:print(json.dumps(guards(load(args.guard_worker))));return
    if args.linux_child:linux_child(args.linux_child);return
    if not args.compiler or not args.output:ap.error('--compiler and --output required')
    compiler=args.compiler.resolve();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    assert sha(compiler.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    subjects={'owner':OWNER,'route':ROUTE,'admit':ADMIT,'ram':ROOT/'src/vfs_ram_file.hepta',
        'install':ROOT/'src/vfs_fd_lifecycle.hepta','dup':ROOT/'src/vfs_fd_duplicate_lowest.hepta','close':ROOT/'src/vfs_fd_final_close.hepta'}
    paths={SOURCE,LIFECYCLE,*subjects.values(),compiler,ROOT/'compatibility/hia-toolchain-lock.json',ROOT/'tools/vfs_native_io_syscalls.mk'}
    paths.update(Path(m.__file__).resolve()for m in tuple(sys.modules.values())if getattr(m,'__file__',None)and Path(m.__file__).resolve().is_relative_to(ROOT))
    frozen={str(p):sha(p.read_bytes())for p in sorted(paths)}
    for path in paths:
        if path.is_relative_to(ROOT):
            target=out/'inputs'/path.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(path.read_bytes())
    def tools():
        paths={'python':Path(sys.executable).resolve(),**{name:Path(shutil.which(name)).resolve()for name in('ld','nm','objdump')}}
        return{name:dict(path=str(p),sha256=sha(p.read_bytes()))for name,p in paths.items()}
    execution=tools();report=dict(schema='heptakernel.native-vfs-io-syscalls.v1',status='FAIL',inputs=frozen,
        execution_tools=execution,source_binding=binding(),controls={},full_linux_acceptance='HOLD',fixed_mapped_user_window=[BASE,4096])
    def build(data,name,symbol='f0'):
        obj=out/(name+'.o');lib=out/(name+'.so');native=compile_hia(compiler,data);assert native==compile_hia(compiler,data)
        obj.write_bytes(native);(out/(name+'.hepta')).write_bytes(data)
        subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','-o',str(lib),str(obj)],check=True)
        assert not subprocess.check_output(['nm','-u',obj]).strip()and text_bytes(obj)==text_bytes(lib)
        return load(lib,symbol),dict(source_sha256=sha(data),object_sha256=sha(native),shared_sha256=sha(lib.read_bytes()),
            text_sha256=sha(text_bytes(obj)),text_bytes=len(text_bytes(obj)),empty_PATH_identical_compiles=2,shared_text_identical=True)
    try:
        source=SOURCE.read_bytes();fn,meta=build(source,'io');functions={};originals={}
        for name,path in subjects.items():
            functions[name],originals[name]=build(path.read_bytes(),'original-'+name,'guest_io_admit'if name=='admit'else'f0')
            if name=='admit':functions[name].argtypes=[C.c_uint64]*5;functions[name].restype=C.c_uint64
        report.update(native=meta,originals=originals,campaign=campaign(fn,functions),lifecycle=history(fn,functions))
        print('native full state/user differential and actual composition PASS',flush=True)
        for name,command in(('guards',[sys.executable,'-I','-S','-B',__file__,'--guard-worker',str(out/'io.so')]),
            ('linux_reference',[sys.executable,'-I','-S','-B',__file__,'--linux-child',str(out/'io.so')])):
            result=subprocess.run(command,capture_output=True,text=True,timeout=40)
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
    print(json.dumps(dict(status=report['status'],campaign=report['campaign'],lifecycle_calls=report['lifecycle']['calls'],
        guards=report['guards'],controls=len(report['controls']),linux_io_calls=report['linux_reference']['matching_raw_io_calls'])),flush=True)

if __name__=='__main__':main()
