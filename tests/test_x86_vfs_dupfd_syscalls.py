#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Canonical native F_DUPFD with actual prefix/owner, Linux and guarded-memory oracles."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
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
import test_guest_open_native as original_owner
import test_x86_vfs_scalar_syscalls as old
import test_x86_vfs_fcntl_syscalls as setter
from test_pmm_multi_arena import compile_hia,text_bytes
from vfs_dupfd_model import Model,layout
from vfs_dupfd_syscall_support import SOURCE,FCNTL,LIFECYCLE,binding,bodies
get,words,sha,invoke,load,normalized=old.get,old.words,old.sha,old.invoke,old.load,old.normalized
FILL,HIGH,U64=old.FILL,old.HIGH,old.U64


def saved(fd=0,minimum=0,command=0):return old.saved(72,fd,command,minimum)


def original_prefix(fn,q,state):
    fd,cmd,arg=(get(q,at)for at in(24,32,40));low=fd&0xffffffff
    generation=get(state,32*low)if low<8 else 0
    code,reply,after=invoke(fn,words(fd,cmd,arg,generation),b'?'*40,state[:384])
    answer=-5 if code else old.signed(get(reply,8))if get(reply,8)else get(reply,16)
    return answer,after


def legacy_zero(functions,flags,state,fd,clo):
    value,after,_,_=original_owner.compose(functions,state,1,fd)
    if value>=0 and clo:
        generation=get(after,32*value)
        code,reply,prefix=invoke(flags,words(1,value,generation,1,8),b'?'*24,after[:384])
        assert code==0 and get(reply,8)==get(reply,16)==0
        after=prefix+after[384:]
    return value,after


def campaign(fn,prefix,old_lifecycle,old_fcntl,functions,flags):
    calls=0;groups={};prefix_calls=0;owner_calls=0
    def check(q,before,answer,after,kind):
        nonlocal calls
        actual=invoke(fn,q,FILL,before);assert actual==(0,normalized(answer),after),(kind,q.hex(),answer,old.signed(get(actual[1])))
        if answer<0:assert after==before
        else:
            fd=answer;obj=get(before,32*(get(q,24)&0xffffffff)+8)-1
            allowed=set(range(fd*32,fd*32+24))|set(range(256+16*fd,272+16*fd))|set(range(384+48*obj,432+48*obj))
            assert all(i in allowed for i,(a,b)in enumerate(zip(before,after))if a!=b)
            assert before[768:]==after[768:]
        calls+=1;groups[kind]=groups.get(kind,0)+1
    for shared in(False,True):
        for mask in range(256):
            initial=layout(mask,shared);before=initial.encode()
            for fd in range(10):
                for minimum in range(10):
                    for command in(0,1030):
                        model=copy.deepcopy(initial);rawfd=fd|(HIGH if mask&1 else 0)
                        rawmin=minimum|(HIGH if mask&2 else 0);rawcmd=command|(HIGH if mask&4 else 0)
                        answer=model.dupfd(rawfd,rawmin,command==1030);after=model.encode();q=saved(rawfd,rawmin,rawcmd)
                        check(q,before,answer,after,'all-eight-fd-patterns')
                        value,fd_prefix=original_prefix(prefix,q,before)
                        assert(value,fd_prefix)==(answer,after[:384]),('original native prefix',mask,fd,minimum,command)
                        prefix_calls+=1
                        if minimum==0:
                            value,full=legacy_zero(functions,flags,before,rawfd,command==1030)
                            assert(value,full)==(answer,after),('original canonical owner',mask,fd,command)
                            owner_calls+=1
    for which in('source-fd','destination-fd','ofd'):
        for version in(0,U64-2,U64-1,U64):
            for command in(0,1030):
                for minimum in(0,3,8):
                    model=layout(3,True)
                    if which=='source-fd':model.fds[0][0]=version
                    elif which=='destination-fd':model.fds[2 if minimum==0 else 3][0]=version
                    else:model.ofds[0][0]=version
                    before=model.encode()
                    answer=-5 if which=='ofd'and version==0 else model.dupfd(HIGH,HIGH|minimum,command==1030)
                    check(saved(HIGH,HIGH|minimum,HIGH|command),before,answer,model.encode(),'generation-headroom')
    for fd in(0,7,8,U64,HIGH,HIGH|7,HIGH|8):
        for minimum in(0,1,7,8,9,1<<31,(1<<32)|3,HIGH|3,U64,U64-1):
            for command in(0,1030,HIGH,HIGH|1030):
                model=layout(0x81,True);before=model.encode();answer=model.dupfd(fd,minimum,command&0xffffffff==1030)
                check(saved(fd,minimum,command),before,answer,model.encode(),'raw-register-boundaries')
    before=layout(3,True).encode()
    for at in(0,8,16,24,32,40,48,56,224,232,240,248,256,264,272,280,368,376,384,392,400,408,416,424,432,440,768,776,4880,4888):
        for xor in(1,0x80):
            changed=bytearray(before);changed[at]^=xor;state=bytes(changed)
            # With minimum zero this exact new operation must equal the already
            # qualified canonical lifecycle owner, including malformed graphs.
            wanted=invoke(old_lifecycle,old.saved(32,0),FILL,state)
            actual=invoke(fn,saved(),FILL,state);assert actual==wanted,('canonical corruption',at,xor)
            calls+=1;groups['canonical-corruption']=groups.get('canonical-corruption',0)+1
    for q,r,state,_,kind in old.directed():
        if len(q)==128 and get(q)==72 and get(q,32)&0xffffffff in(0,1030):continue
        actual=invoke(fn,q,r,state);wanted=invoke(old_fcntl,q,r,state);assert actual==wanted,('delegated',kind)
        calls+=1;groups['frozen-delegation']=groups.get('frozen-delegation',0)+1
    for arg in(0,1,2,3,U64,HIGH,HIGH|1,1<<32,(1<<32)|1):
        for fd in(0,1,7,8,HIGH,HIGH|1):
            q=old.saved(72,fd,HIGH|2,arg);state=layout(3,True).encode()
            assert invoke(fn,q,FILL,state)==invoke(old_fcntl,q,FILL,state)
            calls+=1;groups['setter-delegation']=groups.get('setter-delegation',0)+1
    return dict(calls=calls,groups=groups,original_native_prefix_comparisons=prefix_calls,original_canonical_zero_minimum_comparisons=owner_calls)


def lifecycle_history(fn,functions):
    model=Model();state=model.encode();rows=[]
    def owner(op,fd,extra=0,clo=0):
        nonlocal state
        before=state;answer,after,user,_=original_owner.compose(functions,state,op,fd,extra,clo=clo,user=b'Z'*extra)
        wanted,payload=model.operate(op,fd,extra,clo=clo,user=b'Z'*extra)
        assert answer==wanted and after==model.encode()and user==payload
        state=after;rows.append(dict(kind='original-native-owner',operation=op,argument=fd,result=answer,before_sha256=sha(before),after_sha256=sha(state),user_hex=user.hex()))
        return answer,user
    def duplicate(fd,minimum,clo):
        nonlocal state
        before=state;wanted=model.dupfd(fd,minimum,clo)
        actual=invoke(fn,saved(fd,minimum,1030 if clo else 0),FILL,state)
        assert actual==(0,normalized(wanted),model.encode());state=actual[2]
        rows.append(dict(kind='native-dupfd',fd=fd,minimum=minimum,cloexec=clo,result=wanted,before_sha256=sha(before),after_sha256=sha(state)))
        return wanted
    def getfd(fd,wanted):
        assert invoke(fn,old.saved(72,fd,1,U64),FILL,state)==(0,normalized(wanted),state)
        rows.append(dict(kind='native-getfd',fd=fd,result=wanted,state_sha256=sha(state)))
    assert owner(0,1,3,1)[0]==0
    assert duplicate(HIGH,HIGH|3,False)==3;getfd(0,1);getfd(3,0)
    assert duplicate(0,1,True)==1;getfd(1,1);getfd(3,0)
    assert owner(3,3,2)[1]==b'ab';assert owner(3,1,1)[1]==b'c'
    assert duplicate(3,6,True)==6;getfd(6,1)
    assert owner(2,0)[0]==0;assert owner(3,1,1)[1]==b'd'
    assert owner(2,1)[0]==0;getfd(1,-9)
    assert duplicate(3,1,True)==1;getfd(1,1)
    assert owner(3,6,2)[1]==b'ef'
    for fd in(3,6,1):assert owner(2,fd)[0]==0
    assert owner(0,2,3)[0]==0;getfd(0,0);assert owner(2,0)[0]==0
    assert all(row[1]is None for row in model.fds+model.ofds)
    return dict(status='PASS',calls=len(rows),history=rows,final_state_sha256=sha(state),native_alias_cursor_and_final_close=True)


def mutations(source):
    whole=source.decode();parts=bodies(whole);state=layout(1,True).encode()
    tail=layout(3,True);tail.ofds[0][0]=U64
    terminal=layout(1,True);terminal.fds[3][0]=U64-1
    corrupt=bytearray(state);corrupt[24]=1
    specs={
      'wrong-minimum-register':('vfs_dupfd_syscalls','decode_min_at:u64 = const() {"value":40}','decode_min_at:u64 = const() {"value":32}',saved(0,3),state),
      'full-width-fd':('vfs_dupfd_syscalls','decode_fd:u64 = bit.and(decode_rawfd,decode_mask)','decode_fd:u64 = bit.or(decode_rawfd,decode_rawfd)',saved(HIGH,3),state),
      'full-width-minimum':('vfs_dupfd_syscalls','decode_min:u64 = bit.and(decode_rawmin,decode_mask)','decode_min:u64 = bit.or(decode_rawmin,decode_rawmin)',saved(0,HIGH|3),state),
      'full-width-command':('vfs_dupfd_syscalls','command_value:u64 = bit.and(command_raw,command_mask)','command_value:u64 = bit.or(command_raw,command_raw)',saved(0,3,HIGH|1030),state),
      'ignore-minimum':('df_find_free','  jump loop(start_s,start_min)','  ignored_zero:u64 = const() {"value":0}\n  jump loop(start_s,ignored_zero)',saved(0,3),state),
      'invalid-source-precedence':('df_plan','branch start_covered source(start_r,start_s,start_fd,start_min,start_clo) badfd(start_r)','branch start_covered source(start_r,start_s,start_fd,start_min,start_clo) invalid(start_r)',saved(8,8),state),
      'invalid-minimum-becomes-full':('df_plan','minimum_inside:bool = compare.lt(minimum_value,minimum_limit)','minimum_inside:bool = const() {"value":true}',saved(0,8),state),
      'omit-cloexec':('vfs_dupfd_syscalls','command_flag:u64 = select(command_tagged,command_one,command_dup)','command_flag:u64 = select(command_tagged,command_dup,command_dup)',saved(0,3,1030),state),
      'force-cloexec-on-plain':('vfs_dupfd_syscalls','command_flag:u64 = select(command_tagged,command_one,command_dup)','command_flag:u64 = select(command_tagged,command_one,command_one)',saved(0,3),state),
      'omit-ofd-reference':('df_publish','fields_modified:u64 = select(fields_closing,fields_removed,fields_added)','fields_modified:u64 = select(fields_closing,fields_refs,fields_refs)',saved(0,3),state),
      'omit-ofd-epoch':('df_publish','fields_nextog:u64 = int.add.wrap(fields_og,fields_one)','fields_nextog:u64 = bit.or(fields_og,fields_og)',saved(0,3),state),
      'reset-shared-cursor':('df_publish','fields_newcursor:u64 = select(fields_zero_cursor,fields_zero,fields_cursor)','fields_newcursor:u64 = select(fields_zero_cursor,fields_zero,fields_zero)',saved(0,3),state),
      'ignore-fd-headroom':('df_plan','capacity_room:bool = compare.lt(capacity_generation,capacity_max)','capacity_room:bool = const() {"value":true}',saved(0,3),terminal.encode()),
      'ignore-ofd-headroom':('df_plan','record_room:bool = compare.lt(record_epoch,record_max)','record_room:bool = const() {"value":true}',saved(0,3),tail.encode()),
      'skip-canonical-validation':('vfs_dupfd_syscalls','validate_good:bool = call(validate_s) {"function":"lc_state_valid"}','validate_good:bool = const() {"value":true}',saved(0,3),bytes(corrupt)),
      'write-inode-tail':('vfs_dupfd_syscalls','block publish(publish_q:readbuf,publish_r:mutbuf,publish_s:mutbuf)\n','block publish(publish_q:readbuf,publish_r:mutbuf,publish_s:mutbuf)\n  bad_at:usize = const() {"value":8991}\n  bad_byte:u8 = const() {"value":1}\n  _ = buffer.store(publish_s,bad_at,bad_byte)\n',saved(0,3),state),
    }
    result={}
    for name,(function,old_text,new_text,q,s)in specs.items():
        part=parts[function];assert part.count(old_text)==1,(name,old_text)
        altered=whole.replace(part,part.replace(old_text,new_text));assert altered!=whole
        result[name]=(altered.encode(),q,s)
    return result


def guards(fn):
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));libc=C.CDLL(None,use_errno=True);page=mmap.PAGESIZE
    libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
    class Buffer:
        def __init__(self,data,readonly,start):
            self.size=len(data);pages=max(1,(self.size+page-1)//page);self.extent=(pages+2)*page
            self.map=mmap.mmap(-1,self.extent);self.base=C.addressof(C.c_char.from_buffer(self.map))
            self.ptr=self.base+page if start else self.base+(pages+1)*page-self.size
            assert libc.mprotect(self.base,page,0)==0 and libc.mprotect(self.base+(pages+1)*page,page,0)==0
            if data:C.memmove(self.ptr,data,len(data))
            if readonly:assert libc.mprotect(self.base+page,pages*page,mmap.PROT_READ)==0
        def read(self):return C.string_at(self.ptr,self.size)
        def close(self):
            assert libc.mprotect(self.base,self.extent,mmap.PROT_READ|mmap.PROT_WRITE)==0;self.map.close()
    cases=((1,0,3,False,False),(3,1,6,True,False),(255,0,0,False,False),(1,8,8,True,False),
        (1,0,8,False,False),(9,3,1,True,False),(1,0,3,False,'fd'),(1,0,3,True,'ofd'))
    calls=0
    for start in(False,True):
        for mask,fd,minimum,clo,exhaust in cases:
            model=layout(mask,True)
            if exhaust=='fd':model.fds[3][0]=U64-1
            if exhaust=='ofd':model.ofds[0][0]=U64
            before=model.encode();answer=model.dupfd(fd,minimum,clo);after=model.encode();q=saved(fd,minimum,1030 if clo else 0)
            buffers=[Buffer(q,True,start),Buffer(FILL,False,start),Buffer(before,before==after,start)]
            try:
                assert fn(*(part for b in buffers for part in(b.ptr,b.size)))==0
                assert buffers[0].read()==q and buffers[1].read()==normalized(answer)and buffers[2].read()==after
                calls+=1
            finally:
                for b in buffers:b.close()
    inode_calls=0
    for mask,fd,minimum,clo,_ in cases:
        model=layout(mask,True);before=model.encode();answer=model.dupfd(fd,minimum,clo)
        extent=5*page;mapping=mmap.mmap(-1,extent);base=C.addressof(C.c_char.from_buffer(mapping));ptr=base+page-768
        C.memmove(ptr,before,len(before));q=Buffer(saved(fd,minimum,1030 if clo else 0),True,False);r=Buffer(FILL,False,False)
        assert libc.mprotect(base+page,4*page,mmap.PROT_READ)==0
        try:
            assert fn(q.ptr,128,r.ptr,96,ptr,8992)==0
            assert q.read()==saved(fd,minimum,1030 if clo else 0)and r.read()==normalized(answer)and C.string_at(ptr,8992)==model.encode()
            inode_calls+=1
        finally:
            assert libc.mprotect(base,extent,mmap.PROT_READ|mmap.PROT_WRITE)==0;mapping.close();q.close();r.close()
    dead=Buffer(b'',True,False)
    try:
        for lengths in((127,96,8992),(128,95,8992),(128,96,8991),(128,96,9024)):
            assert fn(*(part for length in lengths for part in(dead.ptr,length)))==1
        q=Buffer(old.saved(HIGH|72)[:8],True,False)
        try:assert fn(q.ptr,128,dead.ptr,96,dead.ptr,8992)==1
        finally:q.close()
        q=Buffer(old.saved(72,0,3),True,False);r=Buffer(FILL,False,False)
        try:assert fn(q.ptr,128,r.ptr,96,dead.ptr,8992)==0 and r.read()==normalized(-95)
        finally:q.close();r.close()
    finally:dead.close()
    return dict(status='PASS',exact_start_end_calls=calls,read_only_inode_suffix_calls=inode_calls,
        inaccessible_shape_preflights=4,unsupported_number_only_word0_readable=1,unsupported_command_state_inaccessible=1)


def linux_child():
    assert sys.platform=='linux'and os.uname().machine=='x86_64';raw=setter.raw_syscall();rows=[]
    old_limit=resource.getrlimit(resource.RLIMIT_NOFILE)
    for fd in range(3,40):assert raw(72,fd,1,0)==-9
    reserve=os.open('/dev/null',os.O_RDWR)
    with tempfile.TemporaryFile()as file:
        file.write(b'abcdefghijklmnopqrstuvwxyz');file.flush()
        backing=raw(72,file.fileno(),1030,64);assert backing>=64
    for fd in range(3,32):os.dup2(reserve,fd)
    resource.setrlimit(resource.RLIMIT_NOFILE,(40,old_limit[1]))
    def source_fd(fd):
        low=fd&0xffffffff
        return(fd&~0xffffffff)|(32+low if low<8 else 0xffffffff)
    def minimum_fd(value):
        low=value&0xffffffff
        return(value&~0xffffffff)|((low+32)&0xffffffff if low<0x80000000 else low)
    try:
        for mask in(1,3,9,0x55,0xaa,0xfe,0xff,0x80):
            for fd in range(8):
                raw(3,32+fd)
                if mask&(1<<fd):
                    assert raw(292,backing,32+fd,0)==32+fd
                    assert raw(72,32+fd,2,fd&1)==0
            assert raw(8,backing,17,0)==17
            for fd in range(10):
                for minimum in(0,1,2,3,6,7,8,9,0x80000000,0xffffffff):
                    for command in(0,1030):
                        model=layout(mask,True);wanted=model.dupfd(fd,minimum,command==1030)
                        rawfd=HIGH|fd;rawmin=HIGH|minimum;rawcmd=HIGH|command
                        result=raw(72,source_fd(rawfd),rawcmd,minimum_fd(rawmin));value=result-32 if result>=0 else result
                        assert value==wanted,(mask,fd,minimum,command,value,wanted)
                        if value>=0:
                            assert raw(72,result,1,0)==int(command==1030)
                            assert raw(8,result,0,1)==17
                            assert raw(72,32+fd,1,0)==fd&1
                            assert raw(3,result)==0
                        rows.append(dict(mask=mask,fd=rawfd,minimum=rawmin,command=rawcmd,result=value))
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE,old_limit)
        for fd in range(3,40):raw(3,fd)
        assert raw(3,backing)==0
    print(json.dumps(dict(status='PASS',linux_release=os.uname().release,matching_raw_calls=len(rows),
        reserved_low_descriptors=32,private_capacity=8,linux_limit=40,descriptor_mapping={str(i):32+i for i in range(8)},
        shared_cursor_observed=True,source_flags_preserved=True,rows=rows,full_linux_acceptance='HOLD'),sort_keys=True))


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--compiler',type=Path);ap.add_argument('--output',type=Path)
    ap.add_argument('--guard-worker',type=Path);ap.add_argument('--linux-child',action='store_true');args=ap.parse_args()
    if args.guard_worker:print(json.dumps(guards(load(args.guard_worker))));return
    if args.linux_child:linux_child();return
    if not args.compiler or not args.output:ap.error('--compiler and --output required')
    compiler=args.compiler.resolve();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    assert sha(compiler.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    subjects={'prefix':ROOT/'src/vfs_fd_fcntl.hepta','flags':ROOT/'src/vfs_fd_flags_sidecar.hepta',
        'owner':ROOT/'src/vfs_open_owner.hepta','install':ROOT/'src/vfs_fd_lifecycle.hepta',
        'dup':ROOT/'src/vfs_fd_duplicate_lowest.hepta','close':ROOT/'src/vfs_fd_final_close.hepta','ram':ROOT/'src/vfs_ram_file.hepta'}
    paths={SOURCE,FCNTL,LIFECYCLE,*subjects.values(),compiler,ROOT/'compatibility/hia-toolchain-lock.json',
        ROOT/'tools/vfs_native_dupfd_syscalls.mk'}
    paths.update(Path(m.__file__).resolve()for m in tuple(sys.modules.values())if getattr(m,'__file__',None)and Path(m.__file__).resolve().is_relative_to(ROOT))
    frozen={str(p):sha(p.read_bytes())for p in sorted(paths)}
    for path in paths:
        if path.is_relative_to(ROOT):
            target=out/'inputs'/path.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(path.read_bytes())
    def tools():
        paths={'python':Path(sys.executable).resolve(),**{name:Path(shutil.which(name)).resolve()for name in('ld','nm','objdump')}}
        return{name:dict(path=str(p),sha256=sha(p.read_bytes()))for name,p in paths.items()}
    execution=tools();report=dict(schema='heptakernel.native-vfs-dupfd-syscalls.v1',status='FAIL',inputs=frozen,
        execution_tools=execution,source_binding=binding(),controls={},full_linux_acceptance='HOLD')
    def build(data,name):
        obj=out/(name+'.o');lib=out/(name+'.so');native=compile_hia(compiler,data);assert native==compile_hia(compiler,data)
        obj.write_bytes(native);(out/(name+'.hepta')).write_bytes(data)
        subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','-o',str(lib),str(obj)],check=True)
        assert not subprocess.check_output(['nm','-u',obj]).strip()and text_bytes(obj)==text_bytes(lib)
        return load(lib),dict(source_sha256=sha(data),object_sha256=sha(native),shared_sha256=sha(lib.read_bytes()),
            text_sha256=sha(text_bytes(obj)),text_bytes=len(text_bytes(obj)),empty_PATH_identical_compiles=2,shared_text_identical=True)
    try:
        source=SOURCE.read_bytes();fn,meta=build(source,'dupfd');old_fcntl,fcmeta=build(FCNTL.read_bytes(),'original-fcntl');lc,lcmeta=build(LIFECYCLE.read_bytes(),'original-lifecycle')
        funcs={};metadata={}
        for name,path in subjects.items():funcs[name],metadata[name]=build(path.read_bytes(),'original-'+name)
        report.update(native=meta,original_fcntl=fcmeta,original_lifecycle=lcmeta,originals=metadata,
            campaign=campaign(fn,funcs['prefix'],lc,old_fcntl,funcs,funcs['flags']),lifecycle=lifecycle_history(fn,funcs))
        print('native exhaustive states and original owners PASS',flush=True)
        for name,command in(('guards',[sys.executable,'-I','-S','-B',__file__,'--guard-worker',str(out/'dupfd.so')]),
            ('linux_reference',[sys.executable,'-I','-S','-B',__file__,'--linux-child'])):
            result=subprocess.run(command,capture_output=True,text=True,timeout=40)
            (out/(name+'.stdout')).write_text(result.stdout);(out/(name+'.stderr')).write_text(result.stderr)
            assert result.returncode==0,(name,result.returncode,result.stderr)
            report[name]=json.loads(result.stdout)
        for name,(changed,q,state)in mutations(source).items():
            mutant,meta=build(changed,'control-'+name);assert meta['text_sha256']!=report['native']['text_sha256']
            expected=invoke(fn,q,FILL,state);actual=invoke(mutant,q,FILL,state);assert actual!=expected,name
            report['controls'][name]=dict(status='DETECTED',normal_native_return=True,native=meta,
                expected_result=old.signed(get(expected[1])),actual_result=old.signed(get(actual[1])),
                expected_state_sha256=sha(expected[2]),actual_state_sha256=sha(actual[2]))
        assert frozen=={str(p):sha(p.read_bytes())for p in sorted(paths)}and execution==tools()
        report.update(status='PASS',all_inputs_reread=True)
    finally:(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=report['status'],campaign=report['campaign'],lifecycle_calls=report['lifecycle']['calls'],
        guards=report['guards'],controls=len(report['controls']),linux_calls=report['linux_reference']['matching_raw_calls'])),flush=True)

if __name__=='__main__':main()
