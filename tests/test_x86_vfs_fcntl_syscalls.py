#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native saved-register F_SETFD with Linux, lifecycle and protected-memory checks."""
from __future__ import annotations
import argparse
import ctypes as C
import errno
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
import test_x86_vfs_scalar_syscalls as old
import test_guest_open_native as lifecycle
from test_guest_open_seek_native import Model
from test_pmm_multi_arena import compile_hia,text_bytes
from vfs_fcntl_syscall_support import SOURCE,SCALAR,binding,bodies
from test_x86_vfs_syscall_frame import sha
get,signed,words=old.get,old.signed,old.words
U64=old.U64;HIGH=old.HIGH;FILL=old.FILL


def saved(fd=0,command=2,argument=0,nr=72):return old.saved(nr,fd,command,argument)


def original(flags,scalar,q,r,s):
    if (len(q),len(r),len(s))!=(128,96,8992):return 1,r,s
    nr,fd,cmd,arg=(get(q,at)for at in (0,24,32,40))
    if nr!=72 or cmd&0xffffffff!=2:return old.invoke(scalar,q,r,s)
    fd&=0xffffffff;generation=get(s,fd*32)if fd<8 else 0
    code,reply,prefix=old.invoke(flags,words(1,fd,generation,arg,8),r[:24],s[:384])
    answer=-5 if code else signed(get(reply,8)) if get(reply,8) else get(reply,16)
    return 0,old.normalized(answer),prefix+s[384:]


def layout(kind=0,flags=0):
    model=Model()
    if kind>=1:model.operate(0,1,3,clo=flags)
    if kind>=2:model.operate(1,0)
    if kind>=3:
        for i in range(2,8):model.operate(0,1+i%2,1+i%3,append=1024 if i%2 else 0,clo=i%2)
    return model


def expect_set(model,fd,arg):
    low=fd&0xffffffff
    if low>=8 or model.fds[low][1] is None:return -9
    model.fds[low][2]=bool(arg&1)
    return 0


def campaign(fn,flags,scalar):
    groups={};calls=0
    def check(q,state,kind,wanted=None):
        nonlocal calls
        baseline=original(flags,scalar,q,FILL,state)
        if wanted is not None:assert baseline==wanted,('original native / independent model',kind)
        actual=old.invoke(fn,q,FILL,state);assert actual==baseline,(kind,q.hex(),actual[0],signed(get(actual[1])))
        groups[kind]=groups.get(kind,0)+1;calls+=1
        return actual
    args=(0,1,2,3,U64,U64-1,1<<31,(1<<31)|1,1<<32,(1<<32)|1,1<<63,(1<<63)|1,HIGH,HIGH|1,HIGH|2,HIGH|3)
    descriptors=(0,1,2,7,8,9,U64,HIGH,HIGH|1,HIGH|7,HIGH|8,(1<<32)|2)
    for kind in range(4):
        for clo in (0,1):
            for fd in descriptors:
                for cmd in (2,HIGH|2):
                    for arg in args:
                        model=layout(kind,clo);before=model.encode();value=expect_set(model,fd,arg)
                        actual=check(saved(fd,cmd,arg),before,'setfd-register-boundaries',(0,old.normalized(value),model.encode()))
                        low=fd&0xffffffff
                        if value==0:
                            at=264+16*low
                            assert actual[2][:at]==before[:at] and actual[2][at+8:]==before[at+8:]
                            assert get(actual[2],at)==arg&1
    # Preserve every prior scalar branch except command 2, which is now added.
    for q,r,s,wanted,kind in old.directed():
        if len(q)==128 and get(q)==72 and get(q,32)&0xffffffff==2:continue
        actual=old.invoke(fn,q,r,s);baseline=old.invoke(scalar,q,r,s)
        assert actual==baseline==wanted,('delegation',kind)
        groups['delegated-'+kind]=groups.get('delegated-'+kind,0)+1;calls+=1
    # Integrity refusals retain the exact existing flags-owner boundary. Its
    # complete request and result are compared, including corrupted generations.
    base=layout(3,1).encode()
    for fd in (0,1,7):
        for offset in (fd*32,fd*32+8,fd*32+16,fd*32+24,256+fd*16,264+fd*16):
            for corruption in (1,0x80):
                altered=bytearray(base);altered[offset]^=corruption
                actual=check(saved(fd,2,1),bytes(altered),'target-integrity')
                if signed(get(actual[1]))<0:assert actual[2]==bytes(altered)
    rng=random.Random(2026120772)
    for _ in range(128):
        # F_SETFD deliberately validates only the addressed FD/sidecar. Every
        # unrelated OFD/inode/exec-tail byte must stay unread and unchanged.
        model=layout(3,rng.randrange(2));before=model.encode();tail=rng.randbytes(8992-384)
        before=before[:384]+tail;fd=rng.choice((0,1,7,HIGH,HIGH|7,8));arg=rng.getrandbits(64)
        expected=bytearray(before);low=fd&0xffffffff
        value=0 if low<8 else -9
        if not value:struct.pack_into('<Q',expected,264+16*low,arg&1)
        check(saved(fd,HIGH|2,arg),before,'unread-state-tail',(0,old.normalized(value),bytes(expected)))
    return dict(calls=calls,groups=groups)


def lifecycle_history(fn,funcs):
    model=Model();state=model.encode();rows=[]
    def owner(op,arg,extra=0,clo=0):
        nonlocal state
        before=state;value,after,user,_=lifecycle.compose(funcs,before,op,arg,extra,clo=clo)
        expected,_=model.operate(op,arg,extra,clo=clo)
        assert (value,after)==(expected,model.encode())
        state=after;rows.append(dict(kind='original-native-lifecycle',operation=op,argument=arg,result=value,before_sha256=sha(before),after_sha256=sha(after)))
        return value
    def setter(fd,arg):
        nonlocal state
        before=state;value=expect_set(model,fd,arg);actual=old.invoke(fn,saved(fd,HIGH|2,arg),FILL,before)
        assert actual==(0,old.normalized(value),model.encode())
        state=actual[2];rows.append(dict(kind='native-setfd',fd=fd,argument=arg,result=value,before_sha256=sha(before),after_sha256=sha(state)))
    def getter(fd,wanted):
        actual=old.invoke(fn,saved(fd,1,U64),FILL,state)
        assert actual==(0,old.normalized(wanted),state)
        rows.append(dict(kind='native-getfd',fd=fd,result=wanted,state_sha256=sha(state)))
    assert owner(0,1,3)==0;setter(0,HIGH|1);assert owner(1,HIGH)==1
    getter(0,1);getter(1,0);setter(1,1);setter(0,HIGH|2);getter(0,0);getter(1,1)
    assert owner(2,HIGH|1)==0;getter(1,-9);setter(1,1)
    assert owner(0,2,3)==1;getter(1,0);setter(1,U64);getter(1,1)
    assert owner(2,0)==0;assert owner(0,1,1)==0;getter(0,0);getter(1,1)
    assert owner(2,1)==0;assert owner(2,0)==0;setter(0,1);getter(0,-9)
    assert all(x[1]is None for x in model.fds+model.ofds)
    return dict(status='PASS',calls=len(rows),history=rows,final_state_sha256=sha(state),actual_native_close_dup_reuse=True)


def raw_syscall():
    libc=C.CDLL(None,use_errno=True);function=libc.syscall;function.restype=C.c_long
    def raw(nr,*args):
        C.set_errno(0);result=function(C.c_long(nr),*(C.c_ulonglong(a&U64)for a in args))
        return -C.get_errno()if result==-1 else result
    return raw


def exec_child(descriptors):
    raw=raw_syscall();got=[raw(72,fd,1,0)for fd in descriptors]
    assert got==[-9,0,-9],got
    buffer=C.create_string_buffer(b'ZZZZ',4);n=raw(0,descriptors[1],C.addressof(buffer),3)
    assert n==3 and buffer.raw==b'abcZ'
    print(json.dumps(dict(status='PASS',pid=os.getpid(),flags=got,read_result=n,read_hex=buffer.raw.hex(),descriptors=descriptors)))


def linux_reference(fn):
    assert sys.platform=='linux' and os.uname().machine=='x86_64'
    raw=raw_syscall();owned=[];rows=[];model=layout(2,0);state=model.encode()
    with tempfile.TemporaryFile()as backing,tempfile.TemporaryFile()as other:
        backing.write(b'abcdef');backing.seek(0);other.write(b'XYZ');other.seek(0)
        try:
            for fd,minimum in ((backing.fileno(),32),(backing.fileno(),33),(other.fileno(),34)):
                duplicate=raw(72,fd,0,minimum);assert duplicate>=minimum;owned.append(duplicate)
            assert len(set(owned))==3
            # F_DUPFD aliases share the original description but start with
            # independent cleared descriptor flags, just like native dup.
            assert [raw(72,fd,1,0)for fd in owned]==[0,0,0]
            arguments=[0,1,2,3,U64,U64-1,HIGH,HIGH|1,(1<<32)|2,(1<<32)|3,1<<63,(1<<63)|1]
            rng=random.Random(20261207720);arguments+= [rng.getrandbits(64)for _ in range(52)]
            for index,arg in enumerate(arguments):
                alias=index%2;command=2|(HIGH if index%3 else 0);abstract=alias|(HIGH if index%4 else 0);physical=owned[alias]|(abstract&~0xffffffff)
                before=state;want=expect_set(model,abstract,arg)
                actual=old.invoke(fn,saved(abstract,command,arg),FILL,before);got=raw(72,physical,command,arg)
                assert got==want==0 and actual==(0,old.normalized(got),model.encode());state=actual[2]
                native_flags=[];linux_flags=[]
                for a in (0,1):
                    result=old.invoke(fn,saved(a,1,U64),FILL,state);linux_value=raw(72,owned[a]|HIGH,HIGH|1,U64)
                    assert result==(0,old.normalized(linux_value),state);native_flags.append(get(result[1]));linux_flags.append(linux_value)
                rows.append(dict(fd=abstract,command=command,argument=arg,result=got,flags=native_flags,state_sha256=sha(state)))
            # Invalid low-u32 FDs fail even when the ignored upper half is set.
            for abstract in (8,U64,HIGH|8):
                actual=old.invoke(fn,saved(abstract,HIGH|2,U64),FILL,state);got=raw(72,HIGH|0xffffffff,HIGH|2,U64)
                assert got==-9 and actual==(0,old.normalized(got),state)
            # Prepare a real exec with a marked original, cleared dup alias and
            # marked independent file, using raw F_SETFD rather than Python's
            # implicit non-inheritable descriptor defaults.
            for fd,arg in ((owned[0],HIGH|1),(owned[1],1),(owned[1],HIGH|2),(owned[2],U64)):
                assert raw(72,fd|HIGH,HIGH|2,arg)==0
            before_flags=[raw(72,fd,1,0)for fd in owned];assert before_flags==[1,0,1]
            missing=C.create_string_buffer(b'/this-path-is-not-present/heptakernel-fcntl-exec')
            failed_exec=raw(59,C.addressof(missing),0,0);assert failed_exec==-errno.ENOENT
            assert [raw(72,fd,1,0)for fd in owned]==before_flags
            command=[sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),'--linux-exec-child',','.join(map(str,owned))]
            child=subprocess.run(command,close_fds=False,capture_output=True,text=True,timeout=20)
            assert child.returncode==0,(child.returncode,child.stderr)
            receipt=json.loads(child.stdout);assert receipt['pid']!=os.getpid()
            assert [raw(72,fd,1,0)for fd in owned]==before_flags
            assert os.lseek(owned[0],0,os.SEEK_CUR)==os.lseek(owned[1],0,os.SEEK_CUR)==3
            # Closing the marked descriptor and duplicating into its number
            # creates a fresh non-CLOEXEC lifetime; old flags do not leak.
            released=owned[0];assert raw(3,released)==0;owned[0]=-1
            reused=raw(72,backing.fileno(),0,released);assert reused==released;owned[0]=reused
            assert raw(72,reused,1,0)==0 and raw(72,owned[1],1,0)==0
            return dict(status='PASS',architecture=os.uname().machine,release=os.uname().release,
                        matched_setfd_calls=len(rows),matched_getfd_calls=2*len(rows),invalid_fd_calls=3,history=rows,
                        actual_successful_execs=1,actual_failed_execs=1,failed_exec_result=failed_exec,pre_exec_flags=before_flags,
                        child=receipt,close_fds=False,child_command=command,actual_descriptor_reuse=True,reused_flags=0)
        finally:
            for fd in owned:
                if fd>=0:os.close(fd)


def mutations(source):
    whole=source.decode();setter=bodies(whole)['fc_setfd'];state=layout(3,0).encode()
    corrupt=bytearray(state);corrupt[256]^=1
    specs={
      'wrong-argument-register':('setfd_arg_at:usize = const() {"value":40}','setfd_arg_at:usize = const() {"value":32}',saved(0,2,1),state,True),
      'wrong-fd-register':('saved_d24:usize = const() {"value":24}','saved_d24:usize = const() {"value":32}',saved(0,2,1),state,True),
      'stale-generation':('saved_gen:u64 = call(gt,saved_offset) {"function":"vf_read_table_u64"}','saved_gen:u64 = const() {"value":0}',saved(0,2,1),state,True),
      'getter-instead-of-setter':('saved_op:u64 = const() {"value":1}','saved_op:u64 = const() {"value":0}',saved(0,2,1),state,True),
      'full-width-command':('cmd_mask:u64 = const() {"value":4294967295}','cmd_mask:u64 = const() {"value":18446744073709551615}',saved(0,HIGH|2,1),state,False),
      'full-width-fd':('saved_mask:u64 = const() {"value":4294967295}','saved_mask:u64 = const() {"value":18446744073709551615}',saved(HIGH,2,1),state,True),
      'unmasked-argument':('mask:u64 = const() {"value":1}','mask:u64 = const() {"value":18446744073709551615}',saved(0,2,HIGH|1),state,True),
      'skip-sidecar-identity':('branch okay action(fr,ft,fop,fa,ff,old) malformed(fr)','jump action(fr,ft,fop,fa,ff,old)',saved(0,2,1),bytes(corrupt),True),
      'write-unrelated-tail':('block setting(setting_q:readbuf,setting_r:mutbuf,setting_s:mutbuf)\n','block setting(setting_q:readbuf,setting_r:mutbuf,setting_s:mutbuf)\n  wrong_tail:usize = const() {"value":8991}\n  wrong_byte:u8 = const() {"value":1}\n  _ = buffer.store(setting_s,wrong_tail,wrong_byte)\n',saved(0,2,1),state,False),
    }
    out={}
    for name,(before,after,q,s,only_setter)in specs.items():
        subject=setter if only_setter else whole;assert subject.count(before)==1,(name,before)
        changed=subject.replace(before,after)
        if only_setter:changed=whole.replace(setter,changed)
        out[name]=(changed.encode(),q,s)
    return out


def guards(fn):
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));libc=C.CDLL(None,use_errno=True)
    libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int;page=mmap.PAGESIZE
    class Buffer:
        def __init__(self,data,readonly=False,start=False):
            self.n=len(data);pages=max(1,(self.n+page-1)//page);self.total=(pages+2)*page
            self.map=mmap.mmap(-1,self.total);self.base=C.addressof(C.c_char.from_buffer(self.map))
            self.ptr=self.base+page if start else self.base+(pages+1)*page-self.n
            assert libc.mprotect(self.base,page,0)==0 and libc.mprotect(self.base+(pages+1)*page,page,0)==0
            if data:C.memmove(self.ptr,data,self.n)
            if readonly:assert libc.mprotect(self.base+page,pages*page,mmap.PROT_READ)==0
        def read(self):return C.string_at(self.ptr,self.n)
        def close(self):
            assert libc.mprotect(self.base,self.total,mmap.PROT_READ|mmap.PROT_WRITE)==0;self.map.close()
    boundary=0
    for start in (False,True):
        for fd,arg in ((0,1),(1,1),(7,U64),(HIGH,HIGH|1),(HIGH|7,HIGH|2),(8,1),(U64,U64)):
            model=layout(3,0);before=model.encode();value=expect_set(model,fd,arg);after=model.encode()
            buffers=[Buffer(saved(fd,HIGH|2,arg),True,start),Buffer(FILL,False,start),Buffer(before,value<0,start)]
            try:
                assert fn(*(v for b in buffers for v in (b.ptr,b.n)))==0
                assert buffers[0].read()==saved(fd,HIGH|2,arg) and buffers[1].read()==old.normalized(value) and buffers[2].read()==after
                boundary+=1
            finally:
                for b in buffers:b.close()
    mapping=mmap.mmap(-1,5*page);base=C.addressof(C.c_char.from_buffer(mapping));ptr=base+page-384
    assert libc.mprotect(base+page,4*page,0)==0;tail_calls=0
    try:
        for fd,arg in ((0,1),(1,1),(7,1),(HIGH,0),(HIGH|7,U64),(0,0),(7,2)):
            model=layout(3,0);state=model.encode();C.memmove(ptr,state[:384],384);value=expect_set(model,fd,arg)
            q=Buffer(saved(fd,HIGH|2,arg),True);r=Buffer(FILL)
            try:
                assert fn(q.ptr,128,r.ptr,96,ptr,8992)==0
                assert r.read()==old.normalized(value) and C.string_at(ptr,384)==model.encode()[:384]
                tail_calls+=1
            finally:q.close();r.close()
        # Refused fd and unrelated command do not require a single state byte.
        for qbytes,want in ((saved(8,2,1),-9),(saved(U64,2,1),-9),(saved(0,99,1),-95)):
            q=Buffer(qbytes,True);r=Buffer(FILL)
            try:
                assert fn(q.ptr,128,r.ptr,96,base+page,8992)==0 and r.read()==old.normalized(want);tail_calls+=1
            finally:q.close();r.close()
        for qn,rn,sn in ((127,96,8992),(128,95,8992),(128,96,8991),(128,96,9024)):
            assert fn(base+page,qn,base+page,rn,base+page,sn)==1
    finally:
        assert libc.mprotect(base,5*page,mmap.PROT_READ|mmap.PROT_WRITE)==0;mapping.close()
    return dict(status='PASS',exact_start_end_calls=boundary,inaccessible_tail_and_state_calls=tail_calls,
                inaccessible_shape_preflights=4,unread_tail_bytes=8608,read_only_saved_registers=True)


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--compiler',type=Path);ap.add_argument('--output',type=Path)
    ap.add_argument('--guard-worker',type=Path);ap.add_argument('--linux-exec-child');a=ap.parse_args()
    if a.guard_worker:print(json.dumps(guards(old.load(a.guard_worker))));return
    if a.linux_exec_child:exec_child(list(map(int,a.linux_exec_child.split(','))));return
    if not a.compiler or not a.output:ap.error('--compiler and --output required')
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False);compiler=a.compiler.resolve()
    assert sha(compiler.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_text())['compiler_sha256']
    paths={SOURCE,SCALAR,ROOT/'src/vfs_fd_flags_sidecar.hepta',compiler,ROOT/'tests/vfs_fcntl_syscall_support.py',
           ROOT/'compatibility/hia-toolchain-lock.json',ROOT/'tools/vfs_native_fcntl_syscalls.mk'}
    paths.update(ROOT/'src'/(name+'.hepta')for name in ('vfs_open_owner','vfs_fd_lifecycle','vfs_fd_duplicate_lowest','vfs_fd_final_close'))
    paths.update(Path(m.__file__).resolve()for m in tuple(sys.modules.values())if getattr(m,'__file__',None)and Path(m.__file__).resolve().is_relative_to(ROOT))
    inputs={str(p):sha(p.read_bytes())for p in sorted(paths)}
    for p in sorted(paths):
        if p.is_relative_to(ROOT):
            target=out/'inputs'/p.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(p.read_bytes())
    def identities():
        programs={'python':Path(sys.executable).resolve(),**{name:Path(shutil.which(name)).resolve()for name in ('ld','nm','objdump')}}
        return {name:dict(path=str(path),sha256=sha(path.read_bytes()))for name,path in programs.items()}
    execution=identities()
    report=dict(schema='heptakernel.native-vfs-fcntl-syscalls.v1',status='FAIL',full_linux_acceptance='HOLD',source_binding=binding(),inputs=inputs,execution_tools=execution,controls={})
    def build(source,label):
        obj=out/(label+'.o');lib=out/(label+'.so');data=compile_hia(compiler,source);assert data==compile_hia(compiler,source)
        (out/(label+'.hepta')).write_bytes(source);obj.write_bytes(data)
        subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','-o',str(lib),str(obj)],check=True)
        assert not subprocess.check_output(['nm','-u',obj]).strip() and text_bytes(obj)==text_bytes(lib)
        return old.load(lib),dict(source_sha256=sha(source),object_sha256=sha(data),text_sha256=sha(text_bytes(obj)),text_bytes=len(text_bytes(obj)),shared_sha256=sha(lib.read_bytes()),empty_PATH_identical_compiles=2,loaded_text_identical=True)
    try:
        source=SOURCE.read_bytes();fn,meta=build(source,'fcntl');flags,flags_meta=build((ROOT/'src/vfs_fd_flags_sidecar.hepta').read_bytes(),'original-flags');scalar,scalar_meta=build(SCALAR.read_bytes(),'original-scalar')
        report.update(native=meta,original_flags=flags_meta,original_scalar=scalar_meta,campaign=campaign(fn,flags,scalar))
        funcs={}
        for name,filename in (('owner','vfs_open_owner'),('install','vfs_fd_lifecycle'),('dup','vfs_fd_duplicate_lowest'),('close','vfs_fd_final_close')):
            funcs[name],metadata=build((ROOT/'src'/ (filename+'.hepta')).read_bytes(),'lifecycle-'+name)
            report.setdefault('lifecycle_objects',{})[name]=metadata
        report['lifecycle']=lifecycle_history(fn,funcs);report['linux_reference']=linux_reference(fn)
        result=subprocess.run([sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),'--guard-worker',str(out/'fcntl.so')],capture_output=True,text=True,timeout=30)
        (out/'guard.stdout').write_text(result.stdout);(out/'guard.stderr').write_text(result.stderr)
        assert result.returncode==0,(result.returncode,result.stderr);report['guards']=json.loads(result.stdout)
        for name,(changed,q,state)in mutations(source).items():
            mutant,metadata=build(changed,'control-'+name);assert metadata['text_sha256']!=meta['text_sha256']
            wanted=original(flags,scalar,q,FILL,state);actual=old.invoke(mutant,q,FILL,state);assert actual!=wanted,name
            report['controls'][name]=dict(status='DETECTED',native=metadata,normal_return=True,actual_result=signed(get(actual[1])),expected_result=signed(get(wanted[1])),state_changed=actual[2]!=state,
                                           actual_state_sha256=sha(actual[2]),expected_state_sha256=sha(wanted[2]))
        assert inputs=={str(p):sha(p.read_bytes())for p in sorted(paths)}
        assert execution==identities()
        report.update(status='PASS',all_inputs_reread=True)
    finally:(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=report['status'],calls=report['campaign']['calls'],lifecycle=report['lifecycle']['calls'],controls=len(report['controls']),guards=report['guards'],linux_setfd=report['linux_reference']['matched_setfd_calls'])))
if __name__=='__main__':main()
