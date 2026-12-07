#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent O_TRUNC graph model, compound native publication and Linux ordering."""
import copy
import ctypes as C
import hashlib
import json
import mmap
import os
from pathlib import Path
import random
import resource
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_guest_open_native import get, invoke, namespace, prepare, put, signed, words
from test_guest_open_replace_native import Model as ReplaceModel, compose as replace_compose, MAX_OFFSET, CLO, HIGH
from test_guest_pio_native import compile_subject
from test_guest_io_native import LOCK, U64

TRUNC, APPEND = 512, 1024


class Model(ReplaceModel):
    def operate(self, op, arg, extra=0, append=0, clo=0, user=b''):
        if op != 0 or not append & TRUNC:
            return super().operate(op, arg, extra, append, clo, user)
        if append not in (TRUNC, TRUNC | APPEND): return -22, user
        candidate = copy.deepcopy(self)
        result, wanted = ReplaceModel.operate(candidate, 0, arg, extra, append & APPEND, clo, user)
        if result < 0: return result, wanted
        inode = candidate.inodes[arg - 1]
        if inode[1]:
            if inode[0] == U64: return -75, user
            inode[2][:inode[1]] = bytes(inode[1]); inode[1] = 0; inode[0] += 1
        self.fds, self.ofds, self.inodes = candidate.fds, candidate.ofds, candidate.inodes
        return result, wanted


def compose(funcs, before, op, arg, extra=0, append=0, clo=0, user=b''):
    if op != 0 or not append & TRUNC:
        return replace_compose(funcs, before, op, arg, extra, append, clo, user)
    q, rc, plan = prepare(funcs['owner'], before, 11, arg, extra, append, clo)
    if rc or get(plan, 8): return signed(get(plan, 8)), before, user, None
    install_q = words(get(plan, 24), get(plan, 32), 0, get(plan, 40), get(plan, 64))
    code, installed, descriptors = invoke(funcs['install'], install_q, b'?' * 40, before[:256])
    assert code == 0 and get(installed) == 0
    code, truncated, work = invoke(funcs['trunc'], words(5, get(plan, 88), 0), b'?' * 32, plan[96:])
    assert code == 0 and get(truncated) == 0
    tx = words(6) + q[8:] + installed + descriptors + plan[:96] + work + truncated + words(get(plan, 104))
    assert len(tx) == 4600
    rc, response, after = invoke(funcs['owner'], tx, b'?' * 4216, before)
    result = signed(get(response, 8)) if get(response, 8) else get(response, 16)
    assert rc == (2 if result == -5 else 0) and response[24:96] == bytes(72)
    return result, after, user, tx


def check(funcs, model, *args, **kwargs):
    before = model.encode()
    actual, after, user, _ = compose(funcs, before, *args, **kwargs)
    expected, wanted = model.operate(*args, **kwargs)
    assert (actual, after, user) == (expected, model.encode(), wanted), (
        args, kwargs, actual, expected, next((i for i, (a,b) in enumerate(zip(after,model.encode())) if a != b), None))
    if actual < 0: assert after == before
    return actual


def path_open(funcs, before, name=b'alpha\0', flags=2|TRUNC, pointer=0x600020, directory=-100):
    page = bytearray(4096); page[32:32+len(name)] = name
    q = words(directory, flags, pointer, 0x600000) + page
    rc, reply, catalog = invoke(funcs['path'], q + words(1), b'?' * 48, namespace())
    assert rc == 0 and catalog == namespace()
    _, rc, plan = prepare(funcs['owner'], before, 13, get(reply, 8))
    assert rc == 0
    if get(plan, 8): return signed(get(plan, 8)), before
    rc, reply, catalog = invoke(funcs['path'], q, b'?' * 48, namespace())
    assert rc == 0 and catalog == namespace()
    if get(reply, 8): return signed(get(reply, 8)), before
    result, after, _, _ = compose(funcs, before, 0, *get(reply, 16, 4))
    return result, after


def graph_model():
    m = Model(); m.operate(0, 1, 3, 0, 1); m.operate(1, 0); m.operate(0, 1, 1)
    m.operate(0, 2, 3); m.operate(7, 0, 5, 0); m.operate(7, 2, MAX_OFFSET, 0)
    return m


def mixed_campaign(funcs):
    m = graph_model(); calls = 0
    sequence = [(0,1,1,TRUNC,1,b''),(7,0,0,1,0,b''),(7,2,0,1,0,b''),
                (8,0,8,0,0,b''),(5,1,8,0,0,b'?'*8),(0,1,2,TRUNC|APPEND,0,b''),
                (4,5,3,0,0,b'XYZ'),(0,1,3,TRUNC,0,b''),(9,3,2,0,0,b''),
                (0,2,3,TRUNC,0,b''),(0,1,3,TRUNC,0,b'')]
    for args in sequence: check(funcs,m,*args); calls += 1
    rng = random.Random(20261205512)
    for _ in range(520):
        op = rng.choice((0,0,0,1,2,3,4,5,6,7,8,9,10)); fd = rng.randrange(10)
        if op == 0: args=(op,rng.choice((1,2)),rng.choice((1,2,3)),rng.choice((0,APPEND,TRUNC,TRUNC|APPEND)),rng.randrange(2),b'')
        elif op < 3: args=(op,fd,0,0,0,b'')
        elif op == 7: args=(op,fd,rng.choice((0,2,4096,MAX_OFFSET,-1)),rng.randrange(3),0,b'')
        elif op == 8: args=(op,fd,rng.choice((0,2,6,4096,-1)),0,0,b'')
        elif op in (9,10): args=(op,fd|HIGH,rng.randrange(10)|HIGH,rng.choice((0,CLO,1)),0,b'')
        else:
            n=rng.choice((0,1,3,8)); offset=rng.choice((0,2,4095)) if op>=5 else 0
            args=(op,fd,n,offset,0,bytes([rng.randrange(256)])*n)
        check(funcs,m,*args); calls += 1
    return calls


def bounds_campaign(funcs):
    calls=0
    for access in (1,2,3):
        for append in (TRUNC,TRUNC|APPEND):
            for clo in (0,1):
                for old in (0,1,6,4095,4096):
                    for epoch in (1000,U64-1,U64):
                        m=graph_model();m.inodes[0][0]=epoch;m.inodes[0][1]=old;m.inodes[0][2][:]=b'\xa5'*4096
                        before=m.encode();check(funcs,m,0,1,access,append,clo)
                        # Existing descriptions include a dup alias and an independent INT64_MAX cursor.
                        assert m.encode()[384:528]==before[384:528]
                        calls+=1
    for field in ('fd','ofd'):
        for epoch in (U64-1,U64):
            m=graph_model()
            if field=='fd':m.fds[4][0]=epoch
            else:m.ofds[3][0]=epoch
            check(funcs,m,0,1,1,TRUNC);calls+=1
    for flags in (TRUNC|1,TRUNC|CLO,TRUNC|4096):
        m=Model();check(funcs,m,0,1,3,flags);calls+=1
    return calls


def ordering_campaign(funcs):
    calls=0
    for full in (False,True):
        m=Model()
        if full:
            for _ in range(8):m.operate(0,1,3)
        for name,pointer,flags,wanted in (
            (b'alpha\0',0x600020,TRUNC,-24 if full else 0),
            (b'alpha\0',0x600020,2|TRUNC|APPEND|CLO,-24 if full else 0),
            (b'alphb\0',0x600020,2|TRUNC,-24 if full else -2),
            (b'\0',0x600020,2|TRUNC,-24 if full else -2),
            (b'alpha\0',0,2|TRUNC,-24 if full else -14),
            (b'alpha\0',U64,2|TRUNC,-24 if full else -14),
            (b'alpha\0',0x600020,3|TRUNC,-24 if full else -22),
            (b'alpha\0',0x600020,64|TRUNC,-24 if full else -95),
        ):
            before=m.encode();actual,after=path_open(funcs,before,name,flags,pointer)
            assert actual==wanted,(full,name,pointer,flags,actual,wanted)
            candidate=copy.deepcopy(m)
            if wanted>=0:candidate.operate(0,1,(flags&3)+1,flags&1536,int(bool(flags&CLO)))
            assert after==candidate.encode();calls+=1
    # The name-only stage validates its own packet shape and leaves namespace untouched.
    q=words(-100,TRUNC,0x600020,0x600000)+bytes(32)+b'alpha\0'+bytes(4058)+words(1)
    for length,mode in ((4135,1),(4137,1),(4136,0),(4136,2)):
        damaged=bytearray(q[:length].ljust(length,b'?'))
        if length==4136:put(damaged,4128,mode)
        rc,reply,after=invoke(funcs['path'],damaged,b'?'*48,namespace())
        assert rc==2 and signed(get(reply,8))==-5 and after==namespace();calls+=1
    # The native owner, rather than this caller, resolves the two error stages.
    for live in range(9):
        model=Model()
        for _ in range(live):model.operate(0,1,3)
        before=model.encode()
        for error in (0,-2,-14,-36):
            _,rc,reply=prepare(funcs['owner'],before,13,error)
            assert rc==0 and signed(get(reply,8))==(-24 if live==8 else error)
            assert reply[16:96]==bytes(80)
            calls+=1
        for error in (1,-1,-5,-24,-75,-95,1<<63):
            _,rc,reply=prepare(funcs['owner'],before,13,error)
            assert rc==2 and signed(get(reply,8))==-5
            calls+=1
        for extra,flags,clo in ((1,0,0),(0,1,0),(0,0,1)):
            _,rc,reply=prepare(funcs['owner'],before,13,-14,extra,flags,clo)
            assert rc==2 and signed(get(reply,8))==-5
            calls+=1
    return calls


def stale_campaign(funcs):
    calls=0
    for op in (3,4,5,6):
        for actor in ('nonempty-same','empty-same','other-inode'):
            m=graph_model();m.ofds[0][2]=0
            if actor=='empty-same':m.operate(8,0,0)
            user=b'XYZ';_,_,_,tx=compose(funcs,m.encode(),op,0,3,0,user=user)
            check(funcs,m,0,2 if actor=='other-inode' else 1,1,TRUNC)
            before=m.encode();result=invoke(funcs['owner'],tx,user,before)
            if actor=='nonempty-same':assert result==(-5,user,before),(op,actor)
            else:
                expected,wanted=m.operate(op,0,3,0,user=user)
                assert result==(expected,wanted,m.encode()),(op,actor)
            calls+=1
    for actor in ('same-inode-write','same-inode-truncate','new-fd','fd-reuse','unrelated-write','old-cursor','same-size','replay'):
        m=graph_model();_,_,_,tx=compose(funcs,m.encode(),0,1,1,TRUNC|APPEND,1)
        if actor=='same-inode-write':check(funcs,m,6,0,1,0,user=b'a')
        elif actor=='same-inode-truncate':check(funcs,m,8,0,4)
        elif actor=='new-fd':check(funcs,m,0,2,3)
        elif actor=='fd-reuse':check(funcs,m,2,3);check(funcs,m,0,2,3)
        elif actor=='unrelated-write':check(funcs,m,6,3,1,0,user=b'U')
        elif actor=='old-cursor':check(funcs,m,7,0,2,0)
        elif actor=='same-size':check(funcs,m,8,0,6)
        else:check(funcs,m,0,1,1,TRUNC|APPEND,1)
        before=m.encode();rc,reply,after=invoke(funcs['owner'],tx,b'?'*4216,before)
        if actor in ('unrelated-write','old-cursor','same-size'):
            expected,_=m.operate(0,1,1,TRUNC|APPEND,1)
            assert rc==0 and reply[:96]==words(0,0,expected)+bytes(72) and after==m.encode(),actor
        else:assert rc==2 and signed(get(reply,8))==-5 and after==before,actor
        calls+=1
    return calls


def corruption_campaign(funcs):
    m=graph_model();before=m.encode();_,_,_,tx=compose(funcs,before,0,1,1,TRUNC,1);calls=0
    for offset in (*range(8,464,8),*range(464,4600)):
        damaged=bytearray(tx);damaged[offset]^=1
        rc,reply,after=invoke(funcs['owner'],damaged,b'?'*4216,before)
        assert rc==2 and signed(get(reply,8))==-5 and after==before,offset;calls+=1
    for length in (8,48,4599,4601):
        damaged=tx[:length].ljust(length,b'?');rc,reply,after=invoke(funcs['owner'],damaged,b'?'*4216,before)
        assert rc==2 and signed(get(reply,8))==-5 and after==before;calls+=1
    for length in (0,95):
        assert invoke(funcs['owner'],tx,b'?'*length,before)==(1,b'?'*length,before);calls+=1
    for length in (96,4215):
        rc,reply,after=invoke(funcs['owner'],tx,b'?'*length,before)
        assert rc==2 and signed(get(reply,8))==-5 and after==before;calls+=1
    return calls


def protected_campaign(funcs):
    protect=C.CDLL(None,use_errno=True).mprotect;protect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];protect.restype=C.c_int
    page=mmap.PAGESIZE;calls=0
    for case in ('nonempty','empty','bad-stage'):
        m=graph_model()
        if case=='empty':m.operate(8,0,0)
        before=m.encode();_,after,_,tx=compose(funcs,before,0,1,1,TRUNC,1)
        if case=='bad-stage':tx=bytearray(tx);tx[4559]^=1;after=before
        with mmap.mmap(-1,13*page,prot=mmap.PROT_READ|mmap.PROT_WRITE) as memory:
            base=C.addressof(C.c_char.from_buffer(memory));qp=base+3*page-len(tx);rp=base+6*page-4216;sp=base+8*page-768
            C.memmove(qp,bytes(tx),len(tx));C.memmove(sp,before,len(before))
            assert protect(base+page,2*page,mmap.PROT_READ)==0
            if case in ('empty','bad-stage'):assert protect(base+8*page,3*page,mmap.PROT_READ)==0
            if case=='bad-stage':assert protect(base+7*page,page,mmap.PROT_READ)==0
            for index in (0,3,6,11,12):assert protect(base+index*page,page,0)==0
            rc=funcs['owner'](qp,len(tx),rp,4216,sp,len(before));reply=C.string_at(rp,96)
            assert rc==(2 if case=='bad-stage' else 0) and signed(get(reply,8))==(-5 if case=='bad-stage' else 0)
            assert C.string_at(sp,len(before))==after;calls+=1
    return calls


def linux_campaign(funcs):
    assert sys.platform=='linux' and os.uname().machine=='x86_64'
    syscall=C.CDLL(None,use_errno=True).syscall;syscall.restype=C.c_long
    def raw(nr,*args):
        C.set_errno(0);ret=syscall(C.c_long(nr),*(C.c_ulonglong(v&U64) for v in args));return -C.get_errno() if ret==-1 else ret
    base=64;limit=base+8;original=resource.getrlimit(resource.RLIMIT_NOFILE)
    assert original[0]>=limit and all(raw(72,base+i,1,0)==-9 for i in range(8))
    masters=[os.memfd_create('heptakernel-open-trunc-'+str(i),os.MFD_CLOEXEC) for i in range(2)]
    os.write(masters[0],b'abcdef');os.write(masters[1],b'UVWXYZ');holders=[]
    for fd in range(3,base):
        if raw(72,fd,1,0)==-9:assert raw(292,masters[0],fd,CLO)==fd;holders.append(fd)
    m=Model();history=[];resource.setrlimit(resource.RLIMIT_NOFILE,(limit,original[1]))
    def mapped(fd):
        low=fd&0xffffffff;return (fd&~0xffffffff)|(base+low if low<0x80000000-base else low)
    operations=[(0,1,3,0,1),(1,0,0,0,0),(0,1,3,0,0),(7,0,5,0,0),(7,2,MAX_OFFSET,0,0),
                (0,1,1,TRUNC,1),(8,0,8,0,0),(0,1,2,TRUNC|APPEND,0)]
    rng=random.Random(51220261205)
    for _ in range(360):
        op=rng.choice((0,0,0,1,2,7,8,9,10));fd=rng.randrange(-1,10)
        if op==0:args=(0,rng.choice((1,2)),rng.choice((1,2,3)),rng.choice((0,APPEND,TRUNC,TRUNC|APPEND)),rng.randrange(2))
        elif op<3:args=(op,fd,0,0,0)
        elif op==7:args=(op,fd,rng.choice((0,2,4097,MAX_OFFSET,-1)),0,0)
        elif op==8:args=(op,fd,rng.choice((0,2,6,16,-1)),0,0)
        else:args=(op,fd|HIGH,rng.randrange(-1,10)|HIGH,rng.choice((0,CLO,1)),0)
        operations.append(args)
    try:
        for args in operations:
            op,fd,arg,flags,clo=args;expected=check(funcs,m,*args)
            if op==0:
                name=C.create_string_buffer(os.fsencode('/proc/self/fd/'+str(masters[fd-1])))
                real=raw(257,-100,C.addressof(name),(arg-1)|flags|(CLO if clo else 0),0)
                if real>=0:real-=base
            elif op==1:
                real=raw(32,mapped(fd))
                if real>=0:real-=base
            elif op==2:real=raw(3,mapped(fd))
            elif op==7:real=raw(8,mapped(fd),arg,flags)
            elif op==8:real=raw(77,mapped(fd),arg)
            else:
                real=raw(33 if op==9 else 292,mapped(fd),mapped(arg),flags)
                if real>=0:real-=base
            assert real==expected,(args,real,expected)
            cursors={}
            for i,(_,obj,clo) in enumerate(m.fds):
                got=raw(72,base+i,1,0)
                if obj is None:assert got==-9
                else:
                    desc=m.ofds[obj];cursor=raw(8,base+i,0,1);status=raw(72,base+i,3,0)
                    assert got==int(clo) and cursor==desc[2] and status&1539==(desc[3]-1)|desc[4]
                    cursors[str(i)]={'cursor':cursor,'cloexec':got,'status_flags':status}
            for master,inode in zip(masters,m.inodes):assert os.pread(master,4097,0)==bytes(inode[2][:inode[1]])
            history.append({'operation':op,'argument':fd,'length_or_mode':arg,'flags':flags,'result':real,'live_slots':cursors})
        # Exercise precedence using actual Linux allocation exhaustion, not a fabricated oracle error.
        for i in range(8):
            if m.fds[i][1] is None:
                name=C.create_string_buffer(os.fsencode('/proc/self/fd/'+str(masters[0])))
                assert raw(257,-100,C.addressof(name),2,0)==base+i;assert check(funcs,m,0,1,3)==i
        order=[]
        for name,pointer,flags,legacy in ((b'alpha\0',0x600020,TRUNC,-24),(b'alphb\0',0x600020,TRUNC,-24),
                (b'alpha\0',0x600020,3|TRUNC,-24),(b'\0',0x600020,TRUNC,-2),
                (b'alpha\0',0,TRUNC,-14),(b'alpha\0',U64,TRUNC,-14)):
            before=m.encode();expected,after=path_open(funcs,before,name,flags,pointer)
            actual_name=(os.fsencode('/proc/self/fd/'+str(masters[0])) if name.startswith(b'alpha\0') else
                         b'/proc/self/fd/2147483647' if name.startswith(b'alphb') else b'')
            pathname=C.create_string_buffer(actual_name);address=C.addressof(pathname) if pointer==0x600020 else pointer
            result=raw(257,-100,address,flags,0)
            assert expected==-24 and after==before,(name,pointer,flags,result,expected)
            assert result in (expected,legacy),(name,pointer,flags,result,expected,legacy)
            for master,inode in zip(masters,m.inodes):assert os.pread(master,4097,0)==bytes(inode[2][:inode[1]])
            order.append({'name':name.rstrip(b'\0').decode(),'pointer':pointer,'flags':flags,
                          'result':result,'pinned_result':expected,'legacy_result':legacy})
        assert [row['result'] for row in order] in (
            [row['pinned_result'] for row in order], [row['legacy_result'] for row in order])
    finally:
        for i in range(8):raw(3,base+i)
        for fd in holders:os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE,original)
        for fd in masters:os.close(fd)
    return {'status':'PASS','operations':len(history),'truncating_open_calls':sum(r['operation']==0 and bool(r['flags']&TRUNC) for r in history),
            'history':history,'exhaustion_order':order,'linux_release':os.uname().release,'private_fd_window':[base,limit-1],
            'pinned_name_error_order':'fd-first','host_order_differences':[
                row for row in order if row['result']!=row['pinned_result']],
            'rlimit_nofile_soft':limit,'lower_unused_descriptors_held':len(holders),'excluded_operations':0}


def main(compiler,output):
    compiler=str(Path(compiler).resolve());out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False)
    assert hashlib.sha256(Path(compiler).read_bytes()).hexdigest()==LOCK
    names={'owner':'vfs_open_owner','path':'vfs_open_existing_path','install':'vfs_fd_lifecycle',
           'dup':'vfs_fd_duplicate_lowest','close':'vfs_fd_final_close','ram':'vfs_ram_file',
           'pram':'vfs_ram_file_pwrite','trunc':'vfs_ram_file_truncate','replace':'vfs_fd_table_ops'}
    funcs,records={},{}
    for key,name in names.items():funcs[key],records[key]=compile_subject(compiler,ROOT/f'src/{name}.hepta',out/key)
    counts={name:campaign(funcs) for name,campaign in (('mixed',mixed_campaign),('bounds',bounds_campaign),
        ('ordering',ordering_campaign),('stale',stale_campaign),('corruption',corruption_campaign),('protected',protected_campaign))}
    linux=linux_campaign(funcs)
    mutations={
        'omit-inode-publication':('owner',b'  publish_inode:u32 = call(publish_q,publish_r,publish_s) {"function":"open_trunc_inode"}\n',b''),
        'omit-fd-publication':('owner',b'  publish_fd:u32 = call(publish_q,publish_r,publish_s) {"function":"publish_owner"}\n',b''),
        'omit-truncate-zero':('owner',b'  _ = buffer.store(byte_s,byte_so,byte_value)\n  byte_one:u64 = const() {"value":1}\n  byte_next:u64 = int.add.wrap(byte_i,byte_one)\n  jump loop(byte_q,byte_s,byte_ib,byte_size,byte_next)',b'  byte_one:u64 = const() {"value":1}\n  byte_next:u64 = int.add.wrap(byte_i,byte_one)\n  jump loop(byte_q,byte_s,byte_ib,byte_size,byte_next)'),
        'omit-open-identity':('owner',b'fields_opening:bool = bool.or(fields_plainopening,fields_truncopening)',b'fields_opening:bool = bool.or(fields_plainopening,fields_plainopening)'),
        'ignore-captured-plan':('owner',b'identity_good:bool = call(identity_q,identity_r) {"function":"open_trunc_plan_same"}',b'identity_good:bool = const() {"value":true}'),
        'reject-otrunc-flag':('path',b'flags_allowed:u64 = const() {"value":525827}',b'flags_allowed:u64 = const() {"value":525315}'),
        'drop-deferred-name-error':('owner',b'good_result:u32 = call(good_r,good_error,good_status) {"function":"reply_error"}',
            b'good_result:u32 = call(good_r) {"function":"clear_reply"}'),
        'name-error-before-capacity':('owner',
            b'  branch allocate_ready versions(allocate_r,allocate_s,allocate_fd,allocate_obj,allocate_error) full(allocate_r)',
            b'  allocate_named:bool = compare.ne(allocate_error,allocate_zero)\n  branch allocate_named good(allocate_r,allocate_error) allocate_if(allocate_r,allocate_s,allocate_fd,allocate_obj,allocate_error,allocate_ready)\nblock allocate_if(allocate_if_r:mutbuf,allocate_if_s:mutbuf,allocate_if_fd:u64,allocate_if_obj:u64,allocate_if_error:u64,allocate_if_ready:bool)\n  branch allocate_if_ready versions(allocate_if_r,allocate_if_s,allocate_if_fd,allocate_if_obj,allocate_if_error) full(allocate_if_r)'),
    }
    rejected=[];mutants={}
    for label,(key,old,new) in mutations.items():
        source=(ROOT/f'src/{names[key]}.hepta').read_bytes();assert source.count(old)==1,(label,source.count(old))
        path=out/f'{label}.hepta';path.write_bytes(source.replace(old,new))
        fn,record=compile_subject(compiler,path,out/label);assert record['native_text_sha256']!=records[key]['native_text_sha256'];mutants[label]=record
        changed=dict(funcs,**{key:fn})
        try:mixed_campaign(changed);bounds_campaign(changed);ordering_campaign(changed);stale_campaign(changed);corruption_campaign(changed)
        except AssertionError:rejected.append(label)
        else:raise AssertionError('accepted mutant '+label)
    report={'status':'PASS','compiler_sha256':LOCK,'calls':counts,'raw_linux':linux,'subjects':records,'mutant_objects':mutants,
            'mutation_controls_rejected':rejected,'scope':'O_TRUNC compound canonical inode and fresh FD/OFD publication; Linux name and allocation ordering',
            'full_linux_acceptance':'HOLD','observer_inputs':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest()
                for p in (Path(__file__),ROOT/'tests/test_guest_open_replace_native.py',ROOT/'tests/test_guest_open_truncate_native.py',
                    ROOT/'tests/test_guest_open_seek_native.py',ROOT/'tests/test_guest_open_native.py',ROOT/'tests/test_guest_open_pio_native.py',
                    ROOT/'tests/test_guest_pio_native.py',ROOT/'tests/test_guest_io_native.py')}}
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'status':'PASS','calls':counts,'mutants':len(rejected),'raw_linux_truncating_opens':linux['truncating_open_calls'],
                      'raw_linux_mixed_operations':linux['operations'],'allocation_order_checks':len(linux['exhaustion_order'])},sort_keys=True))


if __name__=='__main__':main(*sys.argv[1:])
