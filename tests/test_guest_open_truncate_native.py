#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent inode truncate model, native staged publication and Linux oracle."""
import ctypes as C
import hashlib
import json
import mmap
import os
from pathlib import Path
import random
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_guest_open_native import get, invoke, prepare, put, signed, words
from test_guest_open_seek_native import Model as SeekModel, compose as seek_compose, MAX_OFFSET
from test_guest_pio_native import compile_subject
from test_guest_io_native import LOCK, U64


class Model(SeekModel):
    def operate(self, op, arg, extra=0, append=0, clo=0, user=b''):
        if op != 8: return super().operate(op, arg, extra, append, clo, user)
        length = extra & U64
        if length > MAX_OFFSET: return -22, user
        fd = arg & 0xffffffff
        if fd >= 8 or self.fds[fd][1] is None: return -9, user
        desc = self.ofds[self.fds[fd][1]]
        if not desc[3] & 2: return -22, user
        if length > 4096: return -27, user
        inode = self.inodes[desc[1]]
        if length != inode[1]:
            if inode[0] == U64: return -75, user
            first, last = sorted((length, inode[1]))
            inode[2][first:last] = bytes(last - first)
            inode[0] += 1; inode[1] = length
        return 0, user


def compose(funcs, before, op, arg, extra=0, append=0, clo=0, user=b''):
    if op != 8: return seek_compose(funcs, before, op, arg, extra, append, clo, user)
    q, rc, plan = prepare(funcs['owner'], before, op, arg, extra, append, clo)
    if rc or get(plan, 8): return signed(get(plan, 8)), before, user, None
    request = words(5, get(plan, 88), extra)
    backend, reply, stage = invoke(funcs['trunc'], request, b'?' * 32, plan[96:])
    assert backend == 0 and get(reply) == 0
    tx = words(4) + q[8:] + plan[:96] + stage + reply + words(get(plan,104))
    assert len(tx) == 4304
    rc, response, after = invoke(funcs['owner'], tx, b'?' * 96, before)
    result = signed(get(response, 8))
    assert rc == (2 if result == -5 else 0) and response[16:] == bytes(80)
    return result, after, user, tx


def check(funcs, model, *args, **kwargs):
    before = model.encode()
    actual, after, user, _ = compose(funcs, before, *args, **kwargs)
    expected, wanted = model.operate(*args, **kwargs)
    assert (actual, after, user) == (expected, model.encode(), wanted), (
        args, kwargs, actual, expected, next((i for i,(a,b) in enumerate(zip(after,model.encode())) if a!=b),None))
    if args[0] == 8:
        assert after[:768] == before[:768], 'ftruncate changed descriptor/OFD metadata'
        if actual < 0: assert after == before
    return actual


def mixed_campaign(funcs):
    model=Model(); calls=0
    operations=[
        (0,1,3,0,1,b''),(0,1,3,0,0,b''),(1,0,0,0,0,b''),
        (7,0,5,0,0,b''),(7,1,2,0,0,b''),(8,2,2,0,0,b''),
        (3,0,3,0,0,b'???'),(8,1,8,0,0,b''),(3,2,4,0,0,b'????'),
        (5,0,8,0,0,b'?'*8),(4,1,2,0,0,b'XY'),(8,0,1,0,0,b''),
        (8,1,6,0,0,b''),(5,0,6,0,0,b'?'*6),(7,0,MAX_OFFSET,0,0,b''),
        (8,2,0,0,0,b''),(8,1,4,0,0,b''),(6,2,1,2,0,b'!'),
        (0,1,2,1024,0,b''),(8,3,2,0,0,b''),(4,3,1,0,0,b'+'),
        (0,1,1,0,0,b''),(8,4,0,0,0,b''),(8,0,-1,0,0,b''),
        (8,-1,-1,0,0,b''),(8,-1,0,0,0,b''),(8,0,4097,0,0,b''),
    ]
    for args in operations: check(funcs,model,*args);calls+=1
    rng=random.Random(2026120577)
    for _ in range(420):
        op=rng.randrange(9);fd=rng.randrange(10)
        if op==0: args=(op,rng.choice((1,2)),rng.choice((1,2,3)),rng.choice((0,1024)),rng.randrange(2),b'')
        elif op<3:args=(op,fd,0,0,0,b'')
        elif op==7:args=(op,fd,rng.choice((0,1,3,4096,MAX_OFFSET,-1)),rng.randrange(3),0,b'')
        elif op==8:args=(op,fd,rng.choice((0,1,2,6,16,4096,4097,MAX_OFFSET,-1)),0,0,b'')
        else:
            n=rng.choice((0,1,3,16));offset=rng.choice((0,1,4094,8192)) if op>=5 else 0
            args=(op,fd,n,offset,0,bytes([rng.randrange(256)])*n)
        check(funcs,model,*args);calls+=1
    return calls


def bounds_campaign(funcs):
    calls=0
    for access in (1,2,3):
        for append in (0,1024):
            for cursor in (0,3,4096,4097,MAX_OFFSET):
                for old in (0,1,6,4095,4096):
                    for length in (-1,0,1,6,4095,4096,4097,MAX_OFFSET):
                        m=Model();m.operate(0,1,access,append);m.operate(1,0)
                        m.ofds[0][2]=cursor;m.inodes[0][1]=old
                        m.inodes[0][2][:]=b'\xa5'*4096
                        check(funcs,m,8,0xaabbccdd00000001,length);calls+=1
    for gen in (U64-1,U64):
        for length in (0,6,7):
            m=Model();m.operate(0,1,3);m.inodes[0][0]=gen
            check(funcs,m,8,0,length);calls+=1
    return calls


def stale_campaign(funcs):
    calls=0
    for op in (3,4,5,6):
        for actor in ('shrink','grow','restore-size','same-size','other-inode'):
            m=Model();m.operate(0,1,3);m.operate(0,1,3);m.operate(0,2,3)
            user=b'XYZ';_,_,_,tx=compose(funcs,m.encode(),op,0,3,0,user=user)
            fd=2 if actor=='other-inode' else 1
            check(funcs,m,8,fd,6 if actor=='same-size' else 8 if actor=='grow' else 2)
            if actor=='restore-size':check(funcs,m,8,1,6)
            before=m.encode();result=invoke(funcs['owner'],tx,user,before)
            if actor in ('shrink','grow','restore-size'):assert result==(-5,user,before),(op,actor)
            else:
                expected,wanted=m.operate(op,0,3,0,user=user)
                assert result==(expected,wanted,m.encode()),(op,actor)
            calls+=1
    for actor in ('same-inode-write','same-inode-truncate','fd-reuse','seek','unrelated-inode-write','no-op-truncate'):
        m=Model();m.operate(0,1,3);m.operate(0,1,3);m.operate(0,2,3)
        _,_,_,tx=compose(funcs,m.encode(),8,0,3)
        if actor=='same-inode-write':check(funcs,m,6,1,1,0,user=b'a')
        elif actor=='same-inode-truncate':check(funcs,m,8,1,4)
        elif actor=='fd-reuse':check(funcs,m,2,0);check(funcs,m,0,1,3)
        elif actor=='seek':check(funcs,m,7,0,2,0)
        elif actor=='unrelated-inode-write':check(funcs,m,6,2,1,0,user=b'U')
        else:check(funcs,m,8,1,6)
        before=m.encode();rc,reply,after=invoke(funcs['owner'],tx,b'?'*96,before)
        if actor in ('unrelated-inode-write','no-op-truncate'):
            m.operate(8,0,3);assert (rc,reply,after)==(0,bytes(96),m.encode())
        else:assert rc==2 and signed(get(reply,8))==-5 and after==before,actor
        calls+=1
    return calls


def corruption_campaign(funcs):
    calls=0;m=Model();m.operate(0,1,3);before=m.encode()
    _,_,_,tx=compose(funcs,before,8,0,2)
    for off in (8,16,24,32,40,48,56,64,72,80,88,96,104,112,120,128,136,144,152,160,168,170,173,180,4263,4264,4272,4280,4288,4296):
        damaged=bytearray(tx);damaged[off]^=1
        rc,reply,after=invoke(funcs['owner'],damaged,b'?'*96,before)
        assert rc==2 and signed(get(reply,8))==-5 and after==before,off;calls+=1
    for size in (8,48,4303,4305):
        damaged=tx[:size].ljust(size,b'?');rc,reply,after=invoke(funcs['owner'],damaged,b'?'*96,before)
        assert rc==2 and signed(get(reply,8))==-5 and after==before;calls+=1
    for size in (0,95):
        assert invoke(funcs['owner'],tx,b'?'*size,before)==(1,b'?'*size,before);calls+=1
    for off in (0,256,384,400,424,768,776,4888):
        changed=bytearray(before);put(changed,off,4097 if off==4888 else get(changed,off)+1)
        rc,reply,after=invoke(funcs['owner'],tx,b'?'*96,changed)
        assert rc==2 and signed(get(reply,8))==-5 and after==changed,off;calls+=1
    return calls


def protected_campaign(funcs):
    protect=C.CDLL(None,use_errno=True).mprotect
    protect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];protect.restype=C.c_int
    page=mmap.PAGESIZE;calls=0
    for case in ('shrink','grow','same','bad-stage'):
        m=Model();m.operate(0,1,3);m.operate(1,0);m.ofds[0][2]=MAX_OFFSET
        before=m.encode();length={'shrink':1,'grow':12,'same':6,'bad-stage':1}[case]
        _,after,_,tx=compose(funcs,before,8,0,length)
        if case=='bad-stage':tx=bytearray(tx);tx[4263]^=1;after=before
        with mmap.mmap(-1,11*page,prot=mmap.PROT_READ|mmap.PROT_WRITE) as memory:
            base=C.addressof(C.c_char.from_buffer(memory));qp=base+3*page-len(tx);rp=base+5*page-96;sp=base+6*page+3328
            C.memmove(qp,bytes(tx),len(tx));C.memmove(sp,before,len(before))
            assert protect(base+page,2*page,mmap.PROT_READ)==0
            assert protect(base+6*page,page,mmap.PROT_READ)==0
            if case in ('same','bad-stage'):assert protect(base+7*page,3*page,mmap.PROT_READ)==0
            for index in (0,3,5,10):assert protect(base+index*page,page,0)==0
            rc=funcs['owner'](qp,len(tx),rp,96,sp,len(before));reply=C.string_at(rp,96)
            assert rc==(2 if case=='bad-stage' else 0)
            assert signed(get(reply,8))==(-5 if case=='bad-stage' else 0)
            assert C.string_at(sp,len(before))==after;calls+=1
    return calls


def linux_campaign(funcs):
    syscall=C.CDLL(None,use_errno=True).syscall;syscall.restype=C.c_long
    def raw(nr,*args):
        C.set_errno(0);ret=syscall(C.c_long(nr),*(C.c_ulonglong(x&U64) for x in args));return -C.get_errno() if ret==-1 else ret
    master=os.memfd_create('heptakernel-truncate-oracle',os.MFD_CLOEXEC);os.write(master,b'abcdef')
    fds=[os.open('/proc/self/fd/'+str(master),mode) for mode in (os.O_RDWR,os.O_RDONLY,os.O_WRONLY)]
    fds.append(os.dup(fds[0]));m=Model()
    m.operate(0,1,3);m.operate(0,1,1);m.operate(0,1,2);m.operate(1,0)
    for fd,pos in ((0,MAX_OFFSET),(1,5),(2,4097)):
        assert raw(8,fds[fd],pos,0)==pos;m.operate(7,fd,pos,0)
    history=[];rng=random.Random(770512)
    operations=[(0,2),(3,8),(1,0),(2,0),(0,-1),(0,4096),(3,0),(0,6)]
    operations += [(rng.randrange(4),rng.choice((-1,0,1,2,6,16,4095,4096))) for _ in range(160)]
    try:
        for fd,length in operations:
            actual=check(funcs,m,8,fd,length);real=raw(77,fds[fd],length)
            assert actual==real,(fd,length,actual,real)
            expected=bytes(m.inodes[0][2][:m.inodes[0][1]])
            assert os.pread(master,4097,0)==expected
            positions=[raw(8,handle,0,1) for handle in fds]
            assert positions==[m.ofds[m.fds[i][1]][2] for i in range(4)]
            history.append({'fd':fd,'length':length,'result':real,'size':len(expected),
                            'contents_sha256':hashlib.sha256(expected).hexdigest(),'all_cursors':positions})
        assert raw(77,-1,-1)==-22 and raw(77,-1,0)==-9
    finally:
        for handle in (*fds,master):os.close(handle)
    return {'status':'PASS','matching_ftruncate_calls':len(history),'history':history,
            'negative_length_precedes_invalid_fd':True,'read_only_fd_errno':22,'linux_release':os.uname().release}


def main(compiler,output):
    compiler=str(Path(compiler).resolve());out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False)
    assert hashlib.sha256(Path(compiler).read_bytes()).hexdigest()==LOCK
    names={'owner':'vfs_open_owner','install':'vfs_fd_lifecycle','dup':'vfs_fd_duplicate_lowest','close':'vfs_fd_final_close',
           'ram':'vfs_ram_file','pram':'vfs_ram_file_pwrite','trunc':'vfs_ram_file_truncate'}
    funcs,records={},{}
    for key,name in names.items():funcs[key],records[key]=compile_subject(compiler,ROOT/f'src/{name}.hepta',out/key)
    counts={'mixed':mixed_campaign(funcs),'bounds':bounds_campaign(funcs),'stale':stale_campaign(funcs),
            'corruption':corruption_campaign(funcs),'protected':protected_campaign(funcs)}
    linux=linux_campaign(funcs)
    mutations={
        'omit-inode-size':('owner',b'  metadata_a:u32 = call(metadata_s,metadata_size_at,metadata_size) {"function":"put"}\n',b''),
        'omit-inode-version':('owner',b'  metadata_b:u32 = call(metadata_s,metadata_ib,metadata_gen) {"function":"put"}\n',b''),
        'omit-zero-publication':('owner',b'  _ = buffer.store(byte_s,byte_target_at,byte_value)\n',b''),
        'omit-native-zero':('trunc',b'  _ = buffer.store(tz_s,tz_off,tz_zero)\n',b''),
        'reset-cursor':('trunc',b'commit(tk_r,tk_s,tk_g,tk_n,tk_pos,tk_zero)',b'commit(tk_r,tk_s,tk_g,tk_n,tk_n,tk_zero)'),
        'ignore-inode-epoch':('owner',b'compare.eq(compare_version,compare_igen)',b'compare.eq(compare_version,compare_version)'),
    }
    rejected=[]
    for label,(key,old,new) in mutations.items():
        source=(ROOT/f'src/{names[key]}.hepta').read_bytes();assert source.count(old)==1,(label,source.count(old))
        path=out/f'{label}.hepta';path.write_bytes(source.replace(old,new))
        fn,record=compile_subject(compiler,path,out/label);assert record['native_text_sha256']!=records[key]['native_text_sha256']
        changed=dict(funcs,**{key:fn})
        try:mixed_campaign(changed);bounds_campaign(changed);stale_campaign(changed);corruption_campaign(changed)
        except AssertionError:rejected.append(label)
        else:raise AssertionError('accepted mutant '+label)
    report={'status':'PASS','compiler_sha256':LOCK,'calls':counts,'raw_linux':linux,'subjects':records,
            'mutation_controls_rejected':rejected,'scope':'native shared-inode ftruncate using original RAM primitive',
            'full_linux_acceptance':'HOLD','observer_inputs':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest()
                for p in (Path(__file__),ROOT/'tests/test_guest_open_seek_native.py',ROOT/'tests/test_guest_open_native.py',
                    ROOT/'tests/test_guest_open_pio_native.py',ROOT/'tests/test_guest_pio_native.py',ROOT/'tests/test_guest_io_native.py')}}
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'status':'PASS','calls':counts,'mutants':len(rejected),'raw_linux_calls':linux['matching_ftruncate_calls']},sort_keys=True))


if __name__=='__main__':main(*sys.argv[1:])
