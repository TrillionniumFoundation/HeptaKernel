#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded native FIFO page-ring owner, original Linux lifecycle and host payloads."""
from __future__ import annotations
import argparse, collections, ctypes as C, errno, fcntl, hashlib, json, os
from pathlib import Path
import random, re, select, shutil, struct, subprocess, sys, tempfile

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from test_linux_pipe_poll_snapshot_v1_native import (
    checked_source, extract, fresh_object, guard, sha, blob, run, model as poll_model, linux_poll,
    COMPILER_SHA, NAME as POLL_NAME, M32, M64, INVAL)
from hia_link_views_support import abi_records, GuardedView
from hia_link_scalar_support import elf
import check_disk_init_boot_stack as stack

HIA=ROOT/'src/linux_pipe_owner_v1.hepta'
POLL=ROOT/'src/linux_pipe_poll_snapshot_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-pipe-owner-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/pipe_owner_locked'
PIPE=ROOT/'tests/linux_reference/pipe_poll_locked/fs/pipe.c'
NAMES=('native_linux_pipe_owner_init_v1','native_linux_pipe_owner_step_v1','native_linux_pipe_owner_poll_v1')
MAGIC=0x504950454f574e31
PAGE=4096; CAP=4; ROWS=8; EXTENT=16768
REQ=4136; REPLY=4128; POLL_REPLY=80
SENTINEL=0x66
OPEN,CLOSE,WRITE,READ=1,2,3,4
ERR=lambda e: (-e)&M64

def verify_lifecycle_source(out):
    checked_source()
    j=json.loads(LOCK.read_bytes())
    assert j['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert sha((ROOT/j['poll_source_lock']).read_bytes())==j['poll_source_lock_sha256']
    for row in j['files']:
        raw=(ROOT/row['path']).read_bytes()
        assert (len(raw),sha(raw),blob(raw))==(row['bytes'],row['sha256'],row['git_blob'])
    fcntls=(FIX/'include/uapi/asm-generic/fcntl.h').read_text()
    errors=(FIX/'include/uapi/asm-generic/errno-base.h').read_text()
    limits=(FIX/'include/uapi/linux/limits.h').read_text()
    assert re.search(r'#define\s+PIPE_BUF\s+4096',limits)
    nonblock=next(x for x in fcntls.splitlines() if re.match(r'#define\s+O_NONBLOCK\s',x))
    errdefs=[next(x for x in errors.splitlines() if re.match(r'#define\s+'+n+r'\s',x))
             for n in ('ENXIO','ENOMEM','EINVAL','EAGAIN','EPIPE')]
    original=PIPE.read_text()
    assert 'pipe->r_counter = pipe->w_counter = 1;' in original
    assert 'pipe->readers = pipe->writers = 1;' in original
    bodies=[extract(original,'static void put_pipe_info('),
            extract(original,'static int\npipe_release('),
            extract(original,'static int fifo_open(')]
    fs=(ROOT/'tests/linux_reference/pipe_poll_locked/include/linux/fs.h').read_text()
    modes=[next(x for x in fs.splitlines() if re.match(r'#define\s+'+n+r'\s',x)) for n in ('FMODE_READ','FMODE_WRITE')]
    shim=r"""
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define __force
typedef unsigned int fmode_t;
#define unlikely(x) (x)
#define ERESTARTSYS 512
#define SIGIO 29
#define POLL_IN 1
#define POLL_OUT 2
"""+'\n'.join([nonblock]+errdefs+modes)+r"""
struct pipe_inode_info {
    unsigned int readers,writers,files,r_counter,w_counter;
    int mutex,rd_wait,wr_wait;
    void *fasync_readers,*fasync_writers;
};
struct inode { struct pipe_inode_info *i_pipe; const void *i_fop; int i_lock; };
struct file { struct pipe_inode_info *private_data; uint64_t f_pipe; fmode_t f_mode; unsigned f_flags; };
static int pipeanon_fops,pipefifo_fops;
static void spin_lock(int *x) {(void)x;} static void spin_unlock(int *x){(void)x;}
static void mutex_lock(int *x){(void)x;} static void mutex_unlock(int *x){(void)x;}
static void free_pipe_info(struct pipe_inode_info *p){free(p);}
static struct pipe_inode_info *alloc_pipe_info(void){
    struct pipe_inode_info *p=calloc(1,sizeof(*p));if(p)p->r_counter=p->w_counter=1;return p;
}
static void stream_open(struct inode *i,struct file *f){(void)i;(void)f;}
static void wake_up_partner(struct pipe_inode_info *p){(void)p;}
static int wait_for_partner(struct pipe_inode_info *p,unsigned int *n){(void)p;(void)n;abort();}
static void wake_up_interruptible_all(int *q){(void)q;}
static void wake_up_interruptible(int *q){(void)q;}
static void kill_fasync(void **q,int sig,int why){(void)q;(void)sig;(void)why;}
"""+'\n'.join(bodies)+r"""
static struct inode owner;
static struct file files[8];
static bool live[8];
void lifecycle_reset(void){
    if(owner.i_pipe)free_pipe_info(owner.i_pipe);
    memset(&owner,0,sizeof(owner));owner.i_fop=&pipefifo_fops;
    memset(files,0,sizeof(files));memset(live,0,sizeof(live));
}
int lifecycle_open(unsigned fd,unsigned mode){
    if(fd>=8||live[fd])abort();files[fd].f_mode=mode;files[fd].f_flags=O_NONBLOCK;
    int rc=fifo_open(&owner,&files[fd]);if(!rc)live[fd]=true;return rc;
}
int lifecycle_close(unsigned fd){
    if(fd>=8||!live[fd])abort();int rc=pipe_release(&owner,&files[fd]);live[fd]=false;return rc;
}
void lifecycle_snapshot(uint64_t *out){
    out[0]=owner.i_pipe?owner.i_pipe->readers:0;
    out[1]=owner.i_pipe?owner.i_pipe->writers:0;
    out[2]=owner.i_pipe?owner.i_pipe->w_counter:1;
    for(unsigned i=0;i<8;i++)out[3+i]=live[i]?files[i].f_pipe:0;
}
"""
    (out/'original-lifecycle.c').write_text(shim)
    return bodies,shim

class Model:
    def __init__(self):
        self.epoch=1
        self.head=self.tail=0
        self.wgen=1
        self.rows=[[0,0,0,0,0] for _ in range(ROWS)]
        self.pages=[bytes(PAGE) for _ in range(CAP)]
    @property
    def readers(self):return sum(bool(row[2]&1) for row in self.rows)
    @property
    def writers(self):return sum(bool(row[2]&2) for row in self.rows)
    @property
    def occ(self):return (self.head-self.tail)&M32
    def bytes(self):
        words=[MAGIC,self.epoch,self.head,self.tail,self.readers,self.writers,self.wgen,0]
        words.extend(v for row in self.rows for v in row)
        return struct.pack('<48Q',*words)+b''.join(self.pages)
    def snap(self,fd):
        row=self.rows[fd]
        return self.head,self.tail,CAP,self.readers,self.writers,self.wgen,row[4],row[2]
    def step(self,op,fd,gen,epoch,mode,payload):
        prior=bytes([SENTINEL])*REPLY
        def fail(e):return ERR(e),prior
        if op not in (OPEN,CLOSE,WRITE,READ) or (op==OPEN and mode not in (1,2,3)) or (op!=OPEN and mode!=0):
            return fail(errno.EINVAL)
        if fd>=ROWS:return fail(errno.EBADF)
        if epoch!=self.epoch:return fail(errno.ESTALE)
        r=self.rows[fd]
        if gen!=r[0]:return fail(errno.EBADF)
        count=0;data=None
        if op==OPEN:
            if r[2]!=0:return fail(errno.EBUSY)
            if mode==2 and self.readers==0:return fail(errno.ENXIO)
            if self.epoch==M64 or r[0]==M64:return fail(errno.EOVERFLOW)
            fp=self.wgen if mode==1 and self.writers==0 else 0
            self.wgen=(self.wgen+(1 if mode&2 else 0))&M32
            r[:]=[gen+1,fd+1,mode,0,fp];self.epoch+=1
        elif r[2]==0:return fail(errno.EBADF)
        elif op==CLOSE:
            if self.epoch==M64 or r[0]==M64:return fail(errno.EOVERFLOW)
            r[:]=[gen+1,0,0,0,0];self.epoch+=1
            if self.readers==self.writers==0:
                self.head=self.tail=0;self.wgen=1
                self.pages=[bytes(PAGE) for _ in range(CAP)]
        elif op==WRITE:
            if not r[2]&2:return fail(errno.EBADF)
            if self.readers==0:return fail(errno.EPIPE)
            if self.occ>=CAP:return fail(errno.EAGAIN)
            if self.epoch==M64:return fail(errno.EOVERFLOW)
            self.pages[self.head%CAP]=payload;self.head=(self.head+1)&M32;self.epoch+=1;count=PAGE
        else:
            if not r[2]&1:return fail(errno.EBADF)
            if self.occ==0:
                if self.writers:return fail(errno.EAGAIN)
            else:
                if self.epoch==M64:return fail(errno.EOVERFLOW)
                data=self.pages[self.tail%CAP];self.pages[self.tail%CAP]=bytes(PAGE)
                self.tail=(self.tail+1)&M32;self.epoch+=1;count=PAGE
        return 0,struct.pack('<4Q',self.epoch,r[0],count,r[2])+(data if data is not None else prior[32:])

class Native:
    def __init__(self,lib,m=None):
        self.lib=C.CDLL(str(lib))
        self.init,self.stepfn,self.pollfn=(getattr(self.lib,n) for n in NAMES)
        self.init.argtypes=[C.c_void_p,C.c_size_t];self.init.restype=C.c_uint64
        for fn in (self.stepfn,self.pollfn):
            fn.argtypes=[C.c_void_p,C.c_size_t]*3;fn.restype=C.c_uint64
        self.poll_leaf=getattr(self.lib,POLL_NAME)
        self.poll_leaf.argtypes=[C.c_void_p,C.c_size_t]*2;self.poll_leaf.restype=C.c_uint64
        self.model=m or Model();initial=self.model.bytes() if m else bytes(EXTENT)
        self.buf,self.addr,self.left,self.right=guard(initial,0,0xa5)
        self.count=collections.Counter();self.digest=hashlib.sha256()
        if m is None:
            assert self.init(self.addr,EXTENT)==0
        self.assert_state(self.model.bytes())
    def current(self):
        raw=bytes(self.buf);assert raw[:len(self.left)]==self.left and raw[-len(self.right):]==self.right
        return raw[len(self.left):-len(self.right)]
    def assert_state(self,expected):
        assert self.current()==expected,('state mismatch',sha(self.current()),sha(expected))
    def do(self,op,fd,mode=0,payload=None,gen=None,epoch=None):
        payload=payload if payload is not None else bytes(PAGE)
        assert len(payload)==PAGE
        gen=self.model.rows[fd][0] if gen is None and fd<ROWS else (0 if gen is None else gen)
        epoch=self.model.epoch if epoch is None else epoch
        q=struct.pack('<5Q',op,fd,gen,epoch,mode)+payload
        before=self.current()
        want,expected=self.model.step(op,fd,gen,epoch,mode,payload)
        qi,qa,ql,qr=guard(q,self.count['steps']%8,0x33)
        ri,ra,rl,rr=guard(bytes([SENTINEL])*REPLY,(self.count['steps']+3)%8,0x44)
        rc=self.stepfn(qa,REQ,self.addr,EXTENT,ra,REPLY)
        actual=bytes(ri)[len(rl):-len(rr)]
        assert bytes(qi)==ql+q+qr and bytes(ri)[:len(rl)]==rl and bytes(ri)[-len(rr):]==rr
        assert rc==want and actual==expected,('step mismatch',op,fd,mode,rc,want,sha(actual),sha(expected))
        self.assert_state(self.model.bytes())
        if rc:assert self.current()==before
        self.count['steps']+=1;self.count['accepted' if not rc else 'refused']+=1
        self.digest.update(struct.pack('<6Q',op,fd,gen,epoch,mode,rc)+hashlib.sha256(payload).digest()+hashlib.sha256(actual).digest()+hashlib.sha256(self.current()).digest())
        return rc,actual
    def poll(self,fd,gen=None,epoch=None):
        gen=self.model.rows[fd][0] if gen is None and fd<ROWS else (0 if gen is None else gen)
        epoch=self.model.epoch if epoch is None else epoch
        q=struct.pack('<3Q',fd,gen,epoch)
        qi,qa,ql,qr=guard(q,self.count['poll']%8,0x32)
        ri,ra,rl,rr=guard(bytes([SENTINEL])*POLL_REPLY,(self.count['poll']+5)%8,0x42)
        before=self.current()
        status=self.pollfn(qa,24,self.addr,EXTENT,ra,POLL_REPLY)
        actual=bytes(ri)[len(rl):-len(rr)]
        if fd>=ROWS:want=ERR(errno.EBADF)
        elif epoch!=self.model.epoch:want=ERR(errno.ESTALE)
        elif gen!=self.model.rows[fd][0] or not self.model.rows[fd][2]:want=ERR(errno.EBADF)
        else:want=0
        assert status==want
        if want:assert actual==bytes([SENTINEL])*POLL_REPLY
        else:
            snapshot=self.model.snap(fd);encoded=struct.pack('<8Q',*snapshot)
            value=poll_model(snapshot)
            assert actual==encoded+struct.pack('<2Q',*value)
            qi2=C.create_string_buffer(encoded,64);qo2=C.create_string_buffer(16)
            assert self.poll_leaf(qi2,64,qo2,16)==0 and bytes(qo2)==actual[64:]
            self.count['cross_object_polls']+=1
        assert bytes(qi)==ql+q+qr and bytes(ri)[:len(rl)]==rl and bytes(ri)[-len(rr):]==rr
        self.assert_state(before);self.count['poll']+=1
        self.digest.update(q+struct.pack('<Q',status)+actual)
        return status,actual

def c_functions(lib):
    c=C.CDLL(str(lib));c.lifecycle_reset.argtypes=[];c.lifecycle_reset.restype=None
    c.lifecycle_open.argtypes=[C.c_uint,C.c_uint];c.lifecycle_open.restype=C.c_int
    c.lifecycle_close.argtypes=[C.c_uint];c.lifecycle_close.restype=C.c_int
    c.lifecycle_snapshot.argtypes=[C.POINTER(C.c_uint64)];c.lifecycle_snapshot.restype=None
    return c

def check_lifecycle(c,m):
    expected=[m.readers,m.writers,m.wgen]+[r[4] if r[2] else 0 for r in m.rows]
    out=(C.c_uint64*11)()
    c.lifecycle_snapshot(out);assert list(out)==expected,(list(out),expected)

def data(i):
    return hashlib.sha256(struct.pack('<Q',i)).digest()*(PAGE//32)

def deterministic(lib,c_oracles=()):
    n=Native(lib)
    for c in c_oracles:c.lifecycle_reset()
    def step(op,fd,mode=0,payload=None):
        old=[x[:] for x in n.model.rows]
        rc,out=n.do(op,fd,mode,payload)
        eligible=(op==OPEN and old[fd][2]==0) or (op==CLOSE and old[fd][2]!=0)
        for c in c_oracles:
            if eligible:
                v=c.lifecycle_open(fd,mode) if op==OPEN else c.lifecycle_close(fd)
                assert (v&M64)==rc
            check_lifecycle(c,n.model)
        return rc,out
    assert step(OPEN,1,2)[0]==ERR(errno.ENXIO)
    assert step(OPEN,0,1)[0]==0
    assert n.poll(0)[1][-8:]==bytes(8)
    assert step(OPEN,1,2)[0]==0
    for j in range(4):
        assert step(WRITE,1,payload=data(j))[0]==0
        n.poll(0);n.poll(1)
    assert step(WRITE,1,payload=data(55))[0]==ERR(errno.EAGAIN)
    for j in range(2):
        assert step(READ,0)[1][32:]==data(j)
    for j in range(4,6):assert step(WRITE,1,payload=data(j))[0]==0
    assert step(CLOSE,1)[0]==0
    n.poll(0);assert step(OPEN,2,1)[0]==0
    n.poll(0);n.poll(2)
    for j in range(2,6):
        assert step(READ,2)[1][32:]==data(j)
    assert step(READ,0)[0]==0    # EOF, no mutation
    assert step(OPEN,1,2)[0]==0
    assert step(WRITE,1,payload=data(12))[0]==0
    assert step(CLOSE,2)[0]==0
    assert step(CLOSE,0)[0]==0
    n.poll(1);assert step(WRITE,1,payload=data(13))[0]==ERR(errno.EPIPE)
    assert step(CLOSE,1)[0]==0  # last close with buffered page discards data
    assert n.model.occ==0 and all(p==bytes(PAGE) for p in n.model.pages)
    assert step(OPEN,3,3)[0]==0
    assert step(WRITE,3,payload=data(20))[0]==0
    n.poll(3);assert step(READ,3)[1][32:]==data(20)
    oldgen=n.model.rows[3][0]
    assert step(CLOSE,3)[0]==0
    assert n.do(OPEN,3,3,gen=oldgen)[0]==ERR(errno.EBADF)
    assert n.do(OPEN,3,3,epoch=n.model.epoch-1)[0]==ERR(errno.ESTALE)
    n.poll(3);n.poll(8)
    return n

def random_trace(lib,c_oracles):
    n=Native(lib);rng=random.Random(0x4f574e31)
    for c in c_oracles:c.lifecycle_reset()
    for i in range(512):
        op=rng.choice((OPEN,OPEN,CLOSE,READ,WRITE,WRITE));fd=rng.randrange(ROWS)
        mode=rng.choice((1,2,3)) if op==OPEN else 0
        gen=n.model.rows[fd][0];epoch=n.model.epoch
        if i%29==0:gen^=1
        if i%31==0:epoch^=1
        eligible=(gen==n.model.rows[fd][0] and epoch==n.model.epoch and
                  ((op==OPEN and not n.model.rows[fd][2]) or (op==CLOSE and n.model.rows[fd][2])))
        rc,_=n.do(op,fd,mode,data(i),gen,epoch)
        for c in c_oracles:
            if eligible:
                observed=c.lifecycle_open(fd,mode) if op==OPEN else c.lifecycle_close(fd)
                assert observed&M64==rc
            check_lifecycle(c,n.model)
        n.poll(fd)
    for fd,r in enumerate(n.model.rows):
        if r[2]:
            assert n.do(CLOSE,fd)[0]==0
            for c in c_oracles:
                assert c.lifecycle_close(fd)==0;check_lifecycle(c,n.model)
    return n

def boundary(lib):
    m=Model();m.rows[0]=[1,1,1,0,M32];m.rows[1]=[1,2,2,0,0]
    m.head=m.tail=M32-1;m.wgen=M32
    n=Native(lib,m)
    for i in range(4):assert n.do(WRITE,1,payload=data(i))[0]==0
    n.poll(0);n.poll(1)
    assert n.model.head==2
    for i in range(4):assert n.do(READ,0)[1][32:]==data(i)
    assert n.model.tail==2
    assert n.do(CLOSE,1)[0]==0
    n.poll(0)
    assert n.do(OPEN,1,2)[0]==0
    assert n.model.wgen==0
    assert n.do(CLOSE,1)[0]==0
    n.poll(0)
    assert n.do(CLOSE,0)[0]==0
    # Explicit generation and owner epoch exhaustion preserve state.
    m=Model();m.rows[0][0]=M64
    z=Native(lib,m);assert z.do(OPEN,0,1)[0]==ERR(errno.EOVERFLOW)
    m2=Model();m2.rows[0]=[1,1,1,0,1];m2.epoch=M64
    z2=Native(lib,m2);assert z2.do(CLOSE,0)[0]==ERR(errno.EOVERFLOW)
    assert z2.do(READ,0)[0]==0;z2.poll(0)
    return [n,z,z2]

def faults(lib):
    n=Native(lib);assert n.do(OPEN,0,1)[0]==0
    valid=n.current();q=struct.pack('<5Q',CLOSE,0,n.model.rows[0][0],n.model.epoch,0)+bytes(PAGE)
    out=C.create_string_buffer(bytes([SENTINEL])*REPLY,REPLY);inp=C.create_string_buffer(q,REQ)
    bad=0
    for off,val in ((0,0),(8,0),(16,5),(32,2),(56,1),(72,3),(80,4),(88,1),(96,M64),(384,1)):
        changed=bytearray(valid);struct.pack_into('<Q',changed,off,val)
        C.memmove(n.addr,bytes(changed),EXTENT)
        assert n.stepfn(inp,REQ,n.addr,EXTENT,out,REPLY)==INVAL
        assert n.current()==bytes(changed) and bytes(out)==bytes([SENTINEL])*REPLY
        p=C.create_string_buffer(struct.pack('<3Q',0,n.model.rows[0][0],n.model.epoch),24)
        po=C.create_string_buffer(bytes([SENTINEL])*80,80)
        assert n.pollfn(p,24,n.addr,EXTENT,po,80)==INVAL
        assert n.current()==bytes(changed) and bytes(po)==bytes([SENTINEL])*80
        bad+=2
    C.memmove(n.addr,valid,EXTENT)
    for ql in (0,40,41,REQ-1,REQ,REQ+1,M64):
        for sl in (0,EXTENT-1,EXTENT,EXTENT+1,M64):
            for rl in (0,REPLY-1,REPLY,REPLY+1,M64):
                if (ql,sl,rl)==(REQ,EXTENT,REPLY):continue
                assert n.stepfn(inp,ql,n.addr,sl,out,rl)==INVAL
                assert n.current()==valid and bytes(out)==bytes([SENTINEL])*REPLY
                bad+=1
    poll_request=C.create_string_buffer(struct.pack('<3Q',0,n.model.rows[0][0],n.model.epoch),24)
    poll_out=C.create_string_buffer(bytes([SENTINEL])*80,80)
    for ql in (0,23,24,25,M64):
        for sl in (0,EXTENT-1,EXTENT,EXTENT+1,M64):
            for rl in (0,79,80,81,M64):
                if (ql,sl,rl)==(24,EXTENT,80):continue
                assert n.pollfn(poll_request,ql,n.addr,sl,poll_out,rl)==INVAL
                assert n.current()==valid and bytes(poll_out)==bytes([SENTINEL])*80
                bad+=1
    for op,fd,mode,expected in [(0,0,0,errno.EINVAL),(5,0,0,errno.EINVAL),
                                 (OPEN,1,4,errno.EINVAL),(WRITE,0,1,errno.EINVAL),
                                 (READ,8,0,errno.EBADF)]:
        req=struct.pack('<5Q',op,fd,0 if fd>=8 else n.model.rows[fd][0],n.model.epoch,mode)+bytes(PAGE)
        assert n.stepfn(C.create_string_buffer(req,REQ),REQ,n.addr,EXTENT,out,REPLY)==ERR(expected)
        assert n.current()==valid and bytes(out)==bytes([SENTINEL])*REPLY
        bad+=1
    assert n.init(n.addr,EXTENT)==ERR(errno.EBUSY) and n.current()==valid;bad+=1
    # Exact protected owner/reply extent. Invalid request is refused without
    # touching either mutable root, including PROT_NONE suffixes.
    qi=GuardedView(q,readonly=True,guard_end=True)
    so=GuardedView(valid,guard_end=True)
    ro=GuardedView(bytes([SENTINEL])*REPLY,guard_end=True)
    try:
        assert n.stepfn(qi.address,REQ-1,so.address,EXTENT,ro.address,REPLY)==INVAL
        qi.check(q);so.check(valid);ro.check(bytes([SENTINEL])*REPLY)
        bad+=1
    finally:ro.close();so.close();qi.close()
    # Real guarded successful mutation and exact read-only owner POLL.
    model=n.model;req=struct.pack('<5Q',OPEN,1,0,model.epoch,2)+bytes(PAGE)
    want,reply=model.step(OPEN,1,0,model.epoch,2,bytes(PAGE))
    qi=GuardedView(req,readonly=True,guard_end=True)
    so=GuardedView(valid,guard_end=True);ro=GuardedView(bytes([SENTINEL])*REPLY,guard_end=True)
    try:
        assert n.stepfn(qi.address,REQ,so.address,EXTENT,ro.address,REPLY)==want==0
        qi.check(req);so.check(model.bytes());ro.check(reply)
    finally:ro.close();so.close();qi.close()
    snap=model.snap(1);poll_req=struct.pack('<3Q',1,model.rows[1][0],model.epoch)
    pi=GuardedView(poll_req,readonly=True,guard_end=True)
    po=GuardedView(model.bytes(),readonly=True,guard_end=True)
    pr=GuardedView(bytes([SENTINEL])*80,guard_end=True)
    try:
        assert n.pollfn(pi.address,24,po.address,EXTENT,pr.address,80)==0
        pi.check(poll_req);po.check(model.bytes());pr.check(struct.pack('<10Q',*snap,*poll_model(snap)))
    finally:pr.close();po.close();pi.close()
    return bad,2

def live(lib,c_oracles,out):
    n=Native(lib);checks=0;payload_checks=0;events=[]
    for c in c_oracles:c.lifecycle_reset()
    with tempfile.TemporaryDirectory(dir=out) as td:
        path=Path(td)/'fifo';os.mkfifo(path,0o600);fds={}
        def check(fd):
            nonlocal checks
            status,reply=n.poll(fd);assert status==0
            actual=linux_poll(fds[fd]);expected=struct.unpack_from('<Q',reply,72)[0]
            assert actual==expected,(fd,actual,expected,n.model.snap(fd))
            checks+=1;events.append({'operation':'poll','fd':fd,'snapshot':n.model.snap(fd),'mask':actual})
        def open_fd(slot,mode):
            flags={1:os.O_RDONLY,2:os.O_WRONLY,3:os.O_RDWR}[mode]|os.O_NONBLOCK|os.O_CLOEXEC
            try:fd=os.open(path,flags);hostrc=0
            except OSError as ex:hostrc=ERR(ex.errno)
            rc,_=n.do(OPEN,slot,mode)
            assert rc==hostrc
            for c in c_oracles:
                assert (c.lifecycle_open(slot,mode)&M64)==rc;check_lifecycle(c,n.model)
            events.append({'operation':'open','slot':slot,'mode':mode,'status':rc})
            if rc==0:
                fds[slot]=fd
                actual=fcntl.fcntl(fd,fcntl.F_SETPIPE_SZ,CAP*PAGE)
                assert actual==CAP*PAGE and os.fpathconf(fd,'PC_PIPE_BUF')==PAGE
                check(slot)
        def close_fd(slot):
            os.close(fds.pop(slot));rc,_=n.do(CLOSE,slot);assert rc==0
            for c in c_oracles:
                assert c.lifecycle_close(slot)==0;check_lifecycle(c,n.model)
            events.append({'operation':'close','slot':slot})
        def rw(op,slot,payload=None):
            nonlocal payload_checks
            fd=fds[slot];payload=payload or bytes(PAGE)
            try:
                actual=os.write(fd,payload) if op==WRITE else os.read(fd,PAGE)
                hostrc=0
            except OSError as ex:hostrc=ERR(ex.errno);actual=None
            rc,reply=n.do(op,slot,payload=payload);assert rc==hostrc
            if rc==0:
                count=struct.unpack_from('<Q',reply,16)[0]
                if op==WRITE:assert actual==count==PAGE
                else:assert len(actual)==count and (not count or reply[32:]==actual)
                if count:payload_checks+=1
            events.append({'operation':'write_page' if op==WRITE else 'read_page','slot':slot,
                'status':rc,'bytes':(len(actual) if isinstance(actual,bytes) else actual),
                'payload_sha256':sha(payload) if op==WRITE else sha(actual) if isinstance(actual,bytes) else None})
        try:
            for cycle in range(8):
                open_fd(1,2);assert 1 not in fds
                open_fd(0,1);open_fd(1,2);check(0)
                for i in range(CAP):
                    rw(WRITE,1,data(cycle*100+i));check(0);check(1)
                rw(WRITE,1,data(999));rw(READ,0);check(1)
                rw(WRITE,1,data(cycle*100+4));check(1)
                close_fd(1);check(0)
                open_fd(2,1);check(0);check(2)
                for i in range(CAP):rw(READ,2);check(2)
                rw(READ,0)
                open_fd(1,2);rw(WRITE,1,data(cycle*100+5))
                close_fd(0);close_fd(2);check(1)
                rw(WRITE,1,data(998));close_fd(1)
                open_fd(3,3);rw(WRITE,3,data(cycle*100+6));check(3)
                rw(READ,3);check(3);close_fd(3)
        finally:
            for fd in fds.values():os.close(fd)
    (out/'live-owner-transcript.json').write_text(json.dumps(events,indent=2)+'\n')
    return n,checks,payload_checks,len(events)

def build_pair(compiler,source,poll_source,out,prefix):
    owner_obj=out/(prefix+'-owner.o');poll_obj=out/(prefix+'-poll.o')
    a=fresh_object(compiler,source,owner_obj);b=fresh_object(compiler,poll_source,poll_obj)
    lib=out/(prefix+'.so')
    run(['ld','-shared','-z','noexecstack','--no-undefined','-Bsymbolic','-o',lib,owner_obj,poll_obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',lib]).decode()
    polltext=elf(b)['sections']['.text']['data'];linked=elf(lib.read_bytes())
    assert linked['sections']['.text']['data'].count(polltext)==1
    return lib,a,b,linked

def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--output',type=Path,required=True);args=p.parse_args()
    assert __debug__ and os.uname().machine=='x86_64' and os.sysconf('SC_PAGE_SIZE')==PAGE
    compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==COMPILER_SHA
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=True)
    bodies,shim=verify_lifecycle_source(out)
    source=HIA.read_bytes();poll_source=POLL.read_bytes()
    l,a,b,linked=build_pair(compiler,source,poll_source,out,'cold-a')
    _,a2,b2,_=build_pair(compiler,source,poll_source,out,'cold-b')
    assert a==a2 and b==b2
    assert sha(b)=='17c0513072d3b7ded10e6688b9e756b9a0484ed054af3e610dd80f4e24aa82f7'
    records=abi_records(out/'cold-a-owner.o')
    abi_path=ROOT/'compatibility/native-linux-pipe-owner-v1-abi.json'
    abi=json.loads(abi_path.read_bytes())
    assert (abi['owner_bytes'],abi['step_request_bytes'],abi['step_reply_bytes'],abi['poll_reply_bytes'])==(EXTENT,REQ,REPLY,80)
    for record in records:
        group=abi['exports'] if record['kind']==2 else abi['imports']
        item=group[record['name']]
        assert all(record[k]==item[k] for k in ('parameters','result','effects','register_words'))
        assert record['contract']==abi['metadata_contract']
    assert sorted(r['name'] for r in records if r['kind']==2)==sorted(NAMES)
    assert [r['name'] for r in records if r['kind']==1]==[POLL_NAME]
    assert [r['calls'] for r in records]==[0,0,0,1]
    relocs=run(['readelf','-Wr',out/'cold-a-owner.o']).decode()
    assert 'contains 1 entry' in relocs and POLL_NAME in relocs and 'R_X86_64_PLT32' in relocs
    assert 'There are no relocations' in run(['readelf','-Wr',out/'cold-a-poll.o']).decode()
    # Complete linked stack per export, including the actual relocated poll call.
    text=linked['sections']['.text'];symbols={n:r['value'] for n,r in linked['symbols'].items()}
    decoder=Path(shutil.which('objdump'));ins=stack.decode(text['data'],text['address'],decoder)
    stack.load_policy();bounds={}
    for name in NAMES:
        analyzer=stack.Analyzer(ins,[(text['address'],text['address']+text['size'])],symbols,-1,65536)
        bound=analyzer.function(symbols[name]);required=3*(bound['bytes']+8)+4096
        assert bound['return_sites']>0 and not analyzer.handoff_sites and required<=65536
        bounds[name]={'body_bytes':bound['bytes'],'required_bytes':required,'reachable_functions':len(analyzer.functions)}
    coracles=[]
    for opt in ('-O0','-O2'):
        lib=out/('lifecycle'+opt+'.so')
        run(['gcc',opt,'-shared','-fPIC','-o',lib,out/'original-lifecycle.c'])
        coracles.append(c_functions(lib))
    runners=[deterministic(l,coracles),random_trace(l,coracles)]+boundary(l)
    negative,protected_success=faults(l)
    host,checks,payloads,events=live(l,coracles,out);runners.append(host)
    mutations=[
        ('generation_increment',b'int.add.wrap(open_commit_k_wgen,open_commit_wi)',b'int.sub.wrap(open_commit_k_wgen,open_commit_wi)'),
        ('generation_capture',b'select(open_commit_record_gen,open_commit_k_wgen,open_commit_kz)',b'select(open_commit_record_gen,open_commit_kz,open_commit_k_wgen)'),
        ('write_full',b'compare.lt(write_space_s_occ,write_space_four)',b'compare.le(write_space_s_occ,write_space_four)'),
        ('stale_epoch',b'compare.eq(state_epoch,state_s_expected_epoch)',b'compare.ne(state_epoch,state_s_expected_epoch)'),
        ('read_clear',b'read_commit_zero_byte:u8 = const() {"value":0}',b'read_commit_zero_byte:u8 = const() {"value":1}'),
        ('last_clear',b'close_reset_zero_byte:u8 = const() {"value":0}',b'close_reset_zero_byte:u8 = const() {"value":1}'),
    ]
    detected=[]
    for name,old,new in mutations:
        assert source.count(old)==1,name
        ml,_,_,_=build_pair(compiler,source.replace(old,new),poll_source,out,'mutant-'+name)
        try:deterministic(ml)
        except AssertionError:detected.append(name)
        else:raise AssertionError('undetected native mutation '+name)
    counts=collections.Counter()
    for n in runners:counts.update(n.count)
    receipt={'schema':'heptakernel.native-linux-pipe-owner-v1-test.v1','status':'PASS',
        'compiler_sha256':COMPILER_SHA,'owner_hia_sha256':sha(source),'poll_hia_sha256':sha(poll_source),
        'source_lock_sha256':sha(LOCK.read_bytes()),'abi_contract_sha256':sha(abi_path.read_bytes()),'source_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
        'original_lifecycle_body_sha256':[sha(x.encode()) for x in bodies],
        'original_lifecycle_extract_sha256':sha(shim.encode()),
        'owner_object_sha256':sha(a),'owner_object_bytes':len(a),'poll_object_sha256':sha(b),
        'cold_objects_identical':True,'linked_poll_text_exact':True,'owner_abi_records':records,
        'owner_relocations':1,'stack_bounds':bounds,'native_counts':dict(counts),
        'guarded_refusals':negative,'protected_successes':protected_success,'compiled_mutants_detected':detected,
        'real_fifo_poll_checks':checks,'real_fifo_page_payload_checks':payloads,'real_fifo_events':events,
        'host_kernel':os.uname().release,'host_page_size':PAGE,
        'live_transcript_sha256':sha((out/'live-owner-transcript.json').read_bytes()),
        'native_trace_digests':[n.digest.hexdigest() for n in runners],
        'scope':'one serialized owner; eight independent FIFO open files, no aliases, four real 4096-byte page slots, exact full-page nonblocking write/read only; no partial user bytes, signal delivery, general allocation, concurrency, wait registration or default guest FD route; HOLD'}
    (out/'receipt.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
