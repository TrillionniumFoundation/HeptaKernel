#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native serialized descriptor alias adapter, original dup/close C and real FIFO aliases."""
from __future__ import annotations
import argparse,collections,ctypes as C,errno,hashlib,json,os,random,re,shutil,struct,sys,tempfile,fcntl
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from test_linux_pipe_owner_v1_native import Model,PAGE,CAP,ROWS,EXTENT as OWNER_BYTES,data,ERR,M64,INVAL,guard,sha,run,extract,blob,COMPILER_SHA
from test_linux_pipe_poll_snapshot_v1_native import fresh_object,model as poll_model,linux_poll
from hia_link_views_support import GuardedView,abi_records
from hia_link_scalar_support import elf
import check_disk_init_boot_stack as stack
HIA=ROOT/'src/linux_pipe_alias_v1.hepta'
OWNER=ROOT/'src/linux_pipe_owner_v1.hepta'
POLL=ROOT/'src/linux_pipe_poll_snapshot_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-pipe-alias-v1-source-lock.json'
NAMES=('native_linux_pipe_alias_init_v1','native_linux_pipe_alias_step_v1','native_linux_pipe_alias_poll_v1')
OWNER_NAMES=('native_linux_pipe_owner_init_v1','native_linux_pipe_owner_step_v1','native_linux_pipe_owner_poll_v1')
MAGIC=0x50495045414c4931;BYTES=25416;REQ=4152;REPLY=4128;PR=80
OPEN,CLOSE,WRITE,READ,DUP,DUP2=1,2,3,4,5,6
SENT=0x66

def verify_sources(out):
    lock=json.loads(LOCK.read_bytes());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for p in [lock['upstream']]+lock['existing_sources']:
        b=(ROOT/p['path']).read_bytes();assert (len(b),sha(b),blob(b))==(p['bytes'],p['sha256'],p['git_blob'])
    prior=OWNER.read_text();alias=HIA.read_text()
    rename={'po_check':'ad_owner_check_copy','po_zero_span':'ad_zero_span','po_word':'ad_word','po_put':'ad_put'}
    for name,new in rename.items():
        raw=re.search(r'^fn '+name+r'\([^\n]+\n.*?^end$',prior,re.M|re.S).group(0)
        for a,b in rename.items():raw=re.sub(r'\b'+a+r'\b',b,raw)
        other=re.search(r'^fn '+new+r'\([^\n]+\n.*?^end$',alias,re.M|re.S).group(0)
        assert raw==other
    original=(ROOT/lock['upstream']['path']).read_text()
    bodies=[extract(original,'static int do_dup2('),extract(original,'static int ksys_dup3('),
            extract(original,'SYSCALL_DEFINE2(dup2,'),extract(original,'SYSCALL_DEFINE1(dup,'),
            extract(original,'int close_fd(unsigned fd)')]
    shim=r"""
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#define __releases(x)
#define unlikely(x) (x)
#define rcu_dereference_raw(x) (x)
#define rcu_assign_pointer(x,y) ((x)=(y))
#define array_index_nospec(x,n) ((x)<(n)?(x):(abort(),0))
#define SYSCALL_DEFINE1(name,t,a) long sys_##name(t a)
#define SYSCALL_DEFINE2(name,t,a,u,b) long sys_##name(t a,u b)
struct file { unsigned id, refs; };
struct fdtable { unsigned max_fds; struct file *fd[8]; bool opened[8]; };
struct files_struct { int file_lock; struct fdtable table; };
static struct files_struct state;
static struct {struct files_struct *files;} current_value={&state};
#define current (&current_value)
static struct file objects[8];
static unsigned last_release;
static void spin_lock(int *x){(void)x;} static void spin_unlock(int *x){(void)x;}
static void rcu_read_lock(void){} static void rcu_read_unlock(void){}
static unsigned rlimit(int x){(void)x;return 8;}
#define RLIMIT_NOFILE 1
static struct fdtable *files_fdtable(struct files_struct *f){return &f->table;}
static bool fd_is_open(unsigned fd, struct fdtable *f){return f->opened[fd];}
static void __set_open_fd(unsigned fd,struct fdtable *f,int flags){(void)flags;f->opened[fd]=true;}
static void get_file(struct file *f){if(!f||!f->refs)abort();f->refs++;}
static void fput(struct file *f){if(!f||!f->refs)abort();if(!--f->refs)last_release++;}
static int filp_close(struct file *f,struct files_struct *s){(void)s;fput(f);return 0;}
static struct file *files_lookup_fd_locked(struct files_struct *s,unsigned fd){return fd<8?s->table.fd[fd]:NULL;}
static struct file *__fget_files_rcu(struct files_struct *s,unsigned fd,unsigned mask){
    (void)mask;struct file *f=files_lookup_fd_locked(s,fd);if(f)get_file(f);return f;
}
static int expand_files(struct files_struct *s,unsigned fd){(void)s;return fd<8?0:-EMFILE;}
static struct file *fget_raw(unsigned fd){return __fget_files_rcu(&state,fd,0);}
static int get_unused_fd_flags(unsigned flags){
    (void)flags;for(unsigned i=0;i<8;i++)if(!state.table.opened[i]){state.table.opened[i]=true;return i;}
    return -EMFILE;
}
static void fd_install(unsigned fd,struct file *file){
    if(fd>=8||state.table.fd[fd])abort();state.table.fd[fd]=file;
}
static struct file *file_close_fd_locked(struct files_struct *s,unsigned fd){
    if(fd>=8)return NULL;struct file *f=s->table.fd[fd];s->table.fd[fd]=NULL;s->table.opened[fd]=false;return f;
}
"""+'\n'.join(bodies)+r"""
void oracle_reset(void){memset(&state,0,sizeof(state));memset(objects,0,sizeof(objects));state.table.max_fds=8;last_release=0;}
void oracle_open(unsigned fd,unsigned slot){
    if(fd>=8||slot>=8||state.table.fd[fd]||objects[slot].refs)abort();
    objects[slot].id=slot+1;objects[slot].refs=1;state.table.fd[fd]=&objects[slot];state.table.opened[fd]=true;
}
long oracle_dup(unsigned fd){return sys_dup(fd);}
long oracle_dup2(unsigned fd,unsigned target){return sys_dup2(fd,target);}
long oracle_close(unsigned fd){return close_fd(fd);}
void oracle_snapshot(uint64_t *out){
    for(unsigned i=0;i<8;i++){out[i]=state.table.fd[i]?state.table.fd[i]->id:0;out[8+i]=objects[i].refs;}
    out[16]=last_release;
}
"""
    (out/'original-dup-close.c').write_text(shim);return bodies,shim

class AliasModel:
    def __init__(self):
        self.epoch=1;self.rows=[[0,0,0,0] for _ in range(ROWS)];self.owner=Model();self.releases=0
    def refs(self,token):
        return sum(row[1]==token for row in self.rows)
    def bytes(self):
        words=[MAGIC,self.epoch,0,0,0,0,0,0]
        words.extend(x for row in self.rows for x in row)
        words.extend(self.refs(i+1) for i in range(8))
        return struct.pack('<48Q',*words)+self.owner.bytes()+bytes(8264)
    def snap(self,fd):return self.owner.snap(self.rows[fd][1]-1)
    def step(self,op,fd,gen,tfd,tgen,epoch,mode,payload):
        prior=bytes([SENT])*REPLY
        def fail(e):return ERR(e),prior
        if op not in range(1,7) or (op==OPEN and mode not in (1,2,3)) or (op!=OPEN and mode) or (op!=DUP2 and (tfd or tgen)):
            return fail(errno.EINVAL)
        if fd>=8:return fail(errno.EBADF)
        row=self.rows[fd]
        if epoch!=self.epoch:return fail(errno.ESTALE)
        if gen!=row[0]:return fail(errno.EBADF)
        if op==OPEN:
            if row[2]:return fail(errno.EBUSY)
        elif not row[2]:return fail(errno.EBADF)
        result=0;payload_out=prior[32:]
        if op==OPEN:
            free=[i for i in range(8) if self.refs(i+1)==0]
            if not free:return fail(errno.EMFILE)
            if self.epoch==M64 or gen==M64:return fail(errno.EOVERFLOW)
            slot=free[0]
            status,_=self.owner.step(OPEN,slot,self.owner.rows[slot][0],self.owner.epoch,mode,payload)
            if status:return status,prior
            row[:]=[gen+1,slot+1,mode,0];self.epoch+=1;result=fd
        elif op==CLOSE:
            if self.epoch==M64 or gen==M64:return fail(errno.EOVERFLOW)
            slot=row[1]-1
            if self.refs(row[1])==1:
                status,_=self.owner.step(CLOSE,slot,self.owner.rows[slot][0],self.owner.epoch,0,payload)
                if status:return status,prior
                self.releases+=1
            row[:]=[gen+1,0,0,0];self.epoch+=1
        elif op in (DUP,DUP2):
            if op==DUP:
                vacant=[i for i,r in enumerate(self.rows) if not r[1]]
                if not vacant:return fail(errno.EMFILE)
                tfd=vacant[0]
            elif tfd>=8 or self.rows[tfd][0]!=tgen:return fail(errno.EBADF)
            if tfd==fd:return 0,struct.pack('<4Q',self.epoch,row[0],fd,row[2])+payload_out
            t=self.rows[tfd]
            if self.epoch==M64 or t[0]==M64:return fail(errno.EOVERFLOW)
            if t[1] and t[1]!=row[1] and self.refs(t[1])==1:
                slot=t[1]-1
                status,_=self.owner.step(CLOSE,slot,self.owner.rows[slot][0],self.owner.epoch,0,payload)
                if status:return status,prior
                self.releases+=1
            t[:]=[t[0]+1,row[1],row[2],0];row=t;self.epoch+=1;result=tfd
        else:
            slot=row[1]-1
            will=(op==WRITE and row[2]&2 and self.owner.readers and self.owner.occ<CAP) or (op==READ and row[2]&1 and self.owner.occ>0)
            if self.epoch==M64 and will:return fail(errno.EOVERFLOW)
            status,reply=self.owner.step(op,slot,self.owner.rows[slot][0],self.owner.epoch,0,payload)
            if status:return status,prior
            result=struct.unpack_from('<Q',reply,16)[0]
            if result:
                self.epoch+=1
                if op==READ:payload_out=reply[32:]
        return 0,struct.pack('<4Q',self.epoch,row[0],result,row[2])+payload_out

class Native:
    def __init__(self,lib,m=None):
        self.lib=C.CDLL(str(lib));self.init,self.stepfn,self.pollfn=(getattr(self.lib,n) for n in NAMES)
        self.init.argtypes=[C.c_void_p,C.c_size_t];self.init.restype=C.c_uint64
        for f in (self.stepfn,self.pollfn):f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64
        self.model=m or AliasModel()
        self.buf,self.addr,self.left,self.right=guard(self.model.bytes() if m else bytes(BYTES),0,0xa5)
        self.count=collections.Counter();self.digest=hashlib.sha256()
        if m is None:assert self.init(self.addr,BYTES)==0
        self.check(self.model.bytes())
    def current(self):
        b=bytes(self.buf);assert b[:len(self.left)]==self.left and b[-len(self.right):]==self.right
        return b[len(self.left):-len(self.right)]
    def check(self,want):
        assert self.current()==want,('alias state mismatch',sha(self.current()),sha(want))
    def do(self,op,fd,mode=0,target=0,payload=None,gen=None,tgen=None,epoch=None):
        m=self.model;payload=payload or bytes(PAGE)
        g=m.rows[fd][0] if gen is None and fd<8 else (0 if gen is None else gen)
        tg=m.rows[target][0] if tgen is None and op==DUP2 and target<8 else (0 if tgen is None else tgen)
        ep=m.epoch if epoch is None else epoch
        request=struct.pack('<7Q',op,fd,g,target,tg,ep,mode)+payload
        before=self.current();want,reply=m.step(op,fd,g,target,tg,ep,mode,payload)
        qi,qa,ql,qr=guard(request,self.count['steps']%8,0x33);ri,ra,rl,rr=guard(bytes([SENT])*REPLY,(self.count['steps']+3)%8,0x44)
        rc=self.stepfn(qa,REQ,self.addr,BYTES,ra,REPLY);actual=bytes(ri)[len(rl):-len(rr)]
        assert bytes(qi)==ql+request+qr and bytes(ri)[:len(rl)]==rl and bytes(ri)[-len(rr):]==rr
        assert (rc,actual)==(want,reply),('alias reply mismatch',op,fd,target,g,tg,ep,mode,rc,want,sha(actual),sha(reply))
        self.check(m.bytes())
        if rc:assert self.current()==before
        self.count['steps']+=1;self.count['accepted' if not rc else 'refused']+=1
        self.digest.update(request[:56]+hashlib.sha256(payload).digest()+struct.pack('<Q',rc)+hashlib.sha256(actual).digest()+hashlib.sha256(self.current()).digest())
        return rc,actual
    def poll(self,fd,gen=None,epoch=None):
        m=self.model;g=m.rows[fd][0] if gen is None and fd<8 else (0 if gen is None else gen);ep=m.epoch if epoch is None else epoch
        q=struct.pack('<3Q',fd,g,ep);qi,qa,ql,qr=guard(q,self.count['poll']%8,0x32);ri,ra,rl,rr=guard(bytes([SENT])*80,(self.count['poll']+5)%8,0x42)
        before=self.current()
        status=self.pollfn(qa,24,self.addr,BYTES,ra,80);actual=bytes(ri)[len(rl):-len(rr)]
        if fd>=8:want=ERR(errno.EBADF)
        elif ep!=m.epoch:want=ERR(errno.ESTALE)
        elif g!=m.rows[fd][0] or not m.rows[fd][2]:want=ERR(errno.EBADF)
        else:want=0
        assert status==want
        if want:assert actual==bytes([SENT])*80
        else:
            snap=m.snap(fd);assert actual==struct.pack('<10Q',*snap,*poll_model(snap))
            self.count['cross_object_polls']+=1
        assert bytes(qi)==ql+q+qr and bytes(ri)[:len(rl)]==rl and bytes(ri)[-len(rr):]==rr
        self.check(before);self.count['poll']+=1;self.digest.update(q+struct.pack('<Q',status)+actual)
        return status,actual

def coracle(path):
    c=C.CDLL(str(path));c.oracle_reset.argtypes=[];c.oracle_reset.restype=None
    c.oracle_open.argtypes=[C.c_uint,C.c_uint];c.oracle_open.restype=None
    c.oracle_dup.argtypes=[C.c_uint];c.oracle_dup.restype=C.c_long
    c.oracle_dup2.argtypes=[C.c_uint,C.c_uint];c.oracle_dup2.restype=C.c_long
    c.oracle_close.argtypes=[C.c_uint];c.oracle_close.restype=C.c_long
    c.oracle_snapshot.argtypes=[C.POINTER(C.c_uint64)];c.oracle_snapshot.restype=None
    return c

def ccheck(c,m):
    x=(C.c_uint64*17)();c.oracle_snapshot(x)
    assert list(x)==[r[1] for r in m.rows]+[m.refs(i+1) for i in range(8)]+[m.releases],(list(x),m.rows,m.releases)

def real_step(n,cs,op,fd,mode=0,target=0,payload=None):
    before=n.model.rows[fd][1] if fd<8 else 0
    rc,out=n.do(op,fd,mode,target,payload)
    result=struct.unpack_from('<Q',out,16)[0] if not rc else None
    for c in cs:
        if op==OPEN:
            if not rc:c.oracle_open(fd,n.model.rows[fd][1]-1)
        elif op==CLOSE:
            got=c.oracle_close(fd);assert (got&M64)==rc
        elif op==DUP:
            got=c.oracle_dup(fd);assert (got if got>=0 else got&M64)==(result if not rc else rc)
        elif op==DUP2:
            got=c.oracle_dup2(fd,target);assert (got if got>=0 else got&M64)==(result if not rc else rc)
        ccheck(c,n.model)
    return rc,out

def deterministic(lib,cs=()):
    n=Native(lib)
    for c in cs:c.oracle_reset()
    S=lambda op,fd,mode=0,target=0,payload=None:real_step(n,cs,op,fd,mode,target,payload)
    assert S(OPEN,1,2)[0]==ERR(errno.ENXIO)
    assert S(OPEN,0,1)[0]==0;assert S(OPEN,1,2)[0]==0
    assert S(DUP,1)[0]==0 # target 2; same OFD, one writer, two descriptor refs
    assert n.model.owner.writers==1 and n.model.refs(2)==2
    assert S(CLOSE,1)[0]==0;n.poll(0);n.poll(2)
    assert S(WRITE,2,payload=data(1))[0]==0
    assert S(DUP,0)[0]==0 # lowest slot1
    assert S(DUP2,2,target=1)[0]==0 # replaces reader alias but reader still lives
    assert S(DUP2,0,target=2)[0]==0 # replaces a writer alias but writer still lives
    assert S(DUP2,0,target=1)[0]==0 # releases last writer, data and HUP co-exist
    assert n.model.owner.writers==0 and n.model.owner.readers==1
    for fd in (0,1,2):n.poll(fd)
    assert S(READ,1)[1][32:]==data(1)
    assert S(DUP2,0,target=0)[0]==0 # same fd no generations change
    assert S(DUP2,1,target=2)[0]==0 # same OFD distinct fd
    assert S(OPEN,3,2)[0]==0
    for slot in (0,1,2):assert S(CLOSE,slot)[0]==0
    n.poll(3);assert S(WRITE,3,payload=data(2))[0]==ERR(errno.EPIPE)
    assert S(CLOSE,3)[0]==0
    assert S(OPEN,0,3)[0]==0
    for _ in range(7):assert S(DUP,0)[0]==0
    assert S(DUP,0)[0]==ERR(errno.EMFILE)
    assert S(DUP2,0,target=7)[0]==0
    for slot in range(8):assert S(CLOSE,slot)[0]==0
    assert n.model.owner.readers==n.model.owner.writers==0
    return n

def random_trace(lib,cs):
    n=Native(lib);rng=random.Random(0x414c4941)
    for c in cs:c.oracle_reset()
    for i in range(512):
        op=rng.choice((OPEN,OPEN,CLOSE,DUP,DUP2,DUP2,READ,WRITE));fd=rng.randrange(8);target=rng.randrange(8) if op==DUP2 else 0
        mode=rng.choice((1,2,3)) if op==OPEN else 0
        real_step(n,cs,op,fd,mode,target,data(i))
        n.poll(fd)
    for fd,row in enumerate(n.model.rows):
        if row[1]:real_step(n,cs,CLOSE,fd)
    return n

def boundary(lib):
    n=Native(lib);assert n.do(OPEN,0,1)[0]==0;assert n.do(OPEN,1,2)[0]==0
    before=n.current();assert n.do(DUP2,0,target=1,tgen=0)[0]==ERR(errno.EBADF)
    assert n.do(DUP,0,gen=0)[0]==ERR(errno.EBADF)
    assert n.do(DUP,0,epoch=0)[0]==ERR(errno.ESTALE);n.check(before)
    # Force a valid owner terminal generation; a last-target release failure
    # must not overwrite either alias row/refcount or leave private scratch.
    m=n.model;m.owner.epoch=M64;x=Native(lib,m)
    assert x.do(DUP2,0,target=1)[0]==ERR(errno.EOVERFLOW)
    assert x.do(DUP,0)[0]==0 # alias-only mutation needs no owner mutation
    assert x.do(CLOSE,0)[0]==0 # not last alias
    assert x.do(CLOSE,2)[0]==ERR(errno.EOVERFLOW)
    m2=AliasModel();m2.epoch=M64;y=Native(lib,m2)
    assert y.do(OPEN,0,1)[0]==ERR(errno.EOVERFLOW)
    m3=AliasModel();m3.rows[0][0]=M64;z=Native(lib,m3)
    assert z.do(OPEN,0,3)[0]==ERR(errno.EOVERFLOW)
    return [x,y,z]

def faults(lib):
    n=Native(lib);assert n.do(OPEN,0,1)[0]==0
    valid=n.current();q=struct.pack('<7Q',CLOSE,0,n.model.rows[0][0],0,0,n.model.epoch,0)+bytes(PAGE)
    qi=C.create_string_buffer(q,REQ);r=C.create_string_buffer(bytes([SENT])*REPLY,REPLY)
    p=C.create_string_buffer(struct.pack('<3Q',0,n.model.rows[0][0],n.model.epoch),24);pr=C.create_string_buffer(bytes([SENT])*80,80)
    count=0
    for offset,value in ((0,0),(8,0),(16,1),(72,2),(80,3),(88,1),(320,2),(384,0),(17152,1),(21288,1)):
        corrupted=bytearray(valid);struct.pack_into('<Q',corrupted,offset,value);C.memmove(n.addr,bytes(corrupted),BYTES)
        assert n.stepfn(qi,REQ,n.addr,BYTES,r,REPLY)==INVAL
        assert n.pollfn(p,24,n.addr,BYTES,pr,80)==INVAL
        assert n.current()==bytes(corrupted) and bytes(r)==bytes([SENT])*REPLY and bytes(pr)==bytes([SENT])*80
        count+=2
    C.memmove(n.addr,valid,BYTES)
    for a in (0,REQ-1,REQ,REQ+1,M64):
        for b in (0,BYTES-1,BYTES,BYTES+1,M64):
            for c in (0,REPLY-1,REPLY,REPLY+1,M64):
                if (a,b,c)==(REQ,BYTES,REPLY):continue
                assert n.stepfn(qi,a,n.addr,b,r,c)==INVAL
                assert n.current()==valid and bytes(r)==bytes([SENT])*REPLY;count+=1
    for a in (0,23,24,25,M64):
        for b in (0,BYTES-1,BYTES,BYTES+1,M64):
            for c in (0,79,80,81,M64):
                if (a,b,c)==(24,BYTES,80):continue
                assert n.pollfn(p,a,n.addr,b,pr,c)==INVAL
                assert n.current()==valid and bytes(pr)==bytes([SENT])*80;count+=1
    assert n.init(n.addr,BYTES)==ERR(errno.EBUSY) and n.current()==valid;count+=1
    # Protected three-root real success and exact full mapping.
    request=struct.pack('<7Q',DUP,0,1,0,0,n.model.epoch,0)+bytes(PAGE)
    rc,result=n.model.step(DUP,0,1,0,0,n.model.epoch,0,bytes(PAGE))
    a=GuardedView(request,readonly=True,guard_end=True);b=GuardedView(valid,guard_end=True);c=GuardedView(bytes([SENT])*REPLY,guard_end=True)
    try:
        assert n.stepfn(a.address,REQ,b.address,BYTES,c.address,REPLY)==rc==0
        a.check(request);b.check(n.model.bytes());c.check(result)
    finally:c.close();b.close();a.close()
    # Actual protected-page stale replacement refusal, with unchanged full roots.
    duplicate=struct.pack('<7Q',DUP2,0,1,1,0,n.model.epoch,0)+bytes(PAGE)
    expected=n.model.bytes()
    # Target slot1 is already a live alias with generation1, so tgen=0 is stale.
    a=GuardedView(duplicate,readonly=True,guard_end=True);b=GuardedView(expected,guard_end=True);c=GuardedView(bytes([SENT])*REPLY,guard_end=True)
    try:
        assert n.stepfn(a.address,REQ,b.address,BYTES,c.address,REPLY)==ERR(errno.EBADF)
        a.check(duplicate);b.check(expected);c.check(bytes([SENT])*REPLY)
        count+=1
    finally:c.close();b.close();a.close()
    return count,1

def live(lib,cs,out):
    n=Native(lib);events=[];checks=payloads=0
    for c in cs:c.oracle_reset()
    with tempfile.TemporaryDirectory(dir=out) as td:
        path=Path(td)/'fifo';os.mkfifo(path,0o600);fds={}
        def chk(slot):
            nonlocal checks
            rc,r=n.poll(slot);assert rc==0
            actual=linux_poll(fds[slot]);want=struct.unpack_from('<Q',r,72)[0];assert actual==want,(slot,actual,want,n.model.snap(slot))
            checks+=1;events.append({'op':'poll','slot':slot,'snapshot':n.model.snap(slot),'mask':actual})
        def opn(slot,mode):
            try:fd=os.open(path,{1:os.O_RDONLY,2:os.O_WRONLY,3:os.O_RDWR}[mode]|os.O_NONBLOCK|os.O_CLOEXEC);status=0
            except OSError as e:status=ERR(e.errno)
            rc,_=real_step(n,cs,OPEN,slot,mode);assert rc==status
            if not rc:
                fds[slot]=fd;assert fcntl.fcntl(fd,fcntl.F_SETPIPE_SZ,CAP*PAGE)==CAP*PAGE
            events.append({'op':'open','slot':slot,'mode':mode,'status':rc})
        def dup(slot):
            host=os.dup(fds[slot])
            rc,r=real_step(n,cs,DUP,slot);assert rc==0
            target=struct.unpack_from('<Q',r,16)[0];assert target not in fds
            fds[target]=host;events.append({'op':'dup','slot':slot,'target':target})
            return target
        def dup2(slot,target):
            if target in fds:newfd=fds[target]
            else:
                newfd=os.dup(fds[slot]);os.close(newfd)
            assert os.dup2(fds[slot],newfd)==newfd
            rc,r=real_step(n,cs,DUP2,slot,target=target);assert rc==0 and struct.unpack_from('<Q',r,16)[0]==target
            fds[target]=newfd;events.append({'op':'dup2','slot':slot,'target':target})
        def close(slot):
            os.close(fds.pop(slot));assert real_step(n,cs,CLOSE,slot)[0]==0;events.append({'op':'close','slot':slot})
        def rw(op,slot,payload=None):
            nonlocal payloads
            payload=payload or bytes(PAGE)
            try:actual=os.write(fds[slot],payload) if op==WRITE else os.read(fds[slot],PAGE);status=0
            except OSError as e:status=ERR(e.errno);actual=None
            rc,r=real_step(n,cs,op,slot,payload=payload);assert rc==status
            if not rc:
                count=struct.unpack_from('<Q',r,16)[0]
                if op==WRITE:assert actual==count==PAGE
                else:assert len(actual)==count and (not count or r[32:]==actual)
                if count:payloads+=1
            events.append({'op':'write' if op==WRITE else 'read','slot':slot,'status':rc,
                           'bytes':len(actual) if isinstance(actual,bytes) else actual,
                           'payload_sha256':sha(payload) if op==WRITE else sha(actual) if isinstance(actual,bytes) else None})
        try:
            for i in range(8):
                opn(1,2);opn(0,1);opn(1,2);assert dup(1)==2
                close(1);chk(0);chk(2)
                rw(WRITE,2,data(i*10));assert dup(0)==1
                dup2(2,1);chk(0)
                dup2(0,2);chk(2)
                dup2(0,1);chk(0);chk(1);chk(2)
                rw(READ,1);chk(0)
                dup2(0,0);dup2(1,2);dup2(0,7);chk(7)
                opn(3,2);rw(WRITE,3,data(i*10+1))
                for slot in (0,1,2,7):close(slot)
                chk(3);rw(WRITE,3,data(i*10+2));close(3)
        finally:
            for fd in fds.values():os.close(fd)
    (out/'live-alias-transcript.json').write_text(json.dumps(events,indent=2)+'\n')
    return n,checks,payloads,len(events)

def build(compiler,src,out,prefix):
    a=fresh_object(compiler,src,out/(prefix+'-alias.o'))
    b=fresh_object(compiler,OWNER.read_bytes(),out/(prefix+'-owner.o'))
    c=fresh_object(compiler,POLL.read_bytes(),out/(prefix+'-poll.o'))
    assert sha(b)=='9c95080db31eb320f71e63184ce56e6de3ebe5ea07ecef1d54528461b218e62e'
    assert sha(c)=='17c0513072d3b7ded10e6688b9e756b9a0484ed054af3e610dd80f4e24aa82f7'
    lib=out/(prefix+'.so')
    run(['ld','-shared','-z','noexecstack','--no-undefined','-Bsymbolic','-o',lib,out/(prefix+'-alias.o'),out/(prefix+'-owner.o'),out/(prefix+'-poll.o')])
    linked=elf(lib.read_bytes());text=linked['sections']['.text']
    pe=elf(c);assert text['data'].count(pe['sections']['.text']['data'])==1
    oe=elf(b);oname=OWNER_NAMES[0]
    start=linked['symbols'][oname]['value']-oe['symbols'][oname]['value']-text['address']
    owner_text=oe['sections']['.text']['data'];actual=text['data'][start:start+len(owner_text)]
    # Verify every byte outside the exact original owner PLT32 call operand.
    assert actual[:0x73f5]==owner_text[:0x73f5] and actual[0x73f9:]==owner_text[0x73f9:]
    dest=struct.unpack_from('<i',actual,0x73f5)[0]+text['address']+start+0x73f9
    assert dest==linked['symbols']['native_linux_pipe_poll_snapshot_v1']['value']
    assert '(NEEDED)' not in run(['readelf','-Wd',lib]).decode()
    return lib,a,b,c,linked

def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    assert __debug__ and os.uname().machine=='x86_64' and os.sysconf('SC_PAGE_SIZE')==PAGE
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==COMPILER_SHA
    bodies,shim=verify_sources(out);source=HIA.read_bytes()
    lib,x,y,z,linked=build(compiler,source,out,'cold-a');_,x2,y2,z2,_=build(compiler,source,out,'cold-b')
    assert (x,y,z)==(x2,y2,z2)
    records=abi_records(out/'cold-a-alias.o')
    abi_path=ROOT/'compatibility/native-linux-pipe-alias-v1-abi.json';contract=json.loads(abi_path.read_bytes())
    assert (contract['context_bytes'],contract['step_request_bytes'],contract['step_reply_bytes'],contract['poll_reply_bytes'])==(BYTES,REQ,REPLY,PR)
    for record in records:
        expected=(contract['exports'] if record['kind']==2 else contract['imports'])[record['name']]
        assert all(record[k]==expected[k] for k in ('parameters','result','effects','register_words'))
        assert record['contract']==contract['metadata_contract']
    assert sorted(r['name'] for r in records if r['kind']==2)==sorted(NAMES)
    assert sorted(r['name'] for r in records if r['kind']==1)==sorted(OWNER_NAMES)
    assert [r['calls'] for r in records]==[0,0,0,1,1,1]
    relocs=run(['readelf','-Wr',out/'cold-a-alias.o']).decode()
    assert 'contains 3 entries' in relocs and all(n in relocs for n in OWNER_NAMES)
    text=linked['sections']['.text'];sy={n:r['value'] for n,r in linked['symbols'].items()}
    ins=stack.decode(text['data'],text['address'],Path(shutil.which('objdump')));stack.load_policy();bounds={}
    for name in NAMES:
        a=stack.Analyzer(ins,[(text['address'],text['address']+text['size'])],sy,-1,65536)
        b=a.function(sy[name]);required=3*(b['bytes']+8)+4096
        assert b['return_sites']>0 and not a.handoff_sites and required<=65536
        bounds[name]={'body_bytes':b['bytes'],'required_bytes':required,'reachable_functions':len(a.functions)}
    cs=[]
    for opt in ('-O0','-O2'):
        so=out/('c'+opt+'.so');run(['gcc',opt,'-shared','-fPIC','-o',so,out/'original-dup-close.c']);cs.append(coracle(so))
    runners=[deterministic(lib,cs),random_trace(lib,cs)]+boundary(lib)
    negative,protected=faults(lib)
    host,polls,payloads,events=live(lib,cs,out);runners.append(host)
    mutants=[
        ('last_close',b'compare.eq(start_refs,start_one)',b'compare.ne(start_refs,start_one)'),
        ('dup_target_last',b'compare.eq(other_alias_trefs,other_alias_one)',b'compare.ne(other_alias_trefs,other_alias_one)'),
        ('dup_ref_increment',b'int.add.wrap(new_alias_srefs,new_alias_one)',b'int.sub.wrap(new_alias_srefs,new_alias_one)'),
        ('target_stale',b'compare.eq(target_tgen,target_actualgen)',b'compare.ne(target_tgen,target_actualgen)'),
        ('scratch_clear',b'start_b:u8 = const() {"value":0}',b'start_b:u8 = const() {"value":1}'),
    ]
    detected=[]
    for name,old,new in mutants:
        assert source.count(old)==1,name
        ml,*_=build(compiler,source.replace(old,new),out,'mutant-'+name)
        try:deterministic(ml)
        except AssertionError:detected.append(name)
        else:raise AssertionError('undetected mutation '+name)
    counts=collections.Counter()
    for n in runners:counts.update(n.count)
    receipt={'schema':'heptakernel.native-linux-pipe-alias-v1-test.v1','status':'PASS','source_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
      'source_lock_sha256':sha(LOCK.read_bytes()),'abi_contract_sha256':sha(abi_path.read_bytes()),'alias_hia_sha256':sha(source),'owner_hia_sha256':sha(OWNER.read_bytes()),'poll_hia_sha256':sha(POLL.read_bytes()),
      'compiler_sha256':COMPILER_SHA,'original_body_sha256':[sha(b.encode()) for b in bodies],'original_extract_sha256':sha(shim.encode()),
      'alias_object_sha256':sha(x),'alias_object_bytes':len(x),'owner_object_sha256':sha(y),'poll_object_sha256':sha(z),
      'cold_objects_identical':True,'linked_owner_text_except_exact_PLT32_operand':True,'linked_poll_text_exact':True,'abi_records':records,
      'stack_bounds':bounds,'first_stack_rejection_required':67504,'guarded_refusals':negative,'protected_successes':protected,
      'native_counts':dict(counts),'compiled_mutants_detected':detected,'live_fifo_events':events,'live_fifo_poll_checks':polls,'live_fifo_page_transfers':payloads,
      'live_transcript_sha256':sha((out/'live-alias-transcript.json').read_bytes()),'host_kernel':os.uname().release,
      'native_trace_digests':[n.digest.hexdigest() for n in runners],
      'scope':'private serialized 8-descriptor/8-OFD alias adapter, full-page nonblocking FIFO; no default guest FD route, blocked descriptor reservation/concurrency, CLOEXEC, arbitrary bytes, signal or wake registration; HOLD'}
    (out/'receipt.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
