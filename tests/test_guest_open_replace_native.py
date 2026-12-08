#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent descriptor graph, native dup2/dup3 lifetime and real Linux oracle."""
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
from test_guest_open_native import get, invoke, prepare, put, signed, words
from test_guest_open_truncate_native import Model as TruncateModel, compose as truncate_compose, MAX_OFFSET
from test_guest_pio_native import compile_subject
from test_guest_io_native import LOCK, U64

CLO = 524288
HIGH = 0xa5c31f4800000000


class Model(TruncateModel):
    def operate(self, op, arg, extra=0, append=0, clo=0, user=b''):
        if op not in (9, 10): return super().operate(op, arg, extra, append, clo, user)
        source, target, flags = arg & 0xffffffff, extra & 0xffffffff, append & 0xffffffff
        if op == 10 and (source == target or flags not in (0, CLO)): return -22, user
        if source >= 8 or target >= 8 or self.fds[source][1] is None: return -9, user
        if source == target: return target, user
        obj, old = self.fds[source][1], self.fds[target][1]
        if self.fds[target][0] >= U64 - 1: return -75, user
        if old != obj and any(self.ofds[i][0] == U64 for i in (obj, old) if i is not None): return -75, user
        self.fds[target] = [self.fds[target][0] + 1, obj, op == 10 and flags == CLO]
        for i in {obj, old} - {None}:
            count = sum(row[1] == i for row in self.fds)
            if self.ofds[i][5] == count: continue
            generation = self.ofds[i][0] + 1
            self.ofds[i] = ([generation, *self.ofds[i][1:5], count] if count else
                            [generation, None, 0, 0, 0, 0])
        return target, user


def compose(funcs, before, op, arg, extra=0, append=0, clo=0, user=b''):
    if op not in (9, 10): return truncate_compose(funcs, before, op, arg, extra, append, clo, user)
    q, rc, plan = prepare(funcs['owner'], before, op, arg, extra, append, clo)
    if rc or get(plan, 8): return signed(get(plan, 8)), before, user, None
    request = words(33 if op == 9 else 292, arg, extra, append, get(plan, 32), get(plan, 64))
    backend, reply, stage = invoke(funcs['replace'], request, b'?' * 40, before[:384])
    assert backend == 0 and get(reply) == 0
    tx = words(5) + q[8:] + plan[:96] + reply + stage
    assert len(tx) == 568
    rc, response, after = invoke(funcs['owner'], tx, b'?' * 96, before)
    result = signed(get(response, 8)) if get(response, 8) else get(response, 16)
    assert rc == (2 if result == -5 else 0) and response[24:] == bytes(72)
    return result, after, user, tx


def check(funcs, model, *args, **kwargs):
    before = model.encode()
    actual, after, user, _ = compose(funcs, before, *args, **kwargs)
    expected, wanted = model.operate(*args, **kwargs)
    assert (actual, after, user) == (expected, model.encode(), wanted), (
        args, kwargs, actual, expected, next((i for i,(a,b) in enumerate(zip(after,model.encode())) if a!=b),None))
    if args[0] in (9, 10):
        assert before[768:] == after[768:], 'descriptor replacement changed canonical inode bytes'
        if actual < 0: assert after == before
    return actual


def graph_model():
    m = Model()
    m.operate(0, 1, 3, 0, 1); m.operate(0, 2, 3, 1024, 1)
    m.operate(1, 0); m.operate(1, 1); m.operate(0, 1, 3)
    m.operate(7, 0, MAX_OFFSET, 0); m.operate(7, 1, 3, 0); m.operate(7, 4, 2, 0)
    return m


def mixed_campaign(funcs):
    m = Model(); calls = 0
    operations = [
        (0,1,3,0,1,b''),(0,2,3,1024,1,b''),(1,0,0,0,0,b''),(1,1,0,0,0,b''),
        (7,0,2,0,0,b''),(7,1,3,0,0,b''),(10,0,1,CLO,0,b''),(3,1,2,0,0,b'??'),
        (3,3,2,0,0,b'??'),(9,0,2,-1,0,b''),(9,3,1,0,0,b''),(10,0,7,0,0,b''),
        (2,0,0,0,0,b''),(2,2,0,0,0,b''),(8,7,2,0,0,b''),(9,7,3,0,0,b''),
        (9,7,1,0,0,b''),(0,2,3,0,0,b''),(9,7,7,-1,0,b''),(10,7,7,0,0,b''),
    ]
    for args in operations: check(funcs, m, *args); calls += 1
    rng = random.Random(2026120533292)
    for _ in range(560):
        op = rng.randrange(11); fd = rng.randrange(10)
        if op == 0: args = (op,rng.choice((1,2)),rng.choice((1,2,3)),rng.choice((0,1024)),rng.randrange(2),b'')
        elif op < 3: args = (op,fd,0,0,0,b'')
        elif op == 7: args = (op,fd,rng.choice((0,2,4096,MAX_OFFSET,-1)),rng.randrange(3),0,b'')
        elif op == 8: args = (op,fd,rng.choice((0,1,6,4096,-1)),0,0,b'')
        elif op in (9,10): args = (op,fd | HIGH,rng.randrange(10) | HIGH,rng.choice((0,CLO,CLO | HIGH,1,-1)),0,b'')
        else:
            n=rng.choice((0,1,3,8));offset=rng.choice((0,1,4095)) if op>=5 else 0
            args=(op,fd,n,offset,0,bytes([rng.randrange(256)])*n)
        check(funcs,m,*args);calls+=1
    return calls


def bounds_campaign(funcs):
    calls = 0
    for op in (9,10):
        for source in (-1,0,1,2,3,4,5,7,8,HIGH,HIGH+2):
            for target in (-1,0,1,2,3,4,5,7,8,HIGH+1,HIGH+2):
                for flags in (0,CLO,1,-1,HIGH|CLO):
                    m=graph_model();check(funcs,m,op,source,target,flags);calls+=1
    for relation in ('self','same-object','vacant','other-object','last-old-alias'):
        for field in ('source-fd','target-fd','source-ofd','target-ofd'):
            for generation in (U64-2,U64-1,U64):
                m=graph_model();target={'self':0,'same-object':2,'vacant':7,'other-object':1,'last-old-alias':4}[relation]
                if field.endswith('-fd'):
                    fd=0 if field=='source-fd' else target;m.fds[fd][0]=generation
                else:
                    fd=0 if field=='source-ofd' else target;obj=m.fds[fd][1]
                    if obj is not None:m.ofds[obj][0]=generation
                check(funcs,m,9,0,target,CLO);calls+=1
    return calls


def stale_campaign(funcs):
    calls=0
    for subject,source,target in ((0,0,1),(1,0,1),(3,0,1),(4,0,1),(0,0,2),(2,0,2)):
        for op in (3,4,5,6):
            m=graph_model();m.ofds[0][2]=1
            user=b'XYZ';_,_,_,tx=compose(funcs,m.encode(),op,subject,3,0,user=user)
            check(funcs,m,9,source,target)
            before=m.encode();result=invoke(funcs['owner'],tx,user,before)
            stale = subject in (0,1,3) if target==1 else subject==2
            if stale:assert result==(-5,user,before),(subject,source,target,op,result[0])
            else:
                expected,wanted=m.operate(op,subject,3,0,user=user)
                assert result==(expected,wanted,m.encode()),(subject,source,target,op,result[0],expected)
            calls+=1
    for actor in ('source-seek','target-seek','source-close-reuse','target-close-reuse','other-fd-close',
                  'same-inode-truncate','unrelated-seek','replay'):
        m=graph_model();_,_,_,tx=compose(funcs,m.encode(),10,0,1,CLO)
        if actor=='source-seek':check(funcs,m,7,0,2,0)
        elif actor=='target-seek':check(funcs,m,7,1,2,0)
        elif actor=='source-close-reuse':check(funcs,m,2,0);check(funcs,m,0,1,3)
        elif actor=='target-close-reuse':check(funcs,m,2,1);check(funcs,m,0,2,3)
        elif actor=='other-fd-close':check(funcs,m,2,4)
        elif actor=='same-inode-truncate':check(funcs,m,8,4,2)
        elif actor=='unrelated-seek':check(funcs,m,7,4,3,0)
        else:check(funcs,m,10,0,1,CLO)
        before=m.encode();rc,reply,after=invoke(funcs['owner'],tx,b'?'*96,before)
        if actor in ('same-inode-truncate','unrelated-seek'):
            m.operate(10,0,1,CLO);assert (rc,reply,after)==(0,words(0,0,1)+bytes(72),m.encode()),actor
        else:assert rc==2 and signed(get(reply,8))==-5 and after==before,actor
        calls+=1
    return calls


def corruption_campaign(funcs):
    m=graph_model();before=m.encode();_,_,_,tx=compose(funcs,before,10,0,1,CLO);calls=0
    for offset in (8,16,24,32,40,*range(48,184,8),*range(184,568)):
        damaged=bytearray(tx);damaged[offset]^=1
        rc,reply,after=invoke(funcs['owner'],damaged,b'?'*96,before)
        assert rc==2 and signed(get(reply,8))==-5 and after==before,offset;calls+=1
    for length in (8,48,567,569):
        damaged=tx[:length].ljust(length,b'?');rc,reply,after=invoke(funcs['owner'],damaged,b'?'*96,before)
        assert rc==2 and signed(get(reply,8))==-5 and after==before;calls+=1
    for length in (0,95):
        assert invoke(funcs['owner'],tx,b'?'*length,before)==(1,b'?'*length,before);calls+=1
    for offset in (0,8,16,24,256,384,424,432,472,776,4888):
        damaged=bytearray(before);put(damaged,offset,get(damaged,offset)+1 if offset not in (776,4888) else 4097)
        rc,reply,after=invoke(funcs['owner'],tx,b'?'*96,damaged)
        assert rc==2 and signed(get(reply,8))==-5 and after==damaged,offset;calls+=1
    return calls


def protected_campaign(funcs):
    protect=C.CDLL(None,use_errno=True).mprotect;protect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];protect.restype=C.c_int
    page=mmap.PAGESIZE;calls=0
    for case in ('replace','last-reference','same-object','self','bad-stage'):
        m=graph_model();target={'replace':1,'last-reference':4,'same-object':2,'self':0,'bad-stage':1}[case]
        before=m.encode();_,after,_,tx=compose(funcs,before,9,0,target)
        if case=='bad-stage':tx=bytearray(tx);tx[567]^=1;after=before
        with mmap.mmap(-1,10*page,prot=mmap.PROT_READ|mmap.PROT_WRITE) as memory:
            base=C.addressof(C.c_char.from_buffer(memory));qp=base+2*page-len(tx);rp=base+4*page-96
            sp=base+6*page-(384 if case=='same-object' else 768)
            C.memmove(qp,bytes(tx),len(tx));C.memmove(sp,before,len(before))
            assert protect(base+page,page,mmap.PROT_READ)==0
            assert protect(base+6*page,3*page,mmap.PROT_READ)==0
            if case in ('self','bad-stage'):assert protect(base+5*page,page,mmap.PROT_READ)==0
            for i in (0,2,4,9):assert protect(base+i*page,page,0)==0
            rc=funcs['owner'](qp,len(tx),rp,96,sp,len(before));reply=C.string_at(rp,96)
            assert rc==(2 if case=='bad-stage' else 0)
            assert signed(get(reply,8))==(-5 if case=='bad-stage' else 0)
            assert C.string_at(sp,len(before))==after;calls+=1
    return calls


def linux_campaign(funcs):
    assert sys.platform=='linux' and os.uname().machine=='x86_64'
    syscall=C.CDLL(None,use_errno=True).syscall;syscall.restype=C.c_long
    def raw(nr,*args):
        C.set_errno(0);ret=syscall(C.c_long(nr),*(C.c_ulonglong(v&U64) for v in args));return -C.get_errno() if ret==-1 else ret
    base=64;limit=base+8;original=resource.getrlimit(resource.RLIMIT_NOFILE)
    assert original[0]>=limit and all(raw(72,base+i,1,0)==-9 for i in range(8))
    masters=[os.memfd_create('heptakernel-replace-'+str(i),os.MFD_CLOEXEC) for i in range(2)]
    os.write(masters[0],b'abcdef');os.write(masters[1],b'UVWXYZ')
    holders=[]
    for fd in range(3,base):
        if raw(72,fd,1,0)==-9:
            assert raw(292,masters[0],fd,CLO)==fd;holders.append(fd)
    m=Model();history=[];resource.setrlimit(resource.RLIMIT_NOFILE,(limit,original[1]))
    def mapped(fd):
        low=fd&0xffffffff;translated=base+low if low<0x80000000-base else low
        return (fd&~0xffffffff)|translated
    rng=random.Random(332920261205)
    operations=[(0,1,3,0,1),(0,2,3,1024,1),(9,0,2,0,0),(10,1,3,CLO,0),
                (7,0,MAX_OFFSET,0,0),(7,1,3,0,0),(10,0,1,CLO,0),(9,3,3,-1,0),
                (10,-1,-1,0,0),(10,-1,4,1,0),(9,-1,-1,-1,0)]
    for _ in range(320):
        op=rng.choice((0,2,7,8,9,9,10,10));fd=rng.randrange(-1,10)
        if op==0:args=(0,rng.choice((1,2)),rng.choice((1,2,3)),rng.choice((0,1024)),rng.randrange(2))
        elif op==2:args=(2,fd,0,0,0)
        elif op==7:args=(7,fd,rng.choice((0,2,4097,MAX_OFFSET,-1)),0,0)
        elif op==8:args=(8,fd,rng.choice((0,2,6,16,-1)),0,0)
        else:args=(op,fd|HIGH,rng.randrange(-1,10)|HIGH,rng.choice((0,CLO,1,HIGH|CLO)),0)
        operations.append(args)
    try:
        for args in operations:
            op,fd,arg,flags,clo=args;before=m.encode()
            expected=check(funcs,m,*args)
            if op==0:
                pathname=C.create_string_buffer(os.fsencode('/proc/self/fd/'+str(masters[fd-1])))
                real=raw(257,-100,C.addressof(pathname),(arg-1)|flags|(CLO if clo else 0),0)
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
                    assert got==int(clo) and cursor==desc[2] and status&1027==(desc[3]-1)|desc[4]
                    cursors[str(i)]={'cursor':cursor,'cloexec':got}
            for master,inode in zip(masters,m.inodes):assert os.pread(master,4097,0)==bytes(inode[2][:inode[1]])
            history.append({'operation':op,'source':fd,'target_or_argument':arg,'flags':flags,'result':real,'live_slots':cursors})
    finally:
        for i in range(8):raw(3,base+i)
        for fd in holders:os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE,original)
        for fd in masters:os.close(fd)
    return {'status':'PASS','operations':len(history),'replacement_syscalls':sum(r['operation'] in (9,10) for r in history),
            'history':history,'linux_release':os.uname().release,'private_fd_window':[base,limit-1],
            'rlimit_nofile_soft':limit,'lower_unused_descriptors_held':len(holders),'excluded_operations':0}


def main(compiler,output):
    compiler=str(Path(compiler).resolve());out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False)
    assert hashlib.sha256(Path(compiler).read_bytes()).hexdigest()==LOCK
    names={'owner':'vfs_open_owner','install':'vfs_fd_lifecycle','dup':'vfs_fd_duplicate_lowest','close':'vfs_fd_final_close',
           'ram':'vfs_ram_file','pram':'vfs_ram_file_pwrite','trunc':'vfs_ram_file_truncate','replace':'vfs_fd_table_ops'}
    funcs,records={},{}
    for key,name in names.items():funcs[key],records[key]=compile_subject(compiler,ROOT/f'src/{name}.hepta',out/key)
    counts={'mixed':mixed_campaign(funcs),'bounds':bounds_campaign(funcs),'stale':stale_campaign(funcs),
            'corruption':corruption_campaign(funcs),'protected':protected_campaign(funcs)}
    linux=linux_campaign(funcs)
    mutations={
        'omit-source-reference':('owner',b'  reference_a:u32 = call(reference_s,reference_obj,reference_add) {"function":"replace_reference"}\n',b''),
        'omit-target-release':('owner',b'  release_a:u32 = call(release_s,release_obj,release_add) {"function":"replace_reference"}\n',b''),
        'retain-final-cursor':('owner',b'select(start_final,start_zero,start_cursor)',b'select(start_final,start_cursor,start_cursor)'),
        'disturb-existing-alias':('owner',b'compare.eq(descriptor_obj,descriptor_oldobj)',b'compare.ne(descriptor_obj,descriptor_obj)'),
        'ignore-captured-plan':('owner',b'identity_same:bool = call(identity_q,identity_r) {"function":"replace_plan_same"}',b'identity_same:bool = const() {"value":true}'),
        'omit-sidecar-flags':('replace',b'  commit_writeflags:u32 = call(commit_t,commit_flagoff,commit_flags) {"function":"write_u64"}\n',b''),
    }
    rejected=[];mutants={}
    for label,(key,old,new) in mutations.items():
        source=(ROOT/f'src/{names[key]}.hepta').read_bytes();assert source.count(old)==1,(label,source.count(old))
        path=out/f'{label}.hepta';path.write_bytes(source.replace(old,new))
        fn,record=compile_subject(compiler,path,out/label);assert record['native_text_sha256']!=records[key]['native_text_sha256'];mutants[label]=record
        changed=dict(funcs,**{key:fn})
        try:mixed_campaign(changed);bounds_campaign(changed);stale_campaign(changed);corruption_campaign(changed)
        except AssertionError:rejected.append(label)
        else:raise AssertionError('accepted mutant '+label)
    report={'status':'PASS','compiler_sha256':LOCK,'calls':counts,'raw_linux':linux,'subjects':records,'mutant_objects':mutants,
            'mutation_controls_rejected':rejected,'scope':'canonical OFD dup2/dup3 replacement, references and final reclamation',
            'full_linux_acceptance':'HOLD','observer_inputs':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest()
                for p in (Path(__file__),ROOT/'tests/test_guest_open_truncate_native.py',ROOT/'tests/test_guest_open_seek_native.py',
                    ROOT/'tests/test_guest_open_native.py',ROOT/'tests/test_guest_open_pio_native.py',ROOT/'tests/test_guest_pio_native.py',ROOT/'tests/test_guest_io_native.py')}}
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'status':'PASS','calls':counts,'mutants':len(rejected),'raw_linux_replacements':linux['replacement_syscalls'],
                      'raw_linux_mixed_operations':linux['operations']},sort_keys=True))


if __name__=='__main__':main(*sys.argv[1:])
