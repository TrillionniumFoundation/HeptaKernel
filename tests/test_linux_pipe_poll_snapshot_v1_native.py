#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native HIA pipe_poll snapshot vs exact pinned C and live Linux pipe/FIFO poll."""
from __future__ import annotations
import argparse
import ctypes as C
import errno
import fcntl
import hashlib
import itertools
import json
import os
from pathlib import Path
import random
import re
import select
import struct
import sys
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-pipe-poll-v1-source-lock.json'
FIX = ROOT / 'tests/linux_reference/pipe_poll_locked'
HIA = ROOT / 'src/linux_pipe_poll_snapshot_v1.hepta'
NAME = 'native_linux_pipe_poll_snapshot_v1'
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
from hia_link_views_support import GuardedView, abi_records
from hia_link_scalar_support import elf as parse_elf
import check_disk_init_boot_stack as stack
COMPILER_SHA = 'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
M32 = (1 << 32) - 1
M64 = (1 << 64) - 1
INVAL = M64 - 21
IN, OUT, ERR, HUP = 0x41, 0x104, 8, 16
POLL_REQUEST = IN | OUT

def sha(b):
    return hashlib.sha256(b).hexdigest()

def blob(b):
    return hashlib.sha1(b'blob ' + str(len(b)).encode() + b'\0' + b).hexdigest()

def run(args, **kwargs):
    p = subprocess.run([str(x) for x in args], capture_output=True, timeout=120, **kwargs)
    if p.returncode:
        raise RuntimeError((Path(str(args[0])).name, p.returncode, p.stderr.decode(errors='replace')[:1600]))
    return p.stdout

def extract(source, signature):
    start = source.index(signature)
    opening = source.index('{', start)
    end, depth = opening + 1, 1
    while depth:
        ch = source[end]
        depth += (ch == '{') - (ch == '}')
        end += 1
    return source[start:end] + '\n'

def checked_source():
    lock = json.loads(LOCK.read_bytes())
    assert lock['commit'] == '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for item in lock['files']:
        raw = (ROOT / item['path']).read_bytes()
        assert (len(raw), sha(raw), blob(raw)) == (item['bytes'], item['sha256'], item['git_blob'])
    assert len(lock['files']) == 7
    pipe = (FIX / 'fs/pipe.c').read_text()
    hdr = (FIX / 'include/linux/pipe_fs_i.h').read_text()
    filesystem = (FIX / 'include/linux/fs.h').read_text()
    types = (FIX / 'include/linux/types.h').read_text()
    utypes = (FIX / 'include/uapi/linux/types.h').read_text()
    event = (FIX / 'include/uapi/linux/eventpoll.h').read_text()
    poll = (FIX / 'include/uapi/asm-generic/poll.h').read_text()
    assert '#ifdef CONFIG_64BIT\ntypedef unsigned int pipe_index_t;' in hdr
    assert re.search(r'u64\s+f_pipe;', filesystem)
    assert 'typedef unsigned int __bitwise fmode_t;' in types
    assert 'typedef unsigned __bitwise __poll_t;' in utypes
    for name in ('max_usage', 'readers', 'writers', 'w_counter'):
        assert re.search(r'unsigned int\s+' + name + ';', hdr)
    assert 'pipe->r_counter = pipe->w_counter = 1;' in pipe
    assert 'pipe->readers = pipe->writers = 1;' in pipe
    assert 'res[0]->f_pipe = 0;' in pipe
    assert 'filp->f_pipe = pipe->w_counter;' in pipe
    assert 'pipe->w_counter++;' in pipe
    defines = []
    for name in ('FMODE_READ', 'FMODE_WRITE'):
        defines += [next(x for x in filesystem.splitlines() if re.match(r'#define\s+' + name + r'\s', x))]
    for name in ('EPOLLIN','EPOLLRDNORM','EPOLLOUT','EPOLLWRNORM','EPOLLHUP','EPOLLERR','EPOLLET'):
        defines += [next(x for x in event.splitlines() if re.match(r'#define\s+' + name + r'\s', x))]
    for name, value in [('POLLIN',1),('POLLRDNORM',0x40),('POLLOUT',4),('POLLWRNORM',0x100),('POLLHUP',16),('POLLERR',8)]:
        m = re.search(r'#define\s+' + name + r'\s+(0x[0-9a-fA-F]+)', poll)
        assert m and int(m.group(1),16) == value
    bodies = [
        extract(hdr,'static inline unsigned int pipe_occupancy('),
        extract(hdr,'static inline bool pipe_empty('),
        extract(hdr,'static inline bool pipe_full('),
        extract(pipe,'static __poll_t\npipe_poll('),
    ]
    union = extract(hdr,'union pipe_index {').rstrip() + ';\n'
    type_defines = '\n'.join([
        'typedef unsigned int pipe_index_t;',
        'typedef unsigned int __bitwise fmode_t;',
        'typedef unsigned __bitwise __poll_t;',
    ])
    shim = r"""
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
_Static_assert(sizeof(unsigned int)==4 && sizeof(unsigned long)==8,
               "x86_64 LP64 source model required");
#define __bitwise
#define __force
#define unlikely(x) (x)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
""" + type_defines + '\n' + '\n'.join(defines) + '\n' + union + r"""
struct pipe_inode_info {
    union pipe_index;
    unsigned int max_usage, readers, writers, w_counter;
    bool pseudo_edgetrigger;
    int rd_wait, wr_wait;
};
struct file { fmode_t f_mode; uint64_t f_pipe; struct pipe_inode_info *private_data; };
typedef struct { __poll_t _key; } poll_table;
/* This is the level-triggered snapshot lane, not registration or wakeups. */
static void poll_wait(struct file *filp, int *queue, poll_table *wait) {
    (void)filp; (void)queue; if (wait) abort();
}
""" + '\n'.join(bodies) + r"""
void oracle_poll(const uint64_t *in, uint64_t *out) {
    struct pipe_inode_info p = {
        .head=(pipe_index_t)in[0], .tail=(pipe_index_t)in[1],
        .max_usage=(unsigned int)in[2], .readers=(unsigned int)in[3],
        .writers=(unsigned int)in[4], .w_counter=(unsigned int)in[5],
    };
    struct file f = { .f_mode=(fmode_t)in[7], .f_pipe=in[6], .private_data=&p };
    out[0] = pipe_occupancy(p.head,p.tail);
    out[1] = pipe_poll(&f,NULL);
}
"""
    return lock, bodies, shim

def model(a):
    head, tail, capacity, readers, writers, generation, file_gen, mode = a
    occupancy = (head - tail) % (1 << 32)
    flags = 0
    if mode % 2:
        if occupancy:
            flags += IN
        if writers == 0 and file_gen != generation:
            flags += HUP
    if (mode // 2) % 2:
        if occupancy < capacity:
            flags += OUT
        if readers == 0:
            flags += ERR
    return occupancy, flags

def guard(payload, align, seed):
    left = bytes([seed]) * (32 + align)
    right = bytes([seed ^ 0xff]) * 32
    buf = C.create_string_buffer(left + payload + right, len(left) + len(payload) + len(right))
    addr = C.addressof(buf) + len(left)
    assert addr % 8 == align
    return buf, addr, left, right

def native_call(fn, a, align=0, input_len=64, output_len=16):
    raw = struct.pack('<8Q', *a)
    inp, pin, prefix, suffix = guard(raw, align, 0xa5)
    out, pout, op, osuf = guard(b'\x66'*16, (align+3) % 8, 0x53)
    status = fn(pin, input_len, pout, output_len)
    assert bytes(inp) == prefix + raw + suffix
    observed = bytes(out)
    assert observed[:len(op)] == op and observed[-len(osuf):] == osuf
    return status, observed[len(op):-len(osuf)]

def oracle_call(fn, a):
    inputs = (C.c_uint64*8)(*a); outputs = (C.c_uint64*2)()
    fn(inputs, outputs)
    return tuple(outputs)

def vectors():
    rows = []
    for head, tail, limit, readers, writers, mode, relation in itertools.product(
            [0,1,2,M32-1,M32], [0,1,2,M32-1,M32], [0,1,2,16,M32],
            [0,1], [0,1], [0,1,2,3,0x80000001],
            [0,1,2]):
        generation = M32 if relation == 2 else 1
        f_pipe = generation if relation == 0 else 0 if relation == 1 else generation + (1 << 32)
        rows.append((head,tail,limit,readers,writers,generation,f_pipe,mode))
    rng = random.Random(0x50495045)
    for i in range(4096):
        head, tail, limit, readers, writers, generation, mode = [rng.randrange(1<<32) for _ in range(7)]
        if i % 4 == 0:
            head = (tail + rng.randrange(17)) & M32
            limit = rng.randrange(17)
        if i % 3 == 0: readers = 0
        if i % 5 == 0: writers = 0
        file_gen = generation if i%7==0 else rng.randrange(1<<64)
        rows.append((head,tail,limit,readers,writers,generation,file_gen,mode))
    return rows

def fresh_object(compiler, source, path):
    data = run([compiler], input=source, env={'PATH':''})
    assert data.startswith(b'\x7fELF')
    path.write_bytes(data)
    return data

def link_object(obj, lib):
    run(['ld','-shared','-z','noexecstack','--no-undefined','-o',lib,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',lib]).decode()
    fn = getattr(C.CDLL(str(lib)), NAME)
    fn.argtypes = [C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t]
    fn.restype = C.c_uint64
    return fn

def linux_poll(fd):
    q = select.poll()
    q.register(fd, POLL_REQUEST)
    observed = q.poll(0)
    assert len(observed) <= 1
    if not observed: return 0
    assert observed[0][0] == fd
    return observed[0][1]

def live_histories(out, native, coracles, digest):
    page = os.sysconf('SC_PAGE_SIZE')
    count = 0
    events = []
    def check(label, fd, row):
        nonlocal count
        want = model(row)
        assert all(oracle_call(c,row) == want for c in coracles)
        rc, native_out = native_call(native,row,count%8)
        assert rc == 0 and struct.unpack('<2Q',native_out) == want
        actual = linux_poll(fd)
        assert actual == want[1], (label,row,want,actual)
        digest.update(label.encode()+b'\0'+struct.pack('<10Q',*row,*want))
        events.append({'case':label,'snapshot':row,'occupancy':want[0],'mask':actual})
        count += 1
    for nr in range(8):
        r,w = os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC)
        head=tail=0
        capacity=fcntl.fcntl(w,fcntl.F_GETPIPE_SZ)//page
        assert capacity >= 1 and capacity <= 4096
        payload=bytes([nr+1])*page
        try:
            check('anon-empty-read',r,(head,tail,capacity,1,1,1,0,1))
            check('anon-empty-write',w,(head,tail,capacity,1,1,1,0,2))
            for i in range(capacity):
                assert os.write(w,payload)==page
                head+=1
                check('anon-fill-read',r,(head,tail,capacity,1,1,1,0,1))
                check('anon-fill-write',w,(head,tail,capacity,1,1,1,0,2))
            try:os.write(w,payload)
            except BlockingIOError as e:assert e.errno==errno.EAGAIN
            else:raise AssertionError('full nonblocking pipe unexpectedly wrote')
            # Partial read does not release a ring slot even though capacity in bytes appears free.
            assert os.read(r,1)==payload[:1]
            check('anon-partial-slot-held',w,(head,tail,capacity,1,1,1,0,2))
            assert os.read(r,page-1)==payload[1:]
            tail+=1
            check('anon-slot-released',w,(head,tail,capacity,1,1,1,0,2))
            assert os.write(w,payload)==page;head+=1
            check('anon-refill-full',w,(head,tail,capacity,1,1,1,0,2))
            os.close(w);w=-1
            check('anon-last-writer-buffered',r,(head,tail,capacity,1,0,1,0,1))
            while tail<head:
                assert os.read(r,page)==payload;tail+=1
                check('anon-drain-after-close',r,(head,tail,capacity,1,0,1,0,1))
            assert os.read(r,page)==b''
        finally:
            if w>=0:os.close(w)
            os.close(r)
        r,w=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC)
        try:
            cap=fcntl.fcntl(w,fcntl.F_GETPIPE_SZ)//page
            # Empty and no reader: OUT|ERR coexist.
            os.close(r);r=-1
            check('anon-last-reader-empty',w,(0,0,cap,0,1,1,0,2))
            try:os.write(w,b'x')
            except BrokenPipeError as e:assert e.errno==errno.EPIPE
            else:raise AssertionError('expected EPIPE')
        finally:
            if r>=0:os.close(r)
            os.close(w)
        r,w=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC)
        try:
            cap=fcntl.fcntl(w,fcntl.F_GETPIPE_SZ)//page
            for i in range(cap):assert os.write(w,payload)==page
            os.close(r);r=-1
            check('anon-last-reader-full',w,(cap,0,cap,0,1,1,0,2))
        finally:
            if r>=0:os.close(r)
            os.close(w)
    for nr in range(8):
        with tempfile.TemporaryDirectory(dir=out) as td:
            path=Path(td)/'owned-fifo';os.mkfifo(path,0o600)
            r=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_CLOEXEC)
            fds=[r]
            try:
                cap=fcntl.fcntl(r,fcntl.F_GETPIPE_SZ)//page
                check('fifo-no-writer-generation-equal',r,(0,0,cap,1,0,1,1,1))
                w=os.open(path,os.O_WRONLY|os.O_NONBLOCK|os.O_CLOEXEC);fds.append(w)
                check('fifo-first-writer-read',r,(0,0,cap,1,1,2,1,1))
                check('fifo-first-writer-write',w,(0,0,cap,1,1,2,0,2))
                os.close(w);fds.remove(w)
                check('fifo-first-writer-gone',r,(0,0,cap,1,0,2,1,1))
                r2=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_CLOEXEC);fds.append(r2)
                check('fifo-old-reader-hup',r,(0,0,cap,2,0,2,1,1))
                check('fifo-new-reader-hup-suppressed',r2,(0,0,cap,2,0,2,2,1))
                w=os.open(path,os.O_WRONLY|os.O_NONBLOCK|os.O_CLOEXEC);fds.append(w)
                assert os.write(w,b'abc')==3
                check('fifo-new-generation-data-old',r,(1,0,cap,2,1,3,1,1))
                check('fifo-new-generation-data-new',r2,(1,0,cap,2,1,3,2,1))
                os.close(w);fds.remove(w)
                check('fifo-data-hup-coexist-old',r,(1,0,cap,2,0,3,1,1))
                check('fifo-data-hup-coexist-new',r2,(1,0,cap,2,0,3,2,1))
                assert os.read(r2,3)==b'abc'
                check('fifo-drained-hup',r,(1,1,cap,2,0,3,1,1))
            finally:
                for fd in reversed(fds):os.close(fd)
            rw=os.open(path,os.O_RDWR|os.O_NONBLOCK|os.O_CLOEXEC)
            try:
                cap=fcntl.fcntl(rw,fcntl.F_GETPIPE_SZ)//page
                check('fifo-rdwr-empty',rw,(0,0,cap,1,1,2,0,3))
                assert os.write(rw,b'z')==1
                check('fifo-rdwr-buffered',rw,(1,0,cap,1,1,2,0,3))
                assert os.read(rw,1)==b'z'
                check('fifo-rdwr-drained',rw,(1,1,cap,1,1,2,0,3))
            finally:os.close(rw)
    return count, page, events

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--compiler',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    assert __debug__ and os.uname().machine=='x86_64'
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=True)
    compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==COMPILER_SHA
    lock,bodies,csource=checked_source()
    (out/'original-extract.c').write_text(csource)
    source=HIA.read_bytes()
    a=fresh_object(compiler,source,out/'cold-a.o')
    b=fresh_object(compiler,source,out/'cold-b.o')
    assert a==b
    elf=run(['readelf','-Wh',out/'cold-a.o']).decode()
    assert 'REL (Relocatable file)' in elf and 'Advanced Micro Devices X86-64' in elf
    syms=run(['readelf','-Ws',out/'cold-a.o']).decode().splitlines()
    assert [x.split()[-1] for x in syms if ' GLOBAL ' in x and ' FUNC ' in x]==[NAME]
    assert not any(' UND ' in x and ' GLOBAL ' in x for x in syms)
    assert 'There are no relocations' in run(['readelf','-Wr',out/'cold-a.o']).decode()
    contract=json.loads((ROOT/'compatibility/native-linux-pipe-poll-snapshot-v1-abi.json').read_bytes())
    assert (contract['export'],contract['parameter_codes'],contract['result_code'],contract['effects'],
        contract['scalar_register_words'],contract['metadata_contract'],contract['import_count'],
        contract['input_bytes'],contract['output_bytes'],contract['status_invalid']) == (
        NAME,[6,7],1,14,4,1,0,64,16,INVAL)
    records=abi_records(out/'cold-a.o')
    abi={'kind':2,'name':NAME,'parameters':[6,7],'result':1,'effects':14,
         'register_words':4,'symbol':2,'calls':0,'contract':1}
    assert records==[abi]
    native=link_object(out/'cold-a.o',out/'native.so')
    # Actual linked machine text; reuse unchanged path-sensitive synchronous
    # stack checker and fixed 65,536-byte policy.
    linked=parse_elf((out/'native.so').read_bytes());text=linked['sections']['.text']
    symbols={name:record['value'] for name,record in linked['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve()
    policy=stack.load_policy()
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    instructions=stack.decode(text['data'],text['address'],decoder)
    analyzer=stack.Analyzer(instructions,[(text['address'],text['address']+text['size'])],symbols,-1,65536)
    bound=analyzer.function(symbols[NAME]);assert bound['return_sites']>0 and not analyzer.handoff_sites
    required=3*(bound['bytes']+8)+4096
    assert required<=65536
    stack_receipt={'export_body_bytes':bound['bytes'],'required_stack_bytes':required,
       'reachable_functions':len(analyzer.functions),'fixed_stack_bytes':65536,
       'decoder_sha256':sha(decoder.read_bytes()),'source_checker_sha256':sha(Path(stack.__file__).read_bytes()),
       'policy_sha256':sha(stack.POLICY.read_bytes()),'standalone_only':True}
    (out/'stack-receipt.json').write_text(json.dumps(stack_receipt,sort_keys=True,indent=2)+'\n')
    coracles=[]
    for opt in ('-O0','-O2'):
        lib=out/('oracle'+opt+'.so')
        run(['gcc',opt,'-shared','-fPIC','-fms-extensions','-Wall','-Werror','-o',lib,out/'original-extract.c'])
        fn=C.CDLL(str(lib)).oracle_poll
        fn.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];fn.restype=None
        coracles.append(fn)
    rows=vectors();digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(row)
        assert all(oracle_call(fn,row)==want for fn in coracles)
        rc,raw=native_call(native,row,i%8)
        assert rc==0 and struct.unpack('<2Q',raw)==want,(row,want,rc,raw.hex())
        digest.update(struct.pack('<10Q',*row,*want))
    shape=width=0
    for il,ol in itertools.product([0,1,63,64,65,M64],[0,1,15,16,17,M64]):
        if (il,ol)==(64,16):continue
        for align in range(8):
            rc,raw=native_call(native,rows[0],align,il,ol)
            assert (rc,raw)==(INVAL,b'\x66'*16)
            shape+=1
    for member in (0,1,2,3,4,5,7):
        for value in (1<<32,M64):
            for align in range(8):
                row=list(rows[0]);row[member]=value
                rc,raw=native_call(native,row,align)
                assert (rc,raw)==(INVAL,b'\x66'*16)
                width+=1
    # Real PROT_NONE pages, complete read-only input mapping and exact output
    # view end, beyond ordinary canary alignment checks.
    protected=0
    for row in [(0,M32,2,1,1,1,0,3),(2,0,2,0,0,1,0,3),(0,0,1,1,0,1,1,1)]:
        i=GuardedView(struct.pack('<8Q',*row),readonly=True,guard_end=True)
        o=GuardedView(b'\x66'*16,guard_end=True)
        try:
            assert native(i.address,i.length,o.address,o.length)==0
            i.check(struct.pack('<8Q',*row));o.check(struct.pack('<2Q',*model(row)))
            protected+=1
            assert native(i.address,63,o.address,16)==INVAL
            i.check(struct.pack('<8Q',*row));o.check(struct.pack('<2Q',*model(row)))
            protected+=1
        finally:
            o.close();i.close()
    mutations=[
        ('missing_modulo',b'u32_mask:u64 = const() {"value":4294967295}',b'u32_mask:u64 = const() {"value":18446744073709551615}',(0,M32,2,1,1,1,0,3)),
        ('full_equality',b'compare.lt(occupancy,e_limit)',b'compare.le(occupancy,e_limit)',(2,0,2,1,1,1,0,2)),
        ('generation_equal',b'compare.ne(e_f_pipe,e_generation)',b'compare.eq(e_f_pipe,e_generation)',(0,0,2,1,0,1,1,1)),
        ('hup_writer_invert',b'compare.eq(e_writers,zero)',b'compare.ne(e_writers,zero)',(0,0,2,1,0,1,0,1)),
        ('err_reader_invert',b'compare.eq(e_readers,zero)',b'compare.ne(e_readers,zero)',(0,0,2,0,1,1,0,2)),
        ('read_mode_invert',b'compare.ne(read_flag,zero)',b'compare.eq(read_flag,zero)',(1,0,2,1,1,1,0,1)),
    ]
    detected=[]
    for name,old,new,row in mutations:
        assert source.count(old)==1
        obj=out/('mutant-'+name+'.o')
        fresh_object(compiler,source.replace(old,new),obj)
        mutant=link_object(obj,out/('mutant-'+name+'.so'))
        rc,raw=native_call(mutant,row)
        assert (rc,struct.unpack('<2Q',raw))!=(0,model(row)),name
        detected.append(name)
    live_count,page,events=live_histories(out,native,coracles,digest)
    (out/'live-poll-transcript.json').write_text(json.dumps(events,indent=2)+'\n')
    receipt={'schema':'heptakernel.native-linux-pipe-poll-snapshot-v1-test.v1','status':'PASS',
        'source_commit':lock['commit'],'source_lock_sha256':sha(LOCK.read_bytes()),
        'abi_contract_sha256':sha((ROOT/'compatibility/native-linux-pipe-poll-snapshot-v1-abi.json').read_bytes()),
        'compiler_sha256':COMPILER_SHA,'hia_sha256':sha(source),
        'original_body_sha256':[sha(x.encode()) for x in bodies],
        'original_extract_sha256':sha(csource.encode()),'native_object_sha256':sha(a),
        'native_object_bytes':len(a),'native_cold_objects_identical':True,
        'native_export':NAME,'abi_records':records,'native_undefined_imports':0,'native_relocations':0,
        'stack_receipt':stack_receipt,'protected_page_calls':protected,
        'snapshot_cases':len(rows),'shape_refusals_preserved':shape,
        'width_refusals_preserved':width,'alignments':list(range(8)),
        'compiled_mutants_detected':detected,'live_poll_checks':live_count,
        'live_transcript_sha256':sha((out/'live-poll-transcript.json').read_bytes()),
        'host_kernel':os.uname().release,'host_page_size':page,
        'comparison_sha256':digest.hexdigest(),
        'scope':'x86_64 CONFIG_64BIT captured serialized level-triggered pipe readiness only; no wait registration, EPOLLET, lock/race or descriptor ownership, no guest syscall integration, no Linux acceptance'}
    (out/'receipt.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    print(json.dumps(receipt,sort_keys=True))

if __name__=='__main__':main()
