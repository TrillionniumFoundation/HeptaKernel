#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte-memory and SysV stack oracle for the bounded exec component.

This module does not import the HIA author or translate HIA instructions.
The native host harness supplies the real ordinary ownership/planning graph;
this oracle derives expected user reads and the entire output page independently.
"""
from __future__ import annotations
import random,struct
MASK=(1<<64)-1
PAGE=4096
INITIAL_RSP_HEADROOM=128
CODE=0x40000000
STACK=0x40002000
DATA=0x40004000
ANON=0x40200000
WORK_BYTES=20864
PREFIX_BYTES=4160
Q_MAGIC=int.from_bytes(b'HKEXA001','little')
R_MAGIC=int.from_bytes(b'HKEXV001','little')
def words(*values):return struct.pack('<'+'Q'*len(values),*(x&MASK for x in values))
def request(argv=DATA,envp=DATA+PAGE,entry=CODE+256):
    return words(Q_MAGIC,1,59,argv,envp,STACK,entry,CODE+64,56,2,0,0)
def pattern(n,seed=0):return bytes((i*29+seed*61+7)&255 for i in range(n))
def initial_work(case,seed):
    work=bytearray(pattern(WORK_BYTES,seed))
    if 'before_prefix' in case:
        assert len(case['before_prefix'])==PREFIX_BYTES
        work[:PREFIX_BYTES]=case['before_prefix']
    return bytes(work)

class Refusal(Exception):
    def __init__(self,status):self.status=status

class Memory:
    def __init__(self,pages,*,override=None):
        self.pages={int(k):bytes(v) for k,v in pages.items()};self.trace=[];self.override=override
        assert all(k%PAGE==0 and len(v)==PAGE for k,v in self.pages.items())
    def copy(self,address,count):
        if not 0<=address<=MASK or not 0<=count<=8:raise Refusal(-14)
        if count:
            end=address+count
            if end>MASK or end>0x7ffffffff000:raise Refusal(-14)
            if not (CODE<=address<CODE+8*PAGE or ANON<=address<ANON+64*PAGE):raise Refusal(-14)
            # The whole pointer/byte range is admitted before the double is called.
            locations=[(at//PAGE*PAGE,at%PAGE) for at in range(address,end)]
            if any(page not in self.pages for page,_ in locations):raise Refusal(-14)
        else:locations=[]
        result=count
        if self.override is not None and len(self.trace)+1==self.override[0]:result=self.override[1]&MASK
        self.trace.append(dict(address=address,count=count,result=result))
        if result!=count:raise Refusal(result-(1<<64) if result>>63 else -5)
        return bytes(self.pages[page][offset] for page,offset in locations)

def expected(q,pages,before,*,lengths=None,override=None,owner_status=0):
    assert len(before)>=PREFIX_BYTES
    memory=Memory(pages,override=override)
    def result(status,output=None,**extra):
        return dict(status=status&MASK,signed_status=status,output=bytes(before[:PREFIX_BYTES]) if output is None else output,
            trace=memory.trace,**extra)
    if lengths is None:lengths=(len(q),65600,len(before))
    if tuple(lengths)!=(96,65600,20864):return result(-22)
    try:
        magic,version,nr,argv,envp,stack,entry,phdr,phent,phnum,r0,r1=struct.unpack('<12Q',q)
    except struct.error:return result(-22)
    if (magic,version,nr,stack,phdr,phent,phnum,r0,r1)!=(Q_MAGIC,1,59,STACK,CODE+64,56,2,0,0):return result(-22)
    if not CODE<=entry<CODE+PAGE:return result(-22)
    if owner_status:return result(owner_status)
    strings=[];string_bytes=0
    try:
        memory.copy(0,0)
        def vector(address):
            nonlocal string_bytes
            logical=[]
            if address==0:return logical
            for index in range(442):
                position=address+index*8
                if position>MASK:raise Refusal(-14)
                pointer=int.from_bytes(memory.copy(position,8),'little')
                if pointer==0:return logical
                if len(strings)+len(logical)>=441:raise Refusal(-7)
                value=bytearray()
                while True:
                    if string_bytes+len(value)>=PAGE:raise Refusal(-7)
                    octet=memory.copy(pointer+len(value),1)
                    value.extend(octet)
                    if octet==b'\0':break
                logical.append(bytes(value));string_bytes+=len(value)
            raise Refusal(-7)
        arguments=vector(argv)
        if not arguments:arguments=[b'\0'];string_bytes=1
        strings.extend(arguments)
        environment=vector(envp);strings.extend(environment)
        argc,envc=len(arguments),len(environment)
        characters=b''.join(strings)
        vector_bytes=8*(argc+envc+15)
        string_start=PAGE-len(characters)
        if vector_bytes>string_start:raise Refusal(-7)
        sp=(string_start-vector_bytes)//16*16
        if sp<INITIAL_RSP_HEADROOM:raise Refusal(-7)
        page=bytearray(PAGE);page[string_start:]=characters
        addresses=[];position=STACK+string_start
        for value in strings:addresses.append(position);position+=len(value)
        entries=[argc,*addresses[:argc],0,*addresses[argc:],0,
            3,phdr,4,phent,5,phnum,6,PAGE,9,entry,0,0]
        vectors=words(*entries);assert len(vectors)==vector_bytes
        page[sp:sp+vector_bytes]=vectors
        receipt=words(R_MAGIC,1,STACK,STACK+sp,argc,envc,len(characters),vector_bytes)
        assert sp>=INITIAL_RSP_HEADROOM and sp%16==0 and sp+len(vectors)<=string_start and len(page)==PAGE
        return result(0,bytes(page)+receipt,argc=argc,envc=envc,string_bytes=len(characters),rsp=STACK+sp)
    except Refusal as error:return result(error.status)

def blank_pages():return {CODE+i*PAGE:bytearray(PAGE) for i in (0,2,4,5,6,7)}
def put(pages,address,data):
    for at,value in enumerate(data,address):
        page=at//PAGE*PAGE
        if page not in pages:raise ValueError('fixture write crosses an absent page')
        pages[page][at%PAGE]=value
def build_case(name,args,env,*,argv=DATA,envp=DATA+PAGE,strings=DATA+2*PAGE):
    pages=blank_pages();pointers=[];cursor=strings
    for value in [*args,*env]:
        value=bytes(value);assert b'\0' not in value
        pointers.append(cursor);put(pages,cursor,value+b'\0');cursor+=len(value)+1
    if argv:put(pages,argv,words(*pointers[:len(args)],0))
    if envp:put(pages,envp,words(*pointers[len(args):],0))
    return dict(name=name,request=request(argv,envp),pages={k:bytes(v) for k,v in pages.items()},wanted=0)

def cases(seed=20261217100):
    out=[build_case('multiple-and-environment',[b'alpha',b'',b'x'*80],[b'K=V',b'EMPTY=']),
         build_case('null-vectors',[],[],argv=0,envp=0),
         build_case('empty-vectors',[],[]),
         build_case('unaligned-vectors',[b'one',b'two'],[b'A=B'],argv=DATA+1,envp=DATA+PAGE+3),
         build_case('readonly-code-as-source',[b'code-arg'],[b'X=Y'],argv=CODE+512,envp=CODE+640,strings=CODE+1024)]
    def special(name,argv,envp,edits,wanted=0):
        p=blank_pages()
        for address,value in edits:put(p,address,value)
        out.append(dict(name=name,request=request(argv,envp),pages={k:bytes(v) for k,v in p.items()},wanted=wanted))
    special('repeated-and-overlapping',DATA,0,[(DATA,words(DATA+8192,DATA+8194,DATA+8192,0)),(DATA+8192,b'abcdef\0')])
    special('pointer-crosses-readable-pages',DATA+PAGE-4,0,[(DATA+PAGE-4,words(DATA+8192,0)),(DATA+8192,b'p\0')])
    special('nul-at-owned-window-end',DATA,0,[(DATA,words(CODE+8*PAGE-1,0))])
    special('last-byte-nonnul-fault',DATA,0,[(DATA,words(CODE+8*PAGE-1,0)),(CODE+8*PAGE-1,b'X')],-14)
    special('pointer-crosses-hole',STACK+PAGE-4,0,[], -14)
    special('nul-before-hole',DATA,0,[(DATA,words(STACK+PAGE-1,0))])
    special('nonnul-before-hole',DATA,0,[(DATA,words(STACK+PAGE-1,0)),(STACK+PAGE-1,b'Q')],-14)
    for value in (1,0x600000,CODE+PAGE,0x40240000,0x8000000000000000,MASK-3,DATA+(1<<32)):
        special('bad-vector-'+hex(value),value,0,[],-14)
        special('bad-string-'+hex(value),DATA,0,[(DATA,words(value,0))],-14)
    exact=build_case('single-argument-payload-3839-headroom-128',[b'a'*3839],[])
    exact['wanted_rsp']=STACK+128;out.append(exact)
    for size in (3840,3967,3968):
        too=build_case('single-argument-payload-'+str(size)+'-insufficient-headroom',[b'a'*size],[])
        too['wanted']=-7;out.append(too)
    special('unterminated-4096-byte-string',DATA,0,[(DATA,words(DATA+8192,0)),(DATA+8192,b'u'*4096)],-7)
    for amount,wanted in ((426,0),(427,0),(428,-7),(440,-7),(441,-7),(442,-7)):
        special('empty-arguments-'+str(amount),DATA,0,[(DATA,words(*([DATA+8192]*amount),0))],wanted)
        if amount==427:out[-1]['wanted_rsp']=STACK+128
    for amount,wanted in ((425,0),(426,0),(427,-7),(439,-7),(440,-7),(441,-7)):
        special('normalized-argv-plus-env-'+str(amount),0,DATA,[(DATA,words(*([DATA+8192]*amount),0))],wanted)
        if amount==426:out[-1]['wanted_rsp']=STACK+128
    for prot in (1,3):
        p=blank_pages();p.update({ANON+i*PAGE:bytearray(PAGE) for i in range(3)})
        put(p,ANON+2*PAGE-4,words(ANON+32,ANON+3*PAGE-2,0))
        put(p,ANON+32,b'anon\0');put(p,ANON+3*PAGE-2,b'Z\0')
        out.append(dict(name='anonymous-cross-page-prot-'+str(prot),request=request(ANON+2*PAGE-4,0),
            pages={k:bytes(v) for k,v in p.items()},anon_pages=3,anon_prot=prot,wanted=0))
    p=blank_pages();put(p,DATA,words(ANON,0))
    out.append(dict(name='anonymous-none-permission',request=request(DATA,0),pages={k:bytes(v) for k,v in p.items()},
        anon_pages=1,anon_prot=0,wanted=-14))
    p=blank_pages();p[ANON]=bytearray(PAGE)
    out.append(dict(name='anonymous-pointer-partial-prefix',request=request(ANON+PAGE-7,0),
        pages={k:bytes(v) for k,v in p.items()},anon_pages=1,anon_prot=3,wanted=-14))
    base=out[0]
    for offset,value in ((0,0),(8,2),(16,59+(1<<32)),(40,STACK+16),(48,CODE+PAGE),(56,CODE+65),(64,56+(1<<32)),(72,3),(80,1),(88,MASK)):
        q=bytearray(base['request']);q[offset:offset+8]=words(value)
        out.append(dict(base,name='request-'+str(offset),request=bytes(q),wanted=-22))
    for root,exact in enumerate((96,65600,20864)):
        for length in (0,exact-1,exact+1,exact+(1<<32),MASK):
            lengths=[96,65600,20864];lengths[root]=length
            out.append(dict(base,name='shape-'+str(root)+'-'+str(length),lengths=lengths,wanted=-22))
    for index in (1,2,5):
        for ret in (MASK,(-14)&MASK,(-16)&MASK,1<<32,7):
            wanted=ret-(1<<64) if ret>>63 else -5
            out.append(dict(base,name='terminal-'+str(index)+'-'+str(ret),override=(index,ret),wanted=wanted))
    rng=random.Random(seed)
    for i in range(48):
        args=[bytes(rng.randrange(1,256) for _ in range(rng.randrange(81))) for _ in range(rng.randrange(13))]
        env=[bytes(rng.randrange(1,256) for _ in range(rng.randrange(81))) for _ in range(rng.randrange(9))]
        out.append(build_case('random-'+str(i),args,env,argv=DATA+(i%7),envp=DATA+PAGE+(i%5)))
    previous=build_case('previous-success',[b'previous-image'],[b'OLD=VALUE'])
    prior=expected(previous['request'],previous['pages'],pattern(WORK_BYTES,991))
    assert prior['status']==0 and prior['output'][PAGE:PAGE+8]==words(R_MAGIC)
    for original,name in ((next(c for c in out if c['name']=='empty-arguments-428'),'stale-ready-output-headroom-refusal'),
                          (next(c for c in out if c['name']=='bad-vector-0x1'),'stale-ready-output-user-fault'),
                          (next(c for c in out if c['name']=='request-0'),'stale-ready-output-header-refusal')):
        out.append(dict(original,name=name,before_prefix=prior['output']))
    assert len({x['name'] for x in out})==len(out)
    return out
