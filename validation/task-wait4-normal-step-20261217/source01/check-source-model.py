#!/usr/bin/env python3
"""Source-only, bounded Python model of exact HIA text; no compiler/native execution.

This is deliberately independent of the author's rendering and of the native
toolchain. It parses the three actual source texts, interprets their elementary
operations on Python-owned bytearrays, and compares whole roots with an
independently written wait4 contract oracle. Its results are MODEL evidence only.
"""
from pathlib import Path
from collections import Counter
from dataclasses import dataclass, field
import ast
import hashlib
import json
import re
import struct
import sys
import time

ROOT=Path(__file__).resolve().parent
SOURCE=ROOT/'source'
OUT=ROOT/'source-checks'
U64=(1<<64)-1
PIDMAX=(1<<31)-1
LEDGER_MAGIC=int.from_bytes(b'HIATL001','little')
PLAN_MAGIC=int.from_bytes(b'HIATWP01','little')
RESULT_MAGIC=int.from_bytes(b'HIAW4S01','little')

def identity(path):
    b=path.read_bytes()
    return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())

def pack(words):return struct.pack('<'+'Q'*len(words),*(w&U64 for w in words))
def words(data):return list(struct.unpack('<'+'Q'*(len(data)//8),data))
def poison(n,seed):return bytes((i*29+seed*17+53)&255 for i in range(n))
def err(number):return number&U64

def params(text):
    if not text:return []
    return [tuple(p.split(':')) for p in text.split(',')]

def names(text):return text.split(',') if text else []

def parse_source(text):
    result={};imports=[];exports=[];current=None;block=None
    for lineno,line in enumerate(text.splitlines(),1):
        if line.startswith('hia-asm.v1 '):
            if line!='hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf':raise ValueError('profile')
        elif line.startswith('exports('):exports=names(line[8:-1])
        elif line.startswith('import '):
            m=re.fullmatch(r'import (\w+)\((.*?)\) -> \((\w+)\) effects\((.*?)\)',line)
            if not m:raise ValueError(('import',lineno,line))
            imports.append((m[1],names(m[2]),m[3]))
        elif line.startswith('fn '):
            m=re.fullmatch(r'fn (\w+)\((.*?)\) -> \((\w+)\) effects\((.*?)\) entry\((\w+)\)',line)
            if not m or current is not None:raise ValueError(('function',lineno,line))
            current=dict(name=m[1],params=params(m[2]),result=m[3],effects=names(m[4]),entry=m[5],blocks={})
            if m[1] in result:raise ValueError('duplicate function')
            result[m[1]]=current
        elif line.startswith('block '):
            m=re.fullmatch(r'block (\w+)\((.*?)\)',line)
            if not m or current is None or m[1] in current['blocks']:raise ValueError(('block',lineno,line))
            block=dict(params=params(m[2]),code=[]);current['blocks'][m[1]]=block
        elif line=='end':
            if current is None:raise ValueError('unexpected end')
            current=None;block=None
        elif line.startswith('  '):
            if block is None:raise ValueError('instruction without block')
            s=line.strip()
            m=re.fullmatch(r'branch (\w+) (\w+)\((.*?)\) (\w+)\((.*?)\)',s)
            if m:code=('branch',m[1],m[2],names(m[3]),m[4],names(m[5]))
            else:
                m=re.fullmatch(r'jump (\w+)\((.*?)\)',s)
                if m:code=('jump',m[1],names(m[2]))
                else:
                    m=re.fullmatch(r'ret\((\w+)\)',s)
                    if m:code=('ret',m[1])
                    else:
                        m=re.fullmatch(r'(?:(\w+):(\w+)|(_)) = ([\w.]+)\((.*?)\)(?: (\{.*\}))?',s)
                        if not m:raise ValueError(('instruction',lineno,line))
                        code=('op',m[1] or '_',m[2],m[4],names(m[5]),json.loads(m[6]) if m[6] else {})
            block['code'].append((lineno,code))
        else:raise ValueError(('unsupported framing',lineno,line))
    if current is not None:raise ValueError('unterminated function')
    for f in result.values():
        if f['blocks'][f['entry']]['params']!=f['params']:raise ValueError('entry parameter mismatch')
        for b in f['blocks'].values():
            if not b['code'] or b['code'][-1][1][0] not in ('ret','branch','jump'):raise ValueError('missing terminator')
            if any(c[0] in ('ret','branch','jump') for _,c in b['code'][:-1]):raise ValueError('early terminator')
    return result,imports,exports

@dataclass(eq=False)
class Backing:
    name:str
    data:bytearray
    views:list=field(default_factory=list)

@dataclass(eq=False)
class View:
    root:Backing
    offset:int
    length:int
    mutable:bool
    parent:object=None
    active:bool=True

    def ancestor_of(self,other):
        p=other.parent
        while p is not None:
            if p is self:return True
            p=p.parent
        return False

    def bounds(self,at,size,write=False):
        if not self.active or at<0 or size<0 or at+size>self.length:raise ValueError('model buffer bounds/lifetime')
        if write and not self.mutable:raise ValueError('model readonly write')
        lo=self.offset+at;hi=lo+size
        for v in self.root.views:
            if v is self or not v.active or v.ancestor_of(self):continue
            if max(lo,v.offset)<min(hi,v.offset+v.length) and (write or v.mutable):
                raise ValueError('model overlapping live loan access')
        return lo

    def borrow(self,at,size,mutable):
        if not self.active or at<0 or size<0 or at+size>self.length:raise ValueError('model borrow bounds')
        if mutable and not self.mutable:raise ValueError('mutable loan from readonly')
        lo=self.offset+at
        for v in self.root.views:
            if not v.active or v is self or v.ancestor_of(self):continue
            if max(lo,v.offset)<min(lo+size,v.offset+v.length) and (mutable or v.mutable):
                raise ValueError('model overlapping live sibling loans')
        v=View(self.root,lo,size,mutable,self)
        self.root.views.append(v)
        return v

    def end(self):
        if self.parent is None or not self.active:raise ValueError('invalid loan end')
        if any(v.active and self.ancestor_of(v) for v in self.root.views):raise ValueError('child loan remains')
        self.active=False

class TextModel:
    def __init__(self,texts):
        self.functions={};self.imports=[];self.exports=[]
        for text in texts:
            f,i,e=parse_source(text)
            if set(f)&set(self.functions):raise ValueError('duplicate graph definition')
            self.functions.update(f);self.imports.extend(i);self.exports.extend(e)
        for name,types,result in self.imports:
            f=self.functions[name]
            if [t for _,t in f['params']]!=types or f['result']!=result:raise ValueError('ABI signature differs')
        if len(set(self.exports))!=len(self.exports):raise ValueError('duplicate export')
        self.reset()

    def reset(self):
        self.operations=0;self.call_counts=Counter();self.writes=[];self.active_calls=[];self.borrow_count=0;self.ended_count=0

    def cast(self,x,t):
        if t=='bool':
            if type(x) is not bool:raise ValueError('bool type')
            return x
        if t in ('readbuf','mutbuf'):
            if not isinstance(x,View) or not x.active:raise ValueError('view type/lifetime')
            if t=='mutbuf' and not x.mutable:raise ValueError('mutable parameter type')
            return x
        if t not in ('u8','u32','u64','usize') or type(x) is not int:raise ValueError(('scalar type',t,x))
        return x&((1<<({'u8':8,'u32':32}.get(t,64)))-1)

    def call(self,name,args):
        f=self.functions[name]
        if len(args)!=len(f['params']):raise ValueError(('call arity',name))
        self.call_counts[name]+=1;self.active_calls.append(name)
        bname=f['entry'];bargs=args
        try:
            while True:
                b=f['blocks'][bname]
                if len(bargs)!=len(b['params']):raise ValueError('block arity')
                env={n:self.cast(v,t) for (n,t),v in zip(b['params'],bargs)}
                for line,c in b['code']:
                    self.operations+=1
                    if self.operations>1000000:raise ValueError('bounded source-model operation limit')
                    if c[0]=='ret':return self.cast(env[c[1]],f['result'])
                    if c[0]=='jump':
                        bname=c[1];bargs=[env[x] for x in c[2]];break
                    if c[0]=='branch':
                        condition=self.cast(env[c[1]],'bool')
                        bname=c[2] if condition else c[4]
                        bargs=[env[x] for x in (c[3] if condition else c[5])];break
                    _,dest,t,op,argnames,attrs=c
                    values=[env[x] for x in argnames]
                    value=self.op(op,values,attrs,t,name,line)
                    if dest!='_':
                        if dest in env:raise ValueError('redefined local')
                        env[dest]=self.cast(value,t)
        finally:self.active_calls.pop()

    def op(self,op,a,attrs,t,name,line):
        if op=='const':return attrs['value']
        if op=='call':return self.call(attrs['function'],a)
        if op=='compare.eq':return a[0]==a[1]
        if op=='compare.ne':return a[0]!=a[1]
        if op=='compare.lt':return a[0]<a[1]
        if op=='compare.le':return a[0]<=a[1]
        if op=='compare.gt':return a[0]>a[1]
        if op=='bool.and':return a[0] and a[1]
        if op=='bool.or':return a[0] or a[1]
        if op=='bit.and':return a[0]&a[1]
        if op=='bit.or':return a[0]|a[1]
        if op=='int.add.wrap':return a[0]+a[1]
        if op=='int.mul.wrap':return a[0]*a[1]
        if op=='int.cast':
            if attrs!={'mode':'wrap'}:raise ValueError('cast mode')
            return a[0]
        if op in ('int.shl.checked','int.shr.checked'):
            if not 0<=a[1]<64:raise ValueError('model checked shift')
            return a[0]<<a[1] if op=='int.shl.checked' else a[0]>>a[1]
        if op=='select':return a[1] if self.cast(a[0],'bool') else a[2]
        if op=='buffer.len':return a[0].length
        if op=='buffer.load':return a[0].root.data[a[0].bounds(a[1],1)]
        if op=='buffer.store':
            v,at,value=a;absolute=v.bounds(at,1,True)
            v.root.data[absolute]=value
            self.writes.append((name,v.root.name,absolute,value))
            return None
        if op=='buffer.fill_range':
            v,at,size,value=a;absolute=v.bounds(at,size,True)
            for i in range(size):
                v.root.data[absolute+i]=value;self.writes.append((name,v.root.name,absolute+i,value))
            return None
        if op=='borrow.read':
            self.borrow_count+=1;return a[0].borrow(0,a[0].length,False)
        if op in ('borrow.read_range','borrow.mut_range'):
            self.borrow_count+=1;return a[0].borrow(a[1],a[2],op=='borrow.mut_range')
        if op=='loan.end':
            a[0].end();self.ended_count+=1;return None
        raise ValueError(('unsupported model operation',name,line,op))

def ledger_valid(b):
    l=words(b)
    if not (l[0]==LEDGER_MAGIC and l[1]==1 and l[2]!=0 and 1<=l[3]<=PIDMAX and
            l[4]!=0 and l[5]==l[3] and l[10]<=3):return False
    if l[10]==0:return all(x==0 for x in l[6:])
    if not (1<=l[6]<=PIDMAX and l[7]!=0 and l[6]!=l[3] and l[8]==l[3] and
            l[9]==l[4] and l[14]==l[6]):return False
    if l[10]==1:return all(l[i]==0 for i in (11,12,13,15))
    if not ((l[11]&~0xff00)==0 and 0<l[12]<=l[2] and l[15] in (60,231)):return False
    return l[13]==0 if l[10]==2 else l[12]<l[13]<=l[2]

def disposition(q,l):
    if l[10] in (0,3) or (q[4]==1 and q[5]!=l[6]):return 2
    if l[10]==2:return 3
    return 1 if q[6]&1 else 0

def wait_check(q,lbytes):
    if q[0]!=1 or q[7]!=0:return err(-22)
    if not ((q[4]==0 and q[5]==0) or (q[4]==1 and 1<=q[5]<=PIDMAX)):return err(-22)
    if q[6]>1:return err(-95)
    if not ledger_valid(lbytes):return err(-5)
    l=words(lbytes)
    if q[1]!=l[2] or q[2]!=l[3] or q[3]!=l[4]:return err(-11)
    if disposition(q,l)==3 and l[2]==U64:return err(-75)
    return 0

def make_plan(qbytes,lbytes):
    q=words(qbytes);l=words(lbytes);d=disposition(q,l)
    normal=d==3;result=l[6] if normal else err(-10) if d==2 else 0
    status=l[11] if normal else 0
    return pack([PLAN_MAGIC,1,64,128,288,d,result,status])+qbytes+lbytes+pack([int(normal),int(d!=0),int(normal),0])

def oracle(raw,live,work,planner_return=None,consumer_return=None):
    raw=bytes(raw);live=bytearray(live);work=bytearray(work)
    calls=dict(planner=0,owner_plan=0,consumer=0,publish=0)
    def done(status):return status,raw,bytes(live),bytes(work),calls
    if (len(raw),len(live),len(work))!=(64,128,640):return done(err(-22))
    calls['planner']=1;r=words(raw)
    if r[0]!=1 or r[6]!=0 or r[7]!=0:return done(err(-22))
    pid=r[4]&0xffffffff;options=r[5]&0xffffffff
    if options&0x1ffffff4:return done(err(-22))
    if pid==0x80000000:return done(err(-3))
    if options&0xfffffffe:return done(err(-95))
    if pid!=0xffffffff and not 1<=pid<=PIDMAX:return done(err(-95))
    canonical=pack([1,r[1],r[2],r[3],0 if pid==0xffffffff else 1,0 if pid==0xffffffff else pid,options,0])
    work[320:328]=b'\0'*8;work[256:320]=canonical;calls['owner_plan']=1
    status=wait_check(words(canonical),live)
    if status==0:work[320:608]=make_plan(canonical,bytes(live))
    if planner_return is not None:status=planner_return
    if status:return done(status)
    work[128:256]=live;calls['consumer']=1
    plan=bytes(work[320:608]);staged=bytes(work[128:256]);qbytes=plan[64:128]
    status=wait_check(words(qbytes),staged)
    if status:return done(status)
    if plan!=make_plan(qbytes,staged):return done(err(-5))
    p=words(plan);l=words(staged);d=p[5]
    if d==3:l[13]=l[2]+1;l[10]=3;l[2]+=1
    work[128:256]=pack(l);work[608:640]=pack([d,p[6],p[7],p[34]])
    if consumer_return is not None:return done(consumer_return)
    calls['publish']=1
    public=[RESULT_MAGIC,1,128,d,p[33],p[6],p[34],p[7],p[6] if d==3 else 0,
            p[32],l[2],l[12] if d==3 else 0,0,0,0,0]
    work[:128]=pack(public);live[:]=work[128:256]
    return done(0)

def make_ledger(state=2,exit_code=7,epoch=7,parent=11,child=29,inc=0x100000003,child_inc=0x200000005,kind=60):
    l=[LEDGER_MAGIC,1,epoch,parent,inc,parent,0,0,0,0,0,0,0,0,0,0]
    if state:
        l[6:]=[child,child_inc,parent,inc,state,0,0,0,child,0]
        if state>=2:l[11]=(exit_code&255)<<8;l[12]=max(1,epoch-1);l[15]=kind
        if state==3:l[13]=epoch
    return pack(l)

def make_raw(live,pid=U64,options=0):
    l=words(live)
    return pack([1,l[2],l[3],l[4],pid,options,0,0])

def replace_word(data,index,value):
    b=bytearray(data);b[index*8:(index+1)*8]=pack([value]);return bytes(b)

def guarded(name,data,mutable):
    guard=poison(32,len(data)+len(name))
    backing=Backing(name,bytearray(guard+bytes(data)+guard))
    view=View(backing,32,len(data),mutable)
    return view

def image(v):return bytes(v.root.data[v.offset:v.offset+v.length])

def invoke(model,raw,live,work,planner_return=None,consumer_return=None,views=None):
    before=(bytes(raw),bytes(live),bytes(work)) if views is None else tuple(image(v) for v in views)
    expected=oracle(*before,planner_return=planner_return,consumer_return=consumer_return)
    roots=views or (guarded('raw',before[0],False),guarded('live',before[1],True),guarded('work',before[2],True))
    initial_guards=[(bytes(v.root.data[:32]),bytes(v.root.data[32+v.length:])) for v in roots]
    model.reset();actual=model.call('native_task_wait4_normal_step',list(roots))
    after=tuple(image(v) for v in roots)
    if (actual,)+after!=expected[:4]:raise AssertionError(('oracle mismatch',actual,expected[0],[hashlib.sha256(x).hexdigest() for x in after]))
    for v,g in zip(roots,initial_guards):
        if (bytes(v.root.data[:32]),bytes(v.root.data[32+v.length:]))!=g:raise AssertionError('guard mismatch')
        if any(x.active for x in v.root.views):raise AssertionError('unended model loan')
    if model.borrow_count!=model.ended_count:raise AssertionError('loan count mismatch')
    wanted=expected[4]
    for fn,key in [('native_task_wait4_plan','planner'),('native_task_wait_plan','owner_plan'),
                   ('native_task_wait_consume','consumer'),('w4s_publish','publish')]:
        if model.call_counts[fn]!=wanted[key]:raise AssertionError(('call count',fn,model.call_counts[fn],wanted[key]))
    public=[(i,w) for i,w in enumerate(model.writes) if w[1]=='work' and 32<=w[2]<160]
    live_writes=[(i,w) for i,w in enumerate(model.writes) if w[1]=='live']
    if any(w[1]=='raw' for w in model.writes):raise AssertionError('raw write')
    if actual:
        if after[1]!=before[1] or after[2][:128]!=before[2][:128] or public or live_writes:raise AssertionError('nonzero publication')
    else:
        if [w[2]-32 for _,w in public]!=list(range(8,128))+list(range(8)):raise AssertionError('public byte order')
        if [w[2]-32 for _,w in live_writes]!=list(range(128)):raise AssertionError('ledger byte order')
        if not public[119][0]<live_writes[0][0]<=live_writes[-1][0]<public[120][0]:raise AssertionError('payload/ledger/READY order')
        if model.writes[-8:]!=[w for _,w in public[-8:]]:raise AssertionError('READY not final writes')
    return dict(status=actual,before=before,after=after,calls=wanted,operations=model.operations,
                loans=model.borrow_count,writes=model.writes,views=roots)

def baseline_cases():
    rows=[]
    def add(name,raw,live,work=None):
        if work is None:
            work=bytearray(poison(640,len(rows)+1));work[:8]=pack([RESULT_MAGIC]);work[320:328]=pack([PLAN_MAGIC]);work=bytes(work)
        rows.append((name,bytes(raw),bytes(live),bytes(work)))
    for code in range(256):
        for selector in ('any','exact'):
            l=make_ledger(exit_code=code,epoch=(1<<32)+7,kind=60 if code%2==0 else 231)
            add(f'exit-{code}-{selector}',make_raw(l,U64 if selector=='any' else 29,code&1),l)
    for child in (1,29,PIDMAX):
        for state in range(4):
            for selector in ('any','exact','miss'):
                for option in (0,1):
                    l=make_ledger(state,255,epoch=11,child=child)
                    pid=U64 if selector=='any' else child if selector=='exact' else 17
                    add(f'state-{child}-{state}-{selector}-{option}',make_raw(l,pid,option),l)
    for pid in (U64,0xffffffff,0xdeadbeef0000001d,0x800000007fffffff):
        for option in (0,1,0xdeadbeef00000000,0x8000000000000001):
            for state in (1,2):
                l=make_ledger(state)
                add(f'low32-{pid}-{option}-{state}',make_raw(l,pid,option),l)
    for epoch in (1,2,(1<<32)+5,U64-1,U64):
        for state in range(4):
            for option in (0,1):
                l=make_ledger(state,255,epoch=epoch)
                add(f'epoch-{epoch}-{state}-{option}',make_raw(l,options=option),l)
    good=make_ledger();raw=make_raw(good)
    for index in (0,6,7):
        for value in (0,1,2,(1<<32),U64):
            if words(raw)[index]!=value:add(f'raw-format-{index}-{value}',replace_word(raw,index,value),good)
    for pid in (U64,0,0x80000000,0x80000001,29):
        for option in (0,1,2,4,8,0x1000000,0x20000000,0x40000000,0x80000000,0xe000000b):
            add(f'raw-priority-{pid}-{option}',make_raw(good,pid,option),good)
    for index in (1,2,3):
        for value in (0,words(raw)[index]^1,words(raw)[index]^(1<<32),U64):
            add(f'raw-authority-{index}-{value}',replace_word(raw,index,value),good)
    for index in range(16):
        for value in sorted(set((0,words(good)[index]^1,words(good)[index]^(1<<32),U64))):
            if value!=words(good)[index]:add(f'ledger-word-{index}-{value}',raw,replace_word(good,index,value))
    for root_index,size in enumerate((64,128,640)):
        for length in (0,size-1,size+1):
            triple=[raw,good,poison(640,71)]
            triple[root_index]=(triple[root_index]+poison(length,19))[:length]
            add(f'exact-shape-{root_index}-{length}',*triple)
    if len({r[0] for r in rows})!=len(rows):raise AssertionError('duplicate baseline case')
    return rows

def source_control(text,function,old,new):
    start=text.index('fn '+function+'(');end=text.index('\nend\n',start)+5
    body=text[start:end]
    if body.count(old)!=1:raise AssertionError(('control match',function,body.count(old)))
    return text[:start]+body.replace(old,new)+text[end:]

def structural_check(caller,planner,owner,abi):
    parsed,imports,exports=parse_source(caller)
    if len(parsed)!=5 or sum(len(f['blocks']) for f in parsed.values())!=20:raise AssertionError('caller inventory')
    if imports!=[('native_task_wait4_plan',['readbuf','readbuf','mutbuf'],'u64'),
                 ('native_task_wait_consume',['readbuf','mutbuf','mutbuf'],'u64')]:raise AssertionError('caller imports')
    if exports!=['native_task_wait4_normal_step']:raise AssertionError('caller export')
    entry=parsed[exports[0]]
    if [t for _,t in entry['params']]!=['readbuf','mutbuf','mutbuf']:raise AssertionError('entry params')
    loans=[]
    for fn,f in parsed.items():
        for bn,b in f['blocks'].items():
            constants={};opened=[]
            for _,c in b['code']:
                if c[0]=='op':
                    _,dest,t,op,args,attrs=c
                    if op=='const':constants[dest]=attrs['value']
                    if op in ('borrow.read_range','borrow.mut_range'):
                        at,size=constants[args[1]],constants[args[2]]
                        loans.append(dict(function=fn,block=bn,name=dest,root=args[0],at=at,bytes=size,mutable=op=='borrow.mut_range'))
                        opened.append(dest)
                    if op=='loan.end':
                        if args[0] not in opened:raise AssertionError('unexpected loan end')
                        opened.remove(args[0])
            if opened:raise AssertionError('loan crosses caller block boundary')
    expected=[(0,128,False),(256,352,True),(0,128,False),(128,128,True),
              (320,288,False),(128,128,True),(608,32,True),(128,512,False),(128,128,False)]
    if [(x['at'],x['bytes'],x['mutable']) for x in loans]!=expected:raise AssertionError('caller loan inventory')
    top=caller.split('fn w4s_publish(',1)[0]
    for token in ('plan_status:u64 = call(plan_raw,plan_current,plan_workspace)',
                  'consume_status:u64 = call(consume_plan,consume_private,consume_reply)',
                  'plan_ok:bool = compare.eq(plan_status,plan_zero)',
                  'consume_ok:bool = compare.eq(consume_status,consume_zero)',
                  'branch plan_ok stage(plan_live,plan_work) refused(plan_status)',
                  'branch consume_ok commit(consume_live,consume_work) refused(consume_status)'):
        if top.count(token)!=1:raise AssertionError(('full status token',token))
    if any(c[0]=='op' and c[3] in ('buffer.load','buffer.store','call') for _,c in entry['blocks']['start']['code']):raise AssertionError('payload before exact shape')
    graph=TextModel([caller,planner,owner])
    if len(graph.exports)!=7 or len(graph.imports)!=3:raise AssertionError('full graph source metadata')
    expected_exports={'native_task_wait4_normal_step','native_task_wait4_plan','native_task_normal_terminal_publish',
      'native_task_wait_plan','native_task_wait_plan_validate','native_task_wait_consume','native_task_wait_observe'}
    if set(graph.exports)!=expected_exports:raise AssertionError('complete owner exports')
    if abi['exports'][0]['root_bytes']!=[64,128,640] or abi['exports'][0]['machine_argument_words']!=6:raise AssertionError('ABI roots')
    if abi['source_sha256']!=hashlib.sha256(caller.encode()).hexdigest():raise AssertionError('ABI source SHA')
    return dict(functions=5,blocks=20,exports=1,direct_imports=2,root_bytes=[64,128,640],machine_argument_words=6,
                source_derived_graph_objects=3,source_derived_abi_records=10,source_derived_external_relocations=3,
                source_derived_complete_exports=sorted(graph.exports),caller_loans=loans,
                all_caller_loans_ended_in_opening_block=True,no_shape_path_payload_access=True)

def provider_sequences(caller,planner,owner,original,record):
    high=1<<32
    planner_control=source_control(planner,'native_task_wait4_plan','  ret(status)\n',
        '  controlled_status:u64 = const() {"value":4294967296}\n  ret(controlled_status)\n')
    consumer_high=source_control(owner,'native_task_wait_consume','  v49:u64 = const() {"value":0}',
        '  v49:u64 = const() {"value":4294967296}')
    consumer_einval=source_control(owner,'native_task_wait_consume','  v49:u64 = const() {"value":0}',
        '  v49:u64 = const() {"value":18446744073709551594}')
    controls={'planner_high':(planner_control,owner,high,None),
              'consumer_high':(planner,consumer_high,None,high),
              'consumer_einval':(planner,consumer_einval,None,err(-22))}
    control_identities={}
    for cname,(cp,co,ps,cs) in controls.items():
        for fname,text in [('src/task_wait4_plan.hepta',cp),('src/task_terminal_wait.hepta',co)]:
            path=OUT/'controls'/cname/fname;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(text)
            control_identities[cname+'/'+fname]=identity(path)
        model=TextModel([caller,cp,co])
        for child in (1,29,PIDMAX):
            for code in (0,255):
                l=make_ledger(exit_code=code,epoch=(1<<32)+9,child=child);r=make_raw(l)
                w=bytearray(poison(640,42));w[:8]=pack([RESULT_MAGIC]);w=bytes(w)
                result=invoke(model,r,l,w,planner_return=ps,consumer_return=cs)
                if cs is not None:
                    private=words(result['after'][2][128:256])
                    if not (private[10]==3 and private[2]==words(l)[2]+1 and private[13]==private[2]):raise AssertionError('private consumption not witnessed')
                elif result['after'][2][128:256]!=w[128:256]:raise AssertionError('planner refusal staged ledger')
                prefix=f'{cname}-child{child}-exit{code}'
                record(prefix+'-controlled',result,'provider_control',True)
                roots=result['views'];before_retry=tuple(image(v) for v in roots)
                retry=invoke(original,*before_retry,views=roots)
                if retry['before']!=result['after'] or words(retry['after'][1])[10]!=3:raise AssertionError('same-root retry discontinuity')
                record(prefix+'-original-retry',retry,'provider_retry',True)
                stale=invoke(original,*retry['after'],views=roots)
                if stale['status']!=err(-11):raise AssertionError('stale expected epoch')
                record(prefix+'-stale',stale,'provider_stale',True)
                fresh_raw=make_raw(image(roots[1]));roots[0].root.data[32:96]=fresh_raw
                fresh=invoke(original,fresh_raw,image(roots[1]),image(roots[2]),views=roots)
                if words(fresh['after'][2][:128])[3:8]!=[2,1,err(-10),0,0]:raise AssertionError('fresh ECHILD packet')
                record(prefix+'-fresh-echild',fresh,'provider_fresh_echild',True)
    for child in (1,29,PIDMAX):
        l=make_ledger(child=child);r=make_raw(l);w=poison(640,84)
        success=invoke(original,r,l,w);record(f'reuse-tail-{child}-success',success,'success_then_bad_raw',True)
        roots=success['views'];bad=replace_word(r,7,1);roots[0].root.data[32:96]=bad
        refused=invoke(original,bad,image(roots[1]),image(roots[2]),views=roots)
        if refused['status']!=err(-22) or refused['after'][2]!=refused['before'][2]:raise AssertionError('bad-tail preflight preservation')
        record(f'reuse-tail-{child}-refused',refused,'success_then_bad_raw',True)
    return controls,control_identities

def counterexamples(caller,planner,owner,controls):
    high=1<<32
    planner_control=controls['planner_high'][0]
    consumer_high=controls['consumer_high'][1]
    consumer_einval=controls['consumer_einval'][1]
    mutants=[]
    low_plan=caller.replace('  plan_ok:bool = compare.eq(plan_status,plan_zero)',
        '  plan_low:u32 = int.cast(plan_status) {"mode":"wrap"}\n  plan_low_zero:u32 = const() {"value":0}\n  plan_ok:bool = compare.eq(plan_low,plan_low_zero)')
    low_consume=caller.replace('  consume_ok:bool = compare.eq(consume_status,consume_zero)',
        '  consume_low:u32 = int.cast(consume_status) {"mode":"wrap"}\n  consume_low_zero:u32 = const() {"value":0}\n  consume_ok:bool = compare.eq(consume_low,consume_low_zero)')
    l=make_ledger(epoch=(1<<32)+9);r=make_raw(l);w=poison(640,63)
    mutants.append(('low32_first_status',low_plan,planner_control,owner,r,l,w,high,None))
    mutants.append(('low32_second_status',low_consume,planner,consumer_high,r,l,w,None,high))
    early=caller.replace('  consume_zero:u64 = const() {"value":0}',
        '  early_published:u32 = call(consume_live,consume_work) {"function":"w4s_publish"}\n  consume_zero:u64 = const() {"value":0}')
    mutants.append(('publish_before_second_gate',early,planner,consumer_einval,r,l,w,None,err(-22)))
    live=make_ledger(state=1);live_raw=make_raw(live,options=1)
    mutants.append(('return_presence_from_consume_flag',caller.replace('return_present_at:u64 = const() {"value":456}',
      'return_present_at:u64 = const() {"value":448}'),planner,owner,live_raw,live,w,None,None))
    mutants.append(('result_from_wait_status',caller.replace('linux_result_at:u64 = const() {"value":488}',
      'linux_result_at:u64 = const() {"value":496}'),planner,owner,r,l,w,None,None))
    truncated=caller.replace('  public_80_written:u32 = call(start_work,public_80_at,epoch_after)',
      '  epoch_low:u32 = int.cast(epoch_after) {"mode":"wrap"}\n  epoch_widened:u64 = int.cast(epoch_low) {"mode":"wrap"}\n  public_80_written:u32 = call(start_work,public_80_at,epoch_widened)')
    mutants.append(('truncated_published_epoch',truncated,planner,owner,r,l,w,None,None))
    consumed=make_ledger(state=3);consumed_raw=make_raw(consumed)
    mutants.append(('stale_event_epoch_on_echild',caller.replace('event_epoch:u64 = select(is_normal,original_event_epoch,zero)',
      'event_epoch:u64 = select(is_normal,original_event_epoch,original_event_epoch)'),planner,owner,consumed_raw,consumed,w,None,None))
    ready_block='  public_ready_at:u64 = const() {"value":0}\n  public_ready:u64 = const() {"value":'+str(RESULT_MAGIC)+'}\n  public_ready_written:u32 = call(start_work,public_ready_at,public_ready) {"function":"w4s_write64"}\n'
    if caller.count(ready_block)!=1:raise AssertionError('READY counterexample anchor')
    early_ready=caller.replace(ready_block,'').replace('  public_8_at:u64 = const()',ready_block+'  public_8_at:u64 = const()')
    mutants.append(('READY_before_payload_and_ledger',early_ready,planner,owner,r,l,w,None,None))
    skip_live=caller.replace('  publish_ledger_copied:u32 = call(publish_ledger,start_live) {"function":"w4s_copy"}\n','')
    mutants.append(('skip_live_commit',skip_live,planner,owner,r,l,w,None,None))
    results=[]
    for label,mc,mp,mo,mr,ml,mw,ps,cs in mutants:
        if mc==caller:raise AssertionError('ineffective mutant')
        model=TextModel([mc,mp,mo])
        try:invoke(model,mr,ml,mw,planner_return=ps,consumer_return=cs)
        except AssertionError as e:reason=str(e)
        else:raise AssertionError(('source counterexample not rejected',label))
        results.append(dict(name=label,status='REJECTED_BY_MODEL_COMPARATOR',reason=reason,
            mutated_caller_sha256=hashlib.sha256(mc.encode()).hexdigest(),source_model_operations=model.operations,
            all_buffer_accesses_in_bounds=True,native_entries=0))
        p=OUT/'caller-counterexamples'/(label+'.hepta');p.parent.mkdir(parents=True,exist_ok=True);p.write_text(mc)
    return results

def main():
    OUT.mkdir(exist_ok=False)
    caller=(SOURCE/'src/task_wait4_normal_step.hepta').read_text()
    planner=(ROOT/'inputs/src/task_wait4_plan.hepta').read_text()
    owner=(ROOT/'inputs/src/task_terminal_wait.hepta').read_text()
    abi=json.loads((SOURCE/'compatibility/task-wait4-normal-step-abi.json').read_text())
    identities=json.loads((ROOT/'origin/input-identities.json').read_text())
    for e in identities:
        actual=identity(ROOT/'inputs'/e['path'])
        if any(actual[k]!=e[k] for k in actual):raise AssertionError('provider source changed')
    author_path=SOURCE/'tools/author_task_wait4_normal_step.py'
    author_ast=ast.parse(author_path.read_text(),str(author_path));compile(author_ast,str(author_path),'exec')
    literals={n.targets[0].id:ast.literal_eval(n.value) for n in author_ast.body if isinstance(n,ast.Assign) and
              len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id in ('SOURCE_SHA256','HIA_SOURCE','FUNCTIONS','IMPORTS')}
    if literals['HIA_SOURCE']!=caller or literals['SOURCE_SHA256']!=hashlib.sha256(caller.encode()).hexdigest():raise AssertionError('author literal reproduction')
    structure=structural_check(caller,planner,owner,abi)
    original=TextModel([caller,planner,owner])
    baseline=baseline_cases();summary=[];counts=Counter();total_ops=0;total_model_calls=0
    def record(label,result,category,retain=False):
        nonlocal total_ops,total_model_calls
        total_ops+=result['operations'];total_model_calls+=1;counts[category]+=1
        item=dict(case=label,category=category,status=result['status'],source_model_operations=result['operations'],
                  model_loans=result['loans'],calls=result['calls'],
                  before_sha256=[hashlib.sha256(x).hexdigest() for x in result['before']],
                  after_sha256=[hashlib.sha256(x).hexdigest() for x in result['after']],
                  write_count=len(result['writes']),write_trace_sha256=hashlib.sha256(json.dumps(result['writes'],separators=(',',':')).encode()).hexdigest())
        if retain:item['before_hex']=[x.hex() for x in result['before']];item['after_hex']=[x.hex() for x in result['after']]
        summary.append(item)
    for i,(label,r,l,w) in enumerate(baseline):
        record(label,invoke(original,r,l,w),'baseline')
        if (i+1)%128==0:print(json.dumps({'source_model_baseline_completed':i+1,'native_entries':0}),flush=True)
    controls,control_identities=provider_sequences(caller,planner,owner,original,record)
    mutant_results=counterexamples(caller,planner,owner,controls)
    rows_path=OUT/'model-observations.jsonl'
    rows_path.write_text(''.join(json.dumps(x,sort_keys=True,separators=(',',':'))+'\n' for x in summary))
    report=dict(schema='heptakernel.task-wait4-normal-step-source-check.v1',status='SOURCE_MODEL_AND_STRUCTURE_PASS',
        evidence_kind='SYNTHETIC_SOURCE_TEXT_MODEL_NO_NATIVE',
        candidate_sources={str(p.relative_to(SOURCE)):identity(p) for p in sorted(SOURCE.rglob('*')) if p.is_file()},
        provider_inputs=identities,structure=structure,category_counts=dict(counts),model_evaluations=total_model_calls,
        source_model_operations=total_ops,model_observations=identity(rows_path),
        original_baseline_cases=len(baseline),complete_provider_control_sources=control_identities,
        provider_control_graphs=3,private_consumption_after_refusal_sequences=12,
        planner_high_u64_refusal_sequences=6,same_root_retry_sequences=18,
        source_counterexamples=mutant_results,source_counterexamples_rejected=len(mutant_results),
        source_python_AST_compile_count=1,author_source_literal_reproduced=True,
        oracle_independent_of_author=True,oracle_does_not_execute_source_text=True,
        text_model_reads_exact_three_complete_HIA_sources=True,all_success_write_order_checked=True,
        all_nonzero_live_and_public_bytes_preserved=True,all_roots_and_guards_checked=True,
        runtime_borrow_checks_in_Python_model=True,all_model_loans_ended=True,
        execution=dict(HIA_compiler_invocations=0,C_compiler_invocations=0,native_entries=0,
          Linux_wait_syscalls=0,guest_executions=0,h_calls=0,CI_runs_started=0,Git_writes=0),
        limitations=[
          'This Python text model is not the compiler, HIA runtime, machine semantics proof, object verifier, or native execution.',
          'No source-only result grants a stack bound, build acceptance, syscall behavior, real task ownership, or concurrent atomicity.',
          'The independent oracle checks this bounded original normal wait subset only; full Linux remains HOLD.',
          'Control and counterexample files are complete source-text model inputs only and never replace the production provider or caller.',
          'Every normal buffer in this model is fully allocated in Python, all accesses and live loans are checked; no invalid pointer or protection/fault probe is used.'
        ],full_linux_acceptance='HOLD')
    report['checker_identity']=identity(Path(__file__))
    report_path=OUT/'source-model-report.json';report_path.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status=report['status'],category_counts=dict(counts),model_evaluations=total_model_calls,
        source_counterexamples_rejected=len(mutant_results),source_model_operations=total_ops,
        report=str(report_path),report_identity=identity(report_path),native_entries=0),sort_keys=True),flush=True)

if __name__=='__main__':main()
