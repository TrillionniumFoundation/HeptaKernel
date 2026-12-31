#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded owned-byte interpreter for the reviewed callback HIA operation set."""
import json,re
WIDTH={"u8":8,"u32":32,"u64":64,"usize":64}
class Root:
    def __init__(self,data,writable,name,deny=False):
        self.data=bytearray(data);self.writable=writable;self.name=name;self.deny=deny
        self.reads=0;self.length_reads=0;self.writes=[]
    def size(self):
        assert not self.deny,"descriptor access forbidden"
        self.length_reads+=1;return len(self.data)
    def load(self,i):
        assert not self.deny and 0<=i<len(self.data),"payload read forbidden"
        self.reads+=1;return self.data[i]
    def store(self,i,value,clock):
        assert not self.deny and self.writable and 0<=i<len(self.data),"payload write forbidden"
        before=self.data[i];self.data[i]=value
        self.writes.append(dict(sequence=clock,offset=i,before=before,after=value))
def params(raw):
    return [] if not raw else [tuple(x.split(":")) for x in raw.split(",")]
def program(source):
    functions={};current=None;block=None
    for raw in source.decode().splitlines():
        line=raw.strip()
        if not line:continue
        if line.startswith(("hia-asm.v1 ","exports(","import ")):continue
        if line.startswith("fn "):
            assert current is None
            m=re.fullmatch(r"fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\([^)]*\) entry\((\w+)\)",line);assert m,line
            name,p,result,entry=m.groups();assert name not in functions
            current=dict(params=params(p),result=result,entry=entry,blocks={});functions[name]=current;continue
        if line.startswith("block "):
            assert current is not None
            m=re.fullmatch(r"block (\w+)\(([^)]*)\)",line);assert m,line
            name,p=m.groups();assert name not in current["blocks"]
            block=dict(params=params(p),lines=[]);current["blocks"][name]=block;continue
        if line=="end":
            assert current is not None and current["entry"] in current["blocks"]
            current=None;block=None;continue
        assert current is not None and block is not None,line
        block["lines"].append(line)
    assert current is None
    return functions
class VM:
    def __init__(self,source,provider,provider_return=None,limit=20000):
        self.functions=program(source);self.provider=provider;self.provider_return=provider_return
        self.instructions=0;self.limit=limit;self.clock=0;self.provider_calls=[]
    def values(self,raw,env):
        return [] if not raw else [env[x] for x in raw.split(",")]
    def run(self,name,args):
        if name==self.provider:
            actual=self.body(name,args)
            returned=actual if self.provider_return is None else self.provider_return
            self.provider_calls.append(dict(name=name,actual_status=actual,returned_status=returned,
                explicit_return_override=self.provider_return,
                exact_frame_name=args[0].name,exact_runtime_name=args[1].name,frame_scalar=args[2]))
            return returned
        return self.body(name,args)
    def body(self,name,args):
        fn=self.functions[name];block=fn["entry"];incoming=args
        while True:
            b=fn["blocks"][block];assert len(incoming)==len(b["params"])
            env=dict(zip((n for n,_ in b["params"]),incoming,strict=True))
            for line in b["lines"]:
                self.instructions+=1;assert self.instructions<=self.limit,"shared instruction budget exceeded"
                if line.startswith("ret("):
                    m=re.fullmatch(r"ret\((\w+)\)",line);assert m
                    return env[m.group(1)]
                if line.startswith("jump "):
                    m=re.fullmatch(r"jump (\w+)\(([^)]*)\)",line);assert m
                    block=m.group(1);incoming=self.values(m.group(2),env);break
                if line.startswith("branch "):
                    m=re.fullmatch(r"branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)",line);assert m,line
                    c,yes,ya,no,na=m.groups();assert type(env[c]) is bool
                    block=yes if env[c] else no;incoming=self.values(ya if env[c] else na,env);break
                m=re.fullmatch(r"(?:(\w+):(\w+)|(_)) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?",line);assert m,line
                name,typ,discard,op,a,attrs=m.groups();a=self.values(a,env);attrs={} if attrs is None else json.loads(attrs)
                if op=="const":value=attrs["value"]
                elif op=="call":value=self.run(attrs["function"],a)
                elif op=="compare.eq":value=a[0]==a[1]
                elif op=="compare.lt":value=a[0]<a[1]
                elif op=="bool.and":value=a[0] and a[1]
                elif op=="buffer.len":value=a[0].size()
                elif op=="buffer.load":value=a[0].load(a[1])
                elif op=="buffer.store":
                    self.clock+=1;a[0].store(a[1],a[2],self.clock);value=None
                elif op=="int.cast":assert attrs=={"mode":"wrap"};value=a[0]&((1<<WIDTH[typ])-1)
                elif op=="int.add.wrap":value=(a[0]+a[1])&((1<<WIDTH[typ])-1)
                elif op=="int.mul.wrap":value=(a[0]*a[1])&((1<<WIDTH[typ])-1)
                elif op=="int.shl.checked":
                    assert 0<=a[1]<WIDTH[typ];value=(a[0]<<a[1])&((1<<WIDTH[typ])-1)
                elif op=="int.shr.checked":
                    assert 0<=a[1]<WIDTH[typ];value=a[0]>>a[1]
                elif op=="bit.or":value=a[0]|a[1]
                else:raise AssertionError("unsupported source operation "+op)
                if not discard:
                    if typ in WIDTH:assert type(value) is int and 0<=value<1<<WIDTH[typ],(typ,value)
                    if typ=="bool":assert type(value) is bool
                    env[name]=value
            else:raise AssertionError("block lacks control transfer")
