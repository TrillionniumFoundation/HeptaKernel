#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Full-root composition cases, with retained allocation and refusal precedence."""
from __future__ import annotations
import hashlib,struct
import default_task_domain_bootstrap_v1_oracle as model
import default_task_domain_owner_cases as original

def change(raw,at,value):
    result=bytearray(raw);struct.pack_into('<Q',result,at,value&model.MASK);return bytes(result)

def byte(raw,at):
    result=bytearray(raw);result[at]^=0xa5;return bytes(result)

def config(slot,base=None,end=0x560000):
    base=(0x510000+slot*163840) if base is None else base
    return model.words(1,0x100000,end,base+122880,base+151552,base+159744,base,slot)

def cases(seed):
    assert len(seed)==32
    fixtures=original._fixtures(seed)
    def pad(bodies,label):
        return tuple(b+hashlib.sha256(seed+label.encode()+bytes([i])).digest()[:16] for i,b in enumerate(bodies))
    def row(name,bodies,category,*,lengths=model.SIZES,lifetime=None,previous=None,updates=()):
        return dict(name=name,category=category,before=tuple(bodies),lengths=tuple(lengths),
            lifetime=name if lifetime is None else lifetime,previous=previous,fixture_updates=list(updates))
    for fixture in fixtures:
        for slot,domain in enumerate(fixture['domains']):
            key=f"initial/{fixture['number']}/{slot}"
            before=pad((config(slot),domain,bytes(163840)),key)
            yield row(key+'/initialize',before,'initial-history',lifetime=key)
            code,after,_=model.predict(before);assert code==0
            yield row(key+'/repeat',after,'initial-history',lifetime=key,previous=key+'/initialize')
            wrong=change(after[0],24,model.word(after[0],24)^1)
            update=dict(root=0,offset=24,before_hex=after[0][24:32].hex(),after_hex=wrong[24:32].hex())
            yield row(key+'/config-before-busy',(wrong,*after[1:]),'initial-history',
                lifetime=key,previous=key+'/repeat',updates=[update])
    base=pad((config(0),fixtures[0]['domains'][0],bytes(163840)),'base')
    for at in range(0,64,8):
        value=model.word(base[0],at)
        variants=sorted({0,1,(value+1)&model.MASK,value^(1<<32),value^(1<<63),model.MASK,0x100000,0x5df000}-{value})
        for item in variants:
            name=f'config/{at}/{item}'
            yield row(name,(change(base[0],at,item),*base[1:]),'configuration-width')
    edges={0,383,384,4095,4096,8735,8736,12287,12288,16927,16928,32767,32768,36863,
        36864,40959,40960,57343,57344,65599,65600,122879,122880,147455,147456,
        147583,147584,147711,147712,151551,151552,159743,159744,163839}
    edges.update(at for page in range(40) for at in (page*4096,(page+1)*4096-1))
    for at in sorted(edges):
        yield row(f'busy/{at}',(*base[:2],byte(base[2],at)),'whole-bundle-empty')
    locations=set(range(0,256,8))
    locations.update(4608+64*record+offset for record in range(6) for offset in range(0,64,8))
    locations.update((256,4328,4424,4432,4464,4472,4504,4512,4544,4568,4576,4600,
        4992,5000,5016,5088,9088,9096,9112,9184,13176,13184,16376))
    for at in sorted(locations):
        for bit in (1,1<<32):
            name=f'domain/{at}/{bit}'
            malformed=change(base[1],at,model.word(base[1],at)^bit)
            before=(base[0],malformed,base[2])
            yield row(name,before,'domain-body')
            if at in (0,4992,9088,16376) and bit==1:
                code,after,_=model.predict(before);assert code
                yield row(name+'/repeat',after,'failed-history',lifetime=name,previous=name)
    for root,size in enumerate(model.SIZES):
        for length in (0,8,16,size-1,size+1,size+8):
            lengths=list(model.SIZES);lengths[root]=length
            yield row(f'shape/{root}/{length}',base,'fully-backed-shape',lengths=lengths)
    malformed=byte(base[1],0);busy=byte(base[2],163839)
    precedences=(('config-first',(change(base[0],0,0),malformed,busy),model.SIZES),
        ('slot-before-busy',(base[0],change(malformed,16,1),busy),model.SIZES),
        ('busy-before-owner',(base[0],malformed,busy),model.SIZES),
        ('shape-before-config',(change(base[0],0,0),malformed,busy),(63,16384,163840)))
    for name,bodies,lengths in precedences:
        yield row('precedence/'+name,bodies,'preflight-order',lengths=lengths)
    for slot in (0,1):
        domain=fixtures[0]['domains'][slot]
        for base_address in (0x100000,0x4e7000,0x502000,0x5df000-163840):
            for end in sorted({base_address+163840,0x5df000}):
                name=f'layout/{slot}/{base_address}/{end}'
                yield row(name,pad((config(slot,base_address,end),domain,bytes(163840)),name),'boundary-layout')
