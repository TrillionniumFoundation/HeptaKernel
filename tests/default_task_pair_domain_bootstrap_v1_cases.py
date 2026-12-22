#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete ordinary roots, paired validation and retained initialization history."""
from __future__ import annotations
import hashlib,struct
from functools import lru_cache
import default_task_pair_domain_bootstrap_v1_oracle as model
import default_task_domain_owner_cases as original


def change(raw,at,value):
    result=bytearray(raw);struct.pack_into('<Q',result,at,value&model.MASK);return bytes(result)


def flip(raw,at):
    result=bytearray(raw);result[at]^=0xa5;return bytes(result)


def arena(base=0x501000,end=0x560000):
    return model.words(1,0x100000,end,base,model.ARENA_BYTES,0,0,0)+bytes(model.ARENA_BYTES-64)


@lru_cache(maxsize=4)
def fixtures(seed,end=0x560000):
    result=[]
    for item in original._fixtures(seed):
        boot=item['boot']
        for at in (24,104,11112):boot=change(boot,at,end)
        code,work,_=model.pool.build_candidate(boot);assert code==0
        result.append((boot,work[:49408]))
    return tuple(result)


def cases(seed):
    assert len(seed)==32
    models=fixtures(seed)
    def pad(bodies,label):
        return tuple(b+hashlib.sha256(seed+label.encode()+bytes([i])).digest()[:16]
                     for i,b in enumerate(bodies))
    def row(name,bodies,category,*,lengths=model.SIZES,lifetime=None,previous=None,updates=()):
        return dict(name=name,category=category,before=tuple(bodies),lengths=tuple(lengths),
            lifetime=name if lifetime is None else lifetime,previous=previous,fixture_updates=list(updates))
    for number,(boot,pair) in enumerate(models):
        key='initial/'+str(number);before=pad((boot,pair,arena()),key)
        yield row(key+'/initialize',before,'initial-history',lifetime=key)
        code,after,_=model.predict(before);assert code==0
        yield row(key+'/repeat',after,'initial-history',lifetime=key,previous=key+'/initialize')
        wrong=change(after[2],0,0)
        update=dict(root=2,offset=0,before_hex=after[2][:8].hex(),after_hex=wrong[:8].hex())
        yield row(key+'/configuration-before-busy',(*after[:2],wrong),'initial-history',
            lifetime=key,previous=key+'/repeat',updates=[update])
    base=pad((*models[0],arena()),'base')
    for at in range(0,64,8):
        value=model.word(base[2],at)
        variants=sorted({0,1,(value+1)&model.MASK,value^(1<<32),value^(1<<63),
                         model.MASK,0x100000,0x5df000}-{value})
        for item in variants:
            yield row(f'request/{at}/{item}',(*base[:2],change(base[2],at,item)),'request-width')
    edges={64,191,192,255,256,319,320,4095,4096,57599,57600,61439,61440,225279,225280,389119}
    edges.update(at for page in range(95) for at in (page*4096,(page+1)*4096-1) if at>=64)
    for begin in model.BUNDLE_AT:
        edges.update(begin+n for n in (383,384,4095,4096,8735,8736,40959,40960,57343,57344,
            65599,65600,122879,122880,147583,147584,147711,147712,151551,151552,159743,159744))
    for at in sorted(edges):
        yield row(f'nonfresh/{at}',(*base[:2],flip(base[2],at)),'whole-arena-freshness')
    pair_fields=set(range(0,256,8))|{256,256+16384-8}
    for at in range(4096,49408,4096):pair_fields.update((at-8,at))
    for domain in model.DOMAIN_AT:
        pair_fields.update(domain+n for n in range(0,256,8))
        pair_fields.update(domain+4608+64*r+n for r in range(6) for n in (0,8,32,40,48,56))
        pair_fields.update(domain+n for n in (256,4432,4464,4472,4504,4512,4544,4568,
            4576,4600,4992,5000,5016,5088,9088,9096,9112,9184,13176,13184,16376))
    for at in sorted(pair_fields):
        for mask in (1,1<<32):
            key=f'pair/{at}/{mask}'
            before=(base[0],change(base[1],at,model.word(base[1],at)^mask),base[2])
            yield row(key,before,'complete-pair-validation')
            if at in (0,256,model.DOMAIN_AT[0]+9088,model.DOMAIN_AT[1]+13184) and mask==1:
                code,after,_=model.predict(before);assert code
                yield row(key+'/repeat',after,'failed-history',lifetime=key,previous=key)
    for at in (0,16,24,32,40,48,56,64,72,80,88,104,3504,3800,10008,10016,10024,11088,11112,11168):
        changed=change(base[0],at,model.word(base[0],at)^(1<<32))
        yield row(f'boot/{at}',(changed,*base[1:]),'original-boot-and-freshness')
    for root,size in enumerate(model.SIZES):
        for length in (0,8,16,size-1,size+1,size+8):
            lengths=list(model.SIZES);lengths[root]=length
            yield row(f'shape/{root}/{length}',base,'fully-backed-shape',lengths=lengths)
    invalid_pair=flip(base[1],0);busy=flip(base[2],389119);invalid_request=change(busy,0,0)
    precedences=(('shape',(base[0],invalid_pair,invalid_request),(16383,49408,389120)),
        ('request',(base[0],invalid_pair,invalid_request),model.SIZES),
        ('busy',(base[0],invalid_pair,busy),model.SIZES))
    for label,bodies,lengths in precedences:
        yield row('precedence/'+label,bodies,'refusal-order',lengths=lengths)
    for base_address in (0x100000,0x4e7000,0x501000,0x5df000-model.ARENA_BYTES):
        for end in sorted({base_address+model.ARENA_BYTES,0x5df000}):
            boot,pair=fixtures(seed,end)[0]
            label=f'layout/{base_address}/{end}'
            yield row(label,pad((boot,pair,arena(base_address,end)),label),'boundary-layout')
