#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic ordinary tests; fixture records do not grant physical access."""
from __future__ import annotations
import hashlib
from collections import Counter
import default_task_domain_owner_cases as owner_cases
import default_task_domain_usercopy_plan_v1_reference as model
MASK=model.MASK
SEED=b'HeptaKernel domain usercopy plan v1 ordinary host cases'
def pattern(label,n):return hashlib.shake_256(SEED+label.encode()).digest(n)
def altered(data,at,value=None):
    result=bytearray(data)
    if value is None:result[at]^=1
    else:model.put64(result,at,value)
    return bytes(result)
def fixture(slot):
    """Independent paired-domain bytes; actual native setup is a separate phase."""
    assert slot in (0,1)
    boot=owner_cases.pool_model.boot_fixture()
    pair,_=owner_cases.pool_cases.modeled_ready(boot)
    at=model.owner.DOMAIN_OFFSETS[slot];domain=pair[at:at+16384]
    assert model.word(domain,16)==slot
    config=model.configuration(slot)
    code,roots,_=model.owner.predict('domain_init',(domain,bytes(4640)))
    assert code==0
    current=roots[1]
    context=bytearray(122880);context[40960:57344]=domain;context[4096:8736]=current
    context[57408:]=pattern('context-tail-'+str(slot),122880-57408)
    code,roots,_=model.paging.predict('init',(config,bytes(context),bytes(24704)))
    assert code==0
    image=roots[2]
    initialized=model.initial_vm(config,bytes(context))
    code,bound,_=model.predict('bind',(config,initialized))
    assert code==0
    return dict(slot=slot,boot=boot,pair=pair,domain=domain,config=config,owner=current,
        context_before_vm=bytes(context),image=image,initialized=initialized,bound=bound[1])
def rows(slot):
    f=fixture(slot);ready=f['bound'];config=f['config'];plan=pattern('plan-'+str(slot),208)
    def row(name,entry,bodies,lengths=None,category='boundary'):
        return dict(name=f'domain{slot}/'+name,slot=slot,entry=entry,
            bodies=tuple(bytes(b) for b in bodies),lengths=tuple(model.SIZES[entry] if lengths is None else lengths),category=category)
    def planrow(name,address=0x40004000,count=32,direction=0,context=ready,request_=None,lengths=None,category='boundary'):
        return row(name,'plan',(model.request(address,count,direction) if request_ is None else request_,context,plan),lengths,category)
    addresses=(0,0x3fffffff,0x40000000,0x40000001,0x40000fff,0x40001000,
        0x40002000,0x40002fff,0x40003000,0x40004000,0x40004ff8,0x40004fff,
        0x40007fff,0x40008000,0x40200000,0x4023ffff,0x40240000,0x7ffffffff000,MASK)
    for direction in (0,1):
        for count in (0,1,8,4096):
            for address in addresses:
                yield planrow(f'range-{direction}-{count}-{address:x}',address,count,direction)
    # Publication overwrites all 192 plan bytes, independently of their old state.
    for byte in (0,0xff,0x5a):
        yield row(f'plan-prefill-{byte}','plan',(model.request(0x40004ff8,32,1),ready,bytes([byte])*208),category='whole-plan-publication')
    # Malformed requests are rejected before owner admission.
    good=model.request(0x40004000,32)
    for index,values in {0:(0,MASK),1:(0,2),2:(2,MASK),4:(4097,MASK),5:(1,1<<63),6:(1,1<<63),7:(1,1<<63)}.items():
        for value in values:
            yield planrow(f'request-{index}-{value}',request_=altered(good,index*8,value),category='request-refusal')
    broken_owner=altered(ready,40960)
    yield planrow('request-before-broken-owner',request_=altered(good,0,0),context=broken_owner,category='refusal-order')
    # Every header/state word is tested, including high halves and final padding.
    corrupt_offsets=list(range(0,256,8))+list(range(256,384,8))
    corrupt_offsets += [4096,4104,4112,4120,4136,4144,4160,4192,8192,8200,8208,8216,8224,8728]
    corrupt_offsets += [40960+x for x in (0,8,16,24,32,40,48,56,64,72,80,88,96,104,112,120,
         128,168,176,216,224,248,256,264,4432,4464,4472,4504,4512,4544,4576,4608,4984,4992,9088,13184,16383)]
    corrupt_offsets += [32768+i*8 for i in (0,1,63,64,127,255,511)]
    corrupt_offsets += [57344+i*8 for i in range(8)]
    for i,at in enumerate(corrupt_offsets):
        invalid=altered(ready,at)
        yield planrow(f'owner-corrupt-{at}',context=invalid,category='complete-admission-fields')
        if i%12==0:
            yield planrow(f'zero-still-admits-{at}',address=MASK,count=0,context=invalid,category='zero-count-admission')
    # Unused scratch and inactive table are deliberately outside current admission.
    for at in (384,4095,8736,12288,16928,32767,36864,40959,57408,65599,65600,122879):
        yield planrow(f'opaque-preserved-{at}',context=altered(ready,at),category='opaque-preservation-scope')
    # Native binding has its own status order and must preserve the complete context.
    yield row('bind-fresh','bind',(config,f['initialized']),category='bind-publication')
    yield row('bind-again','bind',(config,ready),category='bind-busy')
    for at in range(57344,57408,8):
        yield row(f'bind-cache-{at}','bind',(config,altered(f['initialized'],at,1<<63)),category='bind-whole-cache')
    bad_configs=[]
    for at,value in ((0,0),(0,2),(8,0),(16,0x100000),(16,0x5df001),(24,MASK),(24,0x100001),
        (32,model.word(config,24)),(40,model.word(config,32)),(48,model.word(config,24)),(56,2),(56,1-slot)):
        bad_configs.append((at,value))
        yield row(f'bind-config-{at}-{value}','bind',(altered(config,at,value),f['initialized']),category='bind-config')
    for at in (0,8,248,256,272,280,288,296,304,312,320,352,376,4096,8192,8208,8224,8728,40960,41184,57343,32768,36856):
        yield row(f'bind-owner-{at}','bind',(config,altered(f['initialized'],at)),category='bind-owner-state')
    yield row('bind-invalid-before-busy','bind',(altered(config,0,0),ready),category='refusal-order')
    yield row('bind-owner-before-busy','bind',(config,altered(ready,40960)),category='refusal-order')
    # Shape probes allocate at least the requested length; no invalid host pointer.
    for entry,bodies in [('plan',(good,ready,plan)),('bind',(config,f['initialized']))]:
        sizes=model.SIZES[entry]
        for index,size in enumerate(sizes):
            for n in (0,size-1,size+1):
                lengths=list(sizes);lengths[index]=n
                alloc=[b+bytes(max(0,max(s,l)-len(b))) for b,s,l in zip(bodies,sizes,lengths,strict=True)]
                yield row(f'{entry}-shape-{index}-{n}',entry,alloc,lengths,category='allocated-shapes')
def campaign():
    return tuple(row for slot in (0,1) for row in rows(slot))
def source_checks():
    """Lightweight model invariants; no native execution or compiler calls."""
    result=[]
    for slot in (0,1):
        f=fixture(slot);assert model.admission(f['config'],f['initialized'])==(0,'admitted')
        assert model.word(f['domain'],16)==slot and f['bound'][40960:57344]==f['domain']
        p=bytes([0xa5])*208
        code,after,_=model.predict('plan',(model.request(0x40004ff8,32,1),f['bound'],p))
        assert code==0 and model.word(after[2],40)==32 and model.word(after[2],48)==2
        assert after[2][192:]==p[192:]
        assert model.word(after[2],112)==2 and model.word(after[2],176)==3
        code,after,_=model.predict('plan',(model.request(0x40000000,16,1),f['bound'],p))
        assert code==0 and model.word(after[2],40)==0
        code,after,_=model.predict('plan',(model.request(MASK,0),f['bound'],p))
        assert code==0 and model.word(after[2],40)==0
        code,after,_=model.predict('plan',(model.request(MASK,0),altered(f['bound'],40960),p))
        assert code==(-5&MASK) and after[2]==p
        code,after,_=model.predict('bind',(f['config'],f['bound']))
        assert code==(-16&MASK) and after==(f['config'],f['bound'])
        result.append(dict(slot=slot,checks=6))
    rows_=campaign();names=[r['name'] for r in rows_];assert len(names)==len(set(names))
    counts=Counter();refusals=0
    for r in rows_:
        code,after,detail=model.predict(r['entry'],r['bodies'],r['lengths'])
        counts[(r['entry'],str(code))]+=1
        if code:assert after==r['bodies'];refusals+=1
        elif r['entry']=='plan':assert after[:2]==r['bodies'][:2]
        else:assert after[0]==r['bodies'][0] and after[1][:57344]==r['bodies'][1][:57344] and after[1][57408:]==r['bodies'][1][57408:]
    return dict(status='MODEL_CHECKS_PASS',slot_checks=result,designed_cases=len(rows_),modeled_refusals=refusals,
        expected_results={a+'/'+b:n for (a,b),n in sorted(counts.items())},actual_native_calls=0,guest_executions=0)
