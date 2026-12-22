#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent bytes-only composition of pair and single-domain models."""
from __future__ import annotations
import struct
import default_task_pool_pair_oracle as pool
import default_task_domain_bootstrap_v1_oracle as single
MASK=(1<<64)-1
SIZES=(16384,49408,389120)
ARENA_BYTES=SIZES[2]
WORK_AT,WORK_BYTES=4096,53504
BUNDLE_AT=(61440,225280)
CONFIG_AT=(192,256)
DOMAIN_AT=(16640,33024)
BUNDLE_BYTES=163840
MAGIC=int.from_bytes(b'DPBOOT01','little')
PENDING=(-115)&MASK
word,words=pool.u64,pool.words


def configuration(boot,request):
    version,first,end,base,size,p0,p1,p2=struct.unpack('<8Q',request)
    last=base+ARENA_BYTES
    return (version==1 and first==0x100000 and first<end<=0x5df000 and end%4096==0
        and base>=first and base%4096==0 and base<last<=MASK and last<=end
        and size==ARENA_BYTES and (p0,p1,p2)==(0,0,0)
        and first==word(boot,16) and end==word(boot,24))


def receipt(request,phase,results,final):
    assert len(results)==3
    _,_,end,base,_,_,_,_=struct.unpack('<8Q',request)
    return words(MAGIC,1,ARENA_BYTES,phase,*results,final,end,base,
        base+BUNDLE_AT[0],base+BUNDLE_AT[1],49408,16384,WORK_BYTES,0)


def predict(bodies,lengths=SIZES):
    before=tuple(bytes(b) for b in bodies);lengths=tuple(lengths)
    assert len(before)==len(lengths)==3
    assert all(type(n) is int and 0<=n<=MASK and len(b)>=max(n,size)
               for b,n,size in zip(before,lengths,SIZES,strict=True))
    info=dict(model_only=True,stage='shape',physical_accesses=0,
        actual_internal_trace=False,modeled_provider_results=[])
    def stop(code,stage,after=before):
        info['stage']=stage;return code&MASK,after,info
    if lengths!=SIZES:return stop(-22,'shape')
    boot,pair,arena=(b[:n] for b,n in zip(before,SIZES,strict=True))
    request=arena[:64]
    if not configuration(boot,request):return stop(-22,'configuration')
    if any(arena[64:]):return stop(-16,'nonfresh-arena')
    current=bytearray(before[2]);results=[PENDING]*3
    end,base=word(request,16),word(request,24)
    configs=[]
    for slot,at in enumerate(BUNDLE_AT):
        context=base+at
        config=words(1,0x100000,end,context+122880,context+151552,context+159744,context,slot)
        configs.append(config);current[CONFIG_AT[slot]:CONFIG_AT[slot]+64]=config
    current[64:192]=receipt(request,1,results,PENDING)
    status,after,detail=pool.predict('validate',(boot,pair,bytes(current[WORK_AT:WORK_AT+WORK_BYTES])))
    assert after[:2]==(boot,pair)
    results[0]=status;current[WORK_AT:WORK_AT+WORK_BYTES]=after[2]
    info['modeled_provider_results'].append(dict(provider='pair_validate',result=status,stage=detail['stage']))
    if status:
        current[64:192]=receipt(request,5,results,status)
        return stop(status,'pair-refusal',(before[0],before[1],bytes(current)))
    for slot in (0,1):
        at=BUNDLE_AT[slot];domain=pair[DOMAIN_AT[slot]:DOMAIN_AT[slot]+16384]
        status,after,detail=single.predict((configs[slot],domain,bytes(current[at:at+BUNDLE_BYTES])))
        assert after[:2]==(configs[slot],domain)
        results[slot+1]=status;current[at:at+BUNDLE_BYTES]=after[2]
        info['modeled_provider_results'].append(dict(provider='domain_init',slot=slot,result=status,stage=detail['stage']))
        if status:
            current[64:192]=receipt(request,5,results,status)
            return stop(status,'left-refusal' if slot==0 else 'right-refusal',(before[0],before[1],bytes(current)))
    current[64:192]=receipt(request,4,results,0)
    assert current[:64]==request and current[320:4096]==bytes(3776)
    assert current[57600:61440]==bytes(3840)
    return stop(0,'ready',(before[0],before[1],bytes(current)))
