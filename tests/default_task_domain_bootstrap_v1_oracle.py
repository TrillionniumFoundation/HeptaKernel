#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary composition of existing owner, paging and VM models.

No HIA is parsed or interpreted. Address fields remain integers; the final
context and table bytes come from the separately authored original models.
"""
from __future__ import annotations
import struct
import default_task_domain_owner_oracle as owner
import default_task_domain_paging_oracle as paging
import default_task_domain_vm_state_oracle as vm
MASK=(1<<64)-1
SIZES=(64,16384,163840)
CONTEXT=122880
IMAGE_AT,IMAGE_BYTES=122880,24704
RECEIPT_AT=147584
MAGIC=int.from_bytes(b'DBBOOT01','little')
PENDING=(-115)&MASK
words,word=owner.words,owner.u64

def put(raw,offset,value):
    struct.pack_into('<Q',raw,offset,value&MASK)

def configuration(raw):
    version,first,end,image,copy,guard,context,slot=struct.unpack('<8Q',raw);last=context+163840
    return (version==1 and first==0x100000 and first<end<=0x5df000 and end%4096==0
        and context>=first and context%4096==0 and context<last<=MASK and last<=end
        and image==context+122880 and copy==context+151552 and guard==context+159744 and slot in (0,1))

def receipt(config,phase,returns,final):
    assert len(returns)==5
    _,_,end,image,copy,guard,context,slot=struct.unpack('<8Q',config)
    return words(MAGIC,1,163840,phase,*returns,final,slot,context,image,copy,guard,end)

def predict(bodies,lengths=SIZES):
    before=tuple(bytes(b) for b in bodies);lengths=tuple(lengths)
    assert len(before)==len(lengths)==3
    assert all(type(n) is int and 0<=n<=MASK and len(b)>=max(n,size)
               for b,n,size in zip(before,lengths,SIZES,strict=True))
    info=dict(model_only=True,stage='shape',modeled_provider_results=[],physical_accesses=0,
              physical_addresses_are_data=True,hardware_activation=False)
    def stop(code,stage,after=before):
        info['stage']=stage;return code&MASK,after,info
    if lengths!=SIZES:return stop(-22,'shape')
    config,domain,initial=(b[:size] for b,size in zip(before,SIZES,strict=True))
    if not configuration(config):return stop(-22,'config')
    if word(config,56)!=word(domain,16):return stop(-95,'slot')
    if any(initial):return stop(-16,'busy')
    current=bytearray(before[2]);returns=[PENDING]*5
    status,owned,detail=owner.predict('domain_init',(domain,bytes(4640)))
    returns[0]=status
    info['modeled_provider_results'].append(dict(provider='owner_init',result=status,stage=detail['stage']))
    current[4096:8736]=owned[1]
    if status:
        current[RECEIPT_AT:RECEIPT_AT+128]=receipt(config,7,returns,status)
        return stop(status,'owner-refusal',(before[0],before[1],bytes(current)))
    current[40960:57344]=domain
    image=paging.canonical_image(config,current[:65600])
    code,after,detail=paging.predict('check',(config,bytes(current[:65600]),image))
    assert code==0 and after==(config,bytes(current[:65600]),image)
    current[IMAGE_AT:IMAGE_AT+IMAGE_BYTES]=image;returns[1]=returns[2]=0
    info['modeled_provider_results'].extend([dict(provider='paging_init',result=0),dict(provider='paging_check',result=0)])
    code,after,detail=vm.predict('init',(config,image,bytes(current[:CONTEXT])))
    assert code==0 and after[:2]==(config,image)
    current[:CONTEXT]=after[2];returns[3]=0
    code,after,detail=vm.predict('check',(config,bytes(current[:CONTEXT])))
    assert code==0 and after==(config,bytes(current[:CONTEXT]))
    returns[4]=0
    info['modeled_provider_results'].extend([dict(provider='vm_init',result=0),dict(provider='vm_check',result=0)])
    current[RECEIPT_AT:RECEIPT_AT+128]=receipt(config,6,returns,0)
    assert current[65600:CONTEXT]==bytes(CONTEXT-65600)
    assert current[RECEIPT_AT+128:163840]==bytes(163840-RECEIPT_AT-128)
    return stop(0,'ready',(before[0],before[1],bytes(current)))
