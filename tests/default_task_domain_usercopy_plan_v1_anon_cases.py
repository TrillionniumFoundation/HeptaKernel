#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Valid anonymous record states for ordinary usercopy-plan host qualification.

The states are established by independent Python set/byte models. No allocation,
VM transition, physical grant, address-space activation or usercopy is executed.
A consumer must call the actual native owner/current-VM checks, and then bind,
on each group's allocated context before using its planner rows.
"""
from __future__ import annotations
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import default_task_domain_owner_cases as owner_cases
import default_task_domain_vm_state_oracle as vm
import default_task_domain_usercopy_plan_v1_cases as initial
import default_task_domain_usercopy_plan_v1_reference as model

MASK, PAGE, NX = model.MASK, 4096, 1 << 63
CONTEXT_BYTES, CACHE_AT, CACHE_BYTES = 122880, 57344, 64
SEED = b'HeptaKernel-domain-plan-valid-anonymous-records-v1'
VM_ORACLE_GIT = '01810d32c3bfbf0b13da337318861c37f553ce25'
PROFILES = (
    dict(name='generation2-bank1-adjacent-rw', generation=2,
         positions=(0,1), permissions=(3,3), ad=(96,32),
         history=(0x40200000,9,0,2)),
    dict(name='generation3-bank0-mixed-permissions', generation=3,
         positions=(0,1,2,3), permissions=(3,1,0,3), ad=(32,64,96,0),
         history=((-12)&MASK,10,0,5)),
    dict(name='generation4-bank1-holes-and-last-slot', generation=4,
         positions=(0,2,63), permissions=(3,3,3), ad=(0,32,96),
         history=(0,11,1,1)),
    dict(name='full-u64-generation-bank1', generation=1 << 63,
         positions=(0,1,31,32,63), permissions=(3,3,3,3,3),
         ad=(96,0,32,64,96), history=(0,10,31,2)),
)


def pattern(name,length):
    return hashlib.shake_256(SEED+name.encode()).digest(length)


def pinned_vm_oracle():
    raw=Path(vm.__file__).read_bytes()
    observed=hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest()
    assert len(raw)==10722 and observed==VM_ORACLE_GIT
    return dict(path=str(Path(vm.__file__).resolve()),bytes=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(),git_blob=observed)


def permission_table(owner,positions,permissions,ad):
    assert len(positions)==len(permissions)==len(ad)
    result=bytearray(vm.table_record(owner,permission=3,accessed_dirty=0))
    for index,permission,bits in zip(positions,permissions,ad,strict=True):
        assert permission in (0,1,3) and bits in (0,32,64,96)
        frame=model.word(owner,4128+index*8)
        assert frame
        model.put64(result,index*8,frame|NX|4|permission|bits)
    assert vm._table_matches(owner,bytes(result))
    return bytes(result)


def make_state(slot,profile):
    """Construct exact occupied sets, free counts, books and both logical banks."""
    fixture=initial.fixture(slot)
    domain=fixture['domain'];config=fixture['config']
    generation=profile['generation'];positions=tuple(profile['positions'])
    available=owner_cases._available(domain)
    assert len(available)>=64
    # Distinct nonadjacent physical-number records make virtual adjacency
    # independent of physical contiguity. These integers are never dereferenced.
    current_frames=tuple(available[2+3*i] for i in range(len(positions)))
    candidate_frames=tuple(available[33+3*i] for i in range(len(positions)))
    assert set(current_frames).isdisjoint(candidate_frames)
    current=owner_cases._owner(domain,current_frames,positions,generation=generation)
    candidate=owner_cases._owner(domain,candidate_frames,positions,generation=generation+1)
    assert 1<generation<MASK
    context=bytearray(fixture['initialized'])
    context[4096:8736]=current
    context[12288:16928]=candidate
    context[256:384]=vm.state_record(domain,generation,len(positions),profile['history'])
    bank=(generation-1)&1
    table=permission_table(current,positions,profile['permissions'],profile['ad'])
    candidate_table=vm.table_record(candidate,permission=3,accessed_dirty=0)
    assert table!=candidate_table
    context[32768+4096*bank:36864+4096*bank]=table
    context[32768+4096*(1-bank):36864+4096*(1-bank)]=candidate_table
    assert len(context)==CONTEXT_BYTES and context[CACHE_AT:CACHE_AT+CACHE_BYTES]==bytes(CACHE_BYTES)
    context=bytes(context)
    for role,owner in (('current',current),('candidate',candidate)):
        result,after,detail=model.owner.predict('domain_check',(domain,owner))
        assert result==0 and after==(domain,owner),(role,result,detail)
    for operation in ('check','stage_check'):
        result,after,detail=vm.predict(operation,(config,context))
        assert result==0 and after==(config,context),(operation,result,detail)
        assert detail['stage_commit_authorized'] is False
    assert model.admission(config,context)==(0,'admitted')
    result,after,detail=model.predict('bind',(config,context))
    assert result==0 and after[0]==config and detail['stage']=='bound'
    bound=after[1]
    assert bound[:CACHE_AT]==context[:CACHE_AT]
    assert bound[CACHE_AT:CACHE_AT+CACHE_BYTES]==config
    assert bound[CACHE_AT+CACHE_BYTES:]==context[CACHE_AT+CACHE_BYTES:]
    return dict(
        name=f'domain{slot}/anonymous/{profile["name"]}',slot=slot,
        config=config,domain=domain,context=context,bound_context=bound,
        cache_bound=False,generation=generation,bank=bank,
        current_owner=current,candidate_owner=candidate,
        positions=positions,current_frames=current_frames,candidate_frames=candidate_frames,
        permissions=tuple(profile['permissions']),accessed_dirty=tuple(profile['ad']),
        modeled_history=profile['history'],model_established_state=True,
        observed_allocation_transition=False,physical_grant_qualified=False,
        candidate_relation_model_valid=True,candidate_commit_authorized=False,
        required_native_prelude=('owner_check','vm_check','bind'),
        optional_native_stage_check=True,
    )


def requests():
    """First/second page permissions, holes, window end, and full zero count."""
    cases=[
        ('zero-count-invalid-address',MASK,0),
        ('slot0-start',model.ANON_FIRST,32),
        ('slot0-tail',model.ANON_FIRST+4095,32),
        ('slot0-full-budget',model.ANON_FIRST+4080,4096),
        ('slot1-start',model.ANON_FIRST+PAGE,32),
        ('slot1-tail',model.ANON_FIRST+PAGE+4095,32),
        ('slot2-start',model.ANON_FIRST+2*PAGE,32),
        ('slot2-tail',model.ANON_FIRST+2*PAGE+4095,32),
        ('slot3-start',model.ANON_FIRST+3*PAGE,32),
        ('slot31-tail',model.ANON_FIRST+31*PAGE+4095,32),
        ('slot32-start',model.ANON_FIRST+32*PAGE,32),
        ('slot62-tail',model.ANON_FIRST+62*PAGE+4095,32),
        ('slot63-start',model.ANON_FIRST+63*PAGE,32),
        ('slot63-window-tail',model.ANON_END-1,4096),
        ('before-window',model.ANON_FIRST-1,1),
        ('after-window',model.ANON_END,1),
    ]
    return tuple((name+f'-direction{direction}',address,count,direction)
                 for name,address,count in cases for direction in (0,1))


def group_rows(group):
    output=pattern(group['name']+'/plan',208)
    result=[]
    for suffix,address,count,direction in requests():
        name=group['name']+'/'+suffix
        roots=(model.request(address,count,direction),group['bound_context'],output)
        code,after,detail=model.predict('plan',roots)
        row=dict(name=name,slot=group['slot'],entry='plan',bodies=roots,
                 lengths=tuple(model.SIZES['plan']),category='valid-anonymous-'+suffix,
                 expected_result=code,expected_prefix=None,expected_segments=None,
                 model_established_state=True,native_prelude_required=group['name'])
        assert after[:2]==roots[:2]
        if code:
            assert code==(-14&MASK) and after==roots
        else:
            assert len(after[2])==208 and after[2][192:]==output[192:]
            assert model.word(after[2],56)==group['generation']
            row['expected_prefix']=model.word(after[2],40)
            row['expected_segments']=model.word(after[2],48)
            assert row['expected_segments']<=2
            for index in range(row['expected_segments']):
                at=64+64*index
                page,frame,offset,size,stage,kind,position,pte=struct.unpack_from('<8Q',after[2],at)
                assert kind==1 and position in group['positions']
                assert frame==model.word(group['current_owner'],4128+position*8)
                assert not pte&96 and page==model.ANON_FIRST+position*PAGE
                assert size>0 and offset+size<=PAGE
            assert row['expected_prefix']<=count
        result.append(row)
    return tuple(result)


def groups():
    """Rows assume the consumer has completed the recorded native prelude."""
    pinned_vm_oracle()
    result=[]
    for slot in (0,1):
        for profile in PROFILES:
            group=make_state(slot,profile)
            group['rows']=group_rows(group)
            result.append(group)
    assert len(result)==8 and sum(len(group['rows']) for group in result)==256
    return tuple(result)


def campaign():
    """Pure expected rows only; calling this does not satisfy the native prelude."""
    return tuple(row for group in groups() for row in group['rows'])


def source_checks():
    """Independent model checks, explicitly zero compiler/native/guest calls."""
    values=groups();by_name={group['name']:group for group in values}
    assert len(by_name)==8
    counts=Counter();names=[];per_group=[]
    for group in values:
        rows=group['rows'];indexed={row['name'].rsplit('/',1)[-1]:row for row in rows}
        assert group['model_established_state'] and not group['cache_bound']
        assert not group['observed_allocation_transition'] and not group['physical_grant_qualified']
        assert group['bank']==((group['generation']-1)&1)
        assert model.word(group['current_owner'],4112)==group['generation']
        assert model.word(group['candidate_owner'],4112)==group['generation']+1
        assert len(group['context'])==len(group['bound_context'])==122880
        for row in rows:
            names.append(row['name'])
            counts['returns/'+str(row['expected_result'])]+=1
            if row['expected_prefix'] is not None:
                counts['segments/'+str(row['expected_segments'])]+=1
                if row['expected_prefix']==0:counts['zero-prefix']+=1
                if 0<row['expected_prefix']<model.word(row['bodies'][0],32):
                    counts['positive-partial-prefix']+=1
        assert indexed['zero-count-invalid-address-direction0']['expected_prefix']==0
        assert indexed['zero-count-invalid-address-direction1']['expected_prefix']==0
        assert indexed['after-window-direction0']['expected_result']==(-14&MASK)
        assert indexed['before-window-direction1']['expected_result']==(-14&MASK)
        if 'adjacent-rw' in group['name']:
            assert indexed['slot0-tail-direction1']['expected_prefix']==32
            assert indexed['slot0-tail-direction1']['expected_segments']==2
            assert indexed['slot0-full-budget-direction1']['expected_prefix']==4096
        if 'mixed-permissions' in group['name']:
            assert indexed['slot0-full-budget-direction1']['expected_prefix']==16
            assert indexed['slot1-start-direction0']['expected_prefix']==32
            assert indexed['slot1-start-direction1']['expected_prefix']==0
            assert indexed['slot2-start-direction0']['expected_prefix']==0
            assert indexed['slot2-start-direction1']['expected_prefix']==0
        if 'holes-and-last-slot' in group['name']:
            assert indexed['slot0-tail-direction0']['expected_prefix']==1
            assert indexed['slot62-tail-direction0']['expected_prefix']==0
            assert indexed['slot63-window-tail-direction1']['expected_prefix']==1
        if 'full-u64' in group['name']:
            assert indexed['slot31-tail-direction1']['expected_prefix']==32
            assert indexed['slot31-tail-direction1']['expected_segments']==2
        per_group.append(dict(name=group['name'],slot=group['slot'],
            generation_decimal=str(group['generation']),bank=group['bank'],
            anonymous_owners=len(group['positions']),cases=len(rows),
            model_current_owner_admitted=True,model_current_vm_admitted=True,
            model_candidate_relation_consistent=True,
            native_admission_executed=False,physical_grant_qualified=False))
    assert len(names)==len(set(names))==256
    assert counts['segments/2']>0 and counts['positive-partial-prefix']>0
    return dict(status='MODEL_CHECKS_PASS',groups=per_group,designed_groups=8,
        designed_plan_cases=256,expected_counts=dict(sorted(counts.items())),
        native_prelude_required_per_group=['owner_check','vm_check','bind'],
        model_established_state=True,actual_hia_compiler_processes=0,
        actual_native_calls=0,guest_executions=0,physical_access_qualified=False,
        vm_oracle=pinned_vm_oracle())


if __name__=='__main__':
    print(json.dumps(source_checks(),indent=2,sort_keys=True))
