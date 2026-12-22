#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded ordinary 327-page retirement cases; no physical authority inferred."""
from __future__ import annotations
import struct
import directory_workspace327_claim_retirement_reference as model
import directory_workspace327_cases as fixture
MASK=(1<<64)-1
SIZES={**model.SIZES,"claim":fixture.CLAIM_SIZES}
EXPORTS={**model.EXPORTS,"claim":fixture.EXPORTS["claim"]}
pattern,word,changed=fixture.pattern,fixture.word,fixture.changed
POINTS=tuple(sorted({0,1,255,256,257,511,512,513,514,1023,1024,1027,1535,1536,1551,
                    *range(1552,1557),1566,1567,1568,1823,1824,1894,1895,1896,2047,2048,2049,2560,3071}))
DEFAULT_SEED=fixture.DEFAULT_SEED

def case(name,entry,roots,*,category,lengths=None,wanted_code=None,must_refuse=False,root_ids=None,release_ids=()):
    raw=[]
    for index,(value,size) in enumerate(zip(roots,SIZES[entry],strict=True)):
        value=bytes(value);assert len(value)>=size
        if len(value)==size:value+=pattern(64,31+index*13)
        raw.append(value)
    result=dict(name=name,entry=entry,category=category,roots=tuple(raw),
        lengths=tuple(SIZES[entry] if lengths is None else lengths),must_refuse=must_refuse,
        root_ids=root_ids,release_ids=tuple(release_ids))
    if wanted_code is not None:result['wanted_code']=wanted_code
    return result

def expected(row):
    before=tuple(row['roots']);lengths=tuple(row['lengths']);entry=row['entry']
    assert entry in SIZES and len(before)==len(lengths)==len(SIZES[entry])
    assert all(len(b)>=size for b,size in zip(before,SIZES[entry],strict=True))
    assert all(type(n) is int and 0<=n<=MASK for n in lengths)
    if lengths!=SIZES[entry]:result=(-22&MASK),before,dict(stage='shape',model_only=True)
    elif entry=='claim':result=fixture.claim_predict(before,lengths)
    else:result=model.predict(entry,before,lengths)
    if 'wanted_code' in row:assert result[0]==row['wanted_code']&MASK,(row['name'],result[0],row['wanted_code'])
    if row.get('must_refuse'):assert result[0],row['name']
    assert tuple(map(len,result[1]))==tuple(map(len,before))
    return result

def packet(f,phases=(1,1),ad=0):
    original=fixture._packet(f)
    mapping=model.mapping_model.canonical_record(original)
    return model.phase_input(mapping,phases,ad)

def _three(name,category,query,*,wanted=None):
    ready=model.canonical_record(query)
    phases=(word(query,24),word(query,32))
    for entry in model.SIZES:
        roots=(query,pattern(model.RAMWORK_BYTES,79)) if entry=='check' else (
            query,pattern(model.RECORD_BYTES,91) if entry=='prepare' else ready,
            pattern(model.RAMWORK_BYTES,79))
        code=(0 if entry=='check' or phases==(1,1) else -95) if wanted is None else wanted
        yield case(name+'/'+entry,entry,roots,category=category,wanted_code=code)

def histories(fixtures):
    for index,f in enumerate(fixtures):
        q=packet(f,ad=index%4);ids=tuple(f'history-{index}/'+name for name in ('input','record','ramwork'))
        roots=(q,pattern(model.RECORD_BYTES,91),pattern(model.RAMWORK_BYTES,79))
        for step,entry in enumerate(('prepare','validate','prepare','validate')):
            name=('retirement/retained-prepare' if index==step==0 else
                  'retirement/retained-validate' if index==0 and step==1 else f'retirement/history/{index}/{step}')
            row=case(name,entry,roots,category='retained-complete-roots',wanted_code=0,
                root_ids=ids,release_ids=ids if step==3 else ())
            yield row
            code,roots,info=expected(row);assert code==0
    for index,f in enumerate(fixtures):
        ids=tuple(f'claim-history-{index}/'+name for name in ('boot','control','payload'))
        control=bytes(64)+pattern(24576,39)
        row=case('claim/retained-first' if index==0 else f'claim/history/{index}/first','claim',
            (f['boot'],control,pattern(fixture.PAYLOAD_BYTES,63)),category='initial-full-zero-once',
            wanted_code=0,root_ids=ids)
        yield row
        code,after,info=expected(row);assert code==0
        yield case(f'claim/history/{index}/again','claim',after,category='initialized-claim-refusal',
            wanted_code=-16,root_ids=ids,release_ids=ids)

def cases():
    fixtures=fixture._fixtures(DEFAULT_SEED)
    for index,f in enumerate(fixtures):
        for left in range(3):
            for right in range(3):
                for ad in range(4):
                    q=packet(f,(left,right),ad)
                    yield from _three(f'phases/{index}/{left}/{right}/{ad}','all-phases-and-dense-ad',q)
    yield from histories(fixtures)
    q=packet(fixtures[0]);ready=model.canonical_record(q)
    for task,start in enumerate(model.CURRENT_OFFSETS):
        for index in POINTS:
            at=start+index*8;bad=changed(q,at,word(q,at)^4096)
            yield from _three(f'current/{task}/{index}','selected-complete-current-words',bad,wanted=-5)
    for task,start in enumerate(model.CANDIDATE_OFFSETS):
        for index in POINTS:
            at=start+index*8;bad=changed(ready,at,word(ready,at)^4096)
            yield case(f'candidate/{task}/{index}','validate',(q,bad,pattern(model.RAMWORK_BYTES,79)),
                category='selected-candidate-words',wanted_code=-5)
    # Each of the 327 new mapping leaves is independently accepted with A/D in
    # either root. Full canonical phase checks above compare every table word.
    mapped=packet(fixtures[0],(2,2))
    for task,start in enumerate(model.CURRENT_OFFSETS):
        for index in range(model.WORKSPACE_FIRST,model.WORKSPACE_AFTER):
            at=start+8*index;with_ad=changed(mapped,at,word(mapped,at)|96)
            yield case(f'workspace-ad/{task}/{index}','check',(with_ad,pattern(model.RAMWORK_BYTES,79)),
                category='every327-leaf-ad-in-both-roots',wanted_code=0)
    for phase in range(3):
        original=packet(fixtures[0],(phase,phase))
        for task,start in enumerate(model.CURRENT_OFFSETS):
            for index in (*model.LOADER_WORDS,*model.GUARD_WORDS):
                at=start+8*index;bad=changed(original,at,word(original,at)^4096)
                yield from _three(f'alias-guard/{phase}/{task}/{index}','both-roots-all-aliases-guards',bad,wanted=-5)
    for index in range(8):
        value=word(q,index*8)
        for variant,new in enumerate((value^(1<<32),value^(1<<63),MASK)):
            bad=changed(q,index*8,new)
            yield from _three(f'input-header/{index}/{variant}','full-u64-phase-header',bad,wanted=-22)
    for index in range(32):
        at=model.MAPPING_AT+index*8;bad=changed(q,at,word(q,at)^1)
        for row in _three(f'nested-header/{index}','full-mapping-header',bad,wanted=-5):
            row.pop('wanted_code');row['must_refuse']=True
            yield row
    for index in range(32):
        bad=changed(ready,index*8,word(ready,index*8)^1)
        yield case(f'record-header/{index}','validate',(q,bad,pattern(model.RAMWORK_BYTES,79)),
            category='all-proposal-header-words',wanted_code=-5)
    offsets=sorted({at for page in range(0,model.INPUT_BYTES,4096)
                    for at in (page,min(page+4095,model.INPUT_BYTES-1))})
    for at in offsets:
        bad=bytearray(ready);bad[model.SNAPSHOT_AT+at]^=1
        yield case(f'snapshot/{at}','validate',(q,bytes(bad),pattern(model.RAMWORK_BYTES,79)),
            category='whole-snapshot-page-boundaries',wanted_code=-11)
    original=fixture._packet(fixtures[0])
    for page in (0,1,256,257,258,327,328):
        hole=fixture.LOW+page*4096
        intervals=tuple((a,b-a,1,1) for a,b in ((fixture.LOW,hole),(hole+1,fixture.HIGH)) if a<b)
        boot=fixture.ram.boot_fixture(rows=intervals)
        ram=bytearray(pattern(model.RAMWORK_BYTES,83))
        for at,value in fixture.ram.READY_WORDS.items():fixture.put(ram,at,value)
        ram[256:16640]=boot
        bad=bytearray(original);bad[:16384]=boot;bad[16384:40960]=ram
        nested=model.mapping_model.canonical_record(bytes(bad));query=model.phase_input(nested)
        yield from _three(f'ram-hole/{page}','late-ram-provider-work-effects',query,wanted=-12)
    roots_by_entry={
      'check':(q,pattern(model.RAMWORK_BYTES,79)),
      'prepare':(q,pattern(model.RECORD_BYTES,91),pattern(model.RAMWORK_BYTES,79)),
      'validate':(q,ready,pattern(model.RAMWORK_BYTES,79)),
      'claim':(fixtures[0]['boot'],bytes(64)+pattern(24576,39),pattern(fixture.PAYLOAD_BYTES,63))}
    for entry,roots in roots_by_entry.items():
        for index,size in enumerate(SIZES[entry]):
            for length in (0,size-1,size+1,(1<<32)|size,1<<63,MASK):
                lengths=list(SIZES[entry]);lengths[index]=length
                yield case(f'shape/{entry}/{index}/{length}',entry,roots,category='fully-allocated-full-u64-shapes',
                    lengths=lengths,wanted_code=-22)
