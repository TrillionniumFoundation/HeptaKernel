#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent geometry-bound cases; all apparent physical addresses are bytes."""
from __future__ import annotations
import ast,hashlib,struct
from pathlib import Path
import directory_workspace327_memory_reference as ram
import directory_workspace327_mapping_reference as model
import default_task_domain_owner_cases as owner_cases
import default_task_pool_pair_oracle as pool_model
import default_task_pool_pair_cases as pool_cases
ROOT=Path(__file__).resolve().parents[1]
MASK=(1<<64)-1
words=model.words
PAGE=4096
LOW,HIGH=0x61f000,0x768000
PAYLOAD_BYTES=0x147000
LOGICAL_BYTES=0x146380
INPUT_BYTES,RECORD_BYTES,WORK_BYTES=model.INPUT_BYTES,model.RECORD_BYTES,model.RAMWORK_BYTES
CLAIM_SIZES=(16384,24640,PAYLOAD_BYTES)
SIZES={'admit':ram.SIZES['admit'],'check':ram.SIZES['check'],'claim':CLAIM_SIZES,
 'mapping-prepare':model.SIZES['prepare'],'mapping-check':model.SIZES['check']}
EXPORTS={'admit':'native_directory_workspace327_admit','check':'native_directory_workspace327_check',
 'claim':'native_disk_init_directory_workspace327_claim',
 'mapping-prepare':'native_directory_workspace327_mapping_prepare','mapping-check':'native_directory_workspace327_mapping_check'}
DEFAULT_SEED=bytes.fromhex('c64e639ab842d4bfaeaa5d3ea57615fef0f2c72dd81da5fb0c997b603e831622')
FIXTURE_FUNCTIONS=('_config', '_context', '_fixtures', '_ram_record', '_packet')
FIXTURE_SOURCE_SHA256='3be4761c110caac27fe46d5baec1b719223fad06172c1af2824cc6629350bf23'
def pattern(size,salt):
    chunk=bytes(((index*29+salt)%255)+1 for index in range(256))
    return (chunk*((size+255)//256))[:size]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)
def word(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def changed(raw,at,value):
    result=bytearray(raw);put(result,at,value);return bytes(result)
def _function(raw,name):
    text=raw.decode();nodes=[n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef) and n.name==name]
    assert len(nodes)==1,name
    return ast.get_source_segment(text,nodes[0]).encode()
def verify_fixture_derivation():
    original=(ROOT/'tests/default_task_workspace_mapping_cases.py').read_bytes()
    assert hashlib.sha256(original).hexdigest()==FIXTURE_SOURCE_SHA256
    current=Path(__file__).read_bytes();result={}
    for name in FIXTURE_FUNCTIONS:
        raw=_function(original,name);assert raw==_function(current,name)
        result[name]=dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),whole_function_equal=True)
    return result


def _config(slot):
    shift = slot * 0x100000
    return words(1, 0x100000, 0x5DF000, 0x110000 + shift,
                 0x130000 + shift, 0x140000 + shift, 0x150000 + shift, slot)

def _context(domain, owner, background=None):
    result = bytearray(model.CONTEXT_PREFIX_BYTES if background is None else background)
    assert len(result) == model.CONTEXT_PREFIX_BYTES
    result[model.paging_model.DOMAIN_AT:model.paging_model.DOMAIN_AT + len(domain)] = domain
    result[model.paging_model.OWNER_AT:model.paging_model.OWNER_AT + len(owner)] = owner
    return bytes(result)

def _fixtures(seed):
    """Use unchanged pure domain constructors, rebuilding from one synthetic boot.

    Adding the RAM interval is only fixture data. Recompute both domain records
    from that exact boot so normal examples do not silently substitute unrelated
    snapshots. Explicit provenance-scope cases below remain separately named.
    """
    result = []
    for old in owner_cases._fixtures(seed):
        decoded = pool_model.admitted_boot(old["boot"])
        assert decoded is not None
        rows = (*decoded["rows"],
                (model.GUARD_BASE, model.GUARD_END - model.GUARD_BASE, 1, 1))
        boot = pool_model.boot_fixture(rows, decoded["reservations"], initial=bytes(16384))
        pair, _ = pool_cases.modeled_ready(boot)
        domains = tuple(pair[at:at + 16384] for at in (16640, 33024))
        owners = tuple(owner_cases._owner(domain) for domain in domains)
        contexts = tuple(_context(domain, owner) for domain, owner in zip(domains, owners, strict=True))
        result.append(dict(number=old["number"], boot=boot, domains=domains,
                           owners=owners, contexts=contexts))
    assert len(result) == 8
    return tuple(result)

def _ram_record(boot):
    status, after, _ = model.ram_model.predict("admit", (boot, bytes(WORK_BYTES)))
    assert status == 0, ("fixture RAM admission", status)
    return after[1]

def _packet(fixture, *, configs=None, contexts=None, boot=None, ram_record=None):
    boot = fixture["boot"] if boot is None else bytes(boot)
    contexts = fixture["contexts"] if contexts is None else tuple(contexts)
    configs = tuple(_config(task) for task in range(2)) if configs is None else tuple(configs)
    ram_record = _ram_record(boot) if ram_record is None else bytes(ram_record)
    result = bytearray(INPUT_BYTES)
    result[:16384] = boot
    result[16384:40960] = ram_record
    for task, (config, context) in enumerate(zip(configs, contexts, strict=True)):
        image = model.paging_model.canonical_image(config, context)
        for at, value in ((model.CONFIG_OFFSETS[task], config),
                          (model.CONTEXT_OFFSETS[task], context),
                          (model.IMAGE_OFFSETS[task], image)):
            result[at:at + len(value)] = value
    assert len(result) == INPUT_BYTES
    return bytes(result)


def claim_predict(before,lengths):
    boot,initial_control,payload=tuple(bytes(x) for x in before)
    if tuple(lengths)!=CLAIM_SIZES:return (-22&MASK),tuple(before),dict(stage='shape')
    if any(initial_control[:64]):return (-16&MASK),tuple(before),dict(stage='busy')
    control=bytearray(initial_control);put(control,0,1);put(control,16,1)
    status,after,info=ram.predict('admit',(boot,bytes(control[64:24640])))
    assert after[0]==boot
    control[64:24640]=after[1];put(control,24,status)
    if status:
        put(control,0,4)
        return status,(boot,bytes(control),payload),dict(stage='admission-refusal',admission=info)
    for at,value in ((0,3),(8,1),(32,PAYLOAD_BYTES),(40,0x620000),(48,PAYLOAD_BYTES),(56,1)):put(control,at,value)
    return 0,(boot,bytes(control),bytes(PAYLOAD_BYTES)+payload[PAYLOAD_BYTES:]),dict(stage='retained',admission=info,
        complete_rounded_payload_zero=True,logical_owner_bytes=LOGICAL_BYTES,padding_bytes=PAYLOAD_BYTES-LOGICAL_BYTES,
        physical_authority_observed=False)

def expected(case):
    before=tuple(case['roots']);lengths=tuple(case['lengths']);entry=case['entry']
    assert entry in SIZES and len(before)==len(lengths)==len(SIZES[entry])
    assert all(len(raw)>=size for raw,size in zip(before,SIZES[entry],strict=True))
    assert all(type(length) is int and 0<=length<=MASK for length in lengths)
    if lengths!=SIZES[entry]:
        result=(-22&MASK),before,dict(stage='shape',ordinary_allocations=True)
    elif entry=='claim':result=claim_predict(before,lengths)
    elif entry.startswith('mapping-'):result=model.predict(entry.removeprefix('mapping-'),before,lengths)
    else:result=ram.predict(entry,before,lengths)
    if 'wanted_code' in case:assert result[0]==(case['wanted_code']&MASK),(case['name'],result[0],case['wanted_code'])
    if case.get('must_refuse'):assert result[0]!=0,case['name']
    assert tuple(len(raw) for raw in result[1])==tuple(len(raw) for raw in before)
    return result

def case(name,entry,roots,*,category,lengths=None,wanted_code=None,must_refuse=False,root_ids=None,release_ids=()):
    row=dict(name=name,entry=entry,category=category,roots=tuple(bytes(x) for x in roots),
        lengths=tuple(SIZES[entry] if lengths is None else lengths),must_refuse=must_refuse,
        root_ids=root_ids,release_ids=tuple(release_ids))
    if wanted_code is not None:row['wanted_code']=wanted_code
    return row

def _shape_cases(name,entry,roots):
    for index,size in enumerate(SIZES[entry]):
        for length in (0,size-1,size+1,(1<<32)|size,1<<63,MASK):
            lengths=list(SIZES[entry]);lengths[index]=length
            yield case(f'{name}/{index}/{length}',entry,roots,category='shape',lengths=lengths,wanted_code=-22)

def memory_cases():
    boot=ram.boot_fixture(rows=((LOW,HIGH-LOW,1,1),))
    dirty=pattern(24576,11)
    status,ready,_=ram.predict('admit',(boot,dirty));assert status==0
    ready=ready[1]
    # These are actual retained roots in the native consumer, not newly allocated
    # reconstructions relabelled as a native lifecycle.
    ids=('memory/boot','memory/record')
    yield case('memory/retained-admit','admit',(boot,dirty),category='retained',wanted_code=0,root_ids=ids)
    yield case('memory/retained-check','check',(boot,ready,dirty),category='retained',wanted_code=0,
        root_ids=(*ids,'memory/work'),release_ids=(*ids,'memory/work'))
    tails=(pattern(17,51),pattern(31,61),pattern(47,71))
    yield case('memory/tails-admit','admit',(boot+tails[0],dirty+tails[1]),category='tails',wanted_code=0)
    yield case('memory/tails-check','check',(boot+tails[0],ready+tails[1],dirty+tails[2]),category='tails',wanted_code=0)
    yield from _shape_cases('memory/admit-shape','admit',(boot,dirty))
    yield from _shape_cases('memory/check-shape','check',(boot,ready,dirty))
    # Every page of the 329-page reservation participates, including both guards
    # and every one of the 71 newly covered payload pages.
    for page in range(329):
        at=LOW+page*PAGE
        rows=tuple((a,b-a,1,1) for a,b in ((LOW,at),(at+1,HIGH)) if a<b)
        bad=ram.boot_fixture(rows=rows)
        yield case(f'memory/coverage-byte-hole/{page}','admit',(bad,dirty),category='every-reservation-page-e820',wanted_code=-12)
        bad=ram.boot_fixture(rows=((LOW,HIGH-LOW,1,1),),reservations=((at,1),))
        yield case(f'memory/reserved-byte/{page}','admit',(bad,dirty),category='every-reservation-page-module',wanted_code=-16)
    for at in (LOW-1,HIGH):
        good=ram.boot_fixture(rows=((LOW,HIGH-LOW,1,1),),reservations=((at,1),))
        yield case(f'memory/adjacent-module/{at}','admit',(good,dirty),category='adjacent',wanted_code=0)
    for offset in range(0,24576,8):
        mutated=changed(ready,offset,word(ready,offset)^1)
        yield case(f'memory/every-record-word/{offset//8}','check',(boot,mutated,dirty),
            category='every-record-word',wanted_code=(-11 if 256<=offset<16640 else -5))
    for at in (0,16,24,32,40,48,56,10008,10016,11096,11112):
        bad=changed(boot,at,word(boot,at)^(1<<32))
        yield case(f'memory/boot-full-u64/{at}','admit',(bad,dirty),category='boot-full-u64',must_refuse=True)
    # A record produced by the original 258-page contract is not a 327-page record.
    import default_task_workspace_memory_oracle as old_ram
    _,old_ready,_=old_ram.predict('admit',(ram.boot_fixture(),dirty))
    yield case('memory/old256-record','check',(ram.boot_fixture(),old_ready[1],dirty),
        category='old-contract-refusal',wanted_code=-5)

def claim_cases():
    boot=ram.boot_fixture(rows=((LOW,HIGH-LOW,1,1),))
    control=bytes(64)+pattern(24576,11);payload=pattern(PAYLOAD_BYTES,31)
    roots=(boot,control,payload)
    ids=('claim/boot','claim/control','claim/payload')
    yield case('claim/retained-full-zero','claim',roots,category='retained',wanted_code=0,root_ids=ids)
    status,after,_=claim_predict(roots,CLAIM_SIZES);assert status==0
    assert after[2][LOGICAL_BYTES:PAYLOAD_BYTES]==bytes(3200)
    yield case('claim/retained-repeat-busy','claim',after,category='retained',wanted_code=-16,root_ids=ids,release_ids=ids)
    yield case('claim/ordinary-tail-canaries','claim',
        tuple(raw+pattern(33+index,87+index) for index,raw in enumerate(roots)),category='tails',wanted_code=0)
    yield from _shape_cases('claim/shapes','claim',roots)
    for offset in range(64):
        changed_control=bytearray(control);changed_control[offset]=0x80
        yield case(f'claim/busy-byte/{offset}','claim',(boot,bytes(changed_control),payload),category='busy-every-header-byte',wanted_code=-16)
    for offset in range(0,64,8):
        for value in (1,1<<32,1<<63,MASK):
            yield case(f'claim/busy-u64/{offset}/{value}','claim',(boot,changed(control,offset,value),payload),
                category='busy-full-u64',wanted_code=-16)
    for page in (0,1,256,257,258,327,328):
        at=LOW+page*PAGE
        rows=tuple((a,b-a,1,1) for a,b in ((LOW,at),(at+1,HIGH)) if a<b)
        bad=ram.boot_fixture(rows=rows)
        yield case(f'claim/new-extent-hole/{page}','claim',(bad,control,payload),category='claim-admission-refusal',wanted_code=-12)
        bad=ram.boot_fixture(rows=((LOW,HIGH-LOW,1,1),),reservations=((at,1),))
        yield case(f'claim/new-extent-module/{page}','claim',(bad,control,payload),category='claim-admission-refusal',wanted_code=-16)
    bad=changed(boot,0,word(boot,0)^1)
    yield case('claim/invalid-boot','claim',(bad,control,payload),category='claim-admission-refusal',wanted_code=-22)

def mapping_cases():
    fixtures=_fixtures(DEFAULT_SEED);work=pattern(WORK_BYTES,73)
    packet=_packet(fixtures[0]);ready=model.canonical_record(packet);dirty=pattern(RECORD_BYTES,77)
    ids=('mapping/input','mapping/record','mapping/work')
    yield case('mapping/retained-prepare','mapping-prepare',(packet,dirty,work),category='retained',wanted_code=0,root_ids=ids)
    status,after,_=model.predict('prepare',(packet,dirty,work));assert status==0
    yield case('mapping/retained-check','mapping-check',after,category='retained',wanted_code=0,root_ids=ids,release_ids=ids)
    for number,fixture in enumerate(fixtures):
        q=_packet(fixture)
        for entry,record in (('mapping-prepare',dirty),('mapping-check',model.canonical_record(q))):
            yield case(f'mapping/geometry/{number}/{entry}',entry,(q,record,work),category='complete-geometries',wanted_code=0)
    for entry,record in (('mapping-prepare',dirty),('mapping-check',ready)):
        yield from _shape_cases('mapping/shapes/'+entry,entry,(packet,record,work))
        yield case('mapping/tails/'+entry,entry,(packet+pattern(17,31),record+pattern(31,37),work+pattern(41,41)),
            category='tails',wanted_code=0)
    for task,base in enumerate(model.TABLE_OFFSETS):
        for index in range(3072):
            at=base+8*index;record=changed(ready,at,word(ready,at)^1)
            yield case(f'mapping/every-table-word/{task}/{index}','mapping-check',(packet,record,work),
                category='every-proposed-table-word',wanted_code=-5)
        for index in (1568,1823,1824,1894):
            for bit in range(64):
                at=base+8*index;record=changed(ready,at,word(ready,at)^(1<<bit))
                yield case(f'mapping/payload-all-bits/{task}/{index}/{bit}','mapping-check',(packet,record,work),
                    category='payload-permission-address-bits',wanted_code=-5)
    for index in range(32):
        for mask in (1,1<<32,1<<63):
            record=changed(ready,index*8,word(ready,index*8)^mask)
            yield case(f'mapping/header-u64/{index}/{mask}','mapping-check',(packet,record,work),category='all-header-words',wanted_code=-5)
    for offset in sorted({0,INPUT_BYTES-1,*range(0,INPUT_BYTES,PAGE),*(at-1 for at in range(PAGE,INPUT_BYTES,PAGE))}):
        record=bytearray(ready);record[256+offset]^=1
        yield case(f'mapping/snapshot-page-boundary/{offset}','mapping-check',(packet,bytes(record),work),
            category='complete-input-snapshot',wanted_code=-11)
    for task,base in enumerate(model.IMAGE_OFFSETS):
        for index in (0,256,512,513,1027,1536,1552,1556,1567,1568,1823,1824,1894,1895,2047,2048,2560,3071):
            q=changed(packet,base+8*index,word(packet,base+8*index)^1)
            yield case(f'mapping/original-paging-refusal/{task}/{index}','mapping-prepare',(q,dirty,work),
                category='original-paging-refusal',must_refuse=True)
    # Keep the two valid independent paging contexts, but ask RAM admission for
    # boot metadata that has a hole in newly required bytes. Expected provider
    # order and scratch effects remain fully modeled.
    for page in (0,1,256,257,258,327,328):
        at=LOW+page*PAGE
        rows=tuple((a,b-a,1,1) for a,b in ((LOW,at),(at+1,HIGH)) if a<b)
        boot=ram.boot_fixture(rows=rows)
        record=bytearray(pattern(WORK_BYTES,83))
        for at,value in ram.READY_WORDS.items():put(record,at,value)
        record[256:16640]=boot
        q=bytearray(packet);q[:16384]=boot;q[16384:40960]=record
        yield case(f'mapping/late-ram-hole/{page}','mapping-prepare',(bytes(q),dirty,work),
            category='new-extent-ram-refusal',wanted_code=-12)
    for left in range(4):
        for right in range(4):
            first=_config(0);second=bytearray(_config(1))
            put(second,24+8*right,word(first,24+8*left))
            q=_packet(fixtures[0],configs=(first,bytes(second)))
            yield case(f'mapping/cross-resource/{left}/{right}','mapping-prepare',(q,dirty,work),
                category='cross-domain-numeric-alias',must_refuse=True)

def cases():
    yield from memory_cases()
    yield from claim_cases()
    yield from mapping_cases()
