#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the ordinary HIA interval planner over caller-owned byte arrays.

No physical pages, actual page tables, user pointers or kernel entry are
accessed. A separate interval/set oracle packs all expected output bytes.
The existing pure ownership/coordinator references validate the serialized
input state; their native entries never construct expected results.
"""
from __future__ import annotations
import argparse,collections,ctypes as C,gzip,hashlib,json,random,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('User-copy planner qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
import test_disk_init_anon_coordinator as coordinator
import test_disk_init_anon_ownership as ownership
import test_disk_init_anon_model as policy
import disk_init_usercopy_plan_build_support as support
PAGE=4096;U64=(1<<64)-1;NX=1<<63
INITIAL=0x40000000;ANON=0x40200000;OWNER_BYTES=65600
REQUEST_MAGIC=int.from_bytes(b'HKUCQ001','little')
PLAN_MAGIC=int.from_bytes(b'HKUCP001','little')
SEED=2026121216
words,get,put,store=coordinator.words,coordinator.get,coordinator.put,coordinator.store
sha=coordinator.sha

def request(address=INITIAL+4*PAGE,count=PAGE,direction=0):
    return words(REQUEST_MAGIC,1,direction,address,count,0,0,0)

def disjoint(intervals):
    ordered=sorted(intervals)
    return all(left[1]<=right[0] for left,right in zip(ordered,ordered[1:]))

def owner_model(owners):
    """Validate a serialized snapshot, with no actual-address interpretation."""
    ctx=owners[:40960];pool=owners[40960:53248];claim=owners[53312:]
    try:
        if not coordinator.valid_config(ctx):return None
        h=struct.unpack_from('<32Q',ctx)
        if (h[16],h[18])!=(h[8]+40960,h[8]+53312):return None
        if not h[2]<=h[8]<h[8]+OWNER_BYTES<=h[3]:return None
        p=struct.unpack_from('<8Q',owners,53248)
        if p[:7]!=(3,h[2],h[3],h[4],0,0,0):return None
        copy=p[7]
        if copy%PAGE or not h[2]<=copy<copy+2*PAGE<=h[3]:return None
        if not disjoint([(h[8],h[8]+OWNER_BYTES),(h[4],h[4]+6*PAGE),(copy,copy+2*PAGE)]):return None
        owned=ownership.model(pool,claim,ctx[4096:8736])
        if owned['status'] or not coordinator.valid_state(pool,claim,ctx):return None
        if not coordinator.valid_active(ctx):return None
        return dict(generation=get(ctx,272),initial=owned['initial_frames'],anonymous=owned['ledger_frames'],
                    table=struct.unpack_from('<512Q',ctx,32768+get(ctx,280)*PAGE))
    except (AssertionError,ValueError,IndexError,struct.error,ownership.Admission):
        return None

def model(q,owners,before):
    def rejected(status):return dict(status=status&U64,signed_status=status,output=before)
    if (len(q),len(owners),len(before))!=(64,OWNER_BYTES,192):return rejected(-22)
    magic,version,direction,address,count,*reserved=struct.unpack('<8Q',q)
    if magic!=REQUEST_MAGIC or version!=1 or direction not in (0,1) or count>PAGE or any(reserved):return rejected(-22)
    state=owner_model(owners)
    if state is None:return rejected(-5)
    segments=[];prefix=0
    if count:
        end=address+count
        if end>U64 or end>0x7ffffffff000 or not (INITIAL<=address<INITIAL+8*PAGE or ANON<=address<ANON+64*PAGE):return rejected(-14)
        while prefix<count:
            current=address+prefix;page=current//PAGE*PAGE;offset=current-page
            if INITIAL<=page<INITIAL+8*PAGE:
                initial_indices={0:1,2:0,4:2,5:3,6:4,7:5};slot=(page-INITIAL)//PAGE
                if slot not in initial_indices:break
                index=initial_indices[slot];physical=state['initial'][index]
                flags=5 if slot==0 else NX|7;kind=0
            elif ANON<=page<ANON+64*PAGE:
                index=(page-ANON)//PAGE;physical=state['anonymous'][index]
                if not physical:break
                flags=state['table'][index]&~(physical|0x60);kind=1
            else:break
            if not flags&1 or direction==1 and not flags&2:break
            amount=min(count-prefix,PAGE-offset)
            segments.append((page,physical,offset,amount,prefix,kind,index,physical|flags));prefix+=amount
    assert len(segments)<=2
    result=words(PLAN_MAGIC,1,direction,address,count,prefix,len(segments),state['generation'])
    result+=b''.join(words(*segment) for segment in segments);result+=bytes(192-len(result))
    return dict(status=0,signed_status=0,output=result,prefix=prefix,segments=segments,generation=state['generation'])

def fixture(*,fragmented=False,seed=0):
    rows=[(coordinator.LOW+i*16*PAGE,8*PAGE,1,1) for i in range(16)] if fragmented else None
    f=coordinator.fixture(rows,seed=seed);ctx=bytearray(f['context'])
    store(ctx,128,get(ctx,64)+40960);store(ctx,144,get(ctx,64)+53312)
    initialized=coordinator.model(f['pool']['work'],f['claim']['work'],bytes(ctx),'init')
    assert initialized['status']==0
    return pack(initialized['context'],f['pool']['work'],f['claim']['work'])

def pack(ctx,pool,claim,copy=0x310000):
    paging=words(3,get(ctx,16),get(ctx,24),get(ctx,32),0,0,0,copy)
    result=ctx+pool+paging+claim;assert len(result)==OWNER_BYTES
    assert owner_model(result) is not None
    return result

def transition(owners,q):
    ctx=bytearray(owners[:40960]);put(ctx,384,q)
    result=coordinator.model(owners[40960:53248],owners[53312:],bytes(ctx),'syscall')
    assert not result['status']>>63,result['signed_status']
    return pack(result['context'],result['pool'],result['claim'],get(owners,53248+56))

def edited(data,offset,value):
    result=bytearray(data);store(result,offset,value);return bytes(result)

class Buffer:
    def __init__(self,data,guard):
        self.data=bytes(data);self.guard=bytes([guard])*32
        whole=self.guard+self.data+self.guard
        self.storage=C.create_string_buffer(whole,len(whole));self.address=C.addressof(self.storage)+32
    def read(self):
        whole=self.storage.raw;assert whole[:32]==whole[-32:]==self.guard
        return whole[32:32+len(self.data)]

class Campaign:
    def __init__(self,built,output,trace):
        self.built=built;self.output=output;self.trace=trace
        self.library=C.CDLL(built['shared_library']['path'])
        self.fn=getattr(self.library,support.EXPORT)
        self.fn.argtypes=[C.c_void_p,C.c_uint64]*3;self.fn.restype=C.c_uint64
        self.counts=collections.Counter();self.returns=collections.Counter();self.names=set()
        self.payloads={};(output/'roots').mkdir()
    def retain(self,raw):
        digest=sha(raw)
        if digest not in self.payloads:
            p=self.output/'roots'/(digest+'.bin');p.write_bytes(raw)
            self.payloads[digest]=support.identity(p)
        assert Path(self.payloads[digest]['path']).read_bytes()==raw
        return self.payloads[digest]
    def check(self,name,q,owners,before=None,*,wanted=None,prefix=None,phase='contract'):
        assert name not in self.names,name;self.names.add(name)
        if before is None:before=ownership.pattern(192,31+len(self.names)%211)
        roots=[bytes(q),bytes(owners),bytes(before)]
        expected=model(*roots)
        if wanted is not None:assert expected['signed_status']==wanted,(name,'oracle status',expected['signed_status'],wanted)
        if prefix is not None:assert expected.get('prefix')==prefix,(name,'oracle prefix',expected.get('prefix'),prefix)
        buffers=[Buffer(value,guard) for value,guard in zip(roots,(0x93,0xa1,0xb7))]
        actual=self.fn(*[part for b in buffers for part in (b.address,len(b.data))])
        observed=[b.read() for b in buffers]
        assert actual==expected['status'],(name,'native status',coordinator.signed(actual),expected['signed_status'])
        assert observed[:2]==roots[:2],(name,'readonly input changed')
        if observed[2]!=expected['output']:
            delta=[(i,x,y) for i,(x,y) in enumerate(zip(observed[2],expected['output'])) if x!=y]
            raise AssertionError((name,'complete output',delta[:24]))
        self.counts['native_entry_calls']+=1;self.counts[phase+'_calls']+=1
        self.counts['complete_root_bytes_compared']+=sum(map(len,roots));self.counts['canary_bytes_compared']+=192
        self.counts['readonly_input_bytes_compared']+=len(q)+len(owners)
        self.returns[str(expected['signed_status'])]+=1
        if actual:
            assert observed[2]==before;self.counts['full_refusal_preservation_checks']+=1
        else:
            segments=expected['segments'];n=get(q,32);copied=expected['prefix']
            self.counts['successes']+=1;self.counts['segments']+=len(segments)
            self.counts['zero_count_successes']+=int(n==0)
            self.counts['positive_zero_prefix_successes']+=int(n>0 and copied==0)
            self.counts['partial_prefix_successes']+=int(0<copied<n)
            self.counts['complete_prefix_successes']+=int(n>0 and copied==n)
            self.counts['two_segment_successes']+=int(len(segments)==2)
            self.counts['expected_pte_ad_cleared_checks']+=len(segments)
            assert not any(segment[-1]&0x60 for segment in segments)
            assert observed[2][64+64*len(segments):]==bytes(128-64*len(segments))
        record=dict(index=self.counts['native_entry_calls'],name=name,phase=phase,
            status=actual,signed_status=expected['signed_status'],
            before=[self.retain(v) for v in roots],after=[self.retain(v) for v in observed],
            expected_output_sha256=sha(expected['output']),prefix=expected.get('prefix'),
            expected_segments=expected.get('segments'),all_canaries_retained=True,
            complete_root_bytes_compared=sum(map(len,roots)),readonly_inputs_unchanged=True)
        self.trace.write(json.dumps(record,sort_keys=True)+'\n')
        return expected
    def loaded_text(self):
        parsed=support.common.object_support.elf(Path(self.built['shared_library']['path']).read_bytes())
        section=parsed['sections']['.text'];symbol=parsed['symbols'][support.EXPORT]
        base=C.cast(self.fn,C.c_void_p).value-symbol['value']+section['address']
        data=C.string_at(base,section['size']);assert data==section['data']
        return dict(bytes=len(data),sha256=sha(data),complete_loaded_text_unchanged=True)

def states():
    empty=fixture();fragmented=fixture(fragmented=True,seed=17)
    dense=transition(fragmented,policy.admit(length=64*PAGE))
    mixed=dense
    for i in range(64):mixed=transition(mixed,policy.admit(10,ANON+i*PAGE,PAGE,prot=(0,1,3)[i%3]))
    start=32768+get(mixed,280)*PAGE
    for i in range(64):mixed=edited(mixed,start+i*8,get(mixed,start+i*8)|((i%4)<<5))
    assert owner_model(mixed) is not None
    holes=dense
    for i in range(1,64,4):holes=transition(holes,policy.admit(11,ANON+i*PAGE,PAGE))
    return dict(empty=empty,fragmented=fragmented,dense=dense,mixed=mixed,holes=holes)

def normal_cases(c,all_states):
    empty=all_states['empty'];dense=all_states['dense']
    for layout in ('empty','fragmented'):
        owners=all_states[layout]
        for page in range(8):
            for direction in (0,1):
                for offset,count in ((0,PAGE),(1,PAGE),(PAGE-1,2)):
                    c.check(f'initial-{layout}-{page}-{direction}-{offset}',request(INITIAL+page*PAGE+offset,count,direction),owners,wanted=0,phase='initial')
    for name in ('dense','mixed','holes'):
        owners=all_states[name]
        for i in range(64):
            for direction in (0,1):
                c.check(f'anonymous-{name}-{i}-{direction}',request(ANON+i*PAGE+PAGE-31,PAGE,direction),owners,wanted=0,phase='anonymous')
    for direction in (0,1):
        for offset,count in ((0,1),(7,8),(PAGE-1,1),(PAGE-1,2),(31,PAGE),(PAGE-7,8)):
            c.check(f'count-boundary-{direction}-{offset}-{count}',request(ANON+offset,count,direction),dense,wanted=0,prefix=count,phase='boundary')
        c.check(f'anonymous-window-end-{direction}',request(ANON+64*PAGE-7,8,direction),dense,wanted=0,prefix=7,phase='boundary')
        c.check(f'initial-window-end-{direction}',request(INITIAL+8*PAGE-7,8,direction),empty,wanted=0,prefix=7,phase='boundary')
    c.check('code-read-stops-at-hole',request(INITIAL+PAGE-7,8),empty,wanted=0,prefix=7)
    c.check('code-write-first-byte-denied',request(INITIAL+PAGE-7,8,1),empty,wanted=0,prefix=0)
    c.check('hole-followed-by-stack-stays-empty',request(INITIAL+2*PAGE-1,2),empty,wanted=0,prefix=0)
    previous=model(request(ANON+31,PAGE),dense,bytes(192))['output']
    c.check('success-overwrites-previous-plan',request(ANON+PAGE,1),dense,previous,wanted=0,prefix=1)
    c.check('zero-clears-unused-previous-segments',request(U64,0),dense,previous,wanted=0,prefix=0)
    c.check('refusal-retains-previous-plan',request(0,1),dense,previous,wanted=-14)
    # Inactive table and transaction scratch do not describe the active input.
    private=bytearray(dense);inactive=32768+(1-get(dense,280))*PAGE
    private[inactive:inactive+PAGE]=ownership.pattern(PAGE,77)
    private[12288:16928]=ownership.pattern(4640,171)
    c.check('inactive-and-private-scratch-uninterpreted',request(ANON+31,PAGE),bytes(private),wanted=0,prefix=PAGE)
    # Numerical declarations are ordinary data; no host address equivalence.
    moved=bytearray(empty);base=0x220000
    for offset,value in [(64,base),(80,base+32768),(88,base+36864),(128,base+40960),(144,base+53312)]:store(moved,offset,value)
    c.check('alternate-declared-prefix-location',request(),bytes(moved),wanted=0,prefix=PAGE)
    maxgen=bytearray(dense);source=32768+get(dense,280)*PAGE
    maxgen[32768:36864]=dense[source:source+PAGE]
    for offset,value in [(272,U64),(280,0),(352,U64-1),(8208,U64)]:store(maxgen,offset,value)
    c.check('maximum-generation-is-readonly',request(ANON+1,PAGE),bytes(maxgen),wanted=0,prefix=PAGE)

def request_cases(c,all_states):
    owners=all_states['dense'];q=request();bad_owners=edited(owners,0,0)
    original=[q,owners,ownership.pattern(192,113)]
    for index,length in enumerate((64,OWNER_BYTES,192)):
        for size in (0,1,length-1,length+1):
            roots=original.copy();roots[index]=(roots[index]+b'\x37')[:size]
            c.check(f'extent-{index}-{size}',*roots,wanted=-22,phase='shape')
    corruptions=[(0,0),(8,0),(8,2),(16,2),(16,U64),(32,PAGE+1),(32,U64),
                 (40,1),(48,1),(56,1),(56,U64)]
    for i,(offset,value) in enumerate(corruptions):
        for bad,label in ((owners,'valid-owner'),(bad_owners,'invalid-owner')):
            c.check(f'request-{i}-{label}',edited(q,offset,value),bad,wanted=-22,phase='request')
    addresses=[0,1,INITIAL-1,INITIAL+8*PAGE,INITIAL+9*PAGE,ANON-1,ANON+64*PAGE,
               0x7ffffffff000,0x7fffffffffff,1<<47,(1<<64)-PAGE,U64]
    for direction in (0,1):
        for address in addresses:
            c.check(f'bad-positive-address-{direction}-{address}',request(address,1,direction),owners,wanted=-14,phase='address')
            c.check(f'zero-ignores-address-{direction}-{address}',request(address,0,direction),owners,wanted=0,prefix=0,phase='zero')
    for address,count in [(0,0),(0,1),(U64,0),(U64,PAGE),(ANON,PAGE)]:
        c.check(f'owner-precedes-address-{address}-{count}',request(address,count),bad_owners,wanted=-5,phase='precedence')

def owner_cases(c,all_states):
    empty=all_states['empty'];dense=all_states['dense'];q=request(ANON,31)
    for index in range(32):
        bad=edited(dense,index*8,get(dense,index*8)^1)
        c.check(f'config-word-{index}',q,bad,wanted=-5,phase='snapshot')
    for index in range(16):
        at=256+8*index
        c.check(f'initial-publication-word-{index}',request(),edited(empty,at,get(empty,at)^1),wanted=-5,phase='snapshot')
    for index in range(8):
        at=53248+8*index
        c.check(f'paging-header-word-{index}',q,edited(dense,at,get(dense,at)^1),wanted=-5,phase='snapshot')
    for value in (get(dense,32),get(dense,64),get(dense,24)-PAGE,0,U64):
        c.check(f'copy-declaration-{value}',q,edited(dense,53304,value),wanted=-5,phase='snapshot')
    for index in range(16):
        at=40960+8*index
        value=0 if index==7 else get(dense,at)^1
        c.check(f'pool-header-{index}',q,edited(dense,at,value),wanted=-5,phase='snapshot')
    c.check('pool-record-count-remains-in-range',q,edited(dense,40960+56,17),wanted=0,prefix=31,phase='snapshot')
    for index in range(32):
        at=53312+8*index
        c.check(f'claim-header-{index}',q,edited(dense,at,get(dense,at)^1),wanted=-5,phase='snapshot')
    for at in (4096,4104,4112,4120,8191,8192,8200,8208,8216,8224,53312+8512):
        if at==8191:
            bad=bytearray(dense);bad[at]^=1;bad=bytes(bad)
        else:bad=edited(dense,at,get(dense,at)^1)
        c.check(f'ownership-byte-{at}',q,bad,wanted=-5,phase='snapshot')
    c.check('anonymous-duplicates-initial-owner',q,edited(dense,8224,get(dense,53312+128)),wanted=-5,phase='snapshot')
    c.check('anonymous-duplicates-other-anonymous',q,edited(dense,8224,get(dense,8232)),wanted=-5,phase='snapshot')
    start=32768+get(dense,280)*PAGE;pte=get(dense,start)
    invalid=[pte&~4,pte&~NX,(pte&~3)|2,pte^PAGE,pte|0x80,pte|0x100,pte|0x200,pte|(1<<52)]
    for i,value in enumerate(invalid):
        c.check(f'owned-table-invalid-{i}',q,edited(dense,start,value),wanted=-5,phase='table')
    for slot in (64,511):
        for bits in (0x20,0x40,7):
            c.check(f'upper-table-{slot}-{bits}',q,edited(dense,start+slot*8,bits),wanted=-5,phase='table')
    for bits in (1,4,0x20,0x40,NX|7):
        c.check(f'unowned-table-{bits}',request(),edited(empty,32768,bits),wanted=-5,phase='table')
    for bits in (0,0x20,0x40,0x60):
        changed=edited(dense,start,(pte&~0x60)|bits)
        c.check(f'authored-ad-{bits}',q,changed,wanted=0,prefix=31,phase='table')

def interval_samples(c,all_states):
    rng=random.Random(SEED);names=tuple(all_states)
    for i in range(96):
        state=names[i%len(names)];initial=i%3==0
        page=rng.randrange(8 if initial else 64);offset=rng.choice((0,1,7,31,2047,4095))
        address=(INITIAL if initial else ANON)+page*PAGE+offset
        count=rng.choice((0,1,2,31,255,4095,4096));direction=rng.randrange(2)
        c.check(f'interval-sample-{i}',request(address,count,direction),all_states[state],wanted=0,phase='sample')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report',type=Path)
    parser.add_argument('--core-compiler',type=Path)
    parser.add_argument('--views-compiler-dir',type=Path)
    parser.add_argument('--disjoint-compiler-dir',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-usercopy-plan-host-qualification.v1',status='FAIL',output=str(output),
        root_bytes=[64,OWNER_BYTES,192],ordinary_component_only=True,actual_runtime_graph=False,
        physical_memory_access=False,user_bytes_copied=0,guest_boots=0,syscalls_executed=0,
        privileged_host_executions=0,live_page_tables_modified=0,cr3_or_tlb_operations=0,
        runtime_qualified=False,full_linux_acceptance='HOLD',
        numerical_geometry_does_not_establish_actual_pointer_identity=True,
        scope='Finite ordinary byte-array admission and interval planning; no transport, hardware access or fault recovery.')
    try:
        if args.build_report:built=support.verify(json.loads(args.build_report.read_bytes()))
        else:
            assert all((args.core_compiler,args.views_compiler_dir,args.disjoint_compiler_dir))
            built=support.build(output/'native',args)
        report['native_build_report']=support.identity(args.build_report or output/'native/report.json')
        report['native_build']=built
        dependencies=[Path(__file__).resolve(),Path(coordinator.__file__).resolve(),Path(policy.__file__).resolve(),
            Path(ownership.__file__).resolve(),Path(ownership.pmm_reference.__file__).resolve(),Path(ownership.claim_reference.__file__).resolve()]
        paths=sorted(set(support.source_paths())|set(dependencies))
        sources={str(p.relative_to(ROOT)):support.identity(p) for p in paths}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            data=Path(row['path']).read_bytes();assert sha(data)==row['sha256'];target.write_bytes(data)
        report['source_inputs']=sources;report['python']=support.identity(Path(sys.executable).resolve())
        trace=output/'trace.jsonl.gz'
        with gzip.open(trace,'wt',encoding='utf-8') as stream:
            campaign=Campaign(built,output,stream);first=campaign.loaded_text()
            snapshots=states();normal_cases(campaign,snapshots);request_cases(campaign,snapshots)
            owner_cases(campaign,snapshots);interval_samples(campaign,snapshots)
            last=campaign.loaded_text();assert first==last
        assert campaign.counts['native_entry_calls']==len(campaign.names)
        assert set(campaign.returns)=={'0','-5','-14','-22'}
        assert all(campaign.counts[key]>0 for key in ('partial_prefix_successes','two_segment_successes','positive_zero_prefix_successes','zero_count_successes'))
        support.verify(built)
        for name,row in sources.items():
            assert support.identity(row['path'])==row
            assert sha((output/'inputs'/name).read_bytes())==row['sha256']
        for row in campaign.payloads.values():assert support.identity(row['path'])==row
        assert support.identity(report['python']['path'])==report['python']
        report.update(status='PASS',counts=dict(campaign.counts),native_return_counts=dict(campaign.returns),trace=support.identity(trace),
            unique_root_payloads=list(campaign.payloads.values()),loaded_native_text=last,
            expected_outputs_from_independent_interval_model=True,all_complete_roots_compared=True,
            all_readonly_inputs_and_canaries_retained=True,all_error_outputs_preserved=True,
            all_sources_compilers_objects_and_saved_roots_reread=True,
            authored_table_ad_bits_are_not_hardware_observations=True,
            owner_provider_calls_individually_instrumented=False,
            source_level_concurrent_publication_or_fault_safety_proof_claimed=False)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:support.write_json(output/'report.json',report)
    print(json.dumps(dict(status=report['status'],report=str(output/'report.json'),counts=report['counts'],native_return_counts=report['native_return_counts'])))

if __name__=='__main__':main()
