#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Allocated-buffer checks of one PMM occupied set and both 64-slot books.

An independent set union reconstructs all official metadata bytes. Native
calls read only ordinary, fully allocated host buffers; physical frame
numbers are data and are never dereferenced. No guest or privileged code runs.
"""
from __future__ import annotations
import argparse
import collections
import ctypes as C
import gzip
import json
from pathlib import Path
import random
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Combined ownership checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_anon_ownership as baseline

U64, PAGE, LOW, HIGH = baseline.U64, baseline.PAGE, baseline.LOW, baseline.HIGH
POOL_BYTES, CLAIM_BYTES, OWNER_BYTES = 12288, 12288, 5184
METADATA_BYTES, BOOK_BYTES = 4096, 544
MMAP_BOOK, HEAP_BOOK = 4096, 4640
SEED = 2026121621
sha, require, Admission = baseline.sha, baseline.require, baseline.Admission


def model(pool, claim, combined_owner):
    result = dict(pool=pool,claim=claim,combined_owner=combined_owner)
    try:
        require((len(pool),len(claim),len(combined_owner)) == (POOL_BYTES,CLAIM_BYTES,OWNER_BYTES),
            -22,'root shape')
        pristine = baseline.decode_pool(pool)
        initial,indices = baseline.decode_claim_header(pristine,claim)
        mmap_generation,mmap_frames = baseline.decode_book(combined_owner[MMAP_BOOK:HEAP_BOOK])
        heap_generation,heap_frames = baseline.decode_book(combined_owner[HEAP_BOOK:])
        mmap_set,heap_set = {pa for pa in mmap_frames if pa},{pa for pa in heap_frames if pa}
        require(not mmap_set.intersection(heap_set),-22,'duplicate physical owner across both books')
        original = baseline.decode_metadata(claim[320:320+pristine['used']])
        current = baseline.decode_metadata(combined_owner[:pristine['used']])
        require(original['regions']==current['regions']==pristine['regions'],-5,'original geometry changed')
        require(len(set(initial))==6 and all(pa%PAGE==0 and LOW<=pa<HIGH for pa in initial) and
            all(index<pristine['count'] for index in indices),-5,'initial owner admission')
        for pa,index in zip(initial,indices):
            base,pages=pristine['regions'][index]
            require(base<=pa<base+pages*PAGE,-5,'retained initial arena disagreement')
        initial_set=set(initial);ledger=mmap_set|heap_set
        require(not initial_set.intersection(ledger),-5,'book duplicates retained initial owner')
        require(original['owners']==initial_set,-5,'original six-owner stage mismatch')
        available={base+i*PAGE for base,pages in pristine['regions'] for i in range(pages)}
        require(ledger<=available,-5,'book frame outside unchanged admitted pool')
        expected=baseline.packed_metadata(pristine['regions'],initial_set|ledger)
        expected+=bytes(METADATA_BYTES-len(expected))
        require(combined_owner[:METADATA_BYTES]==expected,-5,'official bitmap/count/tail differs from both-book union')
        result.update(status=0,signed_status=0,reason='exact six plus mmap plus heap occupied set',
            initial_frames=initial,mmap_frames=mmap_frames,heap_frames=heap_frames,
            mmap_generation=mmap_generation,heap_generation=heap_generation,
            owner_count=6+len(ledger),mmap_owner_count=len(mmap_set),heap_owner_count=len(heap_set),
            free_pages=pristine['free']-6-len(ledger),original_pool_pages=pristine['free'],
            expected_metadata=expected,physical_capacity_increased=False)
    except Admission as error:
        result.update(status=error.status&U64,signed_status=error.status,reason=error.reason)
    return result


def combined_state(fixture,mmap_frames=(),heap_frames=(),mmap_generation=1,heap_generation=1):
    occupied=fixture['initial']|{pa for pa in mmap_frames if pa}|{pa for pa in heap_frames if pa}
    metadata=baseline.packed_metadata(fixture['regions'],occupied)
    return (metadata+bytes(METADATA_BYTES-len(metadata))+
        baseline.book(mmap_frames,mmap_generation)+baseline.book(heap_frames,heap_generation))


def roots(fixture,mmap_frames=(),heap_frames=(),mmap_generation=1,heap_generation=1):
    return fixture['pool']['work'],fixture['claim']['work'],combined_state(
        fixture,mmap_frames,heap_frames,mmap_generation,heap_generation)


def owner_metadata(inputs,fixture,owners):
    data=baseline.packed_metadata(fixture['regions'],owners)
    state=data+bytes(METADATA_BYTES-len(data))+inputs[2][METADATA_BYTES:]
    return inputs[0],inputs[1],state


class Campaign:
    def __init__(self,built,trace):
        self.library=C.CDLL(built['shared_library']['path'])
        self.native=self.library.native_disk_init_combined_ownership
        self.native.argtypes=[C.c_void_p,C.c_uint64]*3
        self.native.restype=C.c_uint64
        self.trace=trace
        self.counts,self.statuses,self.phases=(collections.Counter() for _ in range(3))
        self.names,self.lifetimes=set(),[]

    def check(self,name,inputs,*,status=None,phase='combined-contract'):
        assert name not in self.names,name
        self.names.add(name)
        expected=model(*inputs)
        if status is not None:
            assert expected['signed_status']==status,(name,expected['signed_status'],status,expected['reason'])
        buffers=[baseline.Buffer(data,guard) for data,guard in zip(inputs,(0x91,0xa7,0xb3))]
        spans=[(buffer.address,buffer.address+buffer.size) for buffer in buffers]
        assert all(b<=c or d<=a for i,(a,b) in enumerate(spans) for c,d in spans[i+1:])
        actual_status=self.native(*[value for buffer in buffers for value in (buffer.address,buffer.size)])
        actual=[buffer.read() for buffer in buffers]
        assert actual_status==expected['status'],(name,actual_status,expected['status'],expected['reason'])
        assert actual==list(inputs),(name,'readonly root changed')
        self.counts['native_calls']+=1
        self.counts['normal_returns']+=1
        self.counts['complete_readonly_root_bytes_compared']+=sum(map(len,inputs))
        self.counts['canary_bytes_compared']+=192
        self.counts['accepted' if actual_status==0 else 'refused']+=1
        self.statuses[expected['signed_status']]+=1
        self.phases[phase]+=1
        record=dict(index=self.counts['native_calls'],name=name,phase=phase,status=actual_status,
            signed_status=expected['signed_status'],independent_reason=expected['reason'],
            before=[data.hex() for data in inputs],after=[data.hex() for data in actual],
            root_bytes=list(map(len,inputs)),all_complete_readonly_roots_unchanged=True,
            canaries_expected=[(buffer.guard*2).hex() for buffer in buffers],
            canaries_observed=[(buffer.storage.raw[:32]+buffer.storage.raw[-32:]).hex() for buffer in buffers])
        if actual_status==0:
            assert actual[2][:METADATA_BYTES]==expected['expected_metadata']
            self.counts['exact_metadata_bytes_compared']+=METADATA_BYTES
            self.counts['six_initial_frames_retained_checks']+=1
            record.update({key:expected[key] for key in ('initial_frames','mmap_frames','heap_frames',
                'owner_count','mmap_owner_count','heap_owner_count','original_pool_pages','free_pages')})
        self.trace.write(json.dumps(record,sort_keys=True,separators=(',',':'))+'\n')
        return expected


class EmptyHeapAdapter:
    """Replay the entire existing mmap-only dataset with an empty second book."""
    def __init__(self,campaign):
        self.campaign,self.lifetimes=campaign,campaign.lifetimes

    def check(self,name,inputs,*,status=None,phase='contract'):
        pool,claim,state=inputs
        return self.campaign.check('legacy-'+name,(pool,claim,state+baseline.book()),
            status=status,phase='legacy-'+phase)


def combined_cases(c):
    f=baseline.fixture([(LOW,134*PAGE,1,1)])
    available=sorted(f['available'])
    assert len(available)==128
    c.check('both-books-empty',roots(f),status=0)
    c.check('all-original-mmap64-plus-heap64',roots(f,available[:64],available[64:]),status=0)
    c.check('independent-generations',roots(f,[available[0]],[available[1]],U64,1),status=0)
    c.check('independent-generations-reversed',roots(f,[available[0]],[available[1]],1,U64),status=0)
    for slot in range(128):
        books=[[0]*64,[0]*64]
        books[slot//64][slot%64]=available[-1]
        c.check('combined-logical-slot-'+str(slot),roots(f,*books),status=0)
    base=roots(f,available[:4],available[4:8],7,11)
    expected=model(*base);assert expected['owner_count']==14
    c.check('mixed-owner-set',base,status=0)
    for label,book_at in (('mmap',MMAP_BOOK),('heap',HEAP_BOOK)):
        for offset,value in ((0,0),(8,2),(16,0),(24,63)):
            c.check(label+'-book-header-'+str(offset),baseline.replace_root(base,2,
                baseline.at(base[2],book_at+offset,value)),status=-22)
        for label2,value in (('unaligned',LOW+1),('below',LOW-PAGE),('end',HIGH),('overflow',U64)):
            c.check(label+'-frame-'+label2,baseline.replace_root(base,2,
                baseline.at(base[2],book_at+32+63*8,value)),status=-22)
        c.check(label+'-reuses-retained-initial',baseline.replace_root(base,2,
            baseline.at(base[2],book_at+32,min(f['initial']))),status=-5)
        for slot in (0,63):
            data=baseline.at(base[2],book_at+32+slot*8,HIGH-PAGE)
            c.check(label+'-slot-'+str(slot)+'-outside-original-pool',baseline.replace_root(base,2,data),status=-5)
    for mmap_slot in (0,63):
        for heap_slot in (0,63):
            books=[[0]*64,[0]*64]
            books[0][mmap_slot]=books[1][heap_slot]=available[0]
            c.check('cross-book-duplicate-'+str(mmap_slot)+'-'+str(heap_slot),roots(f,*books),status=-22)
    for slot in (0,1,63):
        data=baseline.at(base[2],HEAP_BOOK+32+slot*8,available[0])
        c.check('cross-book-duplicate-before-metadata-'+str(slot),baseline.replace_root(base,2,
            baseline.at(data,0,0)),status=-22)
    occupied=f['initial']|set(available[:8])
    for pa in available[:8]:
        c.check('union-missing-bit-'+hex(pa),owner_metadata(base,f,occupied-{pa}),status=-5)
    c.check('union-extra-accounted-owner',owner_metadata(base,f,occupied|{available[8]}),status=-5)
    c.check('union-same-count-wrong-owner',owner_metadata(base,f,
        occupied-{available[7]}|{available[8]}),status=-5)
    c.check('both-books-swapped-same-occupied-set',(base[0],base[1],base[2][:4096]+
        base[2][HEAP_BOOK:]+base[2][MMAP_BOOK:HEAP_BOOK]),status=0)
    for count in (0,1,4640,5183,5185):
        data=(base[2]+b'\xa5')[:count]
        c.check('combined-root-shape-'+str(count),baseline.replace_root(base,2,data),status=-22)
    # The default synthetic pool still has128 physical pages, of which six
    # are retained. All128 logical slots therefore cannot be simultaneously
    # occupied; the validator never infers physical capacity from slot count.
    original=baseline.fixture();pages=sorted(original['available'])
    assert original['pool']['free_pages']==128 and len(pages)==122
    full=roots(original,pages[:64],pages[64:])
    answer=c.check('unchanged128-page-pool-full-at122-logical-owners',full,status=0)
    assert answer['free_pages']==0 and answer['original_pool_pages']==128
    invalid=baseline.at(full[2],HEAP_BOOK+32+58*8,HIGH-PAGE)
    c.check('logical123-does-not-increase128-page-pool',baseline.replace_root(full,2,invalid),status=-5)
    tiny=baseline.fixture([(LOW,6*PAGE,1,1)])
    answer=c.check('six-page-pool-has-no-mmap-or-heap-capacity',roots(tiny),status=0)
    assert answer['free_pages']==0
    c.check('heap-cannot-expand-six-page-pool',baseline.replace_root(roots(tiny),2,
        baseline.at(roots(tiny)[2],HEAP_BOOK+32,HIGH-PAGE)),status=-5)
    many=baseline.fixture([(LOW+i*8*PAGE,4*PAGE,1,1) for i in range(32)])
    pages=sorted(many['available'])
    c.check('both-books-across-all32-original-arenas',roots(many,pages[::2],pages[1::2]),status=0)


def combined_lifetimes(c):
    for run in range(2):
        f=baseline.fixture([(LOW+i*24*PAGE,(7,8,9,17,19,21,23,15)[i]*PAGE,1,1)
            for i in range(8)],seed=run)
        rng=random.Random(SEED+run);books=[[0]*64,[0]*64];generations=[1,1]
        maps=unmaps=0
        for step in range(32):
            live=roots(f,*books,*generations)
            c.check(f'union-lifetime-{run}-{step}-live',live,status=0,phase='combined-lifetime')
            chosen=step%2;next_books=[book.copy() for book in books];next_generations=generations.copy()
            used={pa for book in books for pa in book if pa}
            free=sorted(f['available']-used)
            occupied=[slot for slot,pa in enumerate(books[chosen]) if pa]
            empty=[slot for slot,pa in enumerate(books[chosen]) if not pa]
            if free and empty and (not occupied or rng.randrange(3)):
                next_books[chosen][rng.choice(empty)]=rng.choice(free);maps+=1
            else:
                next_books[chosen][rng.choice(occupied)]=0;unmaps+=1
            next_generations[chosen]+=1
            candidate=roots(f,*next_books,*next_generations)
            c.check(f'union-lifetime-{run}-{step}-coherent',candidate,status=0,phase='combined-lifetime')
            metadata_only=candidate[2][:4096]+live[2][4096:]
            books_only=live[2][:4096]+candidate[2][4096:]
            c.check(f'union-lifetime-{run}-{step}-metadata-only',baseline.replace_root(live,2,metadata_only),
                status=-5,phase='combined-lifetime')
            c.check(f'union-lifetime-{run}-{step}-books-only',baseline.replace_root(live,2,books_only),
                status=-5,phase='combined-lifetime')
            books,generations=next_books,next_generations
        answer=c.check(f'union-lifetime-{run}-all-dynamic-owners-removed',roots(f),status=0,
            phase='combined-lifetime')
        assert answer['owner_count']==6 and answer['mmap_owner_count']==answer['heap_owner_count']==0
        c.lifetimes.append(dict(seed=SEED+run,authored_transitions=32,authored_maps=maps,
            authored_unmaps=unmaps,kind='joint-mmap-heap-snapshots',initial_six_retained=True,
            native_allocator_calls=0,physical_pages_allocated=0,physical_pages_freed=0))


def main():
    import disk_init_combined_ownership_build_support as support
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report',type=Path)
    parser.add_argument('--core-compiler',type=Path)
    parser.add_argument('--views-compiler-dir',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    if args.build_report:
        built=support.verify(json.loads(args.build_report.read_bytes()))
    else:
        assert args.core_compiler and args.views_compiler_dir
        built=support.build(output/'native',args)
    report=dict(schema='heptakernel.disk-init-combined-ownership-qualification.v1',status='FAIL',
        output=str(output),native_build_report=support.identity(args.build_report or output/'native/report.json'),
        native_build=built,component_graph_only=True,actual_runtime_graph=False,runtime_qualified=False,
        root_bytes=[POOL_BYTES,CLAIM_BYTES,OWNER_BYTES],logical_slots=128,book_slots=[64,64],
        physical_policy_window=[LOW,HIGH],physical_capacity_increased=False,
        physical_capacity_source='unchanged original admitted pool geometry',
        guest_boots=0,syscalls_executed=0,privileged_host_calls=0,native_allocator_calls=0,
        physical_pages_allocated=0,physical_pages_freed=0,physical_pages_zeroed=0,
        live_page_tables_modified=0,changed_image_executions=0,full_linux_acceptance='HOLD')
    try:
        dependencies=[Path(__file__).resolve(),Path(baseline.__file__).resolve(),
            Path(baseline.pmm_reference.__file__).resolve(),Path(baseline.claim_reference.__file__).resolve(),
            ROOT/'tests/test_pmm_multi_arena.py']
        paths=sorted(set(support.source_paths()+dependencies))
        sources={str(path.relative_to(ROOT)):support.identity(path) for path in paths}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(Path(row['path']).read_bytes())
        report['source_inputs']=sources
        report['tools']=dict(python=support.identity(Path(sys.executable).resolve()))
        trace=output/'trace.jsonl.gz'
        with gzip.open(trace,'wt',encoding='utf-8') as stream:
            campaign=Campaign(built,stream);legacy=EmptyHeapAdapter(campaign)
            baseline.positive_cases(legacy);baseline.admission_cases(legacy)
            baseline.owned_state_cases(legacy);baseline.lifetime_cases(legacy)
            combined_cases(campaign);combined_lifetimes(campaign)
        assert set(campaign.statuses)=={0,-22,-5}
        assert campaign.counts['native_calls']==campaign.counts['normal_returns']
        support.verify(built)
        for name,row in sources.items():
            assert support.identity(row['path'])==row
            assert sha((output/'inputs'/name).read_bytes())==row['sha256']
        assert support.identity(report['tools']['python']['path'])==report['tools']['python']
        report.update(status='PASS',counts=dict(campaign.counts),native_status_counts=dict(campaign.statuses),
            phase_counts=dict(campaign.phases),authored_ownership_lifetimes=campaign.lifetimes,
            trace=support.identity(trace),all_source_tool_object_identities_reread=True,
            all_three_complete_readonly_roots_compared=True,all_canaries_retained=True,
            expected_metadata_from_independent_both_book_set_union=True,
            existing_mmap64_campaign_replayed_with_empty_heap=True,
            provenance_scope='caller binds genuine pool and original claim; component reconciles both books only',
            lifecycle_scope='authored host snapshots; no allocator or physical operations')
    except BaseException as error:
        report['error']=repr(error);raise
    finally:
        support.write_json(output/'report.json',report)
    print(json.dumps(dict(status=report['status'],counts=report['counts'],
        phase_counts=report['phase_counts'],physical_capacity_increased=False,full_linux_acceptance='HOLD'),sort_keys=True))


if __name__=='__main__':
    main()
