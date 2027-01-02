#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only prepared-owner observations over independently predicted bytes."""
from __future__ import annotations
from pathlib import Path
import struct,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_runtime_support as support
import disk_init_pmm_observer as pmm
import disk_init_paging_config_runtime_observer_v1 as early
import disk_init_prepared_heap_reference_v1 as oracle
import disk_init_umask_runtime109_guest_support_v1 as fs
if not __debug__:raise SystemExit('Prepared guest observation requires assertions')
compare,words,sha=support.compare,support.words,support.sha
early_observe_paging=early.observe_paging

def expectation(symbols,fixture,get,low,extra,admitted,positive):
    assert type(admitted) is bool and type(positive) is bool and (admitted or not positive)
    if not positive:return None
    loader=pmm.parse_handoff(low,extra,get('boot_request',32),get('boot_work',16384),True)
    initial,claimed=pmm.expected_user_memory(loader,symbols)
    return oracle.expected(fixture,symbols,initial,claimed)

def owner_observation(get,symbols,prepared):
    expected=prepared['owners'];actual=get('anon_context',65600)
    assert len(expected)==len(actual)==65600
    # Only present leaves in the two explicitly designated anonymous scratch
    # tables can acquire hardware A/D. Every other owner/staging byte is exact.
    compare(actual[:32768],expected[:32768],'complete prepared owner and private transaction prefix')
    compare(actual[40960:],expected[40960:],'complete immutable pool, paging header and initial claim')
    tables={};proof=[]
    for offset,name in ((32768,'anon_pt_a'),(36864,'anon_pt_b')):
        observed=struct.unpack_from('<512Q',actual,offset)
        wanted=struct.unpack_from('<512Q',expected,offset)
        for i,(a,b) in enumerate(zip(observed,wanted,strict=True)):
            mask=0x60 if b&1 else 0
            assert a&~mask==b&~mask,('complete prepared table',name,i,a,b)
        tables[symbols[name]]=list(observed)
        proof.append(dict(name=name,address=symbols[name],bytes=4096,sha256=sha(actual[offset:offset+4096]),
            expected_sha256=sha(expected[offset:offset+4096]),all_512_entries_compared=True))
    state=prepared['owner_state'];assert state==oracle.shared.owner_model(expected)
    compare(get('anon_init_state',16),words(1,0),'full prepared cold caller count and status')
    active=symbols['anon_pt_a'] if oracle.word(expected,280)==0 else symbols['anon_pt_b']
    return dict(status='PASS',initialized=True,book_frames=state['anonymous'],heap_frames=state['heap'],
        active_table_address=active,actual_table_words=tables,tables=proof,
        full_owner_bytes_compared=65600,private_staging_bytes_independently_reconstructed=True,
        expected_owner_sha256=sha(expected),observed_owner_sha256=sha(actual),
        global_epoch=state['generation'],anonymous_generation=state['anonymous_generation'],
        heap_generation=state['heap_generation'],byte_epoch=state['byte_epoch'],
        current_break=state['current_break'],free_pages=state['free'],
        full_512_entries_per_table=True,absent_leaf_bits_exact=True,
        init_state_bytes_compared=16,initialization_inferred_from_bound_call_and_bytes=True,
        internal_native_calls_directly_observed=False,full_linux_acceptance='HOLD')

def extended_observation(at,get,symbols,prepared,admitted,positive,pmm_report):
    owner_address=symbols['system_context']+fs.OWNER_OFFSET
    assert symbols['system_context_end']-symbols['system_context']==122880
    if positive:
        assert prepared is not None
        compare(get('frame_bridge_context',13712),prepared['context'],'complete VFS owner, saved frame, adapter and process state')
        compare(at(symbols['system_context']+fs.PRIVATE_REQUEST,136),prepared['private_request'],
            'complete last umask or scalar usercopy private snapshot')
        private=prepared['fs']
    else:
        assert prepared is None
        owner=bytearray(65600)
        if admitted:
            owner[4096:8192]=get('pmm_metadata',4096)
            owner[40960:53248]=get('pmm_work',12288)
            owner[53248:53312]=words(3,symbols['__kernel_start'],symbols['__kernel_end'],symbols['pml4'],0,0,0,symbols['user_first'])
            owner[53312:]=get('user_memory_work',12288)
            # These borrowed immutable roots were independently compared by the
            # complete unchanged cold PMM observer before this composition check.
            assert pmm_report['complete_metadata_bytes_compared']==4096
            assert pmm_report['complete_work_bytes_compared']==12288
            assert pmm_report['user_memory_claim']['complete_work_bytes_compared']==12288
        compare(get('anon_context',65600),bytes(owner),'complete unpublished prepared owner before early rejection')
        compare(at(symbols['system_context']+fs.PRIVATE_REQUEST,136),bytes(136),'private syscall snapshot untouched before entry')
        private=bytes(176)
    compare(at(owner_address,176),private,'complete fs identity, mask, revision, request and reply')
    assert positive and prepared is not None
    compare(at(symbols['system_context']+79448,64),prepared['copy_plan_request'],
        'complete scalar shared-owner copy request')
    compare(at(symbols['system_context']+79512,192),prepared['copy_plan'],
        'complete scalar shared-owner copy plan')
    tail_start=79704
    compare(at(symbols['system_context']+tail_start,fs.OWNER_OFFSET-tail_start),bytes(fs.OWNER_OFFSET-tail_start),
        'all unused syscall context up to fs owner')
    compare(at(owner_address+176,122880-fs.END_OFFSET),bytes(122880-fs.END_OFFSET),'entire fs tail allocation guard')
    return dict(status='PASS',prepared_owner_bytes_compared=65600,fs_bytes_compared=176,
        fs_sha256=sha(private),complete_private_snapshot_bytes_compared=136,
        unused_context_bytes_compared=fs.OWNER_OFFSET-tail_start+122880-fs.END_OFFSET,
        positive=positive,legacy_refusal_state_preserved=not positive,
        native_calls_executed_by_observer=0,guest_registers_modified=False,guest_memory_modified=False)

def dump_frames(fixture,positive):
    """Predict all frame addresses from immutable loader data and the stimulus."""
    def dump(monitor,machine,symbols,output):
        memory=Path(machine['dumps']['kernel-memory']['file']['path']).read_bytes()
        base=symbols['__kernel_start']
        def get(name,size):
            at=symbols[name]-base;assert 0<=at and at+size<=len(memory)
            return memory[at:at+size]
        low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
        extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
        proof=support.handoff(low,extra,get('boot_request',32),get('boot_work',16384))
        admitted=proof['result']==0
        pages=None;heap={}
        if admitted:
            loader=pmm.parse_handoff(low,extra,get('boot_request',32),get('boot_work',16384),True)
            initial,claimed=pmm.expected_user_memory(loader,symbols);pages=list(claimed['physical_pages'])
            if positive:heap=oracle.expected(fixture,symbols,initial,claimed)['physical']
            for name,physical in zip(support.USER_FRAME_NAMES,pages,strict=True):
                label='allocated-user-'+name
                machine['dumps'][label]=monitor.dump(physical,4096,Path(output)/(label+'.bin'))
            for i,physical in enumerate(sorted(heap)):
                label='prepared-heap-frame-'+str(i)
                machine['dumps'][label]=monitor.dump(physical,4096,Path(output)/(label+'.bin'))
        machine['user_memory_dump_prediction']=dict(physical_pages=pages,heap_pages=sorted(heap),
            bytes=(24576 if pages is not None else 0)+len(heap)*4096,
            from_actual_loader_records_and_independent_allocator=True,
            from_native_claim_receipt=False,from_observed_native_pointers=False)
    return dump

def observe_heap_frames(machine,prepared):
    expected={} if prepared is None else prepared['physical']
    rows={name:row for name,row in machine['dumps'].items() if name.startswith('prepared-heap-frame-')}
    assert set(rows)=={'prepared-heap-frame-'+str(i) for i in range(len(expected))}
    proof=[]
    for i,physical in enumerate(sorted(expected)):
        row=rows['prepared-heap-frame-'+str(i)]
        assert row['address']==physical and row['bytes']==4096
        assert support.identity(row['file']['path'])==row['file']
        raw=Path(row['file']['path']).read_bytes()
        compare(raw,expected[physical],'complete independently allocated heap frame after CPL3 and scalar I/O')
        proof.append(dict(address=physical,bytes=4096,sha256=sha(raw)))
    return dict(status='PASS',frames=proof,complete_bytes_compared=4096*len(proof),
        physical_addresses_predicted_from_original_loader_and_plan=True,
        includes_freed_frames=bool(proof),native_physical_addresses_used_for_prediction=False)
