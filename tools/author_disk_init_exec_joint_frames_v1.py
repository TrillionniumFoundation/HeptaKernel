#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author one exclusive eight-frame data-and-shadow lease from the frozen owner."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PARENT = ROOT/'src/disk_init_exec_frame_reserve_v1.hepta'
PARENT_SHA = 'd87037126a07480dcf421fa51503a9de2ff29073f4180a66058d2e0cde2a6b80'
CLAIM = ROOT/'src/disk_init_user_memory_claim.hepta'
CLAIM_SHA = '5d510657da01d8b5471dea7729cb26bb75f3b9868631af27420aadac418746d7'
PMM_SHA = 'd54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c'
PAGING = ROOT/'src/disk_init_user_paging.hepta'
PAGING_GIT_BLOB = 'db550a7dc99d54b260ebb0a2ec1ed0500c80b4e2'
SOURCE = ROOT/'src/disk_init_exec_joint_frames_v1.hepta'
ABI = ROOT/'compatibility/disk-init-exec-joint-frames-v1-abi.json'
PROVIDER = 'native_disk_init_pmm_pages'
OLD_MAGIC = int.from_bytes(b'HKXRS001','little')
MAGIC = int.from_bytes(b'HKXJS001','little')
EXPORTS = ('native_disk_init_exec_joint_reserve_v1',
           'native_disk_init_exec_joint_abort_v1',
           'native_disk_init_exec_joint_handoff_v1')
OLD_EXPORTS = ('native_disk_init_exec_frame_reserve_v1',
               'native_disk_init_exec_frame_abort_v1',
               'native_disk_init_exec_frame_handoff_v1')
WORK_BYTES, BEFORE, AFTER, STAGED = 20480, 12288, 16384, 8512
PAGE_COUNT, PHYSICAL_AT, ARENAS_AT = 8, 128, 192
HELPERS = ('um_request','um_call','um_snapshot','um_copy_prefix',
           'um_distinct','um_allocation_valid','um_other_bytes',
           'um_pool_valid','um_invoke','um_read','um_write',
           'um_work_read','um_empty','um_copy')


def sha(raw): return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()


def function(raw, name):
    found = re.findall(rb'^fn '+name.encode()+rb'\([\s\S]*?^end\n',raw,re.M)
    assert len(found)==1,name
    return found[0]


def replace_exact(raw, old, new, expected=1):
    assert raw.count(old)==expected,(old,raw.count(old),expected)
    return raw.replace(old,new)


# Exact local SSA constants in the complete frozen xr_stage function. Every
# other byte of that function is retained before private prefix renaming.
STAGE_CONSTANTS = (
    ('xr_v43',6,8,'capacity requires all eight frames'),
    ('xr_v49',6,8,'allocate exactly eight frames'),
    ('xr_v73',STAGED+176,STAGED+192,'eight arena indices follow eight PAs'),
    ('xr_v90',6,8,'final count decreases by eight'),
    ('xr_v124',6,8,'receipt page count'),
    ('xr_v133',3,4,'distinct joint data/shadow receipt purpose'),
)


def generate():
    original=PARENT.read_bytes()
    claim=CLAIM.read_bytes()
    pmm=(ROOT/'src/pmm_multi_arena.hepta').read_bytes()
    paging=PAGING.read_bytes()
    assert sha(original)==PARENT_SHA
    assert sha(claim)==CLAIM_SHA and sha(pmm)==PMM_SHA
    assert git_blob(paging)==PAGING_GIT_BLOB
    stage=function(original,'xr_stage')
    changed=stage
    changes=[]
    for name,before,after,reason in STAGE_CONSTANTS:
        old=f'  {name}:u64 = const() {{"value":{before}}}\n'.encode()
        new=f'  {name}:u64 = const() {{"value":{after}}}\n'.encode()
        changed=replace_exact(changed,old,new)
        changes.append(dict(function='xr_stage',ssa=name,before=before,after=after,reason=reason))
    raw=replace_exact(original,stage,changed)
    old=f'{{"value":{OLD_MAGIC}}}'.encode()
    new=f'{{"value":{MAGIC}}}'.encode()
    raw=replace_exact(raw,old,new,4)
    for before,after in zip(OLD_EXPORTS,EXPORTS,strict=True):
        raw=replace_exact(raw,before.encode(),after.encode(),2)
    raw=raw.replace(b'xr_',b'xj_')
    assert b'xr_' not in raw and b'x86.' not in raw
    assert raw.count(b'\nimport ')==1
    assert raw.count(b'\nfn ')==20
    # Full inverse: precisely the recorded change, with unchanged allocator,
    # full live geometry, complete state recheck and rollback obligations.
    inverse=raw.replace(b'xj_',b'xr_')
    for before,after in zip(OLD_EXPORTS,EXPORTS,strict=True):
        inverse=replace_exact(inverse,after.encode(),before.encode(),2)
    inverse=replace_exact(inverse,new,old,4)
    reversed_stage=function(inverse,'xr_stage')
    for name,before,after,_ in reversed(STAGE_CONSTANTS):
        newer=f'  {name}:u64 = const() {{"value":{after}}}\n'.encode()
        older=f'  {name}:u64 = const() {{"value":{before}}}\n'.encode()
        reversed_stage=replace_exact(reversed_stage,newer,older)
    inverse=replace_exact(inverse,function(inverse,'xr_stage'),reversed_stage)
    assert inverse==original
    helpers={name:sha(function(raw,name.replace('um_','xj_')).replace(b'xj_',b'um_'))
             for name in HELPERS}
    assert all(helpers[name]==sha(function(claim,name)) for name in HELPERS)
    binding=dict(parent_source=str(PARENT.relative_to(ROOT)),parent_sha256=PARENT_SHA,
        complete_inverse_sha256=sha(inverse),complete_inverse_equal=True,
        exact_stage_constant_changes=changes,magic_replacements=4,
        export_renames=dict(zip(OLD_EXPORTS,EXPORTS,strict=True)),
        private_prefix_rename='xr_ to xj_',claim_helper_inverse_sha256=helpers,
        paging_source=str(PAGING.relative_to(ROOT)),paging_sha256=sha(paging),
        paging_git_blob=PAGING_GIT_BLOB)
    return raw,binding


def contract(raw,binding):
    return dict(schema='heptakernel.disk-init-exec-joint-frames-abi.v1',
        source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),
        profile='hepta.hia.program.disjoint.v1',exports=list(EXPORTS),
        export_arguments=[['readbuf','mutbuf','mutbuf'],['readbuf','mutbuf','mutbuf'],
                          ['readbuf','readbuf','mutbuf']],
        exact_root_bytes=[12288,4096,WORK_BYTES],machine_argument_words=6,
        result='u64',effects=['read','write','trap'],ordinary_import=PROVIDER,
        original_allocator=dict(source='src/pmm_multi_arena.hepta',sha256=PMM_SHA),
        source_derivation=binding,
        regions=dict(receipt=[0,256],request=[256,32],reply=[288,24],
                     current=[320,4096],previous=[4416,4096],staged_receipt=[8512,256],
                     before=[BEFORE,4096],after=[AFTER,4096]),
        receipt=dict(magic=MAGIC,magic_ascii='HKXJS001',version=1,
            page_count=8,data_frame_count=6,shadow_frame_count=2,purpose=4,
            stage_offset=96,physical_pages_offset=PHYSICAL_AT,arena_indices_offset=ARENAS_AT,
            reserved_zero_offsets=[104,112,120],
            page_order=['stack','code','data0','data1','data2','data3','shadow_user_pd','shadow_user_pt'],
            stages=dict(EMPTY=0,PRIVATE_READY=1,TERMINAL_OWNED=2)),
        planned_paging_geometry=dict(
            future_parent='current PDPT[1]',parent_virtual_span=[0x40000000,0x80000000],
            shadow_user_pd=dict(lease_page_index=6,nonzero_slots=[0],slot0='lease.page[7] | 7'),
            shadow_user_pt=dict(lease_page_index=7,nonzero_slots=[0,2,4,5,6,7],
                code=dict(slot=0,lease_page_index=1,flags=5),
                stack=dict(slot=2,lease_page_index=0,flags=(1<<63)|7),
                data=dict(slots=[4,5,6,7],lease_page_indices=[2,3,4,5],flags=(1<<63)|7)),
            all_other_new_entries_zero=True,table_bytes_constructed_by_this_owner=False,
            inherited_active_anon_or_heap_mapping=False,
            supervisor_high_alias_span=[0xffff800040000000,0xffff800080000000]),
        ownership=dict(single_authoritative_receipt=True,single_before_after_transition=True,
            independent_six_plus_two_leases_supported=False,old_six_lease_compatible=False,
            copied_receipts_are_authority=False,global_copy_revocation=False,
            every_new_frame_distinct=True,data_shadow_role_overlap=False,
            all_eight_frames_transfer_together=True,old_initial_frames_released=False,
            old_anon_heap_frames_released=False),
        publication=dict(ready_last=True,count_calls_per_stage=2,allocation_calls_per_stage=8,
            full_before_after_bytes=4096,each_allocation_exact_transition=True,
            reserve_partial_failures_publish_no_official_allocation=True,
            rollback_requires_complete_live_after_equality=True,
            rollback_replays_original_allocator_before_any_official_write=True,
            abort_revokes_ready_before_official_restore=True,
            handoff_only_authoritative_write='receipt.stage=TERMINAL_OWNED',
            all_refusals_preserve_official_metadata=True,
            all_abort_handoff_refusals_preserve_authoritative_receipt_before_after=True,
            private_replay_scratch_may_change_on_late_refusal=True,
            invalid_shape_zero_payload_reads_and_writes=True,concurrent_or_fault_atomic=False),
        caller_preconditions=[
            'The admitted pool and current official metadata have actual caller-authenticated provenance.',
            'All three descriptors are stable resident disjoint kernel allocations.',
            'The work root is the only authoritative lease in one exclusive nonreentrant BSP interval, from reserve through abort or terminal completion; no PMM consumer, DMA or asynchronous mutator may intervene.',
            'Copies of receipt or before/after bytes are comparison data only and must never be consumed as additional leases. Stage 2 does not globally revoke copied phase-1 bytes.',
            'Reserve starts with all 256 receipt bytes zero and allocates all eight frames from current official metadata. It does not extend or consume an existing six-frame lease.',
            'Before abort, no live CPU or DMA mapping may use any of the eight frames, including shadow table walk use; all private materialization aliases must be retired.',
            'Handoff transfers both data and shadow frames and the only authoritative lease to the terminal. After handoff this layer cannot release any of them.',
            'The terminal must own pre-publication failure cleanup and post-publication data/table lifetime. A handoff is not a hardware commit or exec success.',
            'Any future table builder/terminal must validate actual current topology and physical root provenance; construct complete new PD/PT pages; cover the shared high aliases and CPU/DMA/async exclusion; and provide required TLB sequencing.',
            'The terminal must separately reconcile old initial data ownership, anonymous/heap books and frames, current context and syscall frame. This owner neither frees old resources nor publishes replacement context.',
            'The original six-frame binder and path caller reject this different magic/count/purpose; a separately qualified joint consumer is required.'],
        status=dict(success=0,invalid_shape_or_pool=-22,busy_or_stale=-16,
            reserve_insufficient_pages=-12,unexpected_provider_or_lease_corruption=-5),
        live_page_table_publication=False,physical_frame_access=False,
        default_runtime_adopted=False,runtime_qualified=False,
        native_subject_executions=0,guest_executions=0,
        complete_graph_stack='UNQUALIFIED',full_linux_acceptance='HOLD')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--check',action='store_true')
    a=p.parse_args()
    raw,binding=generate()
    declared=(json.dumps(contract(raw,binding),indent=2,sort_keys=True)+'\n').encode()
    if a.check:
        assert SOURCE.read_bytes()==raw and ABI.read_bytes()==declared
    else:
        assert not SOURCE.exists() and not ABI.exists()
        SOURCE.write_bytes(raw);ABI.write_bytes(declared)
    print(json.dumps(dict(status='SOURCE_BOUND',bytes=len(raw),sha256=sha(raw),
        parent_complete_inverse=True,original_claim_helpers=len(HELPERS),
        ordinary_imports=1,native_subject_executions=0,guest_executions=0)))


if __name__=='__main__': main()
