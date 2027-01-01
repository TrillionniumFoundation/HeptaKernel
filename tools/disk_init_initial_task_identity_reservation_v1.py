#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind appended workspace to the retained memory and paging owners."""
from __future__ import annotations
import hashlib, re, struct, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Workspace reservation proof requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import disk_init_resource_layout as layout
SCHEMA="heptakernel.disk-init-initial-task-identity-workspace-reservation.v1"
sha=lambda raw:hashlib.sha256(raw).hexdigest()
PINS={
    "src/disk_boot_memory.hepta": "b842e24c50d3884729abd42d568061940fec94e56ce27a2c2eebeafbbee45957",
    "src/disk_init_arena_pmm.hepta": "f57744d6e5dc664fe5813dcb82618da8ed000d820531468aa3872ee8ff375526",
    "src/disk_init_user_memory_claim.hepta": "5d510657da01d8b5471dea7729cb26bb75f3b9868631af27420aadac418746d7",
    "src/disk_init_user_paging.hepta": "22efab6661f476b02b8b217e8c2de32f528c8ad42cf5844b7531b8d5b8097a9a",
    "src/disk_init_anon_config_v1.hepta": "343c5bd62edd07afbcaccf223da16ff168bdc86da4cc8f7f0b4a69ab637c1923",
    "src/disk_init_anon_coordinator.hepta": "d093be67087e2a7c25a88b3669de11d2ca306ea4f597cfeb4952adbfa20c8504",
    "src/disk_init_memory_commit_v1.hepta": "b579cd97ceabba8e027a2b6375ff747c152e3f6365d525a086ef993b38ef7ce8",
    "src/disk_init_memory_admit.hepta": "89797b21ce0e72e9d99d1c2bb0a513174a6914b76fc331194c94da0ab8db8de8",
    "src/disk_init_paging_config_v1.hepta": "7908215e2406a15bcbcc0ee545fab899d79a443b90f92b8f04b1ac14eef43013"
}

def function(raw,name):
    rows=re.findall(rb"(?ms)^fn "+name.encode()+rb"\([^\n]*\n.*?^end\n",raw)
    assert len(rows)==1,("complete function",name)
    return rows[0]

def constant(raw,name):
    rows=re.findall(rb"(?m)^  "+name.encode()+rb":(?:u64|usize) = const\(\) \{\"value\":([0-9]+)\}$",raw)
    assert len(rows)==1,("constant",name)
    return int(rows[0])

def sources(baseline):
    receipts={row["path"]:row for row in baseline["source_inputs"].values()}
    result={}
    for name,digest in PINS.items():
        path=ROOT/name
        assert not path.is_symlink() and path.resolve()==path
        raw=path.read_bytes()
        assert sha(raw)==digest,("reviewed source changed",name)
        matches=[row for original,row in receipts.items() if original.endswith("/"+name)]
        assert len(matches)==1,("original source receipt is ambiguous",name)
        row=matches[0]
        assert Path(row["path"]).read_bytes()==raw,("original source bytes differ",name)
        assert row["sha256"]==digest and row["bytes"]==len(raw),("source absent from original105",name)
        result[name]=dict(original=row,current=dict(path=str(path),bytes=len(raw),sha256=sha(raw)))
    return result

def binding(baseline,workspace,cold,native_rows):
    source=sources(baseline)
    geometry=layout.binding()
    assert geometry["geometry"]["permanent_excluded_prefix"]==[0,0xc01000]
    assert geometry["geometry"]["pmm_window"]==[0xc01000,0x4000000]
    physical=workspace["physical_binding"];s=physical["symbols"]
    first,last=workspace["retained_runtime105_end"],workspace["new_kernel_end"]
    assert first==s["getrusage_nochild_pages"] and last==s["__kernel_end"]==first+12288
    assert s["getrusage_nochild_pages_end"]==s["initial_task_identity_page"]==workspace["old_kernel_end"]==first+8192
    assert s["initial_task_identity_page_end"]==last and s["initial_task_identity_owner_end"]==first+8192+256
    assert first%4096==0 and 0x400000<=first<last<0x5df000<0xc01000
    assert cold["physical_binding"]==physical
    admit=cold["memory_commit_binding"]
    assert admit["dynamic_extra_interval"]==[last,0x5df000]
    assert admit["root_bytes"]==[1048576,None,184240]
    roots=physical["native_memory_admit_views"]
    assert [(r["name"],r["address"],r["bytes"],r["readonly"]) for r in roots]==[
        ("low",0,1048576,True),("extra",last,0x5df000-last,True),
        ("startup",s["boot_request"],184240,False)]
    assert all(r["address"]+r["bytes"]<=first or last<=r["address"] for r in roots)
    paging_words=physical["native_paging_request_words"]
    assert paging_words==[3,0x100000,last,s["pml4"],0,0,0,s["user_first"]]
    anonymous=cold["configuration_binding"]
    assert anonymous["physical_views"]["request_words"]==[s["system_context"],s["pml4"],last,1]
    pmm=(ROOT/"src/disk_init_arena_pmm.hepta").read_bytes()
    prepare=function(pmm,"pmm_prepare")
    assert constant(prepare,"pmm_prepare__v11")==0xc01000
    assert constant(prepare,"pmm_prepare__v12")==0x4000000
    assert constant(prepare,"pmm_prepare__v19")==144 and constant(prepare,"pmm_prepare__v21")==152
    assert constant(prepare,"pmm_prepare__v43")==0 and constant(prepare,"pmm_prepare__v47")==0xc01000
    claim=(ROOT/"src/disk_init_user_memory_claim.hepta").read_bytes()
    claim_pool=function(claim,"um_pool_valid")
    allocation=function(claim,"um_allocation_valid")
    assert constant(claim_pool,"um_pool_valid__v14")==0xc01000
    assert constant(claim_pool,"um_pool_valid__v19")==0x4000000
    assert constant(allocation,"um_allocation_valid__v18")==0xc01000
    assert constant(allocation,"um_allocation_valid__v20")==0x4000000-4096
    config=(ROOT/"src/disk_init_anon_config_v1.hepta").read_bytes()
    assert constant(config,"word14")==0xc01000 and constant(config,"word15")==0x4000000
    coordinator=(ROOT/"src/disk_init_anon_coordinator.hepta").read_bytes()
    assert constant(coordinator,"ac_allocate__v29")==0xc01000
    assert constant(coordinator,"ac_allocate__v30")==0x4000000
    paging=(ROOT/"src/disk_init_user_paging.hepta").read_bytes()
    expected=function(paging,"paging_expected")
    publish=function(paging,"paging_publish")
    assert constant(expected,"leaf_flags")==0x83
    assert constant(expected,"supervisor")==3 and constant(expected,"user")==7
    names=re.findall(rb'call\(tables,([a-zA-Z0-9_]+),[a-zA-Z0-9_]+\) \{"function":"paging_write"\}',publish)
    offsets=[constant(publish,n.decode()) for n in names]
    assert sorted(offsets)==[4104,8216,12288,12296,12416,12424,12432,12440,12448,
                             16376,16384,20480,20496,20512,20520,20528,20536]
    walks=[]
    for address in range(first,last,4096):
        leaf_index=address//0x200000
        assert leaf_index==2 and 8192+leaf_index*8 not in offsets
        entries=[dict(level=4,entry_address=s["pml4"],entry=s["pdpt"]|7),
                 dict(level=3,entry_address=s["pdpt"],entry=s["kernel_pd"]|7),
                 dict(level=2,entry_address=s["kernel_pd"]+leaf_index*8,
                      entry=leaf_index*0x200000|0x83)]
        assert all(row["entry"]&3==3 for row in entries)
        assert not all(row["entry"]&4 for row in entries) and entries[-1]["entry"]&4==0
        walks.append(dict(virtual_address=address,physical_address=address,page_bytes=0x200000,
            entries=entries,effective_present=True,effective_writable=True,effective_user=False,
            every_parent_user_bit_zero=False,leaf_supervisor=True,
            expected_retained_mapping_only=True,guest_mapping_observed=False))
    providers={}
    for name,row in source.items():
        raw=(ROOT/name).read_bytes()
        exports=re.findall(rb"(?m)^exports\(([^)]+)\)$",raw)
        assert len(exports)==1
        for export in exports[0].decode().split(","):
            owners=[item for item in native_rows[:105] if export in item["exports"]]
            assert len(owners)==1,("reviewed source export absent from retained105",export)
            providers[export]=dict(path=owners[0]["path"],sha256=owners[0]["object_sha256"],
                                  source=name,complete_text_bound=True)
    return dict(schema=SCHEMA,status="STATIC_BOUND",workspace=[first,last],
        retained_getrusage_workspace=[first,first+8192],identity_page=[first+8192,last],
        identity_owner=[first+8192,first+8192+256],identity_page_padding_bytes=3840,
        startup_borrow_bytes=184240,startup_borrow_is_kernel_reservation=False,
        original_startup_view_retained=True,actual_memory_commit=admit,
        linked_kernel_end_used_by_admission_and_paging=True,
        dynamic_extra_starts_after_workspace=True,
        permanent_pmm_exclusion=[0,0xc01000],pmm_allocation_window=[0xc01000,0x4000000],
        initial_user_claim_allocation_window=[0xc01000,0x4000000],
        anonymous_allocation_window=[0xc01000,0x4000000],
        new_pages_disjoint_from_all_allocatable_frames=True,
        kernel_limit=0x5df000,geometry=geometry,source_inputs=source,
        complete_retained_native_providers=providers,
        pmm_prepare_function_sha256=sha(prepare),claim_admission_function_sha256=sha(claim_pool),
        claim_allocation_function_sha256=sha(allocation),
        initial_paging_request_words=paging_words,paging_publish_write_offsets=offsets,
        retained_identity_page_walks=walks,
        pt_load_permissions_are_not_page_table_permissions=True,
        actual_cr3_walk_and_cpl3_fault_qualification_required=True,guest_executions=0)
