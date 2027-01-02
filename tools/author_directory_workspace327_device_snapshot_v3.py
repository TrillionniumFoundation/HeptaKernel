#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the safe disk-init device arena to the complete 64 MiB snapshot owner."""
from __future__ import annotations
import argparse,hashlib,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import author_x86_virtio_blk_snapshot64 as predecessor
import disk_init_resource_layout as layout
import build_hia_virtio_snapshot as composition
SOURCE=ROOT/'src/directory_workspace327_device_snapshot_v3.hepta'
ABI=ROOT/'compatibility/directory-workspace327-device-snapshot-v3-abi.json'
PREFIX='directory_workspace327_device_snapshot_v3'
PINS={
 'tools/author_x86_virtio_blk_snapshot64.py':(9588,'3b92d64b4f4157630878435ebe20b019ca2679a0814a2916bd8ceb8da56f709f','db5cd706a481705424a630308a8b445d0c9145d8'),
 'tools/disk_init_resource_layout.py':(15167,'5d91e231953d2ffb4e22bd1cec18a2ad1b71d00380dc8ac1cd01e435859a49ea','e67cd1957eacff41012afdcbd8099ba0391c39a6'),
 'compatibility/disk-init-resource-layout-abi.json':(21990,'b81a337fac72a4630f47a1f57d2e8be5262de9c2ace9e357a13617e5f16e3f1f','fc2f93f0c5c363f0a890041aa48b02a8f0253032'),
 'src/disk_init_virtio_blk_snapshot.hepta':(7308,'a31202aa19a3af67c4003b4d7bda4e44abf8a9be7837ae91fe42d1af9a353b37','6607f087e12695bafb47dc2fd879d3fbe8a4b389'),
 'src/disk_init_virtio_blk_access.hepta':(43013,'28151653416effd0bf45e1f127b77e60c1d4eb482d28c2acb9e28e92d8eacdc0','20d0cdcb2063df1206bc56bcea55743ef19ac93c'),
 'compatibility/x86-virtio-blk-legacy-access-abi.json':(10044,'9a8fe0f799173f80ea27661022c292889f12bd096cf0660743096e590a51bf86','777eee2b1fe6b20efdac584ad81b326f2ac6c601'),
 **predecessor.PINS,
}
HEADER=predecessor.HEADER
REPLACEMENTS=predecessor.REPLACEMENTS
sha,git_blob,require,functions=predecessor.sha,predecessor.git_blob,predecessor.require,predecessor.functions
SNAPSHOT=0x4000000
MAXIMUM_BYTES=0x800000
DMA,DMA_BYTES,CTX,CTX_BYTES=0x5e0000,0x9000,0x5f0000,256
def inputs():
    rows,contents=[],{}
    for name,(size,digest,blob) in sorted(PINS.items()):
        raw=(ROOT/name).read_bytes()
        require((len(raw),sha(raw),git_blob(raw))==(size,digest,blob),"Pinned input differs: "+name)
        contents[name]=raw
        rows.append(dict(path=name,bytes=size,sha256=digest,git_blob=blob))
    return rows,contents
def original_source(contents):
    snapshot=contents['src/disk_init_virtio_blk_snapshot.hepta']
    driver=contents['src/disk_init_virtio_blk_access.hepta']
    restored_snapshot=layout.restore_source('src/disk_init_virtio_blk_snapshot.hepta',snapshot)
    restored_driver=layout.restore_source('src/disk_init_virtio_blk_access.hepta',driver)
    require(restored_snapshot==contents['src/x86_virtio_blk_snapshot.hepta'],"Complete snapshot predecessor")
    require(restored_driver==contents['src/x86_virtio_blk_legacy_access.hepta'],"Complete driver predecessor")
    legacy=composition.compose_source(restored_snapshot,restored_driver)
    require(legacy==predecessor.original_source(contents),"Original 27-function composition")
    safe=composition.compose_source(snapshot,driver)
    require(list(functions(safe))==list(functions(legacy)) and len(functions(safe))==27,"Complete safe arena composition")
    return safe
def derive(original):return predecessor.derive(original)
def validate_candidate(candidate,original):return predecessor.validate_candidate(candidate,original)
def reservation(snapshot_bytes,resident_end,arena_bounds):
    require(type(snapshot_bytes) is int and 0<snapshot_bytes<=MAXIMUM_BYTES and snapshot_bytes%512==0,"Sector extent")
    require(type(resident_end) is int and 0x100000<resident_end<=0x5de000 and resident_end%4096==0,"Original resident fence")
    require(type(arena_bounds) in (tuple,list) and len(arena_bounds)==2,"Two original managed arenas")
    normalized=[]
    for item in arena_bounds:
        require(type(item) in (tuple,list) and len(item)==2 and all(type(x) is int for x in item),"Arena pair")
        start,end=item
        require(start%4096==end%4096==0 and 0xc01000<=start<end<=SNAPSHOT,"Original managed arena window")
        normalized.append((start,end))
    require(normalized[0][1]<=normalized[1][0],"Two disjoint arenas")
    pages=(snapshot_bytes+4095)//4096
    spans=[('resident',0x100000,resident_end),('dma',DMA,DMA+DMA_BYTES),
           ('context',CTX,CTX+CTX_BYTES),('snapshot',SNAPSHOT,SNAPSHOT+pages*4096)]
    spans.extend(('managed-'+str(i),a,b) for i,(a,b) in enumerate(normalized))
    ordered=sorted(spans,key=lambda row:row[1])
    require(all(a[2]<=b[1] for a,b in zip(ordered,ordered[1:])),"All exclusive ranges disjoint")
    return dict(snapshot=dict(address=SNAPSHOT,bytes=snapshot_bytes,admission_pages=pages,
                              admission_end=SNAPSHOT+pages*4096),
                dma=dict(address=DMA,bytes=DMA_BYTES,payload=DMA+0x8200),
                context=dict(address=CTX,bytes=CTX_BYTES),
                resident_end=resident_end,managed_arenas=[list(x) for x in normalized],
                complete_disjoint_ranges=[dict(role=n,start=a,end=b) for n,a,b in ordered],
                actual_firmware_admission_required=True,
                resources_retained_until_guest_exit=True,reset_or_quiesce_claimed=False)
def generated():
    rows,contents=inputs()
    original=original_source(contents);candidate=derive(original)
    proof=validate_candidate(candidate,original)
    adaptations=[layout.adaptation_binding(name) for name in
       ('src/disk_init_virtio_blk_snapshot.hepta','src/disk_init_virtio_blk_access.hepta')]
    for row in adaptations:row['source']['path']=str(Path(row['source']['path']).relative_to(ROOT))
    abi=dict(schema='heptakernel.directory-workspace327-device-snapshot-abi.v3',
       artifact_stage='source_contract',source=dict(path=str(SOURCE.relative_to(ROOT)),
       bytes=len(candidate),sha256=sha(candidate),git_blob=git_blob(candidate)),
       profile='hepta.hia.program.kernel-tlb.v1',export='f0',
       caller_link_name='native_directory_workspace327_device_snapshot_v3',
       signature=dict(arguments=['snapshot_address:u64','snapshot_bytes:u64','first_sector:u64',
          'sector_count:u64','poll_budget:u64'],result='u64',
          registers=['RDI','RSI','RDX','RCX','R8'],result_register='RAX'),
       effects=['privilege','atomic','read','write','trap'],
       destination=dict(base=SNAPSHOT,maximum_bytes=MAXIMUM_BYTES,
          exclusive_end=SNAPSHOT+MAXIMUM_BYTES,alignment=4096,
          supervisor_writable_identity_mapping=True),
       preserved_device_ranges=dict(dma_base=DMA,dma_bytes=DMA_BYTES,
          context_base=CTX,context_bytes=CTX_BYTES,payload_base=DMA+0x8200,
          queue_pfn=DMA>>12,queue_size=1024),
       bounds=dict(sector_bytes=512,sector_count_min=1,sector_count_max=16384,
          poll_budget_min=1,poll_budget_max=1000000,
          snapshot_bytes_relation='sector_count * 512',
          extent_relation='first_sector + sector_count <= UINT64_MAX'),
       results=dict(success='0',invalid=str((1<<64)-22),timeout=str((1<<64)-110),
          device_failure='Original complete driver result, unchanged'),
       caller_obligations=[
          'Use the actual original boot canonical map for complete native E820 admission of the page-rounded destination.',
          'Preserve the original resident, PMM, 327-page lease and CPL3 stack fences; prove all exclusive ranges disjoint.',
          'Initialize the dedicated context to zero and preserve the original CPU, exclusive-device, PCI and DMA contracts.',
          'Only a zero full-u64 result after every completion publishes an immutable filesystem read view.',
          'On any failure, do not call directory consumers or reuse context, DMA, device or partially copied snapshot.',
          'Retain dedicated context and DMA until guest exit, including after success; no device reset or quiesce is claimed.',
          'Bind the read-only disk input, every snapshot byte, original complete native object, actual call and return, and transport.',
          'The RAM snapshot is hardware supervisor writable; logical immutability must be observed after publication.'
       ],
       provenance=dict(pinned_inputs=rows,disk_init_arena_adaptations=adaptations,
          safe_composed_predecessor=True,**proof),
       qualification=dict(source_byte_relation_only=True,native_compilation=False,
          native_behavior=False,guest_execution=False,default_runtime_adopted=False,
          full_linux_acceptance='HOLD'))
    return candidate,(json.dumps(abi,sort_keys=True,indent=2)+'\n').encode(),abi
def check():
    raw,metadata,abi=generated()
    require(SOURCE.read_bytes()==raw,'Complete generated HIA source differs')
    require(ABI.read_bytes()==metadata,'Complete generated ABI differs')
    return abi
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    if args.check:abi=check()
    else:
        raw,metadata,abi=generated()
        SOURCE.write_bytes(raw);ABI.write_bytes(metadata)
    print(json.dumps(dict(schema=abi['schema'],status='PASS',source=abi['source'],
       complete_functions=27,unchanged_safe_driver_functions=26,
       actual_hia_compiler_processes=0,native_calls=0,guest_executions=0),sort_keys=True))
if __name__=='__main__':main()
