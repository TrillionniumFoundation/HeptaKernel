#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an additive ordinary frame with the resident-root stat/lstat owner."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Root path-stat frame authoring requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import author_vfs_frame_getcwd as predecessor
import author_vfs_frame_newfstatat as predecessor_metadata
import author_x86_vfs_path_stat_root as owner

SOURCE=ROOT/'src/x86_vfs_frame_path_stat_root.hepta'
ABI=ROOT/'compatibility/native-vfs-frame-path-stat-root-abi.json'
EXPORT='native_vfs_frame_bridge'
OLD_SOURCE=predecessor.SOURCE
OLD_ABI=predecessor.ABI
OLD_OWNER=ROOT/'src/x86_vfs_path_stat.hepta'
PINS={
    'src/x86_vfs_frame_bridge.hepta':'25ffda3eaa5a0b9c55ed7351c58161557cce8decdd1ca2d59026bae5a118bba6',
    'compatibility/x86-vfs-frame-bridge-abi.json':'6b9fda080743fe7d7410efcdcb519bdd368d5ba80388cc69ba7f6547641edef5',
    'tools/author_vfs_frame_getcwd.py':'b376ccc12f982cae64927cdc22943b17c555f9d93f9206c56ff17d0af2ea0490',
    'tools/author_vfs_frame_newfstatat.py':'89485735e002e899a77474727633674c40f6dd6776d41be32d089fe5186d4f51',
    'src/x86_vfs_path_stat_root.hepta':'713f3e3089bbb64365b2909c1d1a3263faed00908312144a2cc43f102357a5b4',
    'compatibility/native-vfs-path-stat-root-abi.json':'6198b0c0bf3003020a2535ca5f540b7ac290578652ac607659a88fa961830767',
    'tools/author_x86_vfs_path_stat_root.py':'74f50b2eafcb2045f23d1af620d3d04489f7d502f7d750e75f2d252c5cfa0b98',
    'src/x86_vfs_path_stat.hepta':'50f20db8d2b603d8c49c237c76117e7edac6d97dff703c7460f021639a26ccf0',
}
BEFORE=b'  select_path_result:u64 = call(select_path_q,select_path_user,select_path_state) {"function":"native_vfs_path_stat"}\n'
AFTER=b'  select_path_result:u64 = call(select_path_q,select_path_user,select_path_state) {"function":"native_vfs_path_stat_root"}\n'
SELECTOR='frame_path_metadata_select'
functions,shape,counts=predecessor.functions,predecessor.shape,predecessor.counts
sha=lambda raw:hashlib.sha256(raw).hexdigest()
encoded=lambda value:(json.dumps(value,indent=2,sort_keys=True)+'\n').encode()
require=owner.require


def bodies():
    old=OLD_OWNER.read_bytes()
    old_header=b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(native_vfs_path_stat)\n'
    new=owner.SOURCE.read_bytes()
    new_header=f'hia-asm.v1 {owner.PROFILE} selfhost_elf\nexports({owner.EXPORT})\n'.encode()
    require(old.startswith(old_header) and new.startswith(new_header),'Component header differs')
    old,new=old[len(old_header):],new[len(new_header):]
    require(len(functions(old))==24 and len(functions(new))==28,'Complete owner function inventory differs')
    require(b''.join(functions(old).values())==old and b''.join(functions(new).values())==new,
            'Unparsed component content')
    return old,new


def undo(source):
    old,new=bodies()
    require(source.count(new)==1 and source.count(AFTER)==1 and BEFORE not in source,
            'Exact frame owner/selector delta differs')
    restored=source.replace(new,old,1).replace(AFTER,BEFORE,1)
    require(restored==OLD_SOURCE.read_bytes(),'Frame inverse differs from the complete predecessor')
    return restored


def compose():
    for name,wanted in PINS.items():
        require(sha((ROOT/name).read_bytes())==wanted,'Pinned frame input changed: '+name)
    original,original_contract=predecessor.compose()
    require(original==OLD_SOURCE.read_bytes() and encoded(original_contract)==OLD_ABI.read_bytes(),
            'Current frame author/source/ABI mismatch')
    metadata_source,metadata_abi=predecessor.inverse(original,OLD_ABI.read_bytes())
    restored_metadata,restored_contract=predecessor_metadata.compose(metadata_source)
    require(restored_metadata==metadata_source and encoded(restored_contract)==metadata_abi,
            'Unchanged metadata predecessor author mismatch')
    owner_contract=owner.check()
    old,new=bodies()
    require(original.count(old)==1 and original.count(BEFORE)==1 and AFTER not in original,
            'Old frame owner/selector anchors differ')
    old_functions=functions(original);removed=functions(old);added=functions(new)
    require(set(removed)<=set(old_functions) and set(added).isdisjoint(set(old_functions)-set(removed)),
            'Candidate local function collision')
    source=original.replace(old,new,1).replace(BEFORE,AFTER,1)
    available=functions(source)
    retained={name:body for name,body in old_functions.items() if name not in removed and name!=SELECTOR}
    require(len(available)==79 and len(retained)==50,'Candidate function inventory differs')
    require(all(available[name]==body for name,body in retained.items()),'Unrelated frame function changed')
    require(all(available[name]==body for name,body in added.items()),'Embedded owner body changed')
    require(available[SELECTOR]==old_functions[SELECTOR].replace(BEFORE,AFTER,1),'Selector has extra changes')
    header=original[:original.index(b'fn ')]
    require(source[:source.index(b'fn ')]==header,'Profile, exports, or imports changed')
    before_counts,after_counts=counts(original),counts(source)
    for key in ('exports','imports','public_abi_records','external_call_sites'):
        require(before_counts[key]==after_counts[key],'Public declaration/call inventory changed: '+key)
    measured=shape(source)
    require(measured['bytes']<1048576 and measured['functions']<128 and measured['blocks']<1536 and
            measured['operation_and_terminator_lines']<8192,'Candidate exceeds qualified compiler bounds')
    require(source.count(b'"function":"native_vfs_path_stat"')==0 and
            source.count(b'"function":"native_vfs_path_stat_root"')==1 and
            source.count(b'"function":"native_vfs_newfstatat"')==1,'Metadata call routing differs')
    require(undo(source)==original,'Frame complete inverse failed')
    contract=dict(schema='heptakernel.native-vfs-frame-path-stat-root-abi.v1',
        source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(source),
        profile='hepta.hia.program.disjoint.v1',export=EXPORT,
        arguments=original_contract['arguments'],exact_root_bytes=original_contract['exact_root_bytes'],
        result='u32',context_regions=original_contract['context_regions'],shape=measured,
        source_counts=after_counts,
        expected_records={
            'native_vfs_resident_bridge':dict(kind=2,parameters=[6,7,7],result=1,effects=14,register_words=6,calls=0,contract=1),
            EXPORT:dict(kind=2,parameters=[7,7,7],result=3,effects=14,register_words=6,calls=0,contract=1),
            'native_vfs_open_packet':dict(kind=1,parameters=[6,6,7],result=3,effects=14,register_words=6,calls=2,contract=1),
            'native_vfs_user_stage_in':dict(kind=1,parameters=[6,7],result=3,effects=14,register_words=4,calls=1,contract=1),
            'native_linux_vfs_dispatch':dict(kind=1,parameters=[7,7,7],result=1,effects=14,register_words=6,calls=2,contract=1),
            'native_vfs_user_stage_out':dict(kind=1,parameters=[6,7],result=3,effects=14,register_words=4,calls=1,contract=1)},
        path_stat_owner=dict(source=str(owner.SOURCE.relative_to(ROOT)),source_sha256=sha(owner.SOURCE.read_bytes()),
            abi=str(owner.ABI.relative_to(ROOT)),abi_sha256=sha(owner.ABI.read_bytes()),export=owner.EXPORT,
            complete_functions=28,complete_body_sha256=sha(new),complete_body_unchanged=True,
            root_bytes=owner_contract['root_bytes'],syscalls=[4,6],syscall_number_low32=True,
            packet_context_view=dict(offset=96,bytes=224,readonly=True),
            state_context_view=dict(offset=4512,bytes=9024,readonly=True),
            user_root_bytes=4096,component_result='u64',raw_result_offset=112,
            metadata_selector=SELECTOR,packet_provider='native_vfs_open_packet',
            packet_published_on_metadata_errno=True,all_packet_loans_end_before_metadata=True),
        source_lineage=dict(pinned_inputs=PINS,predecessor_source=str(OLD_SOURCE.relative_to(ROOT)),
            predecessor_source_sha256=sha(original),predecessor_abi=str(OLD_ABI.relative_to(ROOT)),
            predecessor_abi_sha256=sha(OLD_ABI.read_bytes()),predecessor_shape=shape(original),
            predecessor_source_counts=before_counts,unchanged_predecessor_authors_recompose=True,
            exact_inverse_recovers_complete_predecessor=True,removed_old_owner_functions=list(removed),
            removed_old_owner_body_sha256=sha(old),added_owner_functions=list(added),
            selector_before_sha256=sha(old_functions[SELECTOR]),selector_after_sha256=sha(available[SELECTOR]),
            complete_unchanged_functions={name:sha(body) for name,body in retained.items()},
            unrelated_functions_unchanged=50,public_header_unchanged=True,
            raw_admission_packet_saved_state_and_result_wrapper_unchanged=True,
            getcwd_newfstatat_fstat_process_and_router_functions_unchanged=True,
            source_only_authoring=True,native_compilations=0,native_calls=0),
        runtime_integrated=False,runtime_qualified=False,actual_runtime_graph=False,
        privileged_executions=0,guest_executions=0,full_linux_acceptance='HOLD')
    return source,contract


def check():
    source,contract=compose()
    require(SOURCE.read_bytes()==source and ABI.read_bytes()==encoded(contract),
            'Generated frame source or ABI differs')
    return contract


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args();source,contract=compose()
    if args.check:check()
    else:
        for path,raw in ((SOURCE,source),(ABI,encoded(contract))):
            temporary=path.with_suffix(path.suffix+'.new');temporary.write_bytes(raw);temporary.replace(path)
    print(json.dumps(dict(status='PASS',source_sha256=sha(source),**contract['shape'])))


if __name__=='__main__':main()
