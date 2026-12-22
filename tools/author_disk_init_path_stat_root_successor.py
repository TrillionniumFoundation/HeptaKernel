#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive two distinct root-stat successor objects without changing VM terminals."""
from __future__ import annotations
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Successor authoring requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_vfs_frame_path_stat_root as ordinary
import author_disk_init_getcwd_owned_frame as owned
import author_disk_init_vm_frame as vm
import disk_init_getcwd_owned_frame_build_support as owned_build
import userviews_contract

SOURCES={
    'ordinary':ROOT/'src/x86_vfs_frame_path_stat_root_successor.hepta',
    'owned':ROOT/'src/disk_init_path_stat_root_owned_frame.hepta'}
ABIS={
    'ordinary':ROOT/'compatibility/native-vfs-frame-path-stat-root-successor-abi.json',
    'owned':ROOT/'compatibility/disk-init-path-stat-root-owned-frame-abi.json'}
ORDINARY_EXPORT='native_vfs_frame_path_stat_root_bridge'
RESIDENT_EXPORT='native_vfs_resident_path_stat_root_bridge'
OWNED_EXPORT='native_disk_init_path_stat_root_owned_frame'
SELECTOR='path_stat_root_vm_select'
NAMES={'native_vfs_frame_bridge':ORDINARY_EXPORT,
       'native_vfs_resident_bridge':RESIDENT_EXPORT}
PINS={
 'src/x86_vfs_frame_path_stat_root.hepta':'c83957b0b2569742deac619b983280f2d74edaeb8ad933a2b0455df021857590',
 'compatibility/native-vfs-frame-path-stat-root-abi.json':'e2738311fc6cc1c6522a1ef334d8f91a10c1d8c3be7bdf790e5742799e65eecb',
 'tools/author_vfs_frame_path_stat_root.py':'3fc5dd65d409b2ba73e74a538d12b434529c554abb924e5f72cd2a1ed9d85fcc',
 'src/disk_init_getcwd_owned_frame.hepta':'f4d2179c48e6befbff4e7e921df829045b60e605c00fb7ce4af3ebd13cfc739e',
 'compatibility/disk-init-getcwd-owned-frame-abi.json':'be17a796254ae666630dafe9fceea4bc84e23289b73fe30ee0a13880d245a016',
 'tools/author_disk_init_getcwd_owned_frame.py':'02c4e364abb7d7f7c67ee3303e5c7f314b1b33d6f772b6a2de9ece43c52441a7',
 'src/disk_init_vm_frame.hepta':'58cccecc2d6810245e03d35ef57f0a0850a5cf587df2bc7e5c47a8635dccd774',
 'compatibility/disk-init-vm-frame-abi.json':'151ff5f6b375cc3f16f8ef1ba2f55e11e4b7efbf4d92bb09c041f7b8978b1367',
 'tools/author_disk_init_vm_frame.py':'35a21a46810d14ec2735ea1dce15a4ade87994bbd7e411557063e8f8a314c679',
 'tools/userviews_contract.py':'69c9daab5ca89cf33eb5b96bda886e0fcd922083c291de97413c834e3dd4084f',
 'tests/disk_init_getcwd_owned_frame_build_support.py':'f494631073071983379b495a2581bfdf0b6f135780ce76ada521cb81f8b303ff'}
OLD_CALL=b'  route_v99:u32 = call(ucb_legacy_lraw,ucb_legacy_luser,route_v98) {"function":"native_disk_init_vm_frame"}\n'
NEW_CALL=OLD_CALL.replace(b'native_disk_init_vm_frame',SELECTOR.encode())
EXTRA_IMPORT=('import '+ORDINARY_EXPORT+'(mutbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)\n').encode()
functions,blocks,shape,counts=ordinary.functions,ordinary.predecessor.blocks,ordinary.shape,ordinary.counts
sha=lambda raw:hashlib.sha256(raw).hexdigest()
encoded=lambda value:(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
require=ordinary.require


def rename(source,names):
    for old,new in names.items():
        require(new.encode() not in source,'New identifier already exists: '+new)
        source=re.sub(rb'\b'+old.encode()+rb'\b',new.encode(),source)
    return source


def check_pins():
    for name,wanted in PINS.items():
        require(sha((ROOT/name).read_bytes())==wanted,'Pinned predecessor changed: '+name)


def selector():
    original=functions(vm.SOURCE.read_bytes())
    owner_functions=functions(owned.SOURCE.read_bytes())
    require(original['vf_read_frame'].replace(b'vf_read_frame',b'uc_frame_read_frame')==
            owner_functions['uc_frame_read_frame'],'Saved raw-frame readers differ')
    reference=blocks(original['native_disk_init_vm_frame'])
    number=b'''block number(nraw:mutbuf,nuser:mutbuf,ncontext:mutbuf)
  root_select_at:usize = const() {"value":112}
  root_select_full:u64 = call(nraw,root_select_at) {"function":"uc_frame_read_frame"}
  root_select_mask:u64 = const() {"value":4294967295}
  root_select_number:u64 = bit.and(root_select_full,root_select_mask)
  root_select_stat:u64 = const() {"value":4}
  root_select_lstat:u64 = const() {"value":6}
  root_select_is_stat:bool = compare.eq(root_select_number,root_select_stat)
  root_select_is_lstat:bool = compare.eq(root_select_number,root_select_lstat)
  root_select_path:bool = bool.or(root_select_is_stat,root_select_is_lstat)
  branch root_select_path ordinary(nraw,nuser,ncontext) fallback(nraw,nuser,ncontext)
'''
    fallback=b'''block fallback(fraw:mutbuf,fuser:mutbuf,fcontext:mutbuf)
  root_select_fallback:u32 = call(fraw,fuser,fcontext) {"function":"native_disk_init_vm_frame"}
  ret(root_select_fallback)
'''
    header=('fn '+SELECTOR+'(raw:mutbuf,user:mutbuf,context:mutbuf) -> (u32) '
            'effects(privilege,read,write,trap) entry(start)\n').encode()
    ordinary_block=reference['ordinary'].replace(b'"function":"native_vfs_frame_bridge"',
                                                ('"function":"'+ORDINARY_EXPORT+'"').encode())
    require(reference['ordinary'].count(b'"function":"native_vfs_frame_bridge"')==1,
            'VM ordinary route differs')
    result=header+reference['start']+number+ordinary_block+fallback+reference['invalid']+b'end\n'
    restored=blocks(result)
    require(restored['start']==reference['start'] and restored['invalid']==reference['invalid'],
            'VM shape/refusal code changed')
    require(restored['ordinary'].replace(ORDINARY_EXPORT.encode(),b'native_vfs_frame_bridge')==
            reference['ordinary'],'VM borrowed-view lifetime changed')
    return result


def undo(kind,source):
    source=bytes(source)
    if kind=='ordinary':
        require(all(source.count(('fn '+new+'(').encode())==1 for new in NAMES.values()),
                'Successor exports missing')
        restored=rename(source,{new:old for old,new in NAMES.items()})
        expected=ordinary.SOURCE.read_bytes()
    elif kind=='owned':
        extra=selector()
        require(source.endswith(extra) and source.count(extra)==1,'Selector tail changed')
        source=source[:-len(extra)]
        require(source.count(EXTRA_IMPORT)==1 and source.count(NEW_CALL)==1 and OLD_CALL not in source,
                'Owned route delta changed')
        restored=source.replace(EXTRA_IMPORT,b'',1).replace(NEW_CALL,OLD_CALL,1)
        restored=rename(restored,{OWNED_EXPORT:owned.EXPORT})
        expected=owned.SOURCE.read_bytes()
    else:
        raise ValueError('Unknown successor object: '+str(kind))
    require(restored==expected,'Complete predecessor inverse differs: '+kind)
    return restored


def signatures(ordinary_contract):
    def row_signature(row):
        return [list(row['parameters']),row['result'],row['effects'],row['calls']]
    ordinary_imports={NAMES.get(name,name):row_signature(row)
        for name,row in ordinary_contract['expected_records'].items() if row['kind']==1}
    ordinary_exports={NAMES.get(name,name):row_signature(row)
        for name,row in ordinary_contract['expected_records'].items() if row['kind']==2}
    owned_imports={name:[list(p),r,e,c] for name,(p,r,e,c) in owned_build.IMPORTS.items()}
    owned_imports[ORDINARY_EXPORT]=[[7,7,7],3,14,1]
    owned_exports={OWNED_EXPORT:[[7,7,7],3,30,0]}
    require(len(ordinary_imports)==4 and len(ordinary_exports)==2 and
            sum(v[3] for v in ordinary_imports.values())==6,'Ordinary contract inventory differs')
    require(len(owned_imports)==20 and sum(v[3] for v in owned_imports.values())==38,
            'Owned contract inventory differs')
    require({name:tuple(value[:3]) for name,value in owned_imports.items() if value[2]&16}==
            {name:(list(p),r,e) for name,(p,r,e) in userviews_contract.TERMINALS.items()},
            'Privileged terminal names or signatures changed')
    return {'ordinary':(ordinary_imports,ordinary_exports),'owned':(owned_imports,owned_exports)}


def compose():
    check_pins()
    ordinary_contract=ordinary.check()
    owned_contract=owned.check()
    vm_source,vm_contract=vm.compose()
    require(vm_source==vm.SOURCE.read_bytes() and encoded(vm_contract)==vm.ABI.read_bytes(),
            'VM predecessor does not match its unchanged author')
    original={'ordinary':ordinary.SOURCE.read_bytes(),'owned':owned.SOURCE.read_bytes()}
    src={'ordinary':rename(original['ordinary'],NAMES)}
    previous=original['owned']
    require(previous.count(OLD_CALL)==1 and SELECTOR.encode() not in previous and
            EXTRA_IMPORT not in previous,'Owned legacy call anchor differs')
    header=('exports('+owned.EXPORT+')\n').encode()
    require(previous.count(header)==1,'Owned export header differs')
    changed=previous.replace(header,header+EXTRA_IMPORT,1).replace(OLD_CALL,NEW_CALL,1)
    src['owned']=rename(changed,{owned.EXPORT:OWNED_EXPORT})+selector()
    sig=signatures(ordinary_contract);contracts={}
    for kind,source in src.items():
        require(undo(kind,source)==original[kind],'Source inverse failed')
        before=functions(original[kind]);after=functions(source)
        if kind=='ordinary':
            require(len(before)==len(after)==79,'Ordinary function inventory changed')
            for name,body in before.items():
                require(after[NAMES.get(name,name)]==rename(body,NAMES),
                        'Ordinary body has changes beyond identifiers: '+name)
        else:
            require(len(before)==31 and len(after)==32,'Owned function inventory changed')
            for name,body in before.items():
                wanted=body.replace(OLD_CALL,NEW_CALL,1)
                if name==owned.EXPORT:wanted=rename(wanted,{owned.EXPORT:OWNED_EXPORT})
                require(after[OWNED_EXPORT if name==owned.EXPORT else name]==wanted,
                        'Unrelated owned function changed: '+name)
            require(after[SELECTOR]==selector(),'Selector body differs')
        imports,exports=sig[kind];measured=shape(source);inventory=counts(source)
        require(set(inventory['imports'])==set(imports) and set(inventory['exports'])==set(exports),
                'Source import/export inventory differs')
        require(inventory['external_call_sites']==sum(row[3] for row in imports.values()),
                'Source external call count differs')
        for name,row in imports.items():
            require(source.count(('"function":"'+name+'"').encode())==row[3],
                    'Source import count differs: '+name)
        contracts[kind]=dict(
            schema='heptakernel.disk-init-path-stat-root-successor-'+kind+'-abi.v1',
            source=str(SOURCES[kind].relative_to(ROOT)),source_sha256=sha(source),
            profile='hepta.hia.program.'+('disjoint' if kind=='ordinary' else 'userviews')+'.v1',
            metadata_section='.hia.abi' if kind=='ordinary' else '.hia.uabi',
            contract=1 if kind=='ordinary' else 4,imports=imports,exports=exports,
            root_bytes=[160,4096,13712 if kind=='ordinary' else 122880],
            shape=measured,source_counts=inventory,
            predecessor_source=str((ordinary.SOURCE if kind=='ordinary' else owned.SOURCE).relative_to(ROOT)),
            predecessor_source_sha256=sha(original[kind]),complete_inverse_byte_identical=True,
            all_unrelated_function_bodies_retained=True,
            delta='two public identifier renames' if kind=='ordinary' else
                  'entry rename, one ordinary import, one legacy call retarget, one local selector',
            selector=None if kind=='ordinary' else dict(
                name=SELECTOR,low32_syscalls=[4,6],shape_before_number=True,
                vm_root_bytes=[160,4096,81920],ordinary_borrow=[65600,13712],
                vm_shape_and_invalid_blocks_byte_identical=True,
                vm_ordinary_block_identical_except_callee=True,
                original_raw_reader_byte_identical=True,loan_end_before_return=True,
                nonselected_vm_import='native_disk_init_vm_frame',
                owned_metadata_and_path_selection_unchanged=True),
            privileged_import_whitelist_unchanged=True,
            declared_104_object_successor=False,
            runtime_qualified=False,native_calls=0,actual_privileged_calls=0,guest_executions=0,
            full_linux_acceptance='HOLD',pins=PINS)
    return src,contracts


def check():
    sources,contracts=compose()
    for kind in SOURCES:
        require(SOURCES[kind].read_bytes()==sources[kind],'Authored HIA differs: '+kind)
        require(ABIS[kind].read_bytes()==encoded(contracts[kind]),'Authored ABI differs: '+kind)
    return contracts


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args();sources,contracts=compose()
    if not args.check:
        for kind in SOURCES:
            for path,data in ((SOURCES[kind],sources[kind]),(ABIS[kind],encoded(contracts[kind]))):
                if path.exists():
                    require(path.read_bytes()==data,'Refusing to replace different successor output: '+str(path))
                else:
                    with path.open('xb') as stream:stream.write(data)
    check()
    print(json.dumps(dict(status='PASS',objects={kind:dict(source_sha256=sha(sources[kind]),
        source_bytes=len(sources[kind]),functions=contracts[kind]['shape']['functions'],
        imports=len(contracts[kind]['imports']),
        external_calls=sum(row[3] for row in contracts[kind]['imports'].values())) for kind in SOURCES},
        exact_predecessor_inverses=True,privileged_terminal_names_unchanged=True,
        native_calls=0,guest_executions=0),sort_keys=True))


if __name__=='__main__':
    main()
