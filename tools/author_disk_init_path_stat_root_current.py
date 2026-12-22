#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive a separate root-stat observer, metadata layout and syscall stack proof."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Root-stat image authoring requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import author_disk_init_getcwd_owned_current as prior

COMMIT='3db82b414869d41183ff2b58b0f27c9c8de32871'
PINS={
    "tools/author_disk_init_getcwd_owned_current.py": {
        "bytes": 8945,
        "sha256": "e2918bc50f7ad61df9295de1f1a9655de7d5cada08649fffcbaab183050b3b4a"
    },
    "tests/fixtures/disk_init_getcwd_owned_current_boot.S": {
        "bytes": 22791,
        "sha256": "295b1325488c5ff5b1d750d8aa776aa84da8a8fb05822199e08c8b88818e4607"
    },
    "tests/fixtures/disk_init_getcwd_owned_current_boot.ld.in": {
        "bytes": 1235,
        "sha256": "5abeac1c845499359bf37f734d2fd7b7464c0f622588d7fbb1848f416f2021df"
    },
    "tools/check_disk_init_getcwd_owned_current_stack.py": {
        "bytes": 21649,
        "sha256": "a0dc7eb3712c6ec2ad1a11f089ba37b8bbd9e6b82aa5a406df6e2ed6b7c4bc89"
    }
}
BOOT=ROOT/'tests/fixtures/disk_init_path_stat_root_current_boot.S'
LINKER=ROOT/'tests/fixtures/disk_init_path_stat_root_current_boot.ld.in'
STACK=ROOT/'tools/check_disk_init_path_stat_root_current_stack.py'
EXPORT='native_disk_init_path_stat_root_owned_frame'
ORDER=('ordinary','owned')
RETAINED_OBJECTS=101
LINKED_OBJECTS=103
METADATA={
    'ordinary':dict(source='.hia.abi',output='.hia.abi.path_stat_root',token='@ROOT_STAT_ORDINARY@'),
    'owned':dict(source='.hia.uabi',output='.hia.uabi.path_stat_root',token='@ROOT_STAT_OWNED@')}
OLD_CALL=b'    call native_disk_init_getcwd_owned_frame\n'
NEW_CALL=('    call '+EXPORT+'\n').encode()
OLD_PATHS="""    return set(original.source_paths(callback_kind=callback_kind)) | {
        Path(__file__).resolve(), Path(author.__file__).resolve(), author.BOOT, author.LINKER}"""
NEW_PATHS="""    return set(original.source_paths(callback_kind=callback_kind)) | set(author.source_paths())"""
LOAD_POLICY="""def load_policy():
    # Reuse the complete original validator with this checker's policy path.
    # The original function and its globals stay untouched by policy controls.
    from types import FunctionType
    namespace = dict(original.load_policy.__globals__)
    namespace['POLICY'] = POLICY
    bound = FunctionType(original.load_policy.__code__, namespace,
                         original.load_policy.__name__, original.load_policy.__defaults__,
                         original.load_policy.__closure__)
    bound.__kwdefaults__ = original.load_policy.__kwdefaults__
    return bound()"""
STACK_CHANGES=(
    ('import author_disk_init_getcwd_owned_current as author',
     'import author_disk_init_path_stat_root_current as author'),
    ("BRIDGE_EXPORT = 'native_disk_init_getcwd_owned_frame'",
     "BRIDGE_EXPORT = '"+EXPORT+"'"),
    (OLD_PATHS,NEW_PATHS),
    ('load_policy = original.load_policy',LOAD_POLICY),
    ("require(len(rows)==len(bound_objects)==102, 'owned current stack requires the full 102-object image')",
     "require(len(rows)==len(bound_objects)==103, 'root-stat stack requires the full 103-object image')"),
    ('heptakernel.disk-init-getcwd-owned-current-stack-proof.v1',
     'heptakernel.disk-init-path-stat-root-current-stack-proof.v1'),
    ('heptakernel.disk-init-getcwd-owned-current-stack-proof.v2',
     'heptakernel.disk-init-path-stat-root-current-stack-proof.v2'))
require=prior.require
sha=lambda data:hashlib.sha256(data).hexdigest()


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))


def check_originals():
    prior.check()
    result={}
    for name,pin in PINS.items():
        row=identity(ROOT/name)
        require(row['bytes']==pin['bytes'] and row['sha256']==pin['sha256'],
                'Pinned current-image source changed: '+name)
        result[name]=row
    return result


def metadata_block():
    lines=[]
    for key in ORDER:
        spec=METADATA[key]
        lines.extend(('    '+spec['output']+' 0 : { KEEP("'+spec['token']+'"('+spec['source']+')) } :NONE\n',
                      '    '+spec['source']+' 0 : { *('+spec['source']+') } :NONE\n'))
    return ''.join(lines).encode()


def render_stack(original):
    text=original.decode()
    for old,new in STACK_CHANGES:
        require(text.count(old)==1 and new not in text,'Stack derivation anchor differs: '+old[:70])
        text=text.replace(old,new,1)
    restored=text
    for old,new in reversed(STACK_CHANGES):
        require(restored.count(new)==1,'Stack inverse anchor differs')
        restored=restored.replace(new,old,1)
    require(restored.encode()==original,'Complete stack-source inverse differs')
    return text.encode()


def render():
    check_originals()
    boot=prior.BOOT.read_bytes()
    require(boot.count(OLD_CALL)==1 and NEW_CALL not in boot,'Original observer call differs')
    new_boot=boot.replace(OLD_CALL,NEW_CALL,1)
    require(new_boot.replace(NEW_CALL,OLD_CALL,1)==boot,'Complete observer inverse differs')
    template=prior.LINKER.read_bytes();old=prior.METADATA_BLOCK.encode();new=metadata_block()
    require(template.count(old)==1 and new not in template,'Original metadata layout differs')
    new_linker=template.replace(old,new,1)
    require(new_linker.replace(new,old,1)==template,'Complete linker inverse differs')
    return {BOOT:new_boot,LINKER:new_linker,STACK:render_stack(prior.STACK.read_bytes())}


def descriptor_pattern(descriptor):
    require(type(descriptor) is int and descriptor>=0,'Expected a sealed descriptor integer')
    return prior.descriptor_pattern(descriptor)


def linker_bytes(descriptors):
    require(type(descriptors) is dict and set(descriptors)==set(ORDER),
            'Exact appended metadata descriptor inventory differs')
    require(all(type(fd) is int and fd>=0 for fd in descriptors.values()),'Invalid appended metadata descriptor')
    require(len(set(descriptors.values()))==len(ORDER),'Appended metadata descriptors overlap')
    template=LINKER.read_bytes()
    require(template==render()[LINKER],'Derived root-stat linker source differs')
    result=template;patterns={}
    for key in ORDER:
        token=METADATA[key]['token'].encode()
        pattern=descriptor_pattern(descriptors[key]).encode()
        require(result.count(token)==1 and pattern not in result,'Linker descriptor selector collides')
        result=result.replace(token,pattern,1);patterns[key]=pattern
    restored=result
    for key in reversed(ORDER):
        restored=restored.replace(patterns[key],METADATA[key]['token'].encode(),1)
    require(restored==template,'Complete descriptor substitution inverse differs')
    return result


def source_paths():
    return {Path(__file__).resolve(),BOOT,LINKER,STACK,*[ROOT/name for name in PINS],
            *[ROOT/name for name in prior.ORIGINALS]}


def check():
    originals=check_originals();generated=render()
    for path,wanted in generated.items():
        require(path.read_bytes()==wanted,'Complete derived root-stat source differs: '+str(path))
    return dict(schema='heptakernel.disk-init-path-stat-root-current-source.v1',
        status='SOURCE_BOUND',original_commit=COMMIT,originals=originals,
        derived={str(path.relative_to(ROOT)):identity(path) for path in generated},
        observer_target=EXPORT,complete_observer_inverse=True,complete_linker_inverse=True,
        complete_stack_source_inverse=True,original_globals_mutated=False,
        original_objects=RETAINED_OBJECTS,appended_objects=len(ORDER),linked_objects=LINKED_OBJECTS,
        separate_nonallocated_metadata_sections={key:METADATA[key]['output'] for key in ORDER},
        stack_margin_multiple=3,stack_reserve_bytes=4096,guest_executions=0,
        runtime_qualified=False,default_runtime_integrated=False,full_linux_acceptance='HOLD')


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true')
    args=parser.parse_args(argv)
    if args.write:
        for path,data in render().items():
            temporary=path.with_suffix(path.suffix+'.new');temporary.write_bytes(data);temporary.replace(path)
    print(json.dumps(check(),sort_keys=True))


if __name__=='__main__':main()
