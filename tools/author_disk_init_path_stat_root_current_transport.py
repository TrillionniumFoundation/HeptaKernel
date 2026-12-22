#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the complete 29-transport/four-stack checker for the root-stat image."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Root-stat transport authoring requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import author_disk_init_getcwd_owned_current_transport as prior
import author_disk_init_getcwd_owned_callback_stack as callback_prior
import author_disk_init_path_stat_root_current as image_author
PINS={
    "tools/author_disk_init_getcwd_owned_current_transport.py": {
        "bytes": 5915,
        "sha256": "cf3fc2edb4d2408e75b2fe959439209d879b839482e10a2ec70c5adca9b0a7bb"
    },
    "tools/disk_init_getcwd_owned_current_transport_bindings.py": {
        "bytes": 8045,
        "sha256": "7c8e475f47bb4adfef52a0d3f7523da9f348697da3e2c16402e93b4a6a76dcbd"
    },
    "tools/check_disk_init_getcwd_owned_current_transport.py": {
        "bytes": 11197,
        "sha256": "90121df2a674e36caa10e5d6aea128f69eb94ad7cdbda4b88e6329ec7f8674bd"
    },
    "tools/author_disk_init_getcwd_owned_callback_stack.py": {
        "bytes": 5979,
        "sha256": "e1409f366b7a926d1644be0a806441925936e8abedfe75e24d9640b001312187"
    },
    "tools/check_disk_init_getcwd_owned_callback_stack.py": {
        "bytes": 14790,
        "sha256": "0f6de7e7f1ac7ef130f31fead9a87a59c0f3b756169ee1109f0ecba3b33cd2af"
    }
}
ORIGINAL_COMMIT='3db82b414869d41183ff2b58b0f27c9c8de32871'
ORIGINAL=prior.ORIGINAL
FUNCTIONS=prior.FUNCTIONS
EXPORT=image_author.EXPORT
BINDINGS=ROOT/'tools/disk_init_path_stat_root_current_transport_bindings.py'
CALLBACK=ROOT/'tools/check_disk_init_path_stat_root_callback_stack.py'
CHECKER=ROOT/'tools/check_disk_init_path_stat_root_current_transport.py'
TEST=ROOT/'tests/test_disk_init_path_stat_root_current_transport.py'
require=prior.require
sha=lambda raw:hashlib.sha256(raw).hexdigest()
binding_plan=prior.binding_plan
BINDING_CHANGES=((b"OWNED_EXPORT = 'native_disk_init_getcwd_owned_frame'\n",
                  ("OWNED_EXPORT = '"+EXPORT+"'\n").encode()),)
CALLBACK_CHANGES=(
    (b'import check_disk_init_getcwd_owned_current_stack as prior\n',
     b'import check_disk_init_path_stat_root_current_stack as prior\n'),
    (b'import author_disk_init_getcwd_owned_callback_stack as derivation\n',
     b'import author_disk_init_path_stat_root_current_transport as derivation\n'),
    (b"SCHEMA='heptakernel.disk-init-getcwd-owned-callback-stack-proof.v1'\n",
     b"SCHEMA='heptakernel.disk-init-path-stat-root-callback-stack-proof.v1'\n"))
CHECKER_CHANGES=(
    (b'explicit 102-object image',b'explicit 103-object image'),
    (b'import author_disk_init_getcwd_owned_current_transport as author\n',
     b'import author_disk_init_path_stat_root_current_transport as author\n'),
    (b'import disk_init_getcwd_owned_current_transport_bindings as bindings\n',
     b'import disk_init_path_stat_root_current_transport_bindings as bindings\n'),
    (b'import disk_init_getcwd_owned_current_support as current\n',
     b'import disk_init_path_stat_root_current_support as current\n'),
    (b'import check_disk_init_getcwd_owned_callback_stack as callback_stack\n',
     b'import check_disk_init_path_stat_root_callback_stack as callback_stack\n'),
    (b"SCHEMA = 'heptakernel.disk-init-getcwd-owned-current-transport-proof.v1'\n",
     b"SCHEMA = 'heptakernel.disk-init-path-stat-root-current-transport-proof.v1'\n"),
    (b"integer(image_report.get('linked_object_count'), 102, 'native object count')",
     b"integer(image_report.get('linked_object_count'), 103, 'native object count')"))


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))


def read_pins():
    prior.check();callback_prior.check();image_author.check()
    rows={}
    for name,pin in PINS.items():
        row=identity(ROOT/name)
        require(row['bytes']==pin['bytes'] and row['sha256']==pin['sha256'],
                'Complete fixed transport ancestor differs: '+name)
        rows[name]=row
    return rows


def derive(raw,changes):
    result=raw
    for old,new in changes:
        require(result.count(old)==1 and new not in result,'Transport derivation anchor differs')
        result=result.replace(old,new,1)
    restored=result
    for old,new in reversed(changes):
        require(restored.count(new)==1,'Transport inverse anchor differs')
        restored=restored.replace(new,old,1)
    require(restored==raw,'Complete transport ancestor inverse differs')
    return result


def render():
    read_pins()
    return {
        BINDINGS:derive(prior.TARGET.read_bytes(),BINDING_CHANGES),
        CALLBACK:derive(callback_prior.TARGET.read_bytes(),CALLBACK_CHANGES),
        CHECKER:derive(prior.CHECKER.read_bytes(),CHECKER_CHANGES)}


def source_paths():
    return (set(prior.source_paths())|set(callback_prior.source_paths())|set(image_author.source_paths())|
            {ROOT/name for name in PINS}|{Path(__file__).resolve(),BINDINGS,CALLBACK,CHECKER,TEST})


def check():
    parents=read_pins();generated=render()
    for path,wanted in generated.items():
        require(path.read_bytes()==wanted,'Complete derived root-stat transport source differs: '+str(path))
    plan=binding_plan(ORIGINAL.read_bytes())
    require(len(plan)==29 and len(FUNCTIONS)==3,'Original transport inventory differs')
    return dict(schema='heptakernel.disk-init-path-stat-root-current-transport-source.v1',
        status='SOURCE_BOUND',original_commit=ORIGINAL_COMMIT,parents=parents,
        author=identity(__file__),derived={str(p.relative_to(ROOT)):identity(p) for p in generated},
        complete_ancestor_inverses=True,original_transport_bindings=29,
        retained_original_functions=26,derived_functions=list(FUNCTIONS),
        observer_calls=25,linked_object_count=103,original_globals_mutated=False,
        callback_policy_unchanged=True,stack_margin_multiple=3,additional_reserve_bytes=4096,
        compiler_invocations=0,guest_executions=0,runtime_qualified=False,
        default_runtime_integrated=False,full_linux_acceptance='HOLD')


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true')
    args=parser.parse_args(argv)
    if args.write:
        for path,data in render().items():
            temporary=path.with_suffix(path.suffix+'.new');temporary.write_bytes(data);temporary.replace(path)
    print(json.dumps(check(),sort_keys=True))


if __name__=='__main__':main()
