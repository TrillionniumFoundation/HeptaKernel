#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a three-root cold caller for the isolated prepared-AnonCall profile."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('prepared cold caller authoring requires assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
SOURCE=Path('src/disk_init_prepared_anon_start_v1.hepta')
ABI=Path('compatibility/disk-init-prepared-anon-start-v1-abi.json')
EXPORT='native_disk_init_prepared_anon_start_v1'
PREPARE='native_disk_init_brk_boot_prepare_v1'
TERMINAL='native_disk_init_prepared_shared_anon_init_v1'
PROFILE='hepta.hia.program.panoncall.v1'
PINNED={
    'src/disk_init_anon_start.hepta':'fe49863909dbea08cf2825a8c5a1b6e6d0968af7b47ec62ad8c79d6644ee1954',
    'src/disk_init_brk_boot_prepare_v1.hepta':'13b3158cc76395c391e3ee7758cde8f1e4abe72037618302720085ce29a4ffdb',
    'src/disk_init_prepared_shared_vm_coordinator_v1.hepta':'94b884a3c6cb7b70c333a9be305636d9cebc69616d275d5a9babb213d86fd548',
}
ENTRY='''hia-asm.v1 hepta.hia.program.panoncall.v1 selfhost_elf
exports(native_disk_init_prepared_anon_start_v1)
import native_disk_init_brk_boot_prepare_v1(readbuf,mutbuf) -> (u64) effects(read,write,trap)
import native_disk_init_prepared_shared_anon_init_v1(readbuf,readbuf,mutbuf) -> (u64) effects(privilege,read,write,trap)
fn native_disk_init_prepared_anon_start_v1(image:readbuf,system:mutbuf,observation:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(image:readbuf,system:mutbuf,observation:mutbuf)
  image_bytes:usize = buffer.len(image)
  image_minimum:usize = const() {"value":176}
  image_maximum:usize = const() {"value":65536}
  image_large:bool = compare.ge(image_bytes,image_minimum)
  image_small:bool = compare.le(image_bytes,image_maximum)
  image_ok:bool = bool.and(image_large,image_small)
  system_bytes:usize = buffer.len(system)
  system_wanted:usize = const() {"value":65600}
  system_ok:bool = compare.eq(system_bytes,system_wanted)
  observation_bytes:usize = buffer.len(observation)
  observation_wanted:usize = const() {"value":16}
  observation_ok:bool = compare.eq(observation_bytes,observation_wanted)
  owner_shapes:bool = bool.and(system_ok,observation_ok)
  all_shapes:bool = bool.and(image_ok,owner_shapes)
  branch all_shapes begin(image,system,observation) invalid()
block begin(begin_image:readbuf,begin_system:mutbuf,begin_observation:mutbuf)
  count_at:usize = const() {"value":0}
  count:u64 = call(begin_observation,count_at) {"function":"prepared_start_read_word"}
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(count,one)
  counted:u32 = call(begin_observation,count_at,next) {"function":"prepared_start_write_word"}
  prepare_status:u64 = call(begin_image,begin_system) {"function":"native_disk_init_brk_boot_prepare_v1"}
  zero:u64 = const() {"value":0}
  prepared:bool = compare.eq(prepare_status,zero)
  branch prepared initialize(begin_system,begin_observation) finished(begin_observation,prepare_status)
block initialize(init_system:mutbuf,init_observation:mutbuf)
  pool_at:usize = const() {"value":40960}
  pool_bytes:usize = const() {"value":12288}
  claim_at:usize = const() {"value":53312}
  claim_bytes:usize = const() {"value":12288}
  context_at:usize = const() {"value":0}
  context_bytes:usize = const() {"value":40960}
  pool:readbuf = borrow.read_range(init_system,pool_at,pool_bytes)
  claim:readbuf = borrow.read_range(init_system,claim_at,claim_bytes)
  context:mutbuf = borrow.mut_range(init_system,context_at,context_bytes)
  init_status:u64 = call(pool,claim,context) {"function":"native_disk_init_prepared_shared_anon_init_v1"}
  _ = loan.end(context)
  _ = loan.end(claim)
  _ = loan.end(pool)
  jump finished(init_observation,init_status)
block finished(finished_observation:mutbuf,finished_status:u64)
  status_at:usize = const() {"value":8}
  stored:u32 = call(finished_observation,status_at,finished_status) {"function":"prepared_start_write_word"}
  ret(finished_status)
block invalid()
  shape_error:u64 = const() {"value":18446744073709551594}
  ret(shape_error)
end
'''

def generated(root=ROOT):
    root=Path(root)
    for name,digest in PINNED.items():
        assert hashlib.sha256((root/name).read_bytes()).hexdigest()==digest,name
    original=(root/'src/disk_init_anon_start.hepta').read_bytes()
    helpers=[]
    for name in ('anon_start_read_word','anon_start_write_word'):
        matches=re.findall(rb'(?ms)^fn '+name.encode()+rb'\(.*?^end\n',original)
        assert len(matches)==1,name
        helpers.append(matches[0].replace(b'anon_start_',b'prepared_start_'))
    source=ENTRY.encode()+b''.join(helpers)
    assert source.count(b'{"function":"'+PREPARE.encode()+b'"}')==1
    assert source.count(b'{"function":"'+TERMINAL.encode()+b'"}')==1
    abi=dict(schema='heptakernel.disk-init-prepared-anon-start.v1',profile=PROFILE,
        export=EXPORT,parameters=['readbuf','mutbuf','mutbuf'],root_bytes=['accepted immutable ELF:176..65536',65600,16],
        register_words=6,result='u64',effects=['privilege','read','write','trap'],
        metadata=dict(section='.hia.pabi',magic='HIAPAW01',contract=11,records=3,relocations=2),
        imports={PREPARE:dict(parameters=['readbuf','mutbuf'],register_words=4,result='u64',effects=['read','write','trap'],calls=1),
                 TERMINAL:dict(parameters=['readbuf','readbuf','mutbuf'],register_words=6,result='u64',effects=['privilege','read','write','trap'],calls=1)},
        terminal_views=dict(pool=[40960,12288],claim=[53312,12288],context=[0,40960]),
        observation=dict(bytes=16,count_offset=0,status_offset=8,count_arithmetic='original modulo-u64 increment'),
        ordering=['admit all three root extents','record attempt','ordinary same-ELF boot metadata',
                  'return exact nonzero preparation status before any privileged call',
                  'borrow disjoint actual pool, claim and context from the same system root',
                  'call the exact prepared shared initializer','end every system loan',
                  'record and return full initializer status'],
        pinned=PINNED,source_sha256=hashlib.sha256(source).hexdigest(),
        scope=dict(accepted_ELF_actual_custody_required=True,protected_root_actual_binding_required=True,
                   existing_anoncall_profile_unchanged=True,requires_isolated_prepared_anoncall_qualification=True,
                   privileged_terminal_execution_qualified=False,default_runtime_adopted=False))
    return {SOURCE:source,ABI:(json.dumps(abi,indent=2,sort_keys=True)+'\n').encode()}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    outputs=generated()
    for path,raw in outputs.items():
        if args.write:
            (ROOT/path).parent.mkdir(parents=True,exist_ok=True);(ROOT/path).write_bytes(raw)
        else:assert (ROOT/path).read_bytes()==raw,path
    print(json.dumps(dict(status='SOURCE_BOUND',profile=PROFILE,files=[str(p) for p in outputs],native_calls=0)))

if __name__=='__main__':main()
