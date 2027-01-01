#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate the ordinary cold shared-VM metadata producer from pinned providers."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('cold brk source qualification requires assertions')
sys.dont_write_bytecode=True

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path('src/disk_init_brk_boot_prepare_v1.hepta')
ABI = Path('compatibility/disk-init-brk-boot-prepare-v1-abi.json')
EXPORT = 'native_disk_init_brk_boot_prepare_v1'
PROVIDER = 'native_disk_init_brk_policy_boot_v1'
PROVIDER_SOURCE = 'src/disk_init_brk_policy_boot_v1.hepta'
PINNED = {
    'src/disk_init_anon_config_v1.hepta': '343c5bd62edd07afbcaccf223da16ff168bdc86da4cc8f7f0b4a69ab637c1923',
    'src/disk_init_shared_config_v2.hepta': '5762a71514a3cc8f9939f0f2a0af3d504ea076103a3f237da44a6e32afc60681',
    PROVIDER_SOURCE: 'd480f9ff08a45163b506c5c87a93fdaa9072cf4901235f430dd459c140007fcf',
    'src/disk_init_prepared_shared_vm_coordinator_v1.hepta': '94b884a3c6cb7b70c333a9be305636d9cebc69616d275d5a9babb213d86fd548',
}

def function(raw, name):
    matches = re.findall(rb'(?ms)^fn ' + name.encode() + rb'\(.*?^end\n', raw)
    assert len(matches) == 1, name
    return matches[0]

ENTRY = '''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_disk_init_brk_boot_prepare_v1)
import native_disk_init_brk_policy_boot_v1(readbuf,mutbuf) -> (u64) effects(read,write,trap)
fn native_disk_init_brk_boot_prepare_v1(image:readbuf,system:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(image:readbuf,system:mutbuf)
  image_size:usize = buffer.len(image)
  image_min:usize = const() {"value":176}
  image_max:usize = const() {"value":65536}
  image_long:bool = compare.ge(image_size,image_min)
  image_short:bool = compare.le(image_size,image_max)
  image_ok:bool = bool.and(image_long,image_short)
  system_size:usize = buffer.len(system)
  system_wanted:usize = const() {"value":65600}
  system_ok:bool = compare.eq(system_size,system_wanted)
  shapes:bool = bool.and(image_ok,system_ok)
  branch shapes configuration(image,system) invalid()
block configuration(config_image:readbuf,config_system:mutbuf)
  header:readbuf = borrow.read(config_system)
  configured:bool = call(header) {"function":"boot_prepare_config"}
  _ = loan.end(header)
  branch configured cold(config_image,config_system) invalid()
block cold(cold_image:readbuf,cold_system:mutbuf)
  head_begin:usize = const() {"value":256}
  head_end:usize = const() {"value":4096}
  tail_begin:usize = const() {"value":8192}
  tail_end:usize = const() {"value":40960}
  head_empty:bool = call(cold_system,head_begin,head_end) {"function":"boot_prepare_empty"}
  tail_empty:bool = call(cold_system,tail_begin,tail_end) {"function":"boot_prepare_empty"}
  entirely_cold:bool = bool.and(head_empty,tail_empty)
  branch entirely_cold policy(cold_image,cold_system) busy()
block policy(policy_image:readbuf,policy_system:mutbuf)
  policy_at:usize = const() {"value":1280}
  policy_bytes:usize = const() {"value":128}
  policy_owner:mutbuf = borrow.mut_range(policy_system,policy_at,policy_bytes)
  policy_status:u64 = call(policy_image,policy_owner) {"function":"native_disk_init_brk_policy_boot_v1"}
  _ = loan.end(policy_owner)
  zero:u64 = const() {"value":0}
  policy_ok:bool = compare.eq(policy_status,zero)
  branch policy_ok publish(policy_image,policy_system) refused(policy_status)
block publish(publish_image:readbuf,publish_system:mutbuf)
  code_start_at:usize = const() {"value":80}
  code_size_at:usize = const() {"value":104}
  data_start_at:usize = const() {"value":136}
  data_size_at:usize = const() {"value":160}
  code_start:u64 = call(publish_image,code_start_at) {"function":"boot_prepare_read_word"}
  code_size:u64 = call(publish_image,code_size_at) {"function":"boot_prepare_read_word"}
  data_start:u64 = call(publish_image,data_start_at) {"function":"boot_prepare_read_word"}
  data_size:u64 = call(publish_image,data_size_at) {"function":"boot_prepare_read_word"}
  code_end:u64 = int.add.wrap(code_start,code_size)
  data_end:u64 = int.add.wrap(data_start,data_size)
  configured_system:readbuf = borrow.read(publish_system)
  ceiling_at:usize = const() {"value":232}
  ceiling:u64 = call(configured_system,ceiling_at) {"function":"boot_prepare_read_word"}
  _ = loan.end(configured_system)
  output_code_start:usize = const() {"value":1168}
  output_code_end:usize = const() {"value":1176}
  output_data_start:usize = const() {"value":1184}
  output_data_end:usize = const() {"value":1192}
  output_ceiling:usize = const() {"value":1200}
  wrote_code_start:u32 = call(publish_system,output_code_start,code_start) {"function":"boot_prepare_write_word"}
  wrote_code_end:u32 = call(publish_system,output_code_end,code_end) {"function":"boot_prepare_write_word"}
  wrote_data_start:u32 = call(publish_system,output_data_start,data_start) {"function":"boot_prepare_write_word"}
  wrote_data_end:u32 = call(publish_system,output_data_end,data_end) {"function":"boot_prepare_write_word"}
  wrote_ceiling:u32 = call(publish_system,output_ceiling,ceiling) {"function":"boot_prepare_write_word"}
  success:u64 = const() {"value":0}
  ret(success)
block invalid()
  shape_or_config_error:u64 = const() {"value":18446744073709551594}
  ret(shape_or_config_error)
block busy()
  not_cold:u64 = const() {"value":18446744073709551600}
  ret(not_cold)
block refused(status:u64)
  ret(status)
end
'''

def configuration_source():
    # The complete HKVMC002 image: only the three already bounded physical
    # addresses vary. Keep the comparison list independent of author.UPDATES.
    values = [3616443566396951368, 2, 1048576, ('end', 0),
              ('root', 0), ('root', 4096), ('root', 8192), ('root', 16384),
              ('base', 0), 40960, ('base', 32768), ('base', 36864),
              1075838976, 64, 12587008, 67108864,
              ('base', 40960), 12288, ('base', 53312), 12288,
              4096, 544, 4096, 752, 8736, 16928, 2048, 24576,
              1073774592, 1074036736, 5184, 0]
    lines = ['fn boot_prepare_config(state:readbuf) -> (bool) effects(read,trap) entry(start)',
             'block start(state:readbuf)']
    for name, offset in [('base', 64), ('root', 32), ('end', 24)]:
        lines += [f'  {name}_at:usize = const() {{"value":{offset}}}',
                  f'  {name}:u64 = call(state,{name}_at) {{"function":"boot_prepare_read_word"}}']
    lines += ['  geometry:bool = call(base,root,end) {"function":"boot_prepare_geometry"}',
              '  branch geometry word0(state,base,root,end) no()']
    for index, value in enumerate(values):
        prefix = f'w{index}_'
        arguments = ','.join(prefix+name for name in ('s','base','root','end'))
        lines += [f'block word{index}({prefix}s:readbuf,{prefix}base:u64,{prefix}root:u64,{prefix}end:u64)',
                  f'  {prefix}at:usize = const() {{"value":{index*8}}}',
                  f'  {prefix}actual:u64 = call({prefix}s,{prefix}at) {{"function":"boot_prepare_read_word"}}']
        if isinstance(value, tuple):
            lines += [f'  {prefix}delta:u64 = const() {{"value":{value[1]}}}',
                      f'  {prefix}expected:u64 = int.add.wrap({prefix}{value[0]},{prefix}delta)']
        else:
            lines += [f'  {prefix}expected:u64 = const() {{"value":{value}}}']
        destination = f'word{index+1}({arguments})' if index < 31 else 'yes()'
        lines += [f'  {prefix}matches:bool = compare.eq({prefix}actual,{prefix}expected)',
                  f'  branch {prefix}matches {destination} no()']
    lines += ['block yes()', '  accepted:bool = const() {"value":true}', '  ret(accepted)',
              'block no()', '  rejected:bool = const() {"value":false}', '  ret(rejected)', 'end', '']
    return '\n'.join(lines)

def generated(root=ROOT):
    root = Path(root)
    for path, digest in PINNED.items():
        assert hashlib.sha256((root/path).read_bytes()).hexdigest() == digest, path
    original = (root/'src/disk_init_anon_config_v1.hepta').read_bytes()
    helpers = b''.join(function(original, name) for name in
                      ('config_geometry', 'config_empty', 'config_read_word', 'config_write_word'))
    helpers = helpers.replace(b'config_', b'boot_prepare_')
    source = (ENTRY + configuration_source()).encode() + helpers
    assert len(re.findall(rb'^import ', source, re.M)) == 1
    assert source.count(b'{"function":"native_disk_init_brk_policy_boot_v1"}') == 1
    abi = dict(schema='heptakernel.disk-init-brk-boot-prepare.v1', export=EXPORT,
        parameters=['readbuf', 'mutbuf'], root_bytes=['accepted immutable ELF: 176..65536', 65600],
        register_words=4, result='u64', effects=['read', 'write', 'trap'],
        imports={PROVIDER:dict(parameters=['readbuf','mutbuf'],root_bytes=['same exact ELF root',128],
                              register_words=4,result='u64',effects=['read','write','trap'])},
        pinned=PINNED, source_sha256=hashlib.sha256(source).hexdigest(),
        writes=[[1168,40],[1280,128]], cold_zero_ranges=[[256,4096],[8192,40960]],
        ordering=['root shapes','complete HKVMC002 config and geometry','complete cold owner ranges',
                  'original policy provider with same immutable ELF','full-width status',
                  'ELF memory load ranges and configured byte ceiling'],
        failure_preservation='all roots unchanged under the pinned provider contract',
        lifetime='exclusive system owner and immutable accepted ELF held across complete call',
        scope=dict(ordinary_boot_metadata=True,actual_buffer_pointer_identity_proved=False,
                   accepted_ELF_custody_in_final_caller=False,physical_backend_calls=0,
                   privileged_instructions=0,syscall_route_installed=False,default_runtime_adopted=False))
    return {SOURCE:source, ABI:(json.dumps(abi,indent=2,sort_keys=True)+'\n').encode()}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    for path,raw in generated().items():
        if args.write:
            (ROOT/path).parent.mkdir(parents=True,exist_ok=True)
            (ROOT/path).write_bytes(raw)
        else:
            assert (ROOT/path).read_bytes()==raw,path
    print(json.dumps(dict(status='SOURCE_BOUND',files=[str(p) for p in generated()],native_calls=0)))

if __name__=='__main__':main()
