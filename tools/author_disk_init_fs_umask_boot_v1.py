#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the once-only, boot-owned singleton fs umask initialization."""
from __future__ import annotations
import argparse, hashlib, json, re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path('src/disk_init_fs_umask_boot_v1.hepta')
ABI = Path('compatibility/disk-init-fs-umask-boot-v1-abi.json')
HELPER = Path('src/fs_umask_frame_v1.hepta')
HELPER_SHA = '6c04d88d88fe2c81a0755ada04db65a9c959c38cdf8876d7bb00ff709e88dce9'
EXPORT = 'native_disk_init_fs_umask_boot_v1'
OWNER_AT, OWNER_BYTES = 119040, 64
ADAPTER_AT, ADAPTER_BYTES = 119104, 112
RESERVED_END = ADAPTER_AT + ADAPTER_BYTES
MAGIC = int.from_bytes(b'HIAUMK01', 'little')
MASK = (1 << 64) - 1
sha = lambda raw: hashlib.sha256(raw).hexdigest()

PREFIX = '''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_disk_init_fs_umask_boot_v1)
fn native_disk_init_fs_umask_boot_v1(owner:mutbuf,adapter:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(owner:mutbuf,adapter:mutbuf)
  owner_size:usize = buffer.len(owner)
  wanted_owner:usize = const() {"value":64}
  owner_shape:bool = compare.eq(owner_size,wanted_owner)
  adapter_size:usize = buffer.len(adapter)
  wanted_adapter:usize = const() {"value":112}
  adapter_shape:bool = compare.eq(adapter_size,wanted_adapter)
  shapes:bool = bool.and(owner_shape,adapter_shape)
  branch shapes owner_empty(owner,adapter) invalid()
block owner_empty(empty_owner:mutbuf,pending_adapter:mutbuf)
  owner_zero:bool = call(empty_owner) {"function":"fs_boot_all_zero"}
  branch owner_zero adapter_empty(empty_owner,pending_adapter) busy()
block adapter_empty(pending_owner:mutbuf,empty_adapter:mutbuf)
  adapter_zero:bool = call(empty_adapter) {"function":"fs_boot_all_zero"}
  branch adapter_zero publish(pending_owner,empty_adapter) busy()
block publish(new_owner:mutbuf,new_adapter:mutbuf)
'''
SUFFIX = '''  success:u64 = const() {"value":0}
  ret(success)
block invalid()
  shape_error:u64 = const() {"value":18446744073709551594}
  ret(shape_error)
block busy()
  initialized_or_dirty:u64 = const() {"value":18446744073709551600}
  ret(initialized_or_dirty)
end
fn fs_boot_all_zero(bytes:mutbuf) -> (bool) effects(read,trap) entry(start)
block start(bytes:mutbuf)
  first:usize = const() {"value":0}
  length:usize = buffer.len(bytes)
  jump loop(bytes,first,length)
block loop(loop_bytes:mutbuf,index:usize,limit:usize)
  more:bool = compare.lt(index,limit)
  branch more byte(loop_bytes,index,limit) yes()
block byte(byte_bytes:mutbuf,at:usize,byte_limit:usize)
  value:u8 = buffer.load(byte_bytes,at)
  zero:u8 = const() {"value":0}
  empty:bool = compare.eq(value,zero)
  branch empty next(byte_bytes,at,byte_limit) no()
block next(next_bytes:mutbuf,old_at:usize,next_limit:usize)
  one:usize = const() {"value":1}
  after:usize = int.add.wrap(old_at,one)
  jump loop(next_bytes,after,next_limit)
block yes()
  all_empty:bool = const() {"value":true}
  ret(all_empty)
block no()
  dirty:bool = const() {"value":false}
  ret(dirty)
end
'''

def generated(root=ROOT):
    root = Path(root)
    raw = (root / HELPER).read_bytes()
    assert sha(raw) == HELPER_SHA
    found = re.findall(rb'(?ms)^fn umf_write\(.*?^end\n', raw)
    assert len(found) == 1
    helper = found[0].replace(b'fn umf_write(', b'fn fs_boot_write(', 1)
    stores = []
    fields = [('new_owner', offset, value) for offset, value in
              ((8, 1), (16, 1), (24, 1), (32, 1), (40, 0o22))]
    fields += [('new_adapter', offset, 1) for offset in (0, 8, 16, 24)]
    fields += [('new_owner', 0, MAGIC)]
    for index, (target, offset, value) in enumerate(fields):
        stores += [f'  at_{index}:usize = const() {{"value":{offset}}}',
                   f'  value_{index}:u64 = const() {{"value":{value}}}',
                   f'  stored_{index}:u32 = call({target},at_{index},value_{index}) {{"function":"fs_boot_write"}}']
    source = (PREFIX + '\n'.join(stores) + '\n' + SUFFIX).encode() + helper
    contract = dict(schema='heptakernel.disk-init-fs-umask-boot-abi.v1',
        source=str(SOURCE), source_sha256=sha(source), export=EXPORT,
        profile='hepta.hia.program.disjoint.v1', parameters=['mutbuf', 'mutbuf'],
        root_bytes=[64, 112], result='u64', effects=['read', 'write', 'trap'],
        machine_argument_words=4,
        runtime_regions=dict(owner=[OWNER_AT, OWNER_BYTES], adapter=[ADAPTER_AT, ADAPTER_BYTES],
                             reserved=[OWNER_AT, RESERVED_END - OWNER_AT], context_bytes=122880),
        initialization=dict(all_176_bytes_zero_before_first_write=True,
            owner_words=[str(MAGIC), '1', '1', '1', '1', '18', '0', '0'],
            adapter_words=['1', '1', '1', '1'] + ['0'] * 10,
            magic_written_last=True, bytewise_stores_are_not_atomic=True,
            initial_mask_octal='0022', identity='one unique boot-owned fs context, not a PID lookup',
            no_reset_or_reuse=True, opaque_owner_bytes_preserved=True, adapter_scratch_preserved=True),
        statuses=dict(success=0, shape=str(MASK - 21), nonzero_or_reinitialization=str(MASK - 15),
                      all_refusals_preserve_complete_roots=True),
        helper=dict(source=str(HELPER), source_sha256=HELPER_SHA,
                    original_function='umf_write', output_function='fs_boot_write',
                    definition_name_only_changed=True, original_sha256=sha(found[0]), output_sha256=sha(helper)),
        caller_contract=['Both roots are the declared resident, disjoint, protected allocations in the actual runtime image.',
            'The sole initial process owns this fs instance for its complete boot lifetime; no sharing, reset or recycling occurs.',
            'The exact boot caller must execute this initializer once before first user entry and fail-stop on nonzero status.',
            'Single-active-entry BSP custody excludes concurrent access and asynchronous observers of these bytes.',
            'Zero values or context-id equality alone do not authenticate a caller or actual root address.'],
        integration=dict(boot_transport_implemented_here=False, current_task_acquisition=False,
            general_current_fs=False, fork_clone_unshare=False, file_creation_permissions=False,
            default_runtime_adopted=False, full_linux_acceptance='HOLD'))
    return source, (json.dumps(contract, indent=2, sort_keys=True) + '\n').encode()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--check', action='store_true')
    args = p.parse_args(); source, abi = generated()
    for path, raw in ((SOURCE, source), (ABI, abi)):
        if args.check: assert (ROOT / path).read_bytes() == raw, path
        else: (ROOT / path).write_bytes(raw)
    print(json.dumps(dict(status='SOURCE_CHECK_PASS', source=str(SOURCE), source_sha256=sha(source),
                         abi_sha256=sha(abi), native_calls=0)))

if __name__ == '__main__': main()
