#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the bounded normalized-path open owner from its frozen predecessor."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PREDECESSOR = ROOT / 'src/x86_vfs_open_syscalls.hepta'
PREDECESSOR_SHA256 = 'fe18eec5c5e954fa87621171308a7ff2ee3192adcbef8d0ecf1e0b24d35ec635'
SOURCE = ROOT / 'src/x86_vfs_open_normalized.hepta'
ABI = ROOT / 'compatibility/native-vfs-open-normalized-abi.json'
EXPORT = 'vfs_open_syscalls'
CORE_HEADER = b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf\n'
LINK_HEADER = b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(vfs_open_syscalls)\n'

PREFLIGHT = '''block path_flags(path_flags_q:readbuf,path_flags_u:mutbuf,path_flags_s:mutbuf,path_flags_exec:bool)
  path_flags_at:u64 = const() {"value":40}
  path_flags_raw:u64 = call(path_flags_q,path_flags_at) {"function":"op_request_at"}
  path_flags_forbidden:u64 = const() {"value":65600}
  path_flags_selected:u64 = bit.and(path_flags_raw,path_flags_forbidden)
  path_flags_invalid:bool = compare.eq(path_flags_selected,path_flags_forbidden)
  branch path_flags_invalid invalid() capture(path_flags_q,path_flags_u,path_flags_s,path_flags_exec)
'''

RESOLVER = '''fn op_resolve(start_q:readbuf,start_u:mutbuf,start_length:u64) -> (u64) effects(read,trap) entry(start)
block start(start_q:readbuf,start_u:mutbuf,start_length:u64)
  start_at:u64 = const() {"value":32}
  start_pointer:u64 = call(start_q,start_at) {"function":"op_request_at"}
  start_base:u64 = const() {"value":6291456}
  start_offset:u64 = int.sub.wrap(start_pointer,start_base)
  start_index:usize = int.cast(start_offset) {"mode":"wrap"}
  start_first:u8 = buffer.load(start_u,start_index)
  start_slash:u8 = const() {"value":47}
  start_absolute:bool = compare.eq(start_first,start_slash)
  branch start_absolute leading(start_q,start_u,start_offset,start_length) relative(start_q,start_u,start_offset,start_length)
block leading(leading_q:readbuf,leading_u:mutbuf,leading_offset:u64,leading_length:u64)
  leading_zero:u64 = const() {"value":0}
  leading_nonempty:bool = compare.ne(leading_length,leading_zero)
  branch leading_nonempty leading_byte(leading_q,leading_u,leading_offset,leading_length) unsupported()
block leading_byte(leading_byte_q:readbuf,leading_byte_u:mutbuf,leading_byte_offset:u64,leading_byte_length:u64)
  leading_byte_index:usize = int.cast(leading_byte_offset) {"mode":"wrap"}
  leading_byte_value:u8 = buffer.load(leading_byte_u,leading_byte_index)
  leading_byte_slash:u8 = const() {"value":47}
  leading_byte_skip:bool = compare.eq(leading_byte_value,leading_byte_slash)
  leading_byte_one:u64 = const() {"value":1}
  leading_byte_next:u64 = int.add.wrap(leading_byte_offset,leading_byte_one)
  leading_byte_shorter:u64 = int.sub.wrap(leading_byte_length,leading_byte_one)
  branch leading_byte_skip leading(leading_byte_q,leading_byte_u,leading_byte_next,leading_byte_shorter) component(leading_byte_q,leading_byte_u,leading_byte_offset,leading_byte_length)
block relative(relative_q:readbuf,relative_u:mutbuf,relative_offset:u64,relative_length:u64)
  relative_at:u64 = const() {"value":24}
  relative_raw:u64 = call(relative_q,relative_at) {"function":"op_request_at"}
  relative_mask:u64 = const() {"value":4294967295}
  relative_dirfd:u64 = bit.and(relative_raw,relative_mask)
  relative_cwd:u64 = const() {"value":4294967196}
  relative_good:bool = compare.eq(relative_dirfd,relative_cwd)
  branch relative_good component(relative_q,relative_u,relative_offset,relative_length) unsupported()
block component(component_q:readbuf,component_u:mutbuf,component_offset:u64,component_length:u64)
  component_first:u64 = const() {"value":0}
  jump scan(component_q,component_u,component_offset,component_length,component_first)
block scan(scan_q:readbuf,scan_u:mutbuf,scan_offset:u64,scan_length:u64,scan_index:u64)
  scan_more:bool = compare.lt(scan_index,scan_length)
  scan_no:bool = const() {"value":false}
  branch scan_more scan_byte(scan_q,scan_u,scan_offset,scan_length,scan_index) admit(scan_q,scan_u,scan_offset,scan_index,scan_no)
block scan_byte(scan_byte_q:readbuf,scan_byte_u:mutbuf,scan_byte_offset:u64,scan_byte_length:u64,scan_byte_index:u64)
  scan_byte_address:u64 = int.add.wrap(scan_byte_offset,scan_byte_index)
  scan_byte_at:usize = int.cast(scan_byte_address) {"mode":"wrap"}
  scan_byte_value:u8 = buffer.load(scan_byte_u,scan_byte_at)
  scan_byte_slash:u8 = const() {"value":47}
  scan_byte_separator:bool = compare.eq(scan_byte_value,scan_byte_slash)
  scan_byte_one:u64 = const() {"value":1}
  scan_byte_next:u64 = int.add.wrap(scan_byte_index,scan_byte_one)
  scan_byte_yes:bool = const() {"value":true}
  branch scan_byte_separator admit(scan_byte_q,scan_byte_u,scan_byte_offset,scan_byte_index,scan_byte_yes) scan(scan_byte_q,scan_byte_u,scan_byte_offset,scan_byte_length,scan_byte_next)
block admit(admit_q:readbuf,admit_u:mutbuf,admit_offset:u64,admit_length:u64,admit_separator:bool)
  admit_zero:u64 = const() {"value":0}
  admit_nonempty:bool = compare.ne(admit_length,admit_zero)
  admit_supported:bool = call(admit_u,admit_offset,admit_length) {"function":"op_component_supported"}
  admit_good:bool = bool.and(admit_nonempty,admit_supported)
  branch admit_good resolve(admit_q,admit_u,admit_offset,admit_length,admit_separator) unsupported()
block resolve(resolve_q:readbuf,resolve_u:mutbuf,resolve_offset:u64,resolve_length:u64,resolve_separator:bool)
  resolve_inode:u64 = call(resolve_q,resolve_u,resolve_offset,resolve_length) {"function":"op_lookup_component"}
  resolve_high:u64 = const() {"value":9223372036854775808}
  resolve_failed:bool = compare.ge(resolve_inode,resolve_high)
  branch resolve_failed returned(resolve_inode) directory_flag(resolve_q,resolve_inode,resolve_separator)
block directory_flag(directory_flag_q:readbuf,directory_flag_inode:u64,directory_flag_separator:bool)
  directory_flag_at:u64 = const() {"value":40}
  directory_flag_raw:u64 = call(directory_flag_q,directory_flag_at) {"function":"op_request_at"}
  directory_flag_bit:u64 = const() {"value":65536}
  directory_flag_selected:u64 = bit.and(directory_flag_raw,directory_flag_bit)
  directory_flag_zero:u64 = const() {"value":0}
  directory_flag_requested:bool = compare.ne(directory_flag_selected,directory_flag_zero)
  directory_flag_needed:bool = bool.or(directory_flag_separator,directory_flag_requested)
  branch directory_flag_needed not_directory() returned(directory_flag_inode)
block returned(returned_value:u64)
  ret(returned_value)
block not_directory()
  not_directory_value:u64 = const() {"value":18446744073709551596}
  ret(not_directory_value)
block unsupported()
  unsupported_value:u64 = const() {"value":18446744073709551521}
  ret(unsupported_value)
end
'''


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def bodies(raw):
    return {name.decode(): body for body, name in re.findall(
        rb'^(fn ([A-Za-z_0-9]+)\(.*?^end\n)', raw, re.M | re.S)}


def once(raw, old, new):
    if raw.count(old) != 1:
        raise ValueError('predecessor replacement is not unique')
    return raw.replace(old, new, 1)


def compose():
    original = PREDECESSOR.read_bytes()
    if sha(original) != PREDECESSOR_SHA256:
        raise ValueError('frozen predecessor changed; explicit requalification required')
    parts = bodies(original)
    resolver = parts['op_resolve']
    lookup = resolver[resolver.index(b'block lookup('):resolver.index(b'block unsupported()')]
    helper = (b'fn op_lookup_component(lookup_start_q:readbuf,lookup_start_u:mutbuf,lookup_start_offset:u64,lookup_start_length:u64) -> (u64) effects(read,trap) entry(start)\n'
              b'block start(lookup_start_q:readbuf,lookup_start_u:mutbuf,lookup_start_offset:u64,lookup_start_length:u64)\n'
              b'  lookup_start_zero:u64 = const() {"value":0}\n'
              b'  jump lookup(lookup_start_q,lookup_start_u,lookup_start_offset,lookup_start_length,lookup_start_zero)\n' + lookup + b'end\n')
    source = once(original, resolver, RESOLVER.encode() + helper)
    source = once(source,
        b'  branch number_allowed capture(number_q,number_u,number_s,number_exec) unknown()\n',
        b'  branch number_allowed path_flags(number_q,number_u,number_s,number_exec) unknown()\n' + PREFLIGHT.encode())
    source = once(source, b'supported_mask:u64 = const() {"value":525827}',
                  b'supported_mask:u64 = const() {"value":591363}')
    retained = {name: sha(body) for name, body in parts.items()
                if name not in ('vfs_open_syscalls', 'op_resolve')}
    after = bodies(source)
    if any(after[name] != parts[name] for name in retained):
        raise ValueError('unchanged predecessor helper differs')
    linked = LINK_HEADER + source[len(CORE_HEADER):]
    contract = dict(
        schema='heptakernel.native-vfs-open-normalized-abi.v1',
        source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(source),
        predecessor=dict(path=str(PREDECESSOR.relative_to(ROOT)), sha256=PREDECESSOR_SHA256),
        profile='hepta.hia.program.v8', linked_profile='hepta.hia.program.link-views.v1',
        linked_source_sha256=sha(linked), export=EXPORT,
        parameters=['readbuf','mutbuf','mutbuf'], result='u32', effects=['read','write','trap'],
        root_bytes=[224,4096,[8992,9024]], raw_machine_arguments=6,
        source_derivation=dict(unchanged_functions=retained, lookup_blocks_sha256=sha(lookup),
            replaced_functions=['vfs_open_syscalls','op_resolve'],
            added_functions=['op_lookup_component'], no_external_imports=True),
        syscalls=[257], number_full64=True, flags_low32=True, dirfd_low32=True,
        pathname_full64=True, fixed_user_base=0x600000, maximum_pathname_bytes=63,
        path=dict(repeated_leading_slashes=True, regular_file_suffix_errno=-20,
            missing_first_component_errno=-2, dots_and_dotdot='unsupported',
            root_only_path='unsupported', relative_dirfd='AT_FDCWD only',
            dynamic_namespace_rows=2, directory_traversal=False, symlinks=False),
        flags=dict(supported_mask=591363, directory=65536, create=64,
            directory_regular_file_errno=-20, create_directory_errno=-22,
            create_directory_before_payload_or_allocation=True,
            standalone_create='EOPNOTSUPP; no file creation'),
        unchanged=['native namespace/FD/OFD/inode validation','allocation and generation checks',
            'exclusive state ownership','executable pin','O_TRUNC and publication',
            'all refusal paths preserve complete user and canonical roots'],
        linked_selection='explicit full-graph replacement with unchanged ABI and new source/object identities',
        runtime_default_selected=False, guest_qualified=False, full_linux_acceptance='HOLD')
    return source, contract


def check():
    source, contract = compose()
    if SOURCE.read_bytes() != source or ABI.read_bytes() != encoded(contract):
        raise ValueError('normalized open source or ABI differs from deterministic derivation')
    return contract


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    source, contract = compose()
    if args.check:
        check()
    else:
        SOURCE.write_bytes(source)
        ABI.write_bytes(encoded(contract))
    print(json.dumps(dict(status='PASS',check_only=args.check,
                         source_sha256=contract['source_sha256'],
                         retained_functions=len(contract['source_derivation']['unchanged_functions']),
                         native_calls=0,guest_boots=0)))


if __name__ == '__main__':
    main()
