#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministically author the normal x86-64 uname stable-snapshot component."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('uname authoring requires assertions')
ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT/'tools/author_task_rusage_values.py'
BUILDER_SHA256 = 'ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3'
assert hashlib.sha256(BUILDER.read_bytes()).hexdigest() == BUILDER_SHA256
sys.path.insert(0, str(ROOT/'tools'))
from author_task_rusage_values import Function, HELPERS

SOURCE = ROOT/'src/x86_uname64.hepta'
ABI = ROOT/'compatibility/native-uname64-abi.json'
EXPORT = 'native_uname64'
PROFILE = 'hepta.hia.program.disjoint.v1'
FIELDS = ('sysname', 'nodename', 'release', 'version', 'machine', 'domainname')
COMMIT = '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
PRIMARY = (
    ('tests/linux_reference/uname_locked/include/uapi/linux/utsname.h',
     'include/uapi/linux/utsname.h', 684,
     'e6a7aeffebf22a2d74b5e671ab5ff8bb99b0655cefb544bfca0acc22aa396c2a',
     'c99edc66253620ebaf7999e30c96841c3d6b9d65'),
    ('tests/linux_reference/getrusage_values_locked/kernel/sys.c',
     'kernel/sys.c', 74599,
     'bfe454bcaac293a9ffc64947bde56916624b573caafe0e90f7ae45269c55122e',
     '755bfa5ccd92c632298a84954e79e662cef0e442'),
    ('tests/linux_reference/preadv_locked/arch/x86/entry/syscalls/syscall_64.tbl',
     'arch/x86/entry/syscalls/syscall_64.tbl', 15906,
     '37794e7f9eb8dde12f95257c9414b0255fb008a8767be010b77717379aaa37c2', None),
)
ZERO_TAIL = r'''fn uname_zero_tail(bytes:readbuf,offset:u64,length:u64) -> (bool) effects(read,trap) entry(start)
block start(bytes:readbuf,offset:u64,length:u64)
  first:u64 = const() {"value":0}
  jump loop(bytes,offset,length,first)
block loop(loop_bytes:readbuf,loop_offset:u64,loop_length:u64,loop_index:u64)
  remaining:bool = compare.lt(loop_index,loop_length)
  branch remaining read(loop_bytes,loop_offset,loop_length,loop_index) accepted()
block read(read_bytes:readbuf,read_offset:u64,read_length:u64,read_index:u64)
  position:u64 = int.add.wrap(read_offset,read_index)
  index:usize = int.cast(position) {"mode":"wrap"}
  octet:u8 = buffer.load(read_bytes,index)
  zero:u8 = const() {"value":0}
  matches:bool = compare.eq(octet,zero)
  branch matches next(read_bytes,read_offset,read_length,read_index) rejected()
block next(next_bytes:readbuf,next_offset:u64,next_length:u64,next_index:u64)
  one:u64 = const() {"value":1}
  following:u64 = int.add.wrap(next_index,one)
  jump loop(next_bytes,next_offset,next_length,following)
block accepted()
  yes:bool = const() {"value":true}
  ret(yes)
block rejected()
  no:bool = const() {"value":false}
  ret(no)
end
'''
COPY = r'''fn uname_copy65(source:readbuf,destination:mutbuf,field:u64,output:u64) -> (u32) effects(read,write,trap) entry(start)
block start(source:readbuf,destination:mutbuf,field:u64,output:u64)
  first:u64 = const() {"value":0}
  jump loop(source,destination,field,output,first)
block loop(loop_source:readbuf,loop_destination:mutbuf,loop_field:u64,loop_output:u64,loop_index:u64)
  width:u64 = const() {"value":65}
  remaining:bool = compare.lt(loop_index,width)
  branch remaining byte(loop_source,loop_destination,loop_field,loop_output,loop_index) done()
block byte(byte_source:readbuf,byte_destination:mutbuf,byte_field:u64,byte_output:u64,byte_index:u64)
  from_position:u64 = int.add.wrap(byte_field,byte_index)
  from_index:usize = int.cast(from_position) {"mode":"wrap"}
  octet:u8 = buffer.load(byte_source,from_index)
  to_position:u64 = int.add.wrap(byte_output,byte_index)
  to_index:usize = int.cast(to_position) {"mode":"wrap"}
  _ = buffer.store(byte_destination,to_index,octet)
  one:u64 = const() {"value":1}
  following:u64 = int.add.wrap(byte_index,one)
  jump loop(byte_source,byte_destination,byte_field,byte_output,following)
block done()
  okay:u32 = const() {"value":0}
  ret(okay)
end
'''


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def source():
    roots = (('saved', 'readbuf'), ('uts', 'readbuf'), ('user', 'mutbuf'))
    f = Function(EXPORT, roots)
    checks = []
    for (name, _), size in zip(roots, (128, 390, 4096), strict=True):
        length = f.op('buffer.len', 'usize', (name,))
        checks.append(f.op('compare.eq', 'bool', (length, f.const(size, 'usize'))))
    f.branch(f.all(checks), 'number', ('saved', 'uts', 'user'), 'invalid')

    f.block('number', (('number_saved', 'readbuf'), ('number_uts', 'readbuf'), ('number_user', 'mutbuf')))
    raw_number = f.read('number_saved', 0)
    number = f.op('bit.and', 'u64', (raw_number, f.const(0xffffffff)))
    matches = f.op('compare.eq', 'bool', (number, f.const(63)))
    f.branch(matches, 'terminators', ('number_saved', 'number_uts', 'number_user'), 'unknown')

    f.block('terminators', (('term_saved', 'readbuf'), ('term_uts', 'readbuf'), ('term_user', 'mutbuf')))
    terminated = []
    for index in range(6):
        octet = f.op('buffer.load', 'u8', ('term_uts', f.const(index * 65 + 64, 'usize')))
        terminated.append(f.op('compare.eq', 'bool', (octet, f.const(0, 'u8'))))
    f.branch(f.all(terminated), 'identity', ('term_saved', 'term_uts', 'term_user'), 'invalid')

    f.block('identity', (('identity_saved', 'readbuf'), ('identity_uts', 'readbuf'), ('identity_user', 'mutbuf')))
    checks = []
    for at, prefix in ((0, b'Linux'), (260, b'x86_64')):
        word = f.read('identity_uts', at)
        wanted = int.from_bytes(prefix.ljust(8, b'\0'), 'little')
        checks.append(f.op('compare.eq', 'bool', (word, f.const(wanted))))
        checks.append(f.call('uname_zero_tail', 'bool', 'identity_uts', f.const(at + 8), f.const(57)))
    f.branch(f.all(checks), 'address', ('identity_saved', 'identity_uts', 'identity_user'), 'invalid')

    f.block('address', (('address_saved', 'readbuf'), ('address_uts', 'readbuf'), ('address_user', 'mutbuf')))
    pointer = f.read('address_saved', 24)
    low = f.op('compare.ge', 'bool', (pointer, f.const(0x600000)))
    high = f.op('compare.le', 'bool', (pointer, f.const(0x601000 - 390)))
    f.branch(f.all((low, high)), 'publish', ('address_uts', 'address_user', pointer), 'fault')

    f.block('publish', (('publish_uts', 'readbuf'), ('publish_user', 'mutbuf'), ('publish_pointer', 'u64')))
    delta = f.op('int.sub.wrap', 'u64', ('publish_pointer', f.const(0x600000)))
    for index, _field in enumerate(FIELDS):
        field = f.const(index * 65)
        target = f.op('int.add.wrap', 'u64', (delta, field))
        f.call('uname_copy65', 'u32', 'publish_uts', 'publish_user', field, target)
    f.ret(f.const(0))
    for name, error in (('invalid', -22), ('unknown', -38), ('fault', -14)):
        f.block(name)
        f.ret(f.const(error & ((1 << 64) - 1)))
    reader = HELPERS.split('fn rr_write64', 1)[0].replace('rr_read64', 'uname_read64')
    body = f.finish().replace('"rr_read64"', '"uname_read64"')
    return (f'hia-asm.v1 {PROFILE} selfhost_elf\nexports({EXPORT})\n' + body + reader + ZERO_TAIL + COPY).encode()


def primary_sources():
    rows = []
    for relative, upstream, size, digest, blob in PRIMARY:
        raw = (ROOT/relative).read_bytes()
        assert len(raw) == size and sha(raw) == digest, relative
        actual_blob = hashlib.sha1(('blob ' + str(len(raw)) + '\0').encode() + raw).hexdigest()
        assert blob is None or actual_blob == blob, relative
        rows.append(dict(path=relative, upstream_path=upstream, repository='gregkh/linux',
                         commit=COMMIT, bytes=size, sha256=digest, git_blob=actual_blob))
    lock = json.loads((ROOT/'compatibility/linux-source-lock.json').read_bytes())
    assert lock['linux']['commit'] == COMMIT
    return rows


def contract():
    raw = source()
    return dict(schema='heptakernel.native-uname64-abi.v1',
        source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(raw), export=EXPORT, profile=PROFILE,
        author_builder=dict(path=str(BUILDER.relative_to(ROOT)), sha256=BUILDER_SHA256),
        arguments=['saved:readbuf', 'uts:readbuf', 'user:mutbuf'], root_bytes=[128,390,4096],
        result='u64', effects=['read','write','trap'], effect_mask=14, scalar_register_words=6,
        machine_arguments=['rdi=saved.address','rsi=saved.length','rdx=uts.address','rcx=uts.length',
                           'r8=user.address','r9=user.length'],
        machine_result='rax=raw u64 syscall result', register_offsets=dict(number=0, output=24),
        syscall=63, syscall_number_low32=True, pointer_bits=64, unrelated_registers_ignored=True,
        uts=dict(bytes=390, field_bytes=65, fields=[dict(name=name, offset=index*65, bytes=65,
                 terminal_nul=index*65+64) for index,name in enumerate(FIELDS)],
                 normal_sysname='Linux', normal_machine='x86_64',
                 sysname_machine_padding_zero=True, other_fields_are_opaque_bytes=True,
                 embedded_nul_and_nonzero_tail_preserved=True, complete_record_copied=True),
        output=dict(virtual_base=0x600000, virtual_end=0x601000, bytes=390,
                    last_valid_address=0x601000-390,
                    bounds_method='base <= pointer <= end - 390; no pointer-plus-length arithmetic',
                    success_changes_only_interval=True, all_prechecks_before_first_write=True),
        statuses=dict(success=0, wrong_root_extent=-22, invalid_snapshot=-22,
                      unsupported_syscall=-38, output_range_fault=-14),
        precedence=['exact root extents','low32 syscall 63','all six field terminators',
                    'normal Linux/x86_64 identity','complete full64 output interval','six fixed 65-byte copies'],
        caller_preconditions=dict(accessible_roots=True, nonaliasing_roots=True,
            exclusive_stable_snapshot=True, actual_current_uts_snapshot_supplied=True,
            normal_native_x86_64_personality=True),
        refusal_preserves_all_roots=True, success_preserves_saved_and_uts=True,
        expected_native_record=dict(kind=2, parameters=[6,6,7], result=1, effects=14,
                                    register_words=6, calls=0, contract=1),
        closed_graph=dict(objects=1,abi_records=1,imports=0,rel32_calls=0,native_gate_capacity=24,ordinary_contract=1),
        primary_sources=primary_sources(),
        shape=dict(functions=len(re.findall(rb'^fn ',raw,re.M)),
                   blocks=len(re.findall(rb'^block ',raw,re.M)),
                   operation_and_terminator_lines=len(re.findall(rb'^  ',raw,re.M)),source_bytes=len(raw)),
        scope=dict(stable_snapshot_component=True, namespace_authority_authenticated=False,
            uts_namespace_mutation=False, uname26=False, compat_machine_override=False,
            host_pointers_in_hia=False, actual_user_memory_transport=False,
            linux_efault_atomicity_claimed=False, runtime_integrated=False, guest_qualified=False),
        runtime_qualified=False, full_linux_acceptance='HOLD')


def check():
    wanted = source(), encoded(contract())
    for path, raw in zip((SOURCE,ABI), wanted, strict=True):
        if not path.is_file() or path.read_bytes() != raw:
            raise ValueError(str(path.relative_to(ROOT)) + ' differs from deterministic author output')
    return contract()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if args.write:
        for path, raw in ((SOURCE,source()), (ABI,encoded(contract()))):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
    result = check()
    print(json.dumps(dict(status='SOURCE_TEXT_MATCH', source_sha256=result['source_sha256'],
                         abi_sha256=sha(ABI.read_bytes()), native_calls=0, **result['shape']),sort_keys=True))


if __name__ == '__main__':
    main()
