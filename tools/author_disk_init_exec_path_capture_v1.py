#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author owned exec pathname selection into the retained capture/prepare binding.

Only HIA source is authored here. The existing owned-copy planner/terminal and
resident pathname owner remain real external providers. The complete original
argv/env capture owner is retained under private names in the same object.
The output prefix is the unchanged capture-prepare input, not a live exec commit.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Exec pathname authoring requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from author_disk_init_production_exec_capture_v1 import Text
from author_disk_init_usercopy_frame import unique_block_parameters

SOURCE = ROOT / 'src/disk_init_exec_path_capture_v1.hepta'
ABI = ROOT / 'compatibility/disk-init-exec-path-capture-v1-abi.json'
EXPORT = 'native_disk_init_exec_path_capture_v1'
PROFILE = 'hepta.hia.program.userviews.v1'
RAW_BYTES, CONTEXT_BYTES, OWNER_BYTES = 160, 122880, 65600
RAW_AT, CONTEXT_AT, CAPTURE_AT = 0, 160, 123040
CAPTURE_BYTES, BINDING_BYTES, WORK_BYTES = 8768, 131848, 132096
SELECT_AT, EXPECTED_GENERATION_AT = 131808, 131840
PATH_AT, PATH_BYTES, HEADER_AT, HEADER_BYTES = 131848, 64, 131912, 184
NAMESPACE_AT, NAMESPACE_BYTES, STATE_AT, STATE_BYTES = 65600, 96, 70112, 9024
COPY_STAGE_AT, COPY_STAGE_BYTES = CAPTURE_AT + 4672, 4096
STAT_REQUEST_AT, STAT_REQUEST_BYTES, STAT_OUTPUT_AT = CAPTURE_AT, 224, COPY_STAGE_AT + 128
LEGACY_BASE = 0x600000
MAGIC = int.from_bytes(b'HKXPC001', 'little')
CAPTURE_MAGIC = int.from_bytes(b'HKXAC001', 'little')
U64 = (1 << 64) - 1
PINS = {
    'src/disk_init_production_exec_capture_v1.hepta': 'de2d19a878a4c5e576de42125bcd50351c839fdb7133eddf3a9070a0c08b9e7d',
    'src/disk_init_exec_capture_prepare_v1.hepta': '684c63c39cd4b82345ba5a9c279d69ab539d73f7e003f07bf0ba3de3aead6264',
    'src/x86_vfs_path_stat_root.hepta': '713f3e3089bbb64365b2909c1d1a3263faed00908312144a2cc43f102357a5b4',
    'tools/author_disk_init_production_exec_capture_v1.py': '2766885a6ad058d49f927904298bbd7213ae5afab5a837ac42540541f7c4e075',
    'tools/author_disk_init_usercopy_frame.py': '90e0a6a70c9cab334b491cca9602dc38984cfd55f39f7688ceb52d65fbdd40b5',
    'tools/author_disk_init_vm_frame.py': '35a21a46810d14ec2735ea1dce15a4ade87994bbd7e411557063e8f8a314c679',
}
IMPORTS = {
    'native_disk_init_usercopy_plan': ('readbuf,readbuf,mutbuf', 'u64', 'read,write,trap'),
    'native_disk_init_usercopy': ('readbuf,readbuf,mutbuf', 'u64', 'privilege,read,write,trap'),
    'native_vfs_path_stat_root': ('readbuf,mutbuf,readbuf', 'u64', 'read,write,trap'),
}
RETAINED = {
    'native_disk_init_production_exec_capture_v1': 'epc_owned_capture',
    **{name: 'epc_owned_' + name.removeprefix('cap_')
       for name in ('cap_copy', 'cap_vector', 'cap_read', 'cap_word', 'cap_put',
                    'cap_snapshot', 'cap_string_size', 'cap_save_string')},
}
HEADER = {
    'magic': 0, 'version': 8, 'work_bytes': 16, 'binding_bytes': 24,
    'pathname_address': 32, 'requested_path_bytes': 40, 'copied_prefix_bytes': 48,
    'terminated_path_bytes': 56, 'owner_generation': 64, 'expected_exec_epoch': 72,
    'candidate_inode': 80, 'candidate_inode_epoch': 88, 'path_copy_status': 96,
    'path_stat_status': 104, 'vector_capture_status': 112, 'stage': 120,
    'path_transfer_calls': 128, 'raw_bytes': 136, 'context_bytes': 144,
    'path_snapshot_bytes': 152, 'ready_flags': 160, 'reserved_zero_0': 168,
    'reserved_zero_1': 176,
}
sha = lambda raw: hashlib.sha256(raw).hexdigest()
encoded = lambda value: (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def function(source, name):
    matches = re.findall(rb'^fn ' + name.encode() + rb'\([\s\S]*?^end\n', source, re.M)
    require(len(matches) == 1, 'Expected one complete function: ' + name)
    return matches[0]


def rename(source, names):
    for old, new in names.items():
        source = source.replace(('fn ' + old + '(').encode(), ('fn ' + new + '(').encode())
        source = source.replace(('"function":"' + old + '"').encode(), ('"function":"' + new + '"').encode())
    return source


def begin(name, arguments, result='u64', effects='read,write,trap'):
    t = Text()
    t.line('fn ' + name + '(' + arguments + ') -> (' + result + ') effects(' + effects + ') entry(start)')
    t.line('block start(' + arguments + ')')
    return t


def end(t):
    t.line('end')
    return t.text()


def ret_error(t, errno):
    t.returned(t.c((-errno) & U64, 'u64'))


def equal(t, left, right):
    return t.op('bool', 'compare.eq', left, right)


def zero(t, root, at, size):
    t.line('  _ = buffer.fill_range(' + ','.join((root, t.c(at), t.c(size), t.c(0, 'u8'))) + ')')


def stage(t, work, value):
    t.write(work, HEADER_AT + HEADER['stage'], t.c(value, 'u64'))


def entry_body():
    t = begin(EXPORT, 'raw:readbuf,context:readbuf,work:mutbuf', effects='privilege,read,write,trap')
    right = equal(t, t.op('usize', 'buffer.len', 'work'), t.c(WORK_BYTES))
    t.line('  branch ' + right + ' invalidate(raw,context,work) invalid()')
    t.line('block invalidate(raw:readbuf,context:readbuf,work:mutbuf)')
    t.call('u32', 'epc_invalidate', 'work')
    shapes = t.all([equal(t, t.op('usize', 'buffer.len', root), t.c(size))
                    for root, size in (('raw', RAW_BYTES), ('context', CONTEXT_BYTES))])
    t.line('  branch ' + shapes + ' number(raw,context,work) invalid()')
    t.line('block number(raw:readbuf,context:readbuf,work:mutbuf)')
    number = t.op('u64', 'bit.and', t.read('raw', 112, False), t.c(0xffffffff, 'u64'))
    chosen = equal(t, number, t.c(59, 'u64'))
    t.line('  branch ' + chosen + ' initialize(raw,context,work) invalid()')
    t.line('block initialize(raw:readbuf,context:readbuf,work:mutbuf)')
    t.call('u32', 'epc_initialize', 'raw', 'context', 'work')
    result = t.call('u64', 'epc_path', 'context', 'work')
    okay = equal(t, result, t.c(0, 'u64'))
    t.line('  branch ' + okay + ' vectors(raw,context,work) refused(work,' + result + ')')
    t.line('block vectors(raw:readbuf,context:readbuf,work:mutbuf)')
    result = t.call('u64', 'epc_vectors', 'raw', 'context', 'work')
    okay = equal(t, result, t.c(0, 'u64'))
    t.line('  branch ' + okay + ' publish(work) refused(work,' + result + ')')
    t.line('block publish(work:mutbuf)')
    stage(t, 'work', 5)
    t.write('work', HEADER_AT + 160, t.c(7, 'u64'))
    t.write('work', HEADER_AT, t.c(MAGIC, 'u64'))
    t.returned(t.c(0, 'u64'))
    t.line('block refused(work:mutbuf,status:u64)')
    t.call('u32', 'epc_invalidate', 'work')
    negative = t.signed_error('status')
    result = t.op('u64', 'select', negative, 'status', t.c((-5) & U64, 'u64'))
    t.returned(result)
    t.line('block invalid()')
    ret_error(t, 22)
    return end(t)


def initialize_body():
    t = begin('epc_invalidate', 'work:mutbuf', 'u32', 'write,trap')
    for at in (CAPTURE_AT, HEADER_AT):
        t.write('work', at, t.c(0, 'u64'))
    t.returned(t.c(0, 'u32'))
    out = end(t)
    t = begin('epc_initialize', 'raw:readbuf,context:readbuf,work:mutbuf', 'u32')
    zero(t, 'work', 0, WORK_BYTES)
    for source, target, count in (('raw', RAW_AT, RAW_BYTES), ('context', CONTEXT_AT, CONTEXT_BYTES)):
        t.call('u32', 'epc_input_copy', source, 'work', t.c(0), t.c(target), t.c(count))
    fields = {8: 1, 16: WORK_BYTES, 24: BINDING_BYTES, 40: PATH_BYTES,
              136: RAW_BYTES, 144: CONTEXT_BYTES, 152: PATH_BYTES}
    for at, value in fields.items():
        t.write('work', HEADER_AT + at, t.c(value, 'u64'))
    t.write('work', HEADER_AT + 32, t.read('raw', 72, False))
    generation = t.read('context', 272, False)
    t.write('work', HEADER_AT + 64, generation)
    t.write('work', EXPECTED_GENERATION_AT, generation)
    t.write('work', CAPTURE_AT + 112, generation)
    t.returned(t.c(0, 'u32'))
    return out + end(t)


def path_body():
    t = begin('epc_path', 'context:readbuf,work:mutbuf', effects='privilege,read,write,trap')
    address = t.read('work', HEADER_AT + 32)
    owners = t.borrow('readbuf', 'context', 0, OWNER_BYTES)
    captured = t.borrow('mutbuf', 'work', CAPTURE_AT, CAPTURE_BYTES)
    result = t.call('u64', 'cap_copy', owners, captured, address, t.c(PATH_BYTES, 'u64'))
    t.end(owners, captured)
    t.write('work', HEADER_AT + 96, result)
    t.write('work', HEADER_AT + 128, t.read('work', CAPTURE_AT + 104))
    t.call('u32', 'epc_inside_copy', 'work', t.c(COPY_STAGE_AT), t.c(PATH_AT), t.c(PATH_BYTES))
    stage(t, 'work', 1)
    negative = t.signed_error(result)
    t.line('  branch ' + negative + ' copy_error(context,work,' + result + ') copied(context,work,' + result + ')')
    t.line('block copy_error(context:readbuf,work:mutbuf,status:u64)')
    fault = equal(t, 'status', t.c((-14) & U64, 'u64'))
    t.line('  branch ' + fault + ' route(context,work,' + t.c(0, 'u64') + ') broken()')
    t.line('block copied(context:readbuf,work:mutbuf,count:u64)')
    bounded = t.op('bool', 'compare.le', 'count', t.c(PATH_BYTES, 'u64'))
    t.line('  branch ' + bounded + ' scan(context,work,count) broken()')
    t.line('block scan(context:readbuf,work:mutbuf,count:u64)')
    t.write('work', HEADER_AT + 48, 'count')
    captured = t.borrow('mutbuf', 'work', CAPTURE_AT, CAPTURE_BYTES)
    size = t.call('u64', 'cap_string_size', captured, 'count')
    t.end(captured)
    t.write('work', HEADER_AT + 56, size)
    full = equal(t, 'count', t.c(PATH_BYTES, 'u64'))
    terminated = t.op('bool', 'compare.ne', size, t.c(0, 'u64'))
    usable = t.op('bool', 'bool.or', full, terminated)
    pointer = t.op('u64', 'select', usable, t.c(LEGACY_BASE, 'u64'), t.c(0, 'u64'))
    t.line('  jump route(context,work,' + pointer + ')')
    t.line('block route(context:readbuf,work:mutbuf,pointer:u64)')
    result = t.call('u64', 'epc_stat', 'context', 'work', 'pointer')
    t.returned(result)
    t.line('block broken()')
    ret_error(t, 5)
    return end(t)


def stat_body():
    t = begin('epc_stat', 'context:readbuf,work:mutbuf,pointer:u64')
    zero(t, 'work', STAT_REQUEST_AT, STAT_REQUEST_BYTES)
    for at, value in ((0, t.c(4, 'u64')), (24, 'pointer'), (32, t.c(LEGACY_BASE + 128, 'u64'))):
        t.write('work', STAT_REQUEST_AT + at, value)
    t.call('u32', 'epc_input_copy', 'context', 'work', t.c(NAMESPACE_AT),
           t.c(STAT_REQUEST_AT + 128), t.c(NAMESPACE_BYTES))
    request = t.borrow('readbuf', 'work', STAT_REQUEST_AT, STAT_REQUEST_BYTES)
    user = t.borrow('mutbuf', 'work', COPY_STAGE_AT, COPY_STAGE_BYTES)
    state = t.borrow('readbuf', 'context', STATE_AT, STATE_BYTES)
    result = t.call('u64', 'native_vfs_path_stat_root', request, user, state)
    t.end(request, user, state)
    t.write('work', HEADER_AT + 104, result)
    stage(t, 'work', 2)
    okay = equal(t, result, t.c(0, 'u64'))
    t.line('  branch ' + okay + ' selected(context,work) failed(' + result + ')')
    t.line('block selected(context:readbuf,work:mutbuf)')
    result = t.call('u64', 'epc_select', 'context', 'work')
    t.returned(result)
    t.line('block failed(status:u64)')
    negative = t.signed_error('status')
    value = t.op('u64', 'select', negative, 'status', t.c((-5) & U64, 'u64'))
    t.returned(value)
    return end(t)


def select_body():
    t = begin('epc_select', 'context:readbuf,work:mutbuf')
    inode = t.read('work', STAT_OUTPUT_AT + 8)
    directory = equal(t, inode, t.c(3, 'u64'))
    t.line('  branch ' + directory + ' directory() regular(context,work,' + inode + ')')
    t.line('block regular(context:readbuf,work:mutbuf,inode:u64)')
    one = equal(t, 'inode', t.c(1, 'u64'))
    two = equal(t, 'inode', t.c(2, 'u64'))
    regular = t.op('bool', 'bool.or', one, two)
    base = t.op('u64', 'select', one, t.c(768, 'u64'), t.c(4880, 'u64'))
    t.line('  branch ' + regular + ' metadata(context,work,inode,' + base + ') broken()')
    t.line('block metadata(context:readbuf,work:mutbuf,inode:u64,base:u64)')
    at = t.op('u64', 'int.add.wrap', 'base', t.c(STATE_AT + 8, 'u64'))
    size = t.call('u64', 'cap_read', 'context', at)
    expected = {0: t.c(1, 'u64'), 8: 'inode', 16: t.c(1, 'u64'),
                24: t.c(33152, 'u64'), 48: size, 56: t.c(4096, 'u64'), 64: t.c(8, 'u64')}
    checks = [equal(t, t.read('work', STAT_OUTPUT_AT + offset),
                    expected[offset] if offset in expected else t.c(0, 'u64'))
              for offset in range(0, 144, 8)]
    valid = t.all(checks)
    t.line('  branch ' + valid + ' identity(context,work,inode,base) broken()')
    t.line('block identity(context:readbuf,work:mutbuf,inode:u64,base:u64)')
    at = t.op('u64', 'int.add.wrap', 'base', t.c(STATE_AT, 'u64'))
    inode_epoch = t.call('u64', 'cap_read', 'context', at)
    exec_epoch = t.read('context', STATE_AT + 9000, False)
    for destination, value in ((SELECT_AT, exec_epoch), (SELECT_AT + 8, 'inode'),
                                (SELECT_AT + 16, inode_epoch), (SELECT_AT + 24, t.c(0, 'u64')),
                                (HEADER_AT + 72, exec_epoch), (HEADER_AT + 80, 'inode'),
                                (HEADER_AT + 88, inode_epoch)):
        t.write('work', destination, value)
    stage(t, 'work', 3)
    t.returned(t.c(0, 'u64'))
    t.line('block directory()')
    ret_error(t, 13)
    t.line('block broken()')
    ret_error(t, 5)
    return end(t)


def vector_body():
    t = begin('epc_vectors', 'raw:readbuf,context:readbuf,work:mutbuf', effects='privilege,read,write,trap')
    owners = t.borrow('readbuf', 'context', 0, OWNER_BYTES)
    captured = t.borrow('mutbuf', 'work', CAPTURE_AT, CAPTURE_BYTES)
    result = t.call('u64', 'native_disk_init_production_exec_capture_v1', 'raw', owners, captured)
    t.end(owners, captured)
    t.write('work', HEADER_AT + 112, result)
    stage(t, 'work', 4)
    okay = equal(t, result, t.c(0, 'u64'))
    t.line('  branch ' + okay + ' binding(context,work) failed(' + result + ')')
    t.line('block binding(context:readbuf,work:mutbuf)')
    generation = t.read('work', HEADER_AT + 64)
    good = t.all([
        equal(t, t.read('work', CAPTURE_AT), t.c(CAPTURE_MAGIC, 'u64')),
        equal(t, t.read('work', CAPTURE_AT + 112), generation),
        equal(t, t.read('context', 272, False), generation),
        equal(t, t.read('work', EXPECTED_GENERATION_AT), generation),
        t.call('bool', 'epc_raw_equal', 'work'),
    ])
    t.line('  branch ' + good + ' done() broken()')
    t.line('block failed(status:u64)')
    negative = t.signed_error('status')
    value = t.op('u64', 'select', negative, 'status', t.c((-5) & U64, 'u64'))
    t.returned(value)
    t.line('block done()')
    t.returned(t.c(0, 'u64'))
    t.line('block broken()')
    ret_error(t, 5)
    return end(t)


def copy_helpers():
    t = begin('epc_input_copy', 'source:readbuf,target:mutbuf,source_at:usize,target_at:usize,count:usize', 'u32')
    t.line('  jump loop(source,target,source_at,target_at,count,' + t.c(0) + ')')
    t.line('block loop(source:readbuf,target:mutbuf,source_at:usize,target_at:usize,count:usize,index:usize)')
    more = t.op('bool', 'compare.lt', 'index', 'count')
    t.line('  branch ' + more + ' byte(source,target,source_at,target_at,count,index) done()')
    t.line('block byte(source:readbuf,target:mutbuf,source_at:usize,target_at:usize,count:usize,index:usize)')
    source_at = t.op('usize', 'int.add.wrap', 'source_at', 'index')
    target_at = t.op('usize', 'int.add.wrap', 'target_at', 'index')
    value = t.op('u8', 'buffer.load', 'source', source_at)
    t.line('  _ = buffer.store(target,' + target_at + ',' + value + ')')
    after = t.op('usize', 'int.add.wrap', 'index', t.c(1))
    t.line('  jump loop(source,target,source_at,target_at,count,' + after + ')')
    t.line('block done()')
    t.returned(t.c(0, 'u32'))
    out = end(t)
    t = begin('epc_inside_copy', 'work:mutbuf,source_at:usize,target_at:usize,count:usize', 'u32')
    t.line('  jump loop(work,source_at,target_at,count,' + t.c(0) + ')')
    t.line('block loop(work:mutbuf,source_at:usize,target_at:usize,count:usize,index:usize)')
    more = t.op('bool', 'compare.lt', 'index', 'count')
    t.line('  branch ' + more + ' byte(work,source_at,target_at,count,index) done()')
    t.line('block byte(work:mutbuf,source_at:usize,target_at:usize,count:usize,index:usize)')
    source_at = t.op('usize', 'int.add.wrap', 'source_at', 'index')
    target_at = t.op('usize', 'int.add.wrap', 'target_at', 'index')
    value = t.op('u8', 'buffer.load', 'work', source_at)
    t.line('  _ = buffer.store(work,' + target_at + ',' + value + ')')
    after = t.op('usize', 'int.add.wrap', 'index', t.c(1))
    t.line('  jump loop(work,source_at,target_at,count,' + after + ')')
    t.line('block done()')
    t.returned(t.c(0, 'u32'))
    out += end(t)
    t = begin('epc_raw_equal', 'work:mutbuf', 'bool', 'read,trap')
    t.line('  jump loop(work,' + t.c(0) + ')')
    t.line('block loop(work:mutbuf,index:usize)')
    more = t.op('bool', 'compare.lt', 'index', t.c(RAW_BYTES))
    t.line('  branch ' + more + ' byte(work,index) yes()')
    t.line('block byte(work:mutbuf,index:usize)')
    left = t.op('u8', 'buffer.load', 'work', 'index')
    at = t.op('usize', 'int.add.wrap', 'index', t.c(CAPTURE_AT + 128))
    right = t.op('u8', 'buffer.load', 'work', at)
    same = equal(t, left, right)
    after = t.op('usize', 'int.add.wrap', 'index', t.c(1))
    t.line('  branch ' + same + ' loop(work,' + after + ') no()')
    t.line('block yes()')
    t.returned(t.c(True, 'bool'))
    t.line('block no()')
    t.returned(t.c(False, 'bool'))
    return out + end(t)


def retained_helpers(original):
    return b''.join(rename(function(original, name), RETAINED) for name in RETAINED)


def verify_retained(source, original):
    inverse = {new: old for old, new in RETAINED.items()}
    names = [name.decode() for name in re.findall(rb'^fn ([A-Za-z0-9_]+)\(', original, re.M)]
    require(len(names) == len(RETAINED) and set(names) == set(RETAINED),
            'Expected the entire original capture function inventory')
    original_header = original[:original.index(b'fn ')]
    restored = original_header + b''.join(
        rename(function(source, RETAINED[name]), inverse) for name in names)
    require(restored == original, 'Complete original capture source inverse differs')
    for old, new in RETAINED.items():
        require(rename(function(source, new), inverse) == function(original, old),
                'Retained capture function changed beyond private names: ' + old)
    return {old: dict(private=new, original_sha256=sha(function(original, old)),
                     derived_sha256=sha(function(source, new)))
            for old, new in RETAINED.items()}


def compose():
    for name, expected in PINS.items():
        require(sha((ROOT / name).read_bytes()) == expected, 'Pinned source changed: ' + name)
    original = (ROOT / 'src/disk_init_production_exec_capture_v1.hepta').read_bytes()
    header = 'hia-asm.v1 ' + PROFILE + ' selfhost_elf\nexports(' + EXPORT + ')\n'
    for name, (arguments, result, effects) in IMPORTS.items():
        header += 'import ' + name + '(' + arguments + ') -> (' + result + ') effects(' + effects + ')\n'
    body = (entry_body() + initialize_body() + path_body() + stat_body()
            + select_body() + vector_body() + copy_helpers())
    source = (header.encode() + rename(unique_block_parameters(body).encode(), RETAINED)
              + retained_helpers(original))
    lineage = verify_retained(source, original)
    available = set(re.findall(rb'^fn ([A-Za-z0-9_]+)\(', source, re.M))
    require(len(available) == 19, 'Changed function inventory')
    calls = re.findall(rb'"function":"([^"]+)"', source)
    require(set(calls) <= available | {name.encode() for name in IMPORTS}, 'Unresolved call')
    require(all(calls.count(name.encode()) == 1 for name in IMPORTS), 'Changed external call inventory')
    require(not any(token in source for token in (b'x86.', b'borrow.address', b'atomic')),
            'Unexpected new hardware instruction or raw address authority')
    contract = dict(
        schema='heptakernel.disk-init-exec-path-capture-abi.v1',
        source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(source), profile=PROFILE,
        export=EXPORT, parameters=['readbuf', 'readbuf', 'mutbuf'], result='u64',
        effects=['privilege', 'read', 'write', 'trap'], machine_argument_words=6,
        exact_root_bytes=[RAW_BYTES, CONTEXT_BYTES, WORK_BYTES],
        imports={name: dict(parameters=args.split(','), result=result, effects=effects.split(','), calls=1)
                 for name, (args, result, effects) in IMPORTS.items()},
        source_lineage=dict(pinned_inputs=PINS, retained_capture_functions=lineage,
            retained_helpers_recover_exact_original=True, original_sources_unchanged=True,
            complete_original_capture_owner_retained=True,
            complete_original_capture_source_inverse=True,
            original_capture_export_private_name='epc_owned_capture',
            original_released_privileged_import_allowlist_unchanged=True,
            lookup_provider='src/x86_vfs_path_stat_root.hepta',
            vector_provider='src/disk_init_production_exec_capture_v1.hepta',
            original_prepare_consumer='src/disk_init_exec_capture_prepare_v1.hepta',
            author_emits_machine_code=False),
        output_regions=dict(
            original_binding=[0, BINDING_BYTES], raw=[RAW_AT, RAW_BYTES],
            context=[CONTEXT_AT, CONTEXT_BYTES], vector_capture=[CAPTURE_AT, CAPTURE_BYTES],
            selection=[SELECT_AT, 32], expected_capture_generation=[EXPECTED_GENERATION_AT, 8],
            captured_path=[PATH_AT, PATH_BYTES], header=[HEADER_AT, HEADER_BYTES]),
        header=HEADER, magic=MAGIC, version=1, ready_flags=7,
        stages={'initialized': 0, 'path_copy_returned': 1, 'path_stat_returned': 2,
                'candidate_selected': 3, 'vector_capture_returned': 4, 'complete': 5},
        input=dict(raw_syscall_offset=112, syscall_low32_mask=0xffffffff, syscall=59,
            pathname_raw_offset=72, pathname_pointer_bits=64, argv_raw_offset=80, envp_raw_offset=88,
            owners=[0, OWNER_BYTES], owner_generation_offset=272,
            namespace=[NAMESPACE_AT, NAMESPACE_BYTES], canonical=[STATE_AT, STATE_BYTES],
            private_legacy_path_window_is_not_a_user_pointer_fallback=True),
        pathname=dict(requested_bytes=PATH_BYTES, requires_actual_owned_copy=True,
            path_copy_helpers_exact_original=True, full_prefix_preserved=True,
            short_prefix_with_nul_allowed=True, short_prefix_without_nul_is_fault=True,
            full_unterminated_prefix_result=-36, null_or_unmapped_result=-14,
            missing_name_result=-2, unsupported_component_result=-95,
            leading_slashes_and_namespace_aliases_from_original_provider=True,
            root_directory_result=-13, regular_candidate_inodes=[1, 2],
            copy_fault_passes_null_to_original_stat_for_graph_error_precedence=True,
            other_copy_errors_map_to=-5, malformed_stat_output_maps_to=-5,
            synthetic_stat_request=[STAT_REQUEST_AT, STAT_REQUEST_BYTES],
            synthetic_stat_fields={'number': [0, 4], 'pathname': [24, LEGACY_BASE],
                                   'fault_pathname': [24, 0], 'output': [32, LEGACY_BASE + 128],
                                   'namespace': [128, NAMESPACE_BYTES]},
            synthetic_stat_stage=[COPY_STAGE_AT, COPY_STAGE_BYTES],
            stat_regular_metadata_complete_bytes=144),
        selection=dict(caller_supplies_candidate_identity=False, same_context_as_owned_capture=True,
            expected_exec_epoch_canonical_offset=9000,
            inode_epoch_canonical_offsets={'1': 768, '2': 4880},
            reserved_selection_word=0, pointer_and_all_generation_epoch_words_full_width=True,
            old_binding_complete_bytes=BINDING_BYTES, same_call_generation_checked_after_vectors=True,
            raw_snapshot_complete_bytes=RAW_BYTES, vector_source_unchanged=True),
        ordering=['output_extent', 'invalidate_valid_output_ready', 'input_extents',
                  'syscall_low32', 'snapshot_initialize', 'owned_path_capture',
                  'original_path_stat_error_order', 'regular_candidate_identity',
                  'original_argv_then_envp_capture', 'raw_and_generation_binding', 'ready_last'],
        errors=dict(success=0, invalid_extent_or_syscall=-22,
            root_directory=-13, malformed_provider_or_changed_generation=-5,
            original_pathname_negative_errno='propagated',
            original_vector_negative_status='propagated', unexpected_positive_provider_status=-5,
            invalid_output_extent_preserves_entire_output=True,
            valid_output_shape_or_syscall_failure_clears_only_ready_words=[CAPTURE_AT, HEADER_AT],
            admitted_failure_clears_both_ready_words=True, current_return_status_must_be_zero=True,
            raw_and_context_unchanged=True, scratch_can_change_after_admission=True,
            error_header_is_partial_diagnostic_not_a_ready_result=True),
        consumption=dict(entry='native_disk_init_exec_capture_prepare_v1',
            arguments=['current_full_width_return', 'readonly_work_prefix_131848', 'private_packet_390704'],
            caller_must_keep_same_allocation_and_immutable_snapshot=True,
            old_consumer_current_status_and_complete_binding_checks_unchanged=True,
            no_extra_prepare_wrapper_stack_frame=True,
            full_selected_capture_to_prepare_native_campaign_required=True,
            self_consistent_external_buffer_replacement_not_authenticated=True),
        shape=dict(functions=len(available), imports=len(IMPORTS),
            abi_records=1 + len(IMPORTS), external_call_relocations=len(IMPORTS), source_bytes=len(source)),
        scope=dict(pathname_capture=True, resident_candidate_selection=True,
            argv_env_capture_reused=True, private_prepare_input_only=True,
            permission_model_or_general_execve_not_claimed=True, mutable_cwd=False,
            arbitrary_filesystems=False, symlinks=False, physical_page_writes=0,
            physical_copy_positive_transport='requires-separate-privileged-execution',
            c_transport_double_is_not_physical_copy_qualification=True,
            live_image_publication=False, default_runtime_adopted=False,
            runtime_qualified=False, full_linux_acceptance='HOLD'),
    )
    return source, contract


def check():
    source, contract = compose()
    require(SOURCE.read_bytes() == source, 'Frozen generated HIA source differs')
    require(ABI.read_bytes() == encoded(contract), 'Frozen generated ABI differs')
    return dict(status='PASS', source=str(SOURCE.relative_to(ROOT)),
                source_sha256=sha(source), abi_bytes=len(encoded(contract)),
                abi_sha256=sha(encoded(contract)), **contract['shape'],
                runtime_qualified=False, full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args(argv)
    source, contract = compose()
    if args.write:
        require(not SOURCE.exists() and not ABI.exists(), 'Never overwrite frozen generated files')
        SOURCE.parent.mkdir(parents=True, exist_ok=True)
        ABI.parent.mkdir(parents=True, exist_ok=True)
        with SOURCE.open('xb') as handle:
            handle.write(source)
        with ABI.open('xb') as handle:
            handle.write(encoded(contract))
    print(json.dumps(check(), sort_keys=True))


if __name__ == '__main__':
    main()
