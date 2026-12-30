#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author native HIA CRC8 table population and checksum with bounded byte views.

The original Broadcom permission notice is retained beside the generated HIA
and in both complete original Linux files under tests/linux_reference.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from author_linux_bitmap_complement_dynamic_v2 import Function

SOURCE = ROOT / 'src/linux_crc8_v1.hepta'
CONTRACT = ROOT / 'compatibility/native-linux-crc8-v1-abi.json'
LICENSE = ROOT / 'src/linux_crc8_v1.LICENSE'
REFERENCE_LOCK = ROOT / 'compatibility/native-linux-crc8-v1-linux-source-lock.json'
MASK = (1 << 64) - 1
EXPORTS = {
    'native_linux_crc8_populate_msb_v1': dict(parameters=[7, 1], effects=14),
    'native_linux_crc8_populate_lsb_v1': dict(parameters=[7, 1], effects=14),
    'native_linux_crc8_v1': dict(parameters=[6, 1, 1, 1, 1], effects=10),
}
PINS = {
    'tests/linux_reference/crc8_v1_locked/lib/crc/crc8.c':
        (2504, 'c7b4e1b3996a6ec237431a9ab8f1504e6a140456583043f8add0d01964c3c5b7'),
    'tests/linux_reference/crc8_v1_locked/include/linux/crc8.h':
        (3747, '6f8af04b45a3cd30e140c307d7e6a5170be8818e7f3bf4438b51ecb4ea131b92'),
}


def store_byte(f, buffer, at, value):
    f.lines.append('  _ = buffer.store(' + ','.join(f.names[n] for n in [buffer, at, value]) + ')')


def populate(direction):
    assert direction in ['msb', 'lsb']
    f = Function('native_linux_crc8_populate_' + direction + '_v1',
                 [('table', 'mutbuf'), ('raw_polynomial', 'u64')], 'read,write,trap')
    f.op('length', 'usize', 'buffer.len', 'table')
    f.op('available', 'u64', 'int.cast', 'length', attrs={'mode':'wrap'})
    f.c('required', 256)
    f.op('fits', 'bool', 'compare.ge', 'available', 'required')
    f.branch('fits', 'initialize', ('table', 'raw_polynomial'), 'invalid')
    f.block('initialize', [('table', 'mutbuf'), ('raw_polynomial', 'u64')])
    f.c('mask', 255)
    f.op('polynomial', 'u64', 'bit.and', 'raw_polynomial', 'mask')
    f.c('at_zero', 0, 'usize'); f.c('zero_byte', 0, 'u8')
    store_byte(f, 'table', 'at_zero', 'zero_byte')
    f.c('first', 1 if direction == 'msb' else 128, 'usize')
    f.c('initial_t', 128 if direction == 'msb' else 1)
    outer = [('table','mutbuf'), ('polynomial','u64'), ('i','usize'), ('t','u64')]
    f.jump('outer', 'table', 'polynomial', 'first', 'initial_t')
    f.block('outer', outer)
    f.c('edge', 128 if direction == 'msb' else 1)
    f.c('zero', 0); f.c('one', 1); f.c('mask', 255)
    f.op('bit', 'u64', 'bit.and', 't', 'edge')
    f.op('has_bit', 'bool', 'compare.ne', 'bit', 'zero')
    f.op('feedback', 'u64', 'select', 'has_bit', 'polynomial', 'zero')
    f.op('shifted', 'u64', 'int.shl.checked' if direction == 'msb' else 'int.shr.checked', 't', 'one')
    f.op('mixed', 'u64', 'bit.xor', 'shifted', 'feedback')
    f.op('next_t', 'u64', 'bit.and', 'mixed', 'mask')
    f.c('first_j', 0, 'usize')
    if direction == 'msb':
        f.c('step', 1, 'usize')
        limit = 'i'
    else:
        f.c('two', 2, 'usize'); f.c('limit', 256, 'usize')
        f.op('step', 'usize', 'int.mul.wrap', 'i', 'two')
        limit = 'limit'
    inner = outer + [('j','usize'), ('limit','usize'), ('step','usize')]
    f.jump('inner', 'table', 'polynomial', 'i', 'next_t', 'first_j', limit, 'step')
    f.block('inner', inner)
    f.op('old', 'u8', 'buffer.load', 'table', 'j')
    f.op('old_wide', 'u64', 'int.cast', 'old', attrs={'mode':'wrap'})
    f.op('mixed', 'u64', 'bit.xor', 'old_wide', 't')
    f.op('value', 'u8', 'int.cast', 'mixed', attrs={'mode':'wrap'})
    f.op('destination', 'usize', 'int.add.wrap', 'i', 'j')
    store_byte(f, 'table', 'destination', 'value')
    f.op('next_j', 'usize', 'int.add.wrap', 'j', 'step')
    f.op('more', 'bool', 'compare.lt', 'next_j', 'limit')
    f.branch('more', 'inner', ('table','polynomial','i','t','next_j','limit','step'),
             'advance', ('table','polynomial','i','t'))
    f.block('advance', outer)
    if direction == 'msb':
        f.c('two', 2, 'usize'); f.c('limit', 256, 'usize')
        f.op('next_i', 'usize', 'int.mul.wrap', 'i', 'two')
        f.op('more', 'bool', 'compare.lt', 'next_i', 'limit')
    else:
        f.c('one', 1, 'usize'); f.c('zero', 0, 'usize')
        f.op('next_i', 'usize', 'int.shr.checked', 'i', 'one')
        f.op('more', 'bool', 'compare.ne', 'next_i', 'zero')
    f.branch('more', 'outer', ('table','polynomial','next_i','t'), 'success')
    f.block('success'); f.c('status', 0); f.ret('status')
    f.block('invalid'); f.c('status', (-22) & MASK); f.ret('status')
    return f.finish()


def checksum():
    parameters = [('pool','readbuf'), ('table_offset','u64'), ('data_offset','u64'),
                  ('nbytes','u64'), ('raw_crc','u64')]
    f = Function('native_linux_crc8_v1', parameters, 'read,trap')
    f.c('mask', 255); f.c('zero', 0)
    f.op('crc', 'u64', 'bit.and', 'raw_crc', 'mask')
    f.op('empty', 'bool', 'compare.eq', 'nbytes', 'zero')
    nonempty = [('pool','readbuf'), ('table_offset','u64'), ('data_offset','u64'),
                ('nbytes','u64'), ('crc','u64')]
    names = tuple(n for n,t in nonempty)
    f.branch('empty', 'result', ('crc',), 'extent_size', names)
    f.block('extent_size', nonempty)
    f.op('length', 'usize', 'buffer.len', 'pool')
    f.op('available', 'u64', 'int.cast', 'length', attrs={'mode':'wrap'})
    f.c('required', 256)
    f.op('fits', 'bool', 'compare.ge', 'available', 'required')
    extent = nonempty + [('available','u64')]
    extended = names + ('available',)
    f.branch('fits', 'extent_table', extended, 'invalid')
    f.block('extent_table', extent); f.c('required', 256)
    f.op('last_start', 'u64', 'int.sub.wrap', 'available', 'required')
    f.op('fits', 'bool', 'compare.le', 'table_offset', 'last_start')
    f.branch('fits', 'extent_data', extended, 'invalid')
    f.block('extent_data', extent)
    f.op('fits', 'bool', 'compare.le', 'data_offset', 'available')
    f.branch('fits', 'extent_count', extended, 'invalid')
    f.block('extent_count', extent)
    f.op('remaining', 'u64', 'int.sub.wrap', 'available', 'data_offset')
    f.op('fits', 'bool', 'compare.le', 'nbytes', 'remaining')
    f.branch('fits', 'initialize', names, 'invalid')
    f.block('initialize', nonempty)
    f.op('table_at', 'usize', 'int.cast', 'table_offset', attrs={'mode':'wrap'})
    f.op('data_at', 'usize', 'int.cast', 'data_offset', attrs={'mode':'wrap'})
    loop = [('pool','readbuf'), ('table_at','usize'), ('data_at','usize'), ('remaining','u64'), ('crc','u64')]
    f.jump('read', 'pool', 'table_at', 'data_at', 'nbytes', 'crc')
    f.block('read', loop)
    f.op('byte', 'u8', 'buffer.load', 'pool', 'data_at')
    f.op('wide', 'u64', 'int.cast', 'byte', attrs={'mode':'wrap'})
    f.op('mixed', 'u64', 'bit.xor', 'crc', 'wide')
    f.c('mask', 255)
    f.op('selected', 'u64', 'bit.and', 'mixed', 'mask')
    f.op('index', 'usize', 'int.cast', 'selected', attrs={'mode':'wrap'})
    f.op('lookup', 'usize', 'int.add.wrap', 'table_at', 'index')
    f.op('next_byte', 'u8', 'buffer.load', 'pool', 'lookup')
    f.op('next_crc', 'u64', 'int.cast', 'next_byte', attrs={'mode':'wrap'})
    f.c('step', 1, 'usize'); f.c('one', 1); f.c('zero', 0)
    f.op('next_data', 'usize', 'int.add.wrap', 'data_at', 'step')
    f.op('left', 'u64', 'int.sub.wrap', 'remaining', 'one')
    f.op('more', 'bool', 'compare.ne', 'left', 'zero')
    f.branch('more', 'read', ('pool','table_at','next_data','left','next_crc'), 'result', ('next_crc',))
    f.block('result', [('crc','u64')]); f.ret('crc')
    f.block('invalid'); f.c('status', (-22) & MASK); f.ret('status')
    return f.finish()


def original_notice():
    raw = (ROOT / next(iter(PINS))).read_text()
    return raw[:raw.index('*/') + 2] + '\n'


def render():
    for name, expected in PINS.items():
        raw = (ROOT / name).read_bytes()
        assert (len(raw), hashlib.sha256(raw).hexdigest()) == expected, name
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(' + ','.join(EXPORTS) + ')\n'
            + populate('msb') + populate('lsb') + checksum())


def contract(source):
    return dict(schema='heptakernel.native-linux-crc8-abi.v1',
        source='src/linux_crc8_v1.hepta', source_sha256=hashlib.sha256(source.encode()).hexdigest(),
        exports=EXPORTS, linux_repository='torvalds/linux',
        linux_commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
        linux_source='tests/linux_reference/crc8_v1_locked/lib/crc/crc8.c',
        linux_source_lock='compatibility/native-linux-crc8-v1-linux-source-lock.json',
        original_permission_notice='src/linux_crc8_v1.LICENSE',
        profile='unsigned char8, LP64 size_t64; one mutable table owner or one readonly alias-capable pool',
        table_bytes=256, polynomial_normalization='low8 of full raw u64',
        initial_crc_normalization='low8 of full raw u64',
        nbytes_domain=[0, MASK], offset_domain=[0, MASK],
        captured_length_policy_cap=None, logical_count_policy_cap=None,
        populate_admission='Require at least 256 table bytes before any access; initialize exactly bytes 0 through 255',
        populate_suffix_unchanged=True, populate_success_u64=0, original_populate_return='void',
        checksum_arguments=['pool:readbuf','table_offset:u64','data_offset:u64','nbytes:u64','raw_crc:u64'],
        checksum_zero_count='Return low8(raw_crc) without accessing pool or validating unused offsets/table extent',
        checksum_nonzero_admission='Check pool length >= 256, table_offset <= length-256, data_offset <= length, nbytes <= length-data_offset before any load',
        checksum_success_domain=[0,255], original_checksum_return='unsigned char8',
        checksum_pool_unchanged=True, readonly_exact_and_partial_aliases_supported=True,
        refusal_u64=(-22) & MASK, refusal_has_no_memory_access=True,
        hia_byte_alignment=1, original_c_byte_alignment=1,
        full_u64_metadata_retained=True, native_ILP32_executed=False,
        actual_kernel_caller_integration=False, default_runtime_integrated=False,
        full_linux_acceptance='HOLD')


def source_paths():
    return [Path(__file__).resolve(), SOURCE, CONTRACT, LICENSE, REFERENCE_LOCK,
            ROOT/'tools/author_linux_bitmap_complement_dynamic_v2.py', *(ROOT/name for name in PINS)]


def check():
    source = render()
    assert SOURCE.read_text() == source
    assert json.loads(CONTRACT.read_text()) == contract(source)
    assert LICENSE.read_text() == original_notice()
    return dict(status='SOURCE_PASS', hia_functions=3, exports=3,
                source_bytes=len(source.encode()), source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                physical_argument_words=[3,3,6], compiler_calls=0, native_calls=0,
                actual_original_C_calls=0, full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if args.write:
        source = render()
        for path, body in [(SOURCE, source), (CONTRACT, json.dumps(contract(source), sort_keys=True, indent=2)+'\n'),
                           (LICENSE, original_notice())]:
            with path.open('x') as stream:
                stream.write(body)
    print(json.dumps(check(), sort_keys=True))
