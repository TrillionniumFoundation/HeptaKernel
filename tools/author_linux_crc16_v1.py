#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a bounded byte-view HIA implementation of Linux CRC16."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from author_linux_bitmap_complement_dynamic_v2 import Function

SOURCE = ROOT / 'src/linux_crc16_v1.hepta'
CONTRACT = ROOT / 'compatibility/native-linux-crc16-v1-abi.json'
LICENSE = ROOT / 'src/linux_crc16_v1.LICENSE'
REFERENCE_LOCK = ROOT / 'compatibility/native-linux-crc16-v1-linux-source-lock.json'
MASK = (1 << 64) - 1
EXPORTS = {'native_linux_crc16_v1': dict(parameters=[6, 1, 1], effects=10)}
PINS = {
    'tests/linux_reference/crc16_v1_locked/lib/crc/crc16.c':
        (2768, 'e2916771fef3d5a2bc6ae18740dffb2ded44e1e08e117a9c7d4b8bd27cd45fda'),
    'tests/linux_reference/crc16_v1_locked/include/linux/crc16.h':
        (379, '2640c4c08fd1740522014dd862d56e5e88281c7a9225b69eb2eccc37f61cf5e6'),
}


def original_table():
    text = (ROOT / next(iter(PINS))).read_text()
    match = re.search(r'static const u16 crc16_table\[256\] = \{([^}]+)\};', text)
    assert match is not None
    values = tuple(int(value, 16) for value in re.findall(r'0x[0-9A-Fa-f]+', match[1]))
    assert len(values) == 256
    return values


def checksum():
    f = Function('native_linux_crc16_v1',
                 [('data', 'readbuf'), ('nbytes', 'u64'), ('raw_crc', 'u64')], 'read,trap')
    f.c('mask', 65535); f.c('zero', 0)
    f.op('crc', 'u64', 'bit.and', 'raw_crc', 'mask')
    f.op('empty', 'bool', 'compare.eq', 'nbytes', 'zero')
    initial = [('data', 'readbuf'), ('nbytes', 'u64'), ('crc', 'u64')]
    f.branch('empty', 'result', ('crc',), 'extent', ('data', 'nbytes', 'crc'))
    f.block('extent', initial)
    f.op('length', 'usize', 'buffer.len', 'data')
    f.op('available', 'u64', 'int.cast', 'length', attrs={'mode': 'wrap'})
    f.op('fits', 'bool', 'compare.le', 'nbytes', 'available')
    f.branch('fits', 'initialize', ('data', 'nbytes', 'crc'), 'invalid')
    f.block('initialize', initial)
    f.c('at', 0, 'usize')
    f.jump('read', 'data', 'at', 'nbytes', 'crc')
    state = [('data', 'readbuf'), ('at', 'usize'), ('remaining', 'u64'), ('crc', 'u64')]
    f.block('read', state)
    f.op('byte', 'u8', 'buffer.load', 'data', 'at')
    f.op('wide', 'u64', 'int.cast', 'byte', attrs={'mode': 'wrap'})
    f.op('mixed', 'u64', 'bit.xor', 'crc', 'wide')
    f.c('bits', 8)
    f.jump('bit', 'data', 'at', 'remaining', 'mixed', 'bits')
    f.block('bit', state + [('bits', 'u64')])
    f.c('one', 1); f.c('zero', 0); f.c('polynomial', 40961)
    f.op('low', 'u64', 'bit.and', 'crc', 'one')
    f.op('has_feedback', 'bool', 'compare.ne', 'low', 'zero')
    f.op('feedback', 'u64', 'select', 'has_feedback', 'polynomial', 'zero')
    f.op('shifted', 'u64', 'int.shr.checked', 'crc', 'one')
    f.op('next_crc', 'u64', 'bit.xor', 'shifted', 'feedback')
    f.op('left_bits', 'u64', 'int.sub.wrap', 'bits', 'one')
    f.op('more_bits', 'bool', 'compare.ne', 'left_bits', 'zero')
    f.branch('more_bits', 'bit', ('data', 'at', 'remaining', 'next_crc', 'left_bits'),
             'advance', ('data', 'at', 'remaining', 'next_crc'))
    f.block('advance', state)
    f.c('step', 1, 'usize'); f.c('one', 1); f.c('zero', 0)
    f.op('next_at', 'usize', 'int.add.wrap', 'at', 'step')
    f.op('left', 'u64', 'int.sub.wrap', 'remaining', 'one')
    f.op('more', 'bool', 'compare.ne', 'left', 'zero')
    f.branch('more', 'read', ('data', 'next_at', 'left', 'crc'), 'result', ('crc',))
    f.block('result', [('crc', 'u64')]); f.ret('crc')
    f.block('invalid'); f.c('status', (-22) & MASK); f.ret('status')
    return f.finish()


def original_notice():
    text = (ROOT / 'tests/linux_reference/crc16_v1_locked/include/linux/crc16.h').read_text()
    return text[:text.index('#ifndef')]


def render():
    for name, expected in PINS.items():
        data = (ROOT / name).read_bytes()
        assert (len(data), hashlib.sha256(data).hexdigest()) == expected, name
    for byte, expected in enumerate(original_table()):
        value = byte
        for _ in range(8):
            value = (value >> 1) ^ (0xA001 if value & 1 else 0)
        assert value == expected, byte
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(' +
            ','.join(EXPORTS) + ')\n' + checksum())


def contract(source):
    return dict(schema='heptakernel.native-linux-crc16-abi.v1',
        source='src/linux_crc16_v1.hepta', source_sha256=hashlib.sha256(source.encode()).hexdigest(),
        exports=EXPORTS, linux_repository='torvalds/linux',
        linux_commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
        linux_source='tests/linux_reference/crc16_v1_locked/lib/crc/crc16.c',
        linux_source_lock='compatibility/native-linux-crc16-v1-linux-source-lock.json',
        original_permission_notice='src/linux_crc16_v1.LICENSE',
        profile='unsigned short16, LP64 size_t64; one readonly bounded byte view',
        arguments=['data:readbuf', 'nbytes:u64', 'raw_crc:u64'], physical_argument_words=4,
        original_c_arguments=['u16 crc', 'const u8 *p', 'size_t len'], original_c_return='unsigned short16',
        initial_crc_normalization='low16 of full raw u64',
        polynomial=0x8005, reflected_polynomial=0xA001,
        update='Eight reflected single-bit steps per byte, equivalent to every entry of the retained original 256-entry table',
        nbytes_domain=[0, MASK], captured_length_policy_cap=None, logical_count_policy_cap=None,
        zero_count='Return low16(raw_crc) without reading the data view',
        nonzero_admission='Require full u64 nbytes <= byte-view length before the first data load',
        success_domain=[0, 65535], refusal_u64=(-22) & MASK,
        refusal_has_no_memory_access=True, source_pool_unchanged=True,
        hia_byte_alignment=1, original_c_byte_alignment=1,
        full_u64_metadata_retained=True, native_ILP32_executed=False,
        actual_kernel_caller_integration=False, default_runtime_integrated=False,
        full_linux_acceptance='HOLD')


def source_paths():
    return [Path(__file__).resolve(), SOURCE, CONTRACT, LICENSE, REFERENCE_LOCK,
            ROOT / 'tools/author_linux_bitmap_complement_dynamic_v2.py', *(ROOT / name for name in PINS)]


def check():
    source = render()
    assert SOURCE.read_text() == source
    assert json.loads(CONTRACT.read_text()) == contract(source)
    assert LICENSE.read_text() == original_notice()
    return dict(status='SOURCE_PASS', hia_functions=1, exports=1,
                source_bytes=len(source.encode()), source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                physical_argument_words=[4], original_table_entries_checked=256,
                compiler_calls=0, native_calls=0, actual_original_C_calls=0,
                full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if args.write:
        source = render()
        for path, body in [(SOURCE, source), (CONTRACT, json.dumps(contract(source), sort_keys=True, indent=2) + '\n'),
                           (LICENSE, original_notice())]:
            with path.open('x') as stream:
                stream.write(body)
    print(json.dumps(check(), sort_keys=True))
