#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a bounded byte-view HIA implementation of Linux CCITT and ITU-T CRC16."""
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

SOURCE = ROOT / 'src/linux_crc_ccitt_itu_v1.hepta'
CONTRACT = ROOT / 'compatibility/native-linux-crc-ccitt-itu-v1-abi.json'
LICENSE = ROOT / 'src/linux_crc_ccitt_itu_v1.LICENSE'
REFERENCE_LOCK = ROOT / 'compatibility/native-linux-crc-ccitt-itu-v1-linux-source-lock.json'
MASK = (1 << 64) - 1
PROFILES = {'ccitt': (True, 0x8408), 'itu_t': (False, 0x1021)}
EXPORTS = {}
for profile in PROFILES:
    EXPORTS['native_linux_crc_' + profile + '_v1'] = dict(parameters=[6, 1, 1], effects=10)
    EXPORTS['native_linux_crc_' + profile + '_byte_v1'] = dict(parameters=[1, 1], effects=8)
PINS = {'tests/linux_reference/crc_ccitt_itu_v1_locked/include/linux/crc-ccitt.h': (369, 'f35942e1409e4315e22f3664a9e4ada4b3a9c6762091279de9b0129dd500867f'), 'tests/linux_reference/crc_ccitt_itu_v1_locked/include/linux/crc-itu-t.h': (530, '52c39a25363812428ad3ec2e441690ea12b7bcb9e63874077919682b86f9b9d7'), 'tests/linux_reference/crc_ccitt_itu_v1_locked/lib/crc/crc-ccitt.c': (2984, '43f8a5343521c239c53635eb4d29d4514e0cb3836facb8515812087aed3b6d6d'), 'tests/linux_reference/crc_ccitt_itu_v1_locked/lib/crc/crc-itu-t.c': (2829, '7e49b43033e98b436c53273d528ffb89839a881da27386a8b0d0336048dbfa3e')}


def original_table(profile):
    filename = 'crc-ccitt.c' if profile == 'ccitt' else 'crc-itu-t.c'
    path = ROOT / ('tests/linux_reference/crc_ccitt_itu_v1_locked/lib/crc/' + filename)
    spelling = 'u16 const' if profile == 'ccitt' else 'const u16'
    match = re.search(spelling + r' crc_' + profile + r'_table\[256\] = \{([^}]+)\};', path.read_text())
    assert match is not None
    values = tuple(int(v, 16) for v in re.findall(r'0x[0-9A-Fa-f]+', match[1]))
    assert len(values) == 256
    return values


def mix_byte(f, profile, crc, byte):
    if PROFILES[profile][0]:
        f.op('mixed', 'u64', 'bit.xor', crc, byte)
    else:
        f.c('byte_shift', 8)
        f.op('high_byte', 'u64', 'int.shl.checked', byte, 'byte_shift')
        f.op('mixed', 'u64', 'bit.xor', crc, 'high_byte')


def emit_bit(f, profile):
    reflected, polynomial = PROFILES[profile]
    f.c('one', 1); f.c('zero', 0); f.c('polynomial', polynomial)
    f.c('feedback_bit', 1 if reflected else 32768)
    f.op('selected_bit', 'u64', 'bit.and', 'crc', 'feedback_bit')
    f.op('has_feedback', 'bool', 'compare.ne', 'selected_bit', 'zero')
    f.op('feedback', 'u64', 'select', 'has_feedback', 'polynomial', 'zero')
    f.op('shifted', 'u64', 'int.shr.checked' if reflected else 'int.shl.checked', 'crc', 'one')
    if reflected:
        f.op('next_crc', 'u64', 'bit.xor', 'shifted', 'feedback')
    else:
        f.op('unmasked_crc', 'u64', 'bit.xor', 'shifted', 'feedback')
        f.c('word_mask', 65535)
        f.op('next_crc', 'u64', 'bit.and', 'unmasked_crc', 'word_mask')
    f.op('left_bits', 'u64', 'int.sub.wrap', 'bits', 'one')
    f.op('more_bits', 'bool', 'compare.ne', 'left_bits', 'zero')


def checksum(profile):
    f = Function('native_linux_crc_' + profile + '_v1',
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
    mix_byte(f, profile, 'crc', 'wide')
    f.c('bits', 8)
    f.jump('bit', 'data', 'at', 'remaining', 'mixed', 'bits')
    f.block('bit', state + [('bits', 'u64')])
    emit_bit(f, profile)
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


def byte_update(profile):
    f = Function('native_linux_crc_' + profile + '_byte_v1',
                 [('raw_crc', 'u64'), ('raw_byte', 'u64')], 'trap')
    f.c('word_mask', 65535); f.c('byte_mask', 255)
    f.op('crc', 'u64', 'bit.and', 'raw_crc', 'word_mask')
    f.op('byte', 'u64', 'bit.and', 'raw_byte', 'byte_mask')
    mix_byte(f, profile, 'crc', 'byte')
    f.c('bits', 8); f.jump('bit', 'mixed', 'bits')
    f.block('bit', [('crc', 'u64'), ('bits', 'u64')])
    emit_bit(f, profile)
    f.branch('more_bits', 'bit', ('next_crc', 'left_bits'), 'result', ('next_crc',))
    f.block('result', [('crc', 'u64')]); f.ret('crc')
    return f.finish()


def original_notice():
    chunks = []
    for name in PINS:
        if '/include/linux/' not in name:
            continue
        text = (ROOT/name).read_text()
        chunks.append('/* From ' + name + ' */\n' + text[:text.index('#ifndef')])
    return '\n'.join(chunks)


def render():
    for name, expected in PINS.items():
        data = (ROOT / name).read_bytes()
        assert (len(data), hashlib.sha256(data).hexdigest()) == expected, name
    for profile, (reflected, polynomial) in PROFILES.items():
        for byte, expected in enumerate(original_table(profile)):
            value = byte if reflected else byte << 8
            for _ in range(8):
                if reflected:
                    value = (value >> 1) ^ (polynomial if value & 1 else 0)
                else:
                    value = ((value << 1) ^ (polynomial if value & 32768 else 0)) & 65535
            assert value == expected, (profile, byte)
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(' +
            ','.join(EXPORTS) + ')\n' + ''.join(checksum(p)+byte_update(p) for p in PROFILES))


def contract(source):
    return dict(schema='heptakernel.native-linux-crc-ccitt-itu-abi.v1',
        source='src/linux_crc_ccitt_itu_v1.hepta', source_sha256=hashlib.sha256(source.encode()).hexdigest(),
        exports=EXPORTS, linux_repository='torvalds/linux',
        linux_commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
        linux_source_lock='compatibility/native-linux-crc-ccitt-itu-v1-linux-source-lock.json',
        original_permission_notice='src/linux_crc_ccitt_itu_v1.LICENSE',
        original_bulk_C_arguments=['u16 crc', 'const u8 *buffer', 'size_t len'],
        original_byte_C_arguments=['u16 crc', 'u8 byte'], original_C_return='unsigned-short16',
        bulk_arguments=['data:readbuf', 'nbytes:u64', 'raw_crc:u64'],
        byte_arguments=['raw_crc:u64', 'raw_byte:u64'], physical_argument_words=[4, 2, 4, 2],
        crc_normalization='low16 of the complete raw u64', byte_normalization='low8 of the complete raw u64',
        polynomial=0x1021, reflected_polynomial=0x8408,
        update='Eight bit steps equivalent to the exact original direction-specific 256-entry tables',
        nbytes_domain=[0, MASK], captured_length_policy_cap=None, logical_count_policy_cap=None,
        bulk_zero_count='Return low16(raw_crc) without reading the byte view',
        bulk_nonzero_admission='Require full u64 nbytes <= captured byte-view length before the first load',
        success_domain=[0, 65535], refusal_u64=(-22) & MASK,
        refusal_has_no_memory_access=True, byte_functions_have_no_memory_access=True,
        readonly_owner_unchanged=True, hia_byte_alignment=1, original_C_byte_alignment=1,
        full_u64_metadata_retained=True, native_ILP32_executed=False,
        actual_kernel_caller_integration=False, default_runtime_integrated=False, full_linux_acceptance='HOLD')


def source_paths():
    return [Path(__file__).resolve(), SOURCE, CONTRACT, LICENSE, REFERENCE_LOCK,
            ROOT / 'tools/author_linux_bitmap_complement_dynamic_v2.py', *(ROOT / name for name in PINS)]


def check():
    source = render()
    assert SOURCE.read_text() == source
    assert json.loads(CONTRACT.read_text()) == contract(source)
    assert LICENSE.read_text() == original_notice()
    return dict(status='SOURCE_PASS', hia_functions=4, exports=4,
                source_bytes=len(source.encode()), source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                physical_argument_words=[4, 2, 4, 2], original_table_entries_checked=512,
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
