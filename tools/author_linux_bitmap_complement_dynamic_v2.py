#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author uncapped Linux LE64 bitmap complement with distinct and inplace owners."""
from __future__ import annotations
import argparse, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/linux_bitmap_complement_dynamic_v2.hepta'
CONTRACT = ROOT / 'compatibility/native-linux-bitmap-complement-dynamic-v2-abi.json'
REFERENCE_LOCK = ROOT / 'compatibility/native-linux-bitmap-complement-dynamic-v2-linux-source-lock.json'
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
EXPORTS = {
    'native_linux_bitmap_complement64_v2': dict(parameters=[6, 7, 1], effects=14),
    'native_linux_bitmap_complement_inplace64_v2': dict(parameters=[7, 1], effects=14),
}
OPERATIONS = {'complement': 'native_linux_bitmap_complement64_v2',
              'inplace': 'native_linux_bitmap_complement_inplace64_v2'}
PINS = {
    'tests/linux_reference/bitmap_complement_locked/lib/bitmap.c': (27989, '6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56'),
    'tests/linux_reference/bitmap_complement_locked/include/linux/bitmap.h': (31839, '394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f'),
    'tests/linux_reference/bitmap_complement_locked/include/linux/bitops.h': (10494, 'fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209'),
    'tests/linux_reference/bitmap_complement_locked/include/uapi/linux/const.h': (2185, '806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855'),
}
ABI = dict(
    schema='heptakernel.native-linux-bitmap-complement-dynamic.v2',
    source='src/linux_bitmap_complement_dynamic_v2.hepta', exports=EXPORTS,
    linux_commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
    linux_source='tests/linux_reference/bitmap_complement_locked/lib/bitmap.c',
    linux_source_lock='compatibility/native-linux-bitmap-complement-dynamic-v2-linux-source-lock.json',
    profile='LE64 unsigned long, dynamic unsigned int nbits, exclusive mutable destination',
    normalized_nbits_domain=[0, U32], captured_length_policy_cap=None,
    normalized_nbits_policy_cap=None, captured_length_type='unsigned usize64',
    scalar_normalization='Take the unsigned low32 of the entire raw u64 carrier',
    required_extent='ceil(low32(raw_nbits) / 64) * 8, without unsigned32 rounding wrap',
    original_size_arithmetic='BITS_TO_LONGS promotes the expression through sizeof(long) to LP64 size_t',
    maximum_required_bytes=536870912,
    zero_extent_counts='Only normalized nbits zero; success without any memory load or store',
    admission='Check complete destination extent and, for distinct-owner complement, complete source extent before any load or store',
    success_u64=0, refusal_u64=(-22) & MASK, actual_original_c_return_type='void',
    complement_semantics='Invert every byte of every complete required word, including final-word padding',
    inplace_semantics='Use one mutable owner for both original source and destination; invert each old byte once',
    destination_tail_unchanged=True, distinct_owner_source_unchanged=True,
    distinct_owner_destination_disjoint_from_source=True, inplace_single_mutable_owner=True,
    cross_owner_overlap_qualified=False, hia_byte_alignment=1, original_c_word_alignment=8,
    all_metadata_refusals_precede_any_access=True, exclusive_destination_access_required=True,
    atomic_or_concurrent_use_qualified=False, compile_time_constant_specialization_qualified=False,
    full_u32_count_semantics=True, every_physical_buffer_size_exhaustively_tested=False,
    default_runtime_integrated=False, full_linux_acceptance='HOLD',
)


class Function:
    def __init__(self, name, parameters, effects):
        self.lines = ['fn '+name+'('+','.join(n+':'+t for n,t in parameters)+') -> (u64) effects('+effects+') entry(start)']
        self.block('start', parameters)
    def block(self, label, parameters=()):
        self.label = label
        self.names = {n: n if label == 'start' else label+'_'+n for n,t in parameters}
        self.lines.append('block '+label+'('+','.join(self.names[n]+':'+t for n,t in parameters)+')')
    def op(self, key, kind, opcode, *args, attrs=None):
        assert key not in self.names, (self.label, key)
        name = self.label+'_'+key
        self.lines.append('  '+name+':'+kind+' = '+opcode+'('+','.join(self.names[a] for a in args)+')'+
                          ('' if attrs is None else ' '+json.dumps(attrs, separators=(',', ':'))))
        self.names[key] = name
        return key
    def c(self, key, value, kind='u64'): return self.op(key, kind, 'const', attrs={'value': value})
    def jump(self, label, *args): self.lines.append('  jump '+label+'('+','.join(self.names[a] for a in args)+')')
    def branch(self, condition, yes, yesargs, no, noargs=()):
        self.lines.append('  branch '+self.names[condition]+' '+yes+'('+','.join(self.names[a] for a in yesargs)+') '+no+'('+','.join(self.names[a] for a in noargs)+')')
    def ret(self, key): self.lines.append('  ret('+self.names[key]+')')
    def finish(self): return '\n'.join(self.lines)+'\nend\n'

def body(operation):
    maps = ([('source', 'readbuf')] if operation == 'complement' else []) + [('destination', 'mutbuf')]
    parameters = maps + [('raw_nbits', 'u64')]
    f = Function(OPERATIONS[operation], parameters, 'read,write,trap')
    f.c('u32_mask', U32); f.c('padding', 63); f.c('word_shift', 6); f.c('byte_shift', 3)
    f.op('nbits', 'u64', 'bit.and', 'raw_nbits', 'u32_mask')
    f.op('padded', 'u64', 'int.add.wrap', 'nbits', 'padding')
    f.op('words', 'u64', 'int.shr.checked', 'padded', 'word_shift')
    f.op('required', 'u64', 'int.shl.checked', 'words', 'byte_shift')
    extent = maps + [('required', 'u64')]
    extent_keys = tuple(n for n,t in extent)
    f.jump('extent_destination', *extent_keys)
    check_names = ['destination'] + (['source'] if operation == 'complement' else [])
    for index, name in enumerate(check_names):
        f.block('extent_'+name, extent)
        f.op('length', 'usize', 'buffer.len', name)
        f.op('available', 'u64', 'int.cast', 'length', attrs={'mode': 'wrap'})
        f.op('complete', 'bool', 'compare.le', 'required', 'available')
        next_block = 'extent_'+check_names[index+1] if index+1 < len(check_names) else 'empty'
        f.branch('complete', next_block, extent_keys, 'invalid')
    f.block('empty', extent); f.c('zero', 0)
    f.op('empty', 'bool', 'compare.eq', 'required', 'zero')
    f.branch('empty', 'success', (), 'initialize', extent_keys)
    f.block('initialize', extent)
    f.c('zero', 0, 'usize'); f.c('one', 1, 'usize')
    f.op('limit', 'usize', 'int.cast', 'required', attrs={'mode': 'wrap'})
    loop = maps + [('at', 'usize'), ('limit', 'usize'), ('one', 'usize')]
    f.jump('write', *(tuple(n for n,t in maps)+('zero', 'limit', 'one')))
    f.block('write', loop)
    f.op('old', 'u8', 'buffer.load', 'source' if operation == 'complement' else 'destination', 'at')
    f.op('wide', 'u64', 'int.cast', 'old', attrs={'mode': 'wrap'})
    f.c('byte_mask', 255)
    f.op('inverse', 'u64', 'int.sub.wrap', 'byte_mask', 'wide')
    f.op('value', 'u8', 'int.cast', 'inverse', attrs={'mode': 'wrap'})
    f.lines.append('  _ = buffer.store('+','.join(f.names[n] for n in ('destination', 'at', 'value'))+')')
    f.op('next', 'usize', 'int.add.wrap', 'at', 'one')
    f.op('more', 'bool', 'compare.lt', 'next', 'limit')
    f.branch('more', 'write', tuple(n for n,t in maps)+('next', 'limit', 'one'), 'success')
    f.block('success'); f.c('value', 0); f.ret('value')
    f.block('invalid'); f.c('value', (-22) & MASK); f.ret('value')
    return f.finish()


def render():
    for name, expected in PINS.items():
        raw = (ROOT / name).read_bytes()
        assert (len(raw), hashlib.sha256(raw).hexdigest()) == expected, name
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(EXPORTS)+')\n'+
            ''.join(body(op) for op in OPERATIONS))


def source_paths():
    return [Path(__file__).resolve(), SOURCE, CONTRACT, REFERENCE_LOCK, *(ROOT / name for name in PINS)]


def check():
    assert SOURCE.read_text() == render(), 'Dynamic complement source differs from author'
    assert json.loads(CONTRACT.read_text()) == ABI, 'Dynamic complement ABI differs'
    words = {name: sum(2 if kind in (6, 7) else 1 for kind in shape['parameters']) for name,shape in EXPORTS.items()}
    assert list(words.values()) == [5, 3]
    return dict(status='SOURCE_PASS', hia_functions=2, exports=2, public_physical_words=words,
                count_domain='full unsigned int32', policy_capture_cap=None, policy_count_cap=None,
                native_calls=0, compiler_calls=0, default_runtime_integrated=False, full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true'); args = parser.parse_args()
    if args.write:
        SOURCE.write_text(render()); CONTRACT.write_text(json.dumps(ABI, sort_keys=True, indent=2)+'\n')
    print(json.dumps(check(), sort_keys=True))
