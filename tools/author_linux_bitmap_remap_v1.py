#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose whole-bitmap remapping from complete qualified HIA providers."""
from __future__ import annotations
import argparse, hashlib, json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/linux_bitmap_remap_v1.hepta'
CONTRACT = ROOT / 'compatibility/native-linux-bitmap-remap-v1-abi.json'
REFERENCE_LOCK = ROOT / 'compatibility/native-linux-bitmap-remap-v1-linux-source-lock.json'
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
EXPORT = 'native_linux_bitmap_remap64_v1'
EXPORTS = {EXPORT: dict(parameters=[7, 6, 1, 1], effects=14)}
PARENTS = {
    'src/linux_bitmap_bitremap_v1.hepta': (42603, '0b6e544acaac6ce0b7820bb8547b7e9cdb94404a99aeaf362ea45a50edcee15c'),
    'src/linux_bitmap_bulk_v1.hepta': (15021, '2b8645ec9e81c7fdcc7d8ce6565be30908b286651e8b7e119b7d2655d5d198d6'),
    'src/linux_bitmap_range_v1.hepta': (21511, '2b9f66bffeafce0e8feaea279add464e659a7a0c243720ebcafb2c88baac17f9'),
}
PROVIDERS = {
    'native_linux_bitmap_bitremap32_v1': ('src/linux_bitmap_bitremap_v1.hepta', 422, '5f61a7782ca778edb281f69700379c22df38232467461c4ddcc10f0609524679'),
    'native_linux_bitmap_bitremap64_v1': ('src/linux_bitmap_bitremap_v1.hepta', 422, '37f0a68067b75340a25cfdf35b7fb330681f67e58f5c979b47adf07e7e703a48'),
    'bitmap_bitremap_count': ('src/linux_bitmap_bitremap_v1.hepta', 13345, 'b06381388187487506a1a80b183a72ac78622058ccf2cba183d551fd5c4b0705'),
    'bitmap_bitremap_pack': ('src/linux_bitmap_bitremap_v1.hepta', 1428, '819393401fb453efd861825126eebd15ef7a4dde51e0d1f7300e6f0b68ceddad'),
    'bitmap_bitremap_rank': ('src/linux_bitmap_bitremap_v1.hepta', 3464, 'e2dbece3852e465d52b8a1aee4e4fedd2fa34ae73b1cae5357f4ed08b007656b'),
    'bitmap_bitremap_select': ('src/linux_bitmap_bitremap_v1.hepta', 8108, '35686695cd930e75cbcea18ecf5ba1d08d2350e8b0314541611236846efdd6c5'),
    'bitmap_bitremap_engine': ('src/linux_bitmap_bitremap_v1.hepta', 15283, '50b8745091d0cba6198a772d078577d6f4e32581759a9704b017c8a179a68dfd'),
    'native_linux_bitmap_zero64_v1': ('src/linux_bitmap_bulk_v1.hepta', 2210, '7020067396c49c94085eb187fda0fa6d496b54214cde859dbac690fb7703e4a9'),
    'native_linux_bitmap_set64_v1': ('src/linux_bitmap_range_v1.hepta', 5264, '5b825b55ebe7e73d5bfced982412c827be2c2cc975120c04f67ecb061f909f40'),
}
PIN = 'tests/linux_reference/bitmap_bitremap_locked/lib/bitmap.c'
PIN_ID = (27989, '6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56')
ABI = dict(
    schema='heptakernel.native-linux-bitmap-remap.v1', source='src/linux_bitmap_remap_v1.hepta',
    exports=EXPORTS, linux_commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
    linux_source=PIN, linux_source_lock='compatibility/native-linux-bitmap-remap-v1-linux-source-lock.json',
    profile='LE64 unsigned long, unsigned int nbits; distinct mutable destination owner',
    complete_copied_functions={name: dict(parent=p, bytes=n, sha256=h) for name, (p, n, h) in PROVIDERS.items()},
    logical_parameters=['destination:mutbuf', 'pool:readbuf', 'raw_nbits:u64', 'packed_offsets:u64'],
    physical_abi_words=6, captured_length_max=4096, captured_pool_length_max=12288,
    normalized_nbits_max=32768,
    packed_offsets='source offset in bits 0..15, old offset in bits 16..31, new offset in bits 32..47; bits 48..63 must be zero',
    readonly_capture='One captured pool; three checked readonly subviews of exactly required_extent bytes; arbitrary readonly overlap permitted',
    scalar_normalization='nbits is the unsigned low32 of the complete u64 carrier',
    admission_order=['Destination <=4096 and pool <=12288', 'Packed offset reserved high16 bits are zero',
                     'Unsigned low32 nbits <=32768', 'Complete destination extent',
                     'Each offset <=pool length and required extent <=pool length-offset'],
    required_extent='8 * ceil(normalized nbits / 64) bytes in destination and each derived readonly view',
    zero_count='All metadata including offsets is checked; then return zero without memory access or derived pointer construction',
    success='Clear complete destination words, then map each source bit by its old rank modulo new weight; bits outside old and empty new retain identity',
    padding='Every destination padding bit in the final complete word is zero',
    success_u64=0, refusal_u64=(-22) & MASK, actual_original_c_return_type='void',
    all_metadata_refusals_precede_any_store=True, destination_tail_unchanged=True,
    source_old_new_may_alias=True, destination_disjoint_from_all_readonly_owners=True,
    inplace_dst_equals_src_qualified=False, hia_byte_alignment=1, original_c_word_alignment=8,
    original_c_projection='Preserve one shared readonly pool and all three offsets; execute C only when all three offsets admit one common 8-byte alignment phase',
    public_abi_limit_source='compatibility/hia-link-disjoint-toolchain-lock.json public_parameters',
    derived_loan_lifetime='Three readonly loans stay within one call block and end before return; no derived loans cross block edges',
    exclusive_destination_access_required=True, native_access_order_equivalence_claimed=False,
    atomic_or_concurrent_use_qualified=False, default_runtime_integrated=False, full_linux_acceptance='HOLD',
)


class Function:
    def __init__(self, name, parameters, effects):
        self.lines = [f'fn {name}('+','.join(f'{n}:{t}' for n,t in parameters)+') -> (u64) effects('+effects+') entry(start)']
        self.block('start', parameters)
    def block(self, label, parameters=()):
        self.label = label
        self.names = {n: n if label == 'start' else label+'_'+n for n,t in parameters}
        self.lines.append('block '+label+'('+','.join(self.names[n]+':'+t for n,t in parameters)+')')
    def op(self, key, kind, opcode, *args, attrs=None):
        assert key not in self.names, (self.label, key)
        name = self.label+'_'+key
        suffix = '' if attrs is None else ' '+json.dumps(attrs, separators=(',', ':'))
        self.lines.append('  '+name+':'+kind+' = '+opcode+'('+','.join(self.names[a] for a in args)+')'+suffix)
        self.names[key] = name
        return key
    def c(self, key, value, kind='u64'): return self.op(key, kind, 'const', attrs={'value': value})
    def call(self, key, function, *args): return self.op(key, 'u64', 'call', *args, attrs={'function': function})
    def jump(self, label, *args): self.lines.append('  jump '+label+'('+','.join(self.names[a] for a in args)+')')
    def branch(self, condition, yes, yesargs, no, noargs=()):
        self.lines.append('  branch '+self.names[condition]+' '+yes+'('+','.join(self.names[a] for a in yesargs)+') '+no+'('+','.join(self.names[a] for a in noargs)+')')
    def ret(self, key): self.lines.append('  ret('+self.names[key]+')')
    def finish(self): return '\n'.join(self.lines)+'\nend\n'


def captured_entry():
    parameters = [('destination', 'mutbuf'), ('pool', 'readbuf'),
                  ('raw_nbits', 'u64'), ('packed_offsets', 'u64')]
    keys = tuple(name for name, _ in parameters)
    f = Function(EXPORT, parameters, 'read,write,trap')
    f.jump('capture_cap_destination', *keys)
    for name, cap, next_block in (('destination', 4096, 'capture_cap_pool'),
                                  ('pool', 12288, 'capture_reserved')):
        f.block('capture_cap_'+name, parameters)
        f.op('length', 'usize', 'buffer.len', name)
        f.op('available', 'u64', 'int.cast', 'length', attrs={'mode': 'wrap'})
        f.c('cap', cap); f.op('bounded', 'bool', 'compare.le', 'available', 'cap')
        f.branch('bounded', next_block, keys, 'capture_invalid')
    f.block('capture_reserved', parameters)
    f.c('reserved_mask', 0xFFFF000000000000); f.c('zero', 0)
    f.op('reserved', 'u64', 'bit.and', 'packed_offsets', 'reserved_mask')
    f.op('clear', 'bool', 'compare.eq', 'reserved', 'zero')
    f.branch('clear', 'capture_normalize', keys, 'capture_invalid')
    f.block('capture_normalize', parameters); f.c('mask', U32)
    f.op('nbits', 'u64', 'bit.and', 'raw_nbits', 'mask')
    f.c('limit', 32768); f.op('bounded', 'bool', 'compare.le', 'nbits', 'limit')
    normal = parameters + [('nbits', 'u64')]
    normal_keys = tuple(name for name, _ in normal)
    f.branch('bounded', 'capture_geometry', normal_keys, 'capture_invalid')
    f.block('capture_geometry', normal)
    f.c('padding', 63); f.c('word_shift', 6); f.c('byte_shift', 3)
    f.op('padded', 'u64', 'int.add.wrap', 'nbits', 'padding')
    f.op('words', 'u64', 'int.shr.checked', 'padded', 'word_shift')
    f.op('required', 'u64', 'int.shl.checked', 'words', 'byte_shift')
    extent = normal + [('required', 'u64')]
    extent_keys = tuple(name for name, _ in extent)
    f.jump('capture_extent_destination', *extent_keys)
    f.block('capture_extent_destination', extent)
    f.op('length', 'usize', 'buffer.len', 'destination')
    f.op('available', 'u64', 'int.cast', 'length', attrs={'mode': 'wrap'})
    f.op('complete', 'bool', 'compare.le', 'required', 'available')
    f.branch('complete', 'capture_offset_source', extent_keys, 'capture_invalid')
    names = ('source', 'old', 'new')
    for index, name in enumerate(names):
        f.block('capture_offset_'+name, extent)
        f.op('length', 'usize', 'buffer.len', 'pool')
        f.op('available', 'u64', 'int.cast', 'length', attrs={'mode': 'wrap'})
        f.c('shift', index*16); f.c('offset_mask', 65535)
        f.op('shifted', 'u64', 'int.shr.checked', 'packed_offsets', 'shift')
        f.op('offset', 'u64', 'bit.and', 'shifted', 'offset_mask')
        f.op('inside', 'bool', 'compare.le', 'offset', 'available')
        ranged = extent + [('available', 'u64'), ('offset', 'u64')]
        ranged_keys = tuple(key for key, _ in ranged)
        f.branch('inside', 'capture_range_'+name, ranged_keys, 'capture_invalid')
        f.block('capture_range_'+name, ranged)
        f.op('remaining', 'u64', 'int.sub.wrap', 'available', 'offset')
        f.op('complete', 'bool', 'compare.le', 'required', 'remaining')
        next_block = 'capture_offset_'+names[index+1] if index+1 < len(names) else 'capture_empty'
        f.branch('complete', next_block, extent_keys, 'capture_invalid')
    f.block('capture_empty', extent); f.c('zero', 0)
    f.op('empty', 'bool', 'compare.eq', 'nbits', 'zero')
    f.branch('empty', 'capture_zero', (), 'capture_invoke', extent_keys)
    f.block('capture_invoke', extent); f.c('offset_mask', 65535)
    f.op('size', 'usize', 'int.cast', 'required', attrs={'mode': 'wrap'})
    for index, name in enumerate(names):
        f.c(name+'_shift', index*16)
        f.op(name+'_shifted', 'u64', 'int.shr.checked', 'packed_offsets', name+'_shift')
        f.op(name+'_offset64', 'u64', 'bit.and', name+'_shifted', 'offset_mask')
        f.op(name+'_offset', 'usize', 'int.cast', name+'_offset64', attrs={'mode': 'wrap'})
        f.op(name, 'readbuf', 'borrow.read_range', 'pool', name+'_offset', 'size')
    f.call('status', 'bitmap_remap_engine', 'destination', 'source', 'old', 'new', 'raw_nbits')
    for name in reversed(names): f.lines.append('  _ = loan.end('+f.names[name]+')')
    f.ret('status')
    f.block('capture_zero'); f.c('value', 0); f.ret('value')
    f.block('capture_invalid'); f.c('value', (-22) & MASK); f.ret('value')
    return f.finish()


def coordinator():
    maps = [('destination', 'mutbuf'), ('source', 'readbuf'), ('old', 'readbuf'), ('new', 'readbuf')]
    pre = maps + [('raw_nbits', 'u64')]; keys = tuple(n for n,t in pre)
    f = Function('bitmap_remap_engine', pre, 'read,write,trap')
    f.jump('cap_destination', *keys)
    for i, (name, _) in enumerate(maps):
        f.block('cap_'+name, pre)
        f.op('length', 'usize', 'buffer.len', name)
        f.op('available', 'u64', 'int.cast', 'length', attrs={'mode': 'wrap'})
        f.c('cap', 4096); f.op('bounded', 'bool', 'compare.le', 'available', 'cap')
        next_block = 'cap_'+maps[i+1][0] if i+1 < len(maps) else 'normalize'
        f.branch('bounded', next_block, keys, 'invalid')
    f.block('normalize', pre); f.c('mask', U32)
    f.op('nbits', 'u64', 'bit.and', 'raw_nbits', 'mask')
    f.c('limit', 32768); f.op('bounded', 'bool', 'compare.le', 'nbits', 'limit')
    normal = maps + [('nbits', 'u64')]; normal_keys = tuple(n for n,t in normal)
    f.branch('bounded', 'geometry', normal_keys, 'invalid')
    f.block('geometry', normal)
    f.c('padding', 63); f.c('word_shift', 6); f.c('byte_shift', 3)
    f.op('padded', 'u64', 'int.add.wrap', 'nbits', 'padding')
    f.op('words', 'u64', 'int.shr.checked', 'padded', 'word_shift')
    f.op('required', 'u64', 'int.shl.checked', 'words', 'byte_shift')
    extent = normal + [('required', 'u64')]; extent_keys = tuple(n for n,t in extent)
    f.jump('extent_destination', *extent_keys)
    for i, (name, _) in enumerate(maps):
        f.block('extent_'+name, extent)
        f.op('length', 'usize', 'buffer.len', name)
        f.op('available', 'u64', 'int.cast', 'length', attrs={'mode': 'wrap'})
        f.op('complete', 'bool', 'compare.le', 'required', 'available')
        if i+1 < len(maps): f.branch('complete', 'extent_'+maps[i+1][0], extent_keys, 'invalid')
        else: f.branch('complete', 'clear', normal_keys, 'invalid')
    f.block('clear', normal); f.c('zero', 0)
    f.call('status', 'native_linux_bitmap_zero64_v1', 'destination', 'nbits')
    f.op('ok', 'bool', 'compare.eq', 'status', 'zero')
    f.branch('ok', 'scan', normal_keys+('zero',), 'finished', ('status',))
    loop = normal + [('position', 'u64')]; loop_keys = tuple(n for n,t in loop)
    f.block('scan', loop); f.op('more', 'bool', 'compare.lt', 'position', 'nbits')
    f.branch('more', 'source_bit', loop_keys, 'success')
    f.block('source_bit', loop)
    f.c('byte_shift', 3); f.c('bit_mask', 7); f.c('one', 1); f.c('zero', 0)
    f.op('byte', 'u64', 'int.shr.checked', 'position', 'byte_shift')
    f.op('offset', 'usize', 'int.cast', 'byte', attrs={'mode': 'wrap'})
    f.op('octet', 'u8', 'buffer.load', 'source', 'offset')
    f.op('value', 'u64', 'int.cast', 'octet', attrs={'mode': 'wrap'})
    f.op('shift', 'u64', 'bit.and', 'position', 'bit_mask')
    f.op('selected_mask', 'u64', 'int.shl.checked', 'one', 'shift')
    f.op('selected', 'u64', 'bit.and', 'value', 'selected_mask')
    f.op('is_set', 'bool', 'compare.ne', 'selected', 'zero')
    f.branch('is_set', 'map_bit', loop_keys, 'advance', loop_keys)
    f.block('map_bit', loop); f.c('one', 1); f.c('zero', 0)
    f.call('mapped', 'native_linux_bitmap_bitremap64_v1', 'old', 'new', 'position', 'nbits')
    f.call('status', 'native_linux_bitmap_set64_v1', 'destination', 'mapped', 'one')
    f.op('ok', 'bool', 'compare.eq', 'status', 'zero')
    f.branch('ok', 'advance', loop_keys, 'finished', ('status',))
    f.block('advance', loop); f.c('one', 1)
    f.op('next', 'u64', 'int.add.wrap', 'position', 'one')
    f.jump('scan', *normal_keys, 'next')
    f.block('success'); f.c('value', 0); f.ret('value')
    f.block('invalid'); f.c('value', (-22) & MASK); f.ret('value')
    f.block('finished', [('value', 'u64')]); f.ret('value')
    return f.finish()


def retained_functions():
    parents = {}
    for p, expected in PARENTS.items():
        raw = (ROOT / p).read_bytes()
        assert (len(raw), hashlib.sha256(raw).hexdigest()) == expected, p
        parents[p] = raw.decode()
    result = []
    for name, (p, size, digest) in PROVIDERS.items():
        text = parents[p]; marker = 'fn '+name+'('; assert text.count(marker) == 1
        start = text.index(marker); body = text[start:text.index('\nend\n', start)+5]
        assert (len(body.encode()), hashlib.sha256(body.encode()).hexdigest()) == (size, digest), name
        result.append(body)
    return result


def render():
    raw = (ROOT / PIN).read_bytes()
    assert (len(raw), hashlib.sha256(raw).hexdigest()) == PIN_ID
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT+')\n'+captured_entry()+coordinator()+''.join(retained_functions()))


def source_paths():
    return [Path(__file__).resolve(), SOURCE, CONTRACT, REFERENCE_LOCK, ROOT / PIN, *(ROOT / p for p in PARENTS)]


def check():
    assert SOURCE.read_text() == render(), 'Whole-bitmap coordinator or complete providers changed'
    assert json.loads(CONTRACT.read_text()) == ABI, 'Remap ABI changed'
    words = sum(2 if kind in (6, 7) else 1 for kind in EXPORTS[EXPORT]['parameters'])
    assert words == ABI['physical_abi_words'] == 6
    return dict(status='SOURCE_PASS', hia_functions=11, exports=1, complete_providers=9, public_physical_words=words,
                new_native_calls=0, new_compilers=0, default_runtime_integrated=False, full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true'); args = parser.parse_args()
    if args.write:
        SOURCE.write_text(render()); CONTRACT.write_text(json.dumps(ABI, sort_keys=True, indent=2)+'\n')
    print(json.dumps(check(), sort_keys=True))
