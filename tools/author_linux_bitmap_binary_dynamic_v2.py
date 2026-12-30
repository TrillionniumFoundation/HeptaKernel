#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author dynamic LE64 Linux bitmap binary operations over the full u32 domain."""
from __future__ import annotations
import argparse, hashlib, json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/linux_bitmap_binary_dynamic_v2.hepta'
CONTRACT = ROOT / 'compatibility/native-linux-bitmap-binary-dynamic-v2-abi.json'
REFERENCE_LOCK = ROOT / 'compatibility/native-linux-bitmap-binary-dynamic-v2-linux-source-lock.json'
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
EXPORTS = {f'native_linux_bitmap_{op}64_v2': dict(parameters=[6, 1, 1, 7], effects=14)
           for op in ('and', 'or', 'xor', 'andnot')}
PINS = {
    'tests/linux_reference/bitmap_binary_locked/lib/bitmap.c': (27989, '6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56'),
    'tests/linux_reference/bitmap_binary_locked/include/linux/bitmap.h': (31839, '394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f'),
    'tests/linux_reference/bitmap_binary_locked/include/linux/bitops.h': (10494, 'fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209'),
    'tests/linux_reference/bitmap_binary_locked/include/linux/bits.h': (2901, '6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c'),
    'tests/linux_reference/bitmap_binary_locked/include/uapi/linux/const.h': (2185, '806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855'),
}
ABI = dict(
    schema='heptakernel.native-linux-bitmap-binary-dynamic.v2',
    source='src/linux_bitmap_binary_dynamic_v2.hepta', exports=EXPORTS,
    linux_commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
    linux_source='tests/linux_reference/bitmap_binary_locked/lib/bitmap.c',
    linux_source_lock='compatibility/native-linux-bitmap-binary-dynamic-v2-linux-source-lock.json',
    profile='LE64 unsigned long; dynamic unsigned int nbits; exclusive mutable destination',
    public_parameters=['pair:readbuf', 'raw_nbits:u64', 'raw_right_offset:u64', 'destination:mutbuf'],
    public_physical_words=6, normalized_nbits_domain=[0, U32],
    captured_length_policy_cap=None, normalized_nbits_policy_cap=None,
    captured_length_type='unsigned usize64', right_offset_type='unsigned u64 with no narrowing',
    scalar_normalization='Use the unsigned low32 of the entire raw nbits u64 carrier',
    required_extent='ceil(low32(raw_nbits) / 64) * 8, evaluated without unsigned32 addition wrap',
    original_size_arithmetic='BITS_TO_LONGS uses BITS_PER_TYPE(long), whose sizeof promotes the addition to unsigned size_t64',
    maximum_required_bytes=536870912,
    zero_extent_counts='Only normalized nbits=0; ignore the right offset and return zero with no memory access',
    admission='For nonzero nbits require full destination and left extents; check right_offset<=pair_length before subtraction, then require full right extent',
    all_metadata_refusals_precede_any_store=True, refusal_u64=(-22) & MASK,
    original_c_return_types={'and':'bool', 'or':'void', 'xor':'void', 'andnot':'bool'},
    and_andnot_semantics='Mask every bit at and above nbits in the final complete word; return 1 iff the selected result is nonzero',
    or_xor_semantics='Retain all bits of the complete final word including padding; HIA returns zero for original C void',
    destination_tail_unchanged=True, complete_readonly_pair_unchanged=True,
    readonly_slices_may_overlap=True, destination_disjoint_from_pair=True,
    hia_byte_alignment=1, original_c_word_alignment=8,
    original_c_right_offset_alignment=8, exclusive_destination_access_required=True,
    atomic_or_concurrent_use_qualified=False, compile_time_constant_specialization_qualified=False,
    full_u32_count_semantics=True, every_physical_buffer_size_exhaustively_tested=False,
    default_runtime_integrated=False, full_linux_acceptance='HOLD',
)


class Function:
    def __init__(self, name, parameters):
        self.lines = ['fn '+name+'('+','.join(n+':'+t for n,t in parameters)+') -> (u64) effects(read,write,trap) entry(start)']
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
    def store(self, owner, index, value):
        self.lines.append('  _ = buffer.store('+','.join(self.names[n] for n in (owner,index,value))+')')
    def finish(self): return '\n'.join(self.lines)+'\nend\n'


def combine(f, operation):
    f.op('right_at', 'usize', 'int.add.wrap', 'right', 'at')
    f.op('left_byte', 'u8', 'buffer.load', 'pair', 'at')
    f.op('right_byte', 'u8', 'buffer.load', 'pair', 'right_at')
    f.op('left_wide', 'u64', 'int.cast', 'left_byte', attrs={'mode': 'wrap'})
    f.op('right_wide', 'u64', 'int.cast', 'right_byte', attrs={'mode': 'wrap'})
    if operation == 'xor':
        f.op('either', 'u64', 'bit.or', 'left_wide', 'right_wide')
        f.op('both', 'u64', 'bit.and', 'left_wide', 'right_wide')
        f.op('combined', 'u64', 'int.sub.wrap', 'either', 'both')
    elif operation == 'andnot':
        f.c('byte_mask', 255)
        f.op('inverse', 'u64', 'int.sub.wrap', 'byte_mask', 'right_wide')
        f.op('combined', 'u64', 'bit.and', 'left_wide', 'inverse')
    else:
        f.op('combined', 'u64', 'bit.'+operation, 'left_wide', 'right_wide')


def body(operation):
    masking = operation in ('and', 'andnot')
    f = Function('native_linux_bitmap_'+operation+'64_v2',
                 [('pair','readbuf'),('raw_nbits','u64'),('raw_right_offset','u64'),('destination','mutbuf')])
    f.c('u32_mask', U32); f.c('zero', 0)
    f.op('nbits', 'u64', 'bit.and', 'raw_nbits', 'u32_mask')
    f.op('empty', 'bool', 'compare.eq', 'nbits', 'zero')
    f.branch('empty', 'zero', (), 'extent', ('pair','destination','nbits','raw_right_offset'))
    state = [('pair','readbuf'),('destination','mutbuf'),('nbits','u64'),('offset','u64')]
    f.block('extent', state)
    f.c('padding', 63); f.c('word_shift', 6); f.c('byte_shift', 3)
    f.op('padded', 'u64', 'int.add.wrap', 'nbits', 'padding')
    f.op('words', 'u64', 'int.shr.checked', 'padded', 'word_shift')
    f.op('required', 'u64', 'int.shl.checked', 'words', 'byte_shift')
    full = state + [('required','u64')]; keys = tuple(n for n,t in full)
    f.op('destination_length', 'usize', 'buffer.len', 'destination')
    f.op('destination_size', 'u64', 'int.cast', 'destination_length', attrs={'mode':'wrap'})
    f.op('complete', 'bool', 'compare.le', 'required', 'destination_size')
    f.branch('complete','extent_left',keys,'invalid')
    f.block('extent_left',full)
    f.op('pair_length','usize','buffer.len','pair')
    f.op('pair_size','u64','int.cast','pair_length',attrs={'mode':'wrap'})
    f.op('complete','bool','compare.le','required','pair_size')
    with_size = full + [('pair_size','u64')]; sizekeys=keys+('pair_size',)
    f.branch('complete','offset_gate',sizekeys,'invalid')
    f.block('offset_gate',with_size)
    f.op('inside','bool','compare.le','offset','pair_size')
    f.branch('inside','extent_right',sizekeys,'invalid')
    f.block('extent_right',with_size)
    f.op('available','u64','int.sub.wrap','pair_size','offset')
    f.op('complete','bool','compare.le','required','available')
    f.branch('complete','prepare',keys,'invalid')
    f.block('prepare',full)
    f.c('zero',0,'usize');f.c('one',1,'usize');f.c('aggregate',0)
    f.op('right','usize','int.cast','offset',attrs={'mode':'wrap'})
    f.op('end','usize','int.cast','required',attrs={'mode':'wrap'})
    if masking:
        f.c('three',3);f.c('seven',7);f.c('unit',1)
        f.op('whole','u64','int.shr.checked','nbits','three')
        f.op('remainder','u64','bit.and','nbits','seven')
        f.op('upper','u64','int.shl.checked','unit','remainder')
        f.op('mask','u64','int.sub.wrap','upper','unit')
        f.op('stop','usize','int.cast','whole',attrs={'mode':'wrap'})
    else:
        f.op('stop','usize','int.cast','required',attrs={'mode':'wrap'});f.c('mask',0)
    loop=[('pair','readbuf'),('destination','mutbuf'),('right','usize'),('at','usize'),
          ('stop','usize'),('end','usize'),('one','usize'),('mask','u64'),('aggregate','u64')]
    loopkeys=tuple(n for n,t in loop)
    f.jump('full_check','pair','destination','right','zero','stop','end','one','mask','aggregate')
    f.block('full_check',loop)
    f.op('more','bool','compare.lt','at','stop')
    f.branch('more','full_byte',loopkeys,'partial_check',loopkeys)
    f.block('full_byte',loop);combine(f,operation)
    f.op('byte','u8','int.cast','combined',attrs={'mode':'wrap'})
    f.store('destination','at','byte')
    f.op('updated','u64','bit.or','aggregate','combined')
    f.op('next','usize','int.add.wrap','at','one')
    f.jump('full_check','pair','destination','right','next','stop','end','one','mask','updated')
    f.block('partial_check',loop)
    f.c('zero',0)
    f.op('partial','bool','compare.ne','mask','zero')
    padding=[('destination','mutbuf'),('at','usize'),('end','usize'),('one','usize'),('aggregate','u64')]
    padkeys=tuple(n for n,t in padding)
    f.branch('partial','partial_byte',loopkeys,'padding_check',padkeys)
    f.block('partial_byte',loop);combine(f,operation)
    f.op('masked','u64','bit.and','combined','mask')
    f.op('byte','u8','int.cast','masked',attrs={'mode':'wrap'})
    f.store('destination','at','byte')
    f.op('updated','u64','bit.or','aggregate','masked')
    f.op('next','usize','int.add.wrap','at','one')
    f.jump('padding_check','destination','next','end','one','updated')
    f.block('padding_check',padding)
    f.op('more','bool','compare.lt','at','end')
    f.branch('more','padding_byte',padkeys,'done',('aggregate',))
    f.block('padding_byte',padding)
    f.c('zero',0,'u8');f.store('destination','at','zero')
    f.op('next','usize','int.add.wrap','at','one')
    f.jump('padding_check','destination','next','end','one','aggregate')
    f.block('done',[('aggregate','u64')])
    f.c('zero',0)
    if masking:
        f.op('nonzero','bool','compare.ne','aggregate','zero')
        f.branch('nonzero','one',(),'zero')
        f.block('one');f.c('value',1);f.ret('value')
    else:f.ret('zero')
    f.block('zero');f.c('value',0);f.ret('value')
    f.block('invalid');f.c('value',(-22)&MASK);f.ret('value')
    return f.finish()


def render():
    for name,expected in PINS.items():
        raw=(ROOT/name).read_bytes()
        assert (len(raw),hashlib.sha256(raw).hexdigest())==expected,name
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(EXPORTS)+')\n'+
            ''.join(body(op) for op in ('and','or','xor','andnot')))


def source_paths():
    return [Path(__file__).resolve(),SOURCE,CONTRACT,REFERENCE_LOCK,*(ROOT/name for name in PINS)]


def check():
    assert SOURCE.read_text()==render(),'Dynamic binary source differs from author'
    assert json.loads(CONTRACT.read_text())==ABI,'Dynamic binary ABI differs'
    words={name:sum(2 if kind in (6,7) else 1 for kind in shape['parameters']) for name,shape in EXPORTS.items()}
    assert all(count==6 for count in words.values())
    return dict(status='SOURCE_PASS',hia_functions=4,exports=4,public_physical_words=words,
                count_domain='full unsigned int32',maximum_required_bytes=536870912,
                new_native_calls=0,new_compilers=0,default_runtime_integrated=False,full_linux_acceptance='HOLD')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true');args=parser.parse_args()
    if args.write:
        SOURCE.write_text(render());CONTRACT.write_text(json.dumps(ABI,sort_keys=True,indent=2)+'\n')
    print(json.dumps(check(),sort_keys=True))
