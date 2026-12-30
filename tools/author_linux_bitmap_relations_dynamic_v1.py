#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author four dynamic Linux bitmap relations with complete u32 count semantics."""
from __future__ import annotations
import argparse,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/linux_bitmap_relations_dynamic_v1.hepta'
CONTRACT=ROOT/'compatibility/native-linux-bitmap-relations-dynamic-v1-abi.json'
REFERENCE_LOCK=ROOT/'compatibility/native-linux-bitmap-relations-dynamic-v1-linux-source-lock.json'
MASK=(1<<64)-1
U32=(1<<32)-1
OPERATIONS=('equal','intersects','subset','or_equal')
EXPORTS={f'native_linux_bitmap_{op}64_dynamic_v1':dict(parameters=[6,1,1,1] if op=='or_equal' else [6,1,1],effects=10) for op in OPERATIONS}
PINS={
    'tests/linux_reference/bitmap_predicates_locked/lib/bitmap.c':(27989,'6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56'),
    'tests/linux_reference/bitmap_predicates_locked/include/linux/bitmap.h':(31839,'394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f'),
    'tests/linux_reference/bitmap_predicates_locked/include/linux/bitops.h':(10494,'fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209'),
    'tests/linux_reference/bitmap_predicates_locked/include/linux/bits.h':(2901,'6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c'),
    'tests/linux_reference/bitmap_predicates_locked/include/uapi/linux/const.h':(2185,'806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855'),
}
ABI=dict(
    schema='heptakernel.native-linux-bitmap-relations-dynamic.v1',source='src/linux_bitmap_relations_dynamic_v1.hepta',exports=EXPORTS,
    linux_commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',linux_source='tests/linux_reference/bitmap_predicates_locked/lib/bitmap.c',
    linux_source_lock='compatibility/native-linux-bitmap-relations-dynamic-v1-linux-source-lock.json',
    profile='LE64 unsigned long, dynamic unsigned int nbits, readonly aliased slices',
    binary_parameters=['pair:readbuf','raw_nbits:u64','raw_right_offset:u64'],
    ternary_parameters=['pair:readbuf','raw_nbits:u64','raw_right_offset:u64','raw_third_offset:u64'],
    public_physical_words={'equal':4,'intersects':4,'subset':4,'or_equal':5},
    normalized_nbits_domain=[0,U32],captured_length_policy_cap=None,normalized_nbits_policy_cap=None,
    scalar_normalization='nbits uses unsigned low32; slice offsets and captured length retain all64 bits',
    required_extent='ceil(low32(raw_nbits)/64)*8 without u32 addition wrap',maximum_required_bytes=536870912,
    zero_count={'equal':1,'intersects':0,'subset':1,'or_equal':1},zero_count_ignores_all_offsets=True,zero_count_has_no_memory_access=True,
    admission='For nonzero nbits check the entire left, right and applicable third complete-word extents before any load; check offset<=length before subtraction',
    all_metadata_refusals_precede_any_load=True,refusal_u64=(-22)&MASK,original_c_return_type='bool',
    result_semantics='equal: left==right; intersects: (left&right)!=0; subset: (left&~right)==0; or_equal: (left|right)==third; only bits below nbits participate',
    captured_source_unchanged=True,readonly_slices_may_overlap=True,returned_or_mutable_views=False,
    hia_byte_alignment=1,original_c_word_alignment=8,
    original_c_transport='Every used offset remains inside the captured pool and divisible by eight, including on the zero-count path',
    native_access_order_equivalence_claimed=False,compile_time_constant_specialization_qualified=False,
    full_u32_count_semantics=True,every_physical_buffer_size_exhaustively_tested=False,
    default_runtime_integrated=False,full_linux_acceptance='HOLD',
)


class Function:
    def __init__(self,name,parameters):
        self.lines=['fn '+name+'('+','.join(n+':'+t for n,t in parameters)+') -> (u64) effects(read,trap) entry(start)']
        self.block('start',parameters)
    def block(self,label,parameters=()):
        self.label=label;self.names={n:n if label=='start' else label+'_'+n for n,t in parameters}
        self.lines.append('block '+label+'('+','.join(self.names[n]+':'+t for n,t in parameters)+')')
    def op(self,key,kind,opcode,*args,attrs=None):
        assert key not in self.names,(self.label,key)
        name=self.label+'_'+key
        self.lines.append('  '+name+':'+kind+' = '+opcode+'('+','.join(self.names[x] for x in args)+')'+('' if attrs is None else ' '+json.dumps(attrs,separators=(',',':'))))
        self.names[key]=name;return key
    def c(self,key,value,kind='u64'):return self.op(key,kind,'const',attrs={'value':value})
    def jump(self,label,*args):self.lines.append('  jump '+label+'('+','.join(self.names[x] for x in args)+')')
    def branch(self,test,yes,ya,no,na=()):
        self.lines.append('  branch '+self.names[test]+' '+yes+'('+','.join(self.names[x] for x in ya)+') '+no+'('+','.join(self.names[x] for x in na)+')')
    def ret(self,key):self.lines.append('  ret('+self.names[key]+')')
    def finish(self):return '\n'.join(self.lines)+'\nend\n'


def observe(f,operation):
    f.op('right_at','usize','int.add.wrap','right','at')
    f.op('left_byte','u8','buffer.load','pair','at')
    f.op('right_byte','u8','buffer.load','pair','right_at')
    f.op('left','u64','int.cast','left_byte',attrs={'mode':'wrap'})
    f.op('right_value','u64','int.cast','right_byte',attrs={'mode':'wrap'})
    if operation=='or_equal':
        f.op('third_at','usize','int.add.wrap','third','at')
        f.op('third_byte','u8','buffer.load','pair','third_at')
        f.op('third_value','u64','int.cast','third_byte',attrs={'mode':'wrap'})
        f.op('merged','u64','bit.or','left','right_value')
        f.op('observed','u64','int.sub.wrap','merged','third_value')
    elif operation=='equal':f.op('observed','u64','int.sub.wrap','left','right_value')
    elif operation=='intersects':f.op('observed','u64','bit.and','left','right_value')
    else:
        f.op('common','u64','bit.and','left','right_value')
        f.op('observed','u64','int.sub.wrap','left','common')


def body(operation):
    ternary=operation=='or_equal'
    parameters=[('pair','readbuf'),('raw_nbits','u64'),('raw_right_offset','u64')]
    if ternary:parameters.append(('raw_third_offset','u64'))
    f=Function('native_linux_bitmap_'+operation+'64_dynamic_v1',parameters)
    f.c('u32_mask',U32);f.c('zero',0)
    f.op('nbits','u64','bit.and','raw_nbits','u32_mask')
    f.op('empty','bool','compare.eq','nbits','zero')
    f.branch('empty','complete',(),'extent',('pair','nbits','raw_right_offset','raw_third_offset' if ternary else 'zero'))
    initial=[('pair','readbuf'),('nbits','u64'),('offset','u64'),('third_offset','u64')]
    f.block('extent',initial)
    f.c('padding',63);f.c('six',6);f.c('three',3)
    f.op('padded','u64','int.add.wrap','nbits','padding')
    f.op('words','u64','int.shr.checked','padded','six')
    f.op('required','u64','int.shl.checked','words','three')
    f.op('length','usize','buffer.len','pair')
    f.op('size','u64','int.cast','length',attrs={'mode':'wrap'})
    f.op('left_complete','bool','compare.le','required','size')
    state=initial+[('required','u64'),('size','u64')];keys=tuple(n for n,t in state)
    f.branch('left_complete','right_offset_gate',keys,'invalid')
    for role,field,next_block in [('right','offset','third_offset_gate' if ternary else 'prepare')]+([('third','third_offset','prepare')] if ternary else []):
        f.block(role+'_offset_gate',state)
        f.op('inside','bool','compare.le',field,'size')
        f.branch('inside',role+'_extent_gate',keys,'invalid')
        f.block(role+'_extent_gate',state)
        f.op('available','u64','int.sub.wrap','size',field)
        f.op('full','bool','compare.le','required','available')
        f.branch('full',next_block,keys,'invalid')
    f.block('prepare',state)
    f.c('zero',0,'usize');f.c('one',1,'usize');f.c('three',3);f.c('seven',7);f.c('unit',1)
    f.op('whole','u64','int.shr.checked','nbits','three')
    f.op('remainder','u64','bit.and','nbits','seven')
    f.op('upper','u64','int.shl.checked','unit','remainder')
    f.op('mask','u64','int.sub.wrap','upper','unit')
    f.op('stop','usize','int.cast','whole',attrs={'mode':'wrap'})
    f.op('right','usize','int.cast','offset',attrs={'mode':'wrap'})
    f.op('third','usize','int.cast','third_offset',attrs={'mode':'wrap'})
    loop=[('pair','readbuf'),('at','usize'),('stop','usize'),('right','usize'),('third','usize'),('mask','u64'),('one','usize')]
    loopkeys=tuple(n for n,t in loop)
    f.jump('full_check','pair','zero','stop','right','third','mask','one')
    f.block('full_check',loop)
    f.op('more','bool','compare.lt','at','stop')
    f.branch('more','full_byte',loopkeys,'partial_check',loopkeys)
    f.block('full_byte',loop);observe(f,operation)
    f.c('zero',0);f.op('witness','bool','compare.ne','observed','zero')
    f.op('next','usize','int.add.wrap','at','one')
    f.branch('witness','witness',(),'full_check',('pair','next','stop','right','third','mask','one'))
    f.block('partial_check',loop)
    f.c('zero',0);f.op('partial','bool','compare.ne','mask','zero')
    f.branch('partial','partial_byte',loopkeys,'complete')
    f.block('partial_byte',loop);observe(f,operation)
    f.op('masked','u64','bit.and','observed','mask')
    f.c('zero',0);f.op('witness','bool','compare.ne','masked','zero')
    f.branch('witness','witness',(),'complete')
    f.block('witness');f.c('value',1 if operation=='intersects' else 0);f.ret('value')
    f.block('complete');f.c('value',0 if operation=='intersects' else 1);f.ret('value')
    f.block('invalid');f.c('value',(-22)&MASK);f.ret('value')
    return f.finish()


def render():
    for name,expected in PINS.items():
        raw=(ROOT/name).read_bytes();assert (len(raw),hashlib.sha256(raw).hexdigest())==expected,name
    return 'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(EXPORTS)+')\n'+''.join(body(op) for op in OPERATIONS)


def source_paths():return [Path(__file__).resolve(),SOURCE,CONTRACT,REFERENCE_LOCK,*(ROOT/name for name in PINS)]


def check():
    assert SOURCE.read_text()==render(),'Relations source differs from author'
    assert json.loads(CONTRACT.read_text())==ABI,'Relations ABI differs'
    words={name:sum(2 if x==6 else 1 for x in row['parameters']) for name,row in EXPORTS.items()}
    assert sorted(words.values())==[4,4,4,5]
    return dict(status='SOURCE_PASS',hia_functions=4,public_physical_words=words,full_u32_count_semantics=True,
                maximum_required_bytes=536870912,new_native_calls=0,new_compilers=0,default_runtime_integrated=False,full_linux_acceptance='HOLD')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--write',action='store_true');args=parser.parse_args()
    if args.write:SOURCE.write_text(render());CONTRACT.write_text(json.dumps(ABI,sort_keys=True,indent=2)+'\n')
    print(json.dumps(check(),sort_keys=True))
