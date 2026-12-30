#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author bounded Linux list parsing and retain complete zero/set providers."""
from __future__ import annotations
import argparse, hashlib, json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/linux_bitmap_parselist_v1.hepta'
CONTRACT=ROOT/'compatibility/native-linux-bitmap-parselist-v1-abi.json'
REFERENCE_LOCK=ROOT/'compatibility/native-linux-bitmap-parselist-v1-linux-source-lock.json'
EXPORT='native_linux_bitmap_parselist64_v1'
EXPORTS={EXPORT:dict(parameters=[6,7,1],effects=14)}
MASK=(1<<64)-1
U32=(1<<32)-1
PARENTS={
 'src/linux_bitmap_bulk_v1.hepta':(15021,'2b8645ec9e81c7fdcc7d8ce6565be30908b286651e8b7e119b7d2655d5d198d6',
     'native_linux_bitmap_zero64_v1',2210,'7020067396c49c94085eb187fda0fa6d496b54214cde859dbac690fb7703e4a9'),
 'src/linux_bitmap_range_v1.hepta':(21511,'2b9f66bffeafce0e8feaea279add464e659a7a0c243720ebcafb2c88baac17f9',
     'native_linux_bitmap_set64_v1',5264,'5b825b55ebe7e73d5bfced982412c827be2c2cc975120c04f67ecb061f909f40'),
}
PINS={'tests/linux_reference/string_token_v1_locked/lib/bitmap-str.c':
      (13789,'ed21695664478be6a386bfd0e20ed2986d93fd01ab287553eb0d2c7a2d8c492b')}
ABI=dict(schema='heptakernel.native-linux-bitmap-parselist.v1',source='src/linux_bitmap_parselist_v1.hepta',
 exports=EXPORTS,linux_commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
 linux_source_lock='compatibility/native-linux-bitmap-parselist-v1-linux-source-lock.json',
 profile='LE64, unsigned long 64 bits; Linux unsigned-int region arithmetic',
 complete_copied_functions={v[2]:dict(parent=k,bytes=v[3],sha256=v[4]) for k,v in PARENTS.items()},
 readonly_capture_max=4096,mutable_capture_max=4096,normalized_bits_max=32768,
 scalar_normalization='raw u64 nmaskbits narrows independently to unsigned low32',
 admission_order=['Both captured lengths <=4096','Normalize low32 bits','bits <=32768',
                  'Complete bitmap word extent','First captured NUL exists before any write'],
 required_destination_extent='8 * ceil(bits / 64)',captured_nul_required=True,
 accepted_null_text_pointer_mode=False,newline_alone_is_capture_terminator=False,
 success='Zero complete bitmap words; parse and commit original list regions in order; return 0',
 parse_error_state='Keep initial complete-word clearing and all previously committed regions',
 empty_input_clears_complete_words=True,group_arithmetic='unsigned 32-bit modulo including descending wrap',
 grouped_region_requires_trailing_separator=False,decimal_maximum=U32,
 lastbit_token='N is (bits - 1) modulo 2^32; all is ASCII case-insensitive',
 error_u64={name:value&MASK for name,value in [('EINVAL',-22),('ERANGE',-34),('EOVERFLOW',-75)]},
 capture_admission_refusals_precede_any_store=True,grammar_errors_may_follow_stores=True,
 source_unchanged=True,destination_tail_outside_required_extent_unchanged=True,
 source_and_destination_disjoint=True,hia_byte_alignment=1,original_c_bitmap_alignment=8,
 original_c_text_alignment=1,original_c_return='signed int; sign-extend to u64 for comparison',
 native_access_order_equivalence_claimed=False,default_runtime_integrated=False,full_linux_acceptance='HOLD')


class Function:
    def __init__(self,name,parameters,effects):
        self.lines=[f'fn {name}('+','.join(f'{n}:{t}' for n,t in parameters)+') -> (u64) effects('+effects+') entry(start)']
        self.block('start',parameters)
    def block(self,label,parameters=()):
        self.label=label
        self.names={n:n if label=='start' else label+'_'+n for n,t in parameters}
        self.lines.append('block '+label+'('+','.join(self.names[n]+':'+t for n,t in parameters)+')')
    def op(self,key,kind,opcode,*args,attrs=None):
        assert key not in self.names,(self.label,key)
        name=self.label+'_'+key
        suffix='' if attrs is None else ' '+json.dumps(attrs,separators=(',',':'))
        self.lines.append('  '+name+':'+kind+' = '+opcode+'('+','.join(self.names[a] for a in args)+')'+suffix)
        self.names[key]=name
        return key
    def c(self,key,value,kind='u64'):return self.op(key,kind,'const',attrs={'value':value})
    def call(self,key,function,*args):return self.op(key,'u64','call',*args,attrs={'function':function})
    def jump(self,label,*args):self.lines.append('  jump '+label+'('+','.join(self.names[a] for a in args)+')')
    def branch(self,condition,yes,yesargs,no,noargs=()):
        self.lines.append('  branch '+self.names[condition]+' '+yes+'('+','.join(self.names[a] for a in yesargs)+') '+no+'('+','.join(self.names[a] for a in noargs)+')')
    def ret(self,key):self.lines.append('  ret('+self.names[key]+')')
    def finish(self):return '\n'.join(self.lines)+'\nend\n'


def byte_at(f,output='byte',position='position'):
    f.op(output+'_offset','usize','int.cast',position,attrs={'mode':'wrap'})
    f.op(output+'_u8','u8','buffer.load','text',output+'_offset')
    return f.op(output,'u64','int.cast',output+'_u8',attrs={'mode':'wrap'})


def separator():
    f=Function('bitmap_list_separator_v1',[('byte','u64')],'trap')
    for key,value in [('low',9),('high',13),('space',32),('comma',44),('nbsp',160),('one',1),('zero',0)]:f.c(key,value)
    f.op('above','bool','compare.ge','byte','low');f.op('below','bool','compare.le','byte','high')
    f.op('control','bool','bool.and','above','below')
    for key in ('space','comma','nbsp'):f.op('is_'+key,'bool','compare.eq','byte',key)
    f.op('spaces','bool','bool.or','control','is_space');f.op('extended','bool','bool.or','spaces','is_nbsp')
    f.op('selected','bool','bool.or','extended','is_comma')
    f.op('result','u64','select','selected','one','zero');f.ret('result')
    return f.finish()


def match_all():
    params=[('text','readbuf'),('position','u64'),('terminal','u64')]
    f=Function('bitmap_list_all_v1',params,'read,trap')
    f.c('width',3);f.op('end','u64','int.add.wrap','position','width')
    f.op('available','bool','compare.le','end','terminal')
    f.branch('available','compare',('text','position'),'absent')
    f.block('compare',params[:2]);f.c('one',1);f.c('fold',32);f.c('a',97);f.c('l',108);f.c('zero',0)
    byte_at(f,'first');f.op('second_at','u64','int.add.wrap','position','one');byte_at(f,'second','second_at')
    f.op('third_at','u64','int.add.wrap','second_at','one');byte_at(f,'third','third_at')
    for key,letter in [('first','a'),('second','l'),('third','l')]:
        f.op(key+'_folded','u64','bit.or',key,'fold');f.op(key+'_match','bool','compare.eq',key+'_folded',letter)
    f.op('first_two','bool','bool.and','first_match','second_match');f.op('all_three','bool','bool.and','first_two','third_match')
    f.op('result','u64','select','all_three','one','zero');f.ret('result')
    f.block('absent');f.c('zero',0);f.ret('zero')
    return f.finish()


def number():
    params=[('text','readbuf'),('position','u64'),('bits','u64')]
    f=Function('bitmap_list_number_v1',params,'read,trap')
    byte_at(f);f.c('capital_n',78);f.op('is_last','bool','compare.eq','byte','capital_n')
    f.branch('is_last','last',('position','bits'),'initialize',('text','position'))
    f.block('last',[('position','u64'),('bits','u64')]);f.c('one',1);f.c('mask',U32)
    f.op('minus_one','u64','int.sub.wrap','bits','one');f.op('value','u64','bit.and','minus_one','mask')
    f.op('following','u64','int.add.wrap','position','one');f.jump('pack','value','following')
    f.block('initialize',params[:2]);f.c('zero',0);f.jump('loop','text','position','position','zero')
    loop=[('text','readbuf'),('position','u64'),('begin','u64'),('value','u64')]
    f.block('loop',loop);byte_at(f);f.c('low',48);f.c('high',57)
    f.op('above','bool','compare.ge','byte','low');f.op('below','bool','compare.le','byte','high')
    f.op('digit','bool','bool.and','above','below')
    f.branch('digit','accumulate',('text','position','begin','value','byte'),'finish',('position','begin','value'))
    f.block('accumulate',loop+[('byte','u64')]);f.c('ascii_zero',48);f.c('ten',10);f.c('one',1);f.c('maximum',U32)
    f.op('digit','u64','int.sub.wrap','byte','ascii_zero');f.op('scaled','u64','int.mul.wrap','value','ten')
    f.op('next_value','u64','int.add.wrap','scaled','digit');f.op('bounded','bool','compare.le','next_value','maximum')
    f.op('following','u64','int.add.wrap','position','one')
    f.branch('bounded','loop',('text','following','begin','next_value'),'overflow')
    f.block('finish',[('position','u64'),('begin','u64'),('value','u64')])
    f.op('some','bool','compare.gt','position','begin');f.branch('some','pack',('value','position'),'invalid')
    f.block('pack',[('value','u64'),('position','u64')]);f.c('shift',13)
    f.op('high','u64','int.shl.checked','value','shift');f.op('packed','u64','bit.or','high','position');f.ret('packed')
    f.block('invalid');f.c('error',(-22)&MASK);f.ret('error')
    f.block('overflow');f.c('error',(-75)&MASK);f.ret('error')
    return f.finish()


def coordinator():
    f=Function(EXPORT,[('text','readbuf'),('bitmap','mutbuf'),('raw_bits','u64')],'read,write,trap')
    f.op('text_len','usize','buffer.len','text');f.op('map_len','usize','buffer.len','bitmap')
    f.op('text_length','u64','int.cast','text_len',attrs={'mode':'wrap'})
    f.op('map_length','u64','int.cast','map_len',attrs={'mode':'wrap'});f.c('cap',4096)
    f.op('text_ok','bool','compare.le','text_length','cap');f.op('map_ok','bool','compare.le','map_length','cap')
    f.op('caps_ok','bool','bool.and','text_ok','map_ok')
    pre=[('text','readbuf'),('bitmap','mutbuf'),('raw_bits','u64'),('text_length','u64'),('map_length','u64')]
    f.branch('caps_ok','normalize',tuple(n for n,t in pre),'invalid')
    f.block('normalize',pre);f.c('mask',U32);f.c('maximum',32768)
    f.op('bits','u64','bit.and','raw_bits','mask');f.op('bounded','bool','compare.le','bits','maximum')
    ext=[('text','readbuf'),('bitmap','mutbuf'),('bits','u64'),('text_length','u64'),('map_length','u64')]
    f.branch('bounded','extent',tuple(n for n,t in ext),'invalid')
    f.block('extent',ext);f.c('padding',63);f.c('word_shift',6);f.c('byte_shift',3);f.c('zero',0)
    f.op('rounded','u64','int.add.wrap','bits','padding');f.op('words','u64','int.shr.checked','rounded','word_shift')
    f.op('required','u64','int.shl.checked','words','byte_shift');f.op('fits','bool','compare.le','required','map_length')
    scan=[('text','readbuf'),('bitmap','mutbuf'),('bits','u64'),('text_length','u64'),('position','u64')]
    f.branch('fits','scan',('text','bitmap','bits','text_length','zero'),'invalid')
    f.block('scan',scan);f.op('in_bounds','bool','compare.lt','position','text_length')
    f.branch('in_bounds','scan_byte',tuple(n for n,t in scan),'invalid')
    f.block('scan_byte',scan);byte_at(f);f.c('zero',0);f.c('one',1)
    f.op('is_nul','bool','compare.eq','byte','zero');f.op('next','u64','int.add.wrap','position','one')
    f.branch('is_nul','begin',('text','bitmap','bits','position'),'scan',('text','bitmap','bits','text_length','next'))
    base=[('text','readbuf'),('bitmap','mutbuf'),('bits','u64'),('terminal','u64')]
    ctx=base+[('position','u64')];ck=tuple(n for n,t in ctx)
    f.block('begin',base);f.c('zero',0)
    f.call('clear_status','native_linux_bitmap_zero64_v1','bitmap','bits')
    f.op('cleared','bool','compare.eq','clear_status','zero')
    f.branch('cleared','outer',tuple(n for n,t in base)+('zero',),'returned',('clear_status',))
    f.block('outer',ctx);f.c('null',MASK);f.op('is_null','bool','compare.eq','position','null')
    f.branch('is_null','success',(),'find',ck)
    f.block('find',ctx);byte_at(f);f.call('separator','bitmap_list_separator_v1','byte')
    f.c('zero',0);f.c('one',1);f.c('newline',10)
    f.op('is_separator','bool','compare.ne','separator','zero')
    f.op('next','u64','int.add.wrap','position','one')
    f.branch('is_separator','find',tuple(n for n,t in base)+('next',),'find_end',ck+('byte',))
    f.block('find_end',ctx+[('byte','u64')]);f.c('zero',0);f.c('newline',10)
    f.op('is_nul','bool','compare.eq','byte','zero');f.op('is_newline','bool','compare.eq','byte','newline')
    f.op('ended','bool','bool.or','is_nul','is_newline');f.branch('ended','success',(),'recognize',ck)
    f.block('recognize',ctx);f.call('all','bitmap_list_all_v1','text','position','terminal');f.c('zero',0)
    f.op('is_all','bool','compare.ne','all','zero');f.branch('is_all','all_region',ck,'first_number',ck)
    bounds=ctx+[('first','u64'),('end','u64')];bk=tuple(n for n,t in bounds)
    f.block('all_region',ctx);f.c('zero',0);f.c('one',1);f.c('three',3);f.c('mask',U32)
    f.op('before','u64','int.sub.wrap','bits','one');f.op('last','u64','bit.and','before','mask')
    f.op('next','u64','int.add.wrap','position','three')
    f.jump('pattern',*tuple(n for n,t in base),'next','zero','last')

    def parse_number(label,parameters,carry,next_label,value_key):
        keys=tuple(n for n,t in parameters)
        f.block(label,parameters);f.call('packet','bitmap_list_number_v1','text','position','bits')
        f.c('sign',1<<63);f.op('failed','bool','compare.ge','packet','sign')
        f.branch('failed','returned',('packet',),label+'_unpack',keys+('packet',))
        f.block(label+'_unpack',parameters+[('packet','u64')]);f.c('cursor_mask',8191);f.c('value_mask',U32);f.c('shift',13)
        f.op('next','u64','bit.and','packet','cursor_mask');f.op('high','u64','int.shr.checked','packet','shift')
        f.op(value_key,'u64','bit.and','high','value_mask')
        f.jump(next_label,*tuple(n for n,t in base),'next',*carry,value_key)

    parse_number('first_number',ctx,(),'first_delimiter','first')
    firstctx=ctx+[('first','u64')];fk=tuple(n for n,t in firstctx)
    f.block('first_delimiter',firstctx);byte_at(f);f.call('separator','bitmap_list_separator_v1','byte');f.c('zero',0)
    f.op('is_separator','bool','compare.ne','separator','zero');f.op('is_nul','bool','compare.eq','byte','zero')
    f.op('ended','bool','bool.or','is_separator','is_nul')
    f.branch('ended','no_pattern',ck+('first','first'),'hyphen',fk+('byte',))
    f.block('hyphen',firstctx+[('byte','u64')]);f.c('hyphen',45);f.c('one',1)
    f.op('correct','bool','compare.eq','byte','hyphen');f.op('next','u64','int.add.wrap','position','one')
    f.branch('correct','end_number',tuple(n for n,t in base)+('next','first'),'invalid')
    parse_number('end_number',firstctx,('first',),'pattern','end')
    f.block('pattern',bounds);byte_at(f);f.call('separator','bitmap_list_separator_v1','byte');f.c('zero',0)
    f.op('is_separator','bool','compare.ne','separator','zero');f.op('is_nul','bool','compare.eq','byte','zero')
    f.op('ended','bool','bool.or','is_separator','is_nul')
    f.branch('ended','no_pattern',bk,'colon',bk+('byte',))
    f.block('colon',bounds+[('byte','u64')]);f.c('colon',58);f.c('one',1)
    f.op('correct','bool','compare.eq','byte','colon');f.op('next','u64','int.add.wrap','position','one')
    f.branch('correct','off_number',tuple(n for n,t in base)+('next','first','end'),'invalid')
    parse_number('off_number',bounds,('first','end'),'slash','off')
    offctx=bounds+[('off','u64')]
    f.block('slash',offctx);byte_at(f);f.c('slash',47);f.c('one',1)
    f.op('correct','bool','compare.eq','byte','slash');f.op('next','u64','int.add.wrap','position','one')
    f.branch('correct','group_number',tuple(n for n,t in base)+('next','first','end','off'),'invalid')
    parse_number('group_number',offctx,('first','end','off'),'group_complete','group')
    full=offctx+[('group','u64')];fullkeys=tuple(n for n,t in full)
    f.block('group_complete',full)
    # Grouped form commits before validating the next region delimiter.
    f.jump('check_region',*fullkeys)
    f.block('no_pattern',bounds);f.c('one',1);f.c('mask',U32);f.c('zero',0);f.c('newline',10);f.c('null',MASK)
    f.op('after','u64','int.add.wrap','end','one');f.op('width','u64','bit.and','after','mask');byte_at(f)
    f.op('is_nul','bool','compare.eq','byte','zero');f.op('is_newline','bool','compare.eq','byte','newline')
    f.op('ended','bool','bool.or','is_nul','is_newline');f.op('next','u64','select','ended','null','position')
    f.jump('check_region',*tuple(n for n,t in base),'next','first','end','width','width')
    f.block('check_region',full);f.c('zero',0)
    f.op('ordered','bool','compare.le','first','end');f.op('group_nonzero','bool','compare.ne','group','zero')
    f.op('off_fits','bool','compare.le','off','group');f.op('first_two','bool','bool.and','ordered','group_nonzero')
    f.op('format_ok','bool','bool.and','first_two','off_fits')
    f.branch('format_ok','check_end',fullkeys,'invalid')
    f.block('check_end',full);f.op('end_fits','bool','compare.lt','end','bits')
    walk=full+[('current','u64')];wk=tuple(n for n,t in walk)
    f.branch('end_fits','walk',fullkeys+('first',),'range')
    f.block('walk',walk);f.op('more','bool','compare.le','current','end')
    f.branch('more','set_group',wk,'outer',ck)
    f.block('set_group',walk);f.c('one',1);f.c('zero',0)
    f.op('distance','u64','int.sub.wrap','end','current');f.op('remaining','u64','int.add.wrap','distance','one')
    f.op('use_remaining','bool','compare.le','remaining','off');f.op('used','u64','select','use_remaining','remaining','off')
    f.call('set_status','native_linux_bitmap_set64_v1','bitmap','current','used')
    f.op('set_ok','bool','compare.eq','set_status','zero')
    f.branch('set_ok','advance',wk,'returned',('set_status',))
    f.block('advance',walk);f.c('mask',U32);f.op('sum','u64','int.add.wrap','current','group')
    f.op('next','u64','bit.and','sum','mask');f.jump('walk',*fullkeys,'next')
    f.block('returned',[('value','u64')]);f.ret('value')
    for label,code in [('success',0),('invalid',-22),('range',-34)]:
        f.block(label);f.c('value',code&MASK);f.ret('value')
    return f.finish()


def retained_functions():
    result=[]
    for path,(size,digest,name,function_size,function_digest) in PARENTS.items():
        raw=(ROOT/path).read_bytes()
        assert len(raw)==size and hashlib.sha256(raw).hexdigest()==digest,path
        text=raw.decode();marker='fn '+name+'(';assert text.count(marker)==1
        start=text.index(marker);body=text[start:text.index('\nend\n',start)+5]
        assert len(body.encode())==function_size and hashlib.sha256(body.encode()).hexdigest()==function_digest,name
        result.append(body)
    return result


def render():
    for path,(size,digest) in PINS.items():
        raw=(ROOT/path).read_bytes();assert len(raw)==size and hashlib.sha256(raw).hexdigest()==digest,path
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT+')\n'+
            coordinator()+separator()+match_all()+number()+''.join(retained_functions()))


def source_paths():
    return [Path(__file__).resolve(),SOURCE,CONTRACT,REFERENCE_LOCK,
            *(ROOT/path for path in PARENTS),*(ROOT/path for path in PINS)]


def check():
    assert SOURCE.read_text()==render(),'List parser or complete providers changed'
    assert json.loads(CONTRACT.read_text())==ABI,'List parser ABI changed'
    return dict(status='SOURCE_PASS',hia_functions=6,exports=1,retained_complete_providers=2,
                new_compilers=0,new_native_calls=0,default_runtime_integrated=False,full_linux_acceptance='HOLD')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--write',action='store_true')
    args=parser.parse_args()
    if args.write:
        SOURCE.write_text(render());CONTRACT.write_text(json.dumps(ABI,sort_keys=True,indent=2)+'\n')
    print(json.dumps(check(),sort_keys=True))
