#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author bounded region ownership with complete set/clear HIA providers."""
from __future__ import annotations
import argparse,hashlib,json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/linux_bitmap_region_v1.hepta'
CONTRACT=ROOT/'compatibility/native-linux-bitmap-region-v1-abi.json'
REFERENCE_LOCK=ROOT/'compatibility/native-linux-bitmap-region-v1-linux-source-lock.json'
MASK=(1<<64)-1
U32=(1<<32)-1
EXPORTS={'native_linux_bitmap_'+name+'_region64_v1':dict(parameters=[7,1,1],effects=14)
         for name in ('find_free','allocate','release')}
PARENT='src/linux_bitmap_range_v1.hepta'
PARENT_ID=(21511,'2b9f66bffeafce0e8feaea279add464e659a7a0c243720ebcafb2c88baac17f9')
PROVIDERS={
 'native_linux_bitmap_set64_v1':(5264,'5b825b55ebe7e73d5bfced982412c827be2c2cc975120c04f67ecb061f909f40'),
 'native_linux_bitmap_clear64_v1':(5400,'dce8ff07fb85ac53f21fda80e5656bd674cc59e4d0e4043f5ad02b4b21243089'),
}
PIN='tests/linux_reference/bitmap_range_locked/include/linux/bitmap.h'
PIN_ID=(31839,'394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f')
ABI=dict(schema='heptakernel.native-linux-bitmap-region.v1',source='src/linux_bitmap_region_v1.hepta',
 exports=EXPORTS,linux_commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
 linux_source_lock='compatibility/native-linux-bitmap-region-v1-linux-source-lock.json',
 profile='LE64 unsigned long; low32 unsigned bits/pos and signed int order',
 complete_copied_functions={k:dict(parent=PARENT,bytes=v[0],sha256=v[1]) for k,v in PROVIDERS.items()},
 mutable_capture_max=4096,normalized_argument_max=32768,normalized_order_min=0,normalized_order_max=31,
 scalar_normalization='Both u64 carriers independently narrow to low32; admitted order 0..31 gives a nonzero unsigned-int region length',
 admission_order=['Captured length <=4096','Normalize both low32 scalars','Order in 0..31',
    'bits/pos <=32768','Accessed end <=32768','Complete words through accessed end'],
 find_accessed_end='floor(bits / (1 << order)) * (1 << order)',
 allocate_release_accessed_end='pos + (1 << order)',required_extent='8 * ceil(accessed_end / 64)',
 find_empty_prefix='Return -ENOMEM before any bitmap access when bits < (1 << order)',
 find_success='Set and return the first free complete power-of-two region aligned to its length',
 allocate_success='Set the specified free region and return 0; pos need not be power-of-two aligned',
 allocate_busy='Return -EBUSY without changing any byte',
 release_success='Clear the specified region, preserving every other bit; C returns void, HIA returns 0',
 error_u64={name:value&MASK for name,value in [('EINVAL',-22),('EBUSY',-16),('ENOMEM',-12)]},
 all_refusals_precede_any_store=True,one_mutable_root=True,hia_byte_alignment=1,original_c_word_alignment=8,
 exclusive_access_required=True,atomic_or_concurrent_use_qualified=False,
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


def wrappers():
    result=[]
    for mode,name in enumerate(EXPORTS):
        f=Function(name,[('bitmap','mutbuf'),('raw_argument','u64'),('raw_order','u64')],'read,write,trap')
        f.c('mode',mode);f.call('result','bitmap_region_commit_v1','bitmap','raw_argument','raw_order','mode')
        f.ret('result');result.append(f.finish())
    return ''.join(result)


def any_set():
    f=Function('bitmap_region_any_set_v1',[('bitmap','mutbuf'),('start','u64'),('end','u64')],'read,trap')
    f.jump('loop','bitmap','start','end')
    ctx=[('bitmap','mutbuf'),('position','u64'),('end','u64')];keys=tuple(n for n,t in ctx)
    f.block('loop',ctx);f.op('more','bool','compare.lt','position','end');f.branch('more','read_bit',keys,'empty')
    f.block('read_bit',ctx);f.c('byte_shift',3);f.c('bit_mask',7);f.c('one',1);f.c('zero',0)
    f.op('byte_index','u64','int.shr.checked','position','byte_shift')
    f.op('offset','usize','int.cast','byte_index',attrs={'mode':'wrap'})
    f.op('octet','u8','buffer.load','bitmap','offset');f.op('value','u64','int.cast','octet',attrs={'mode':'wrap'})
    f.op('bit_index','u64','bit.and','position','bit_mask');f.op('mask','u64','int.shl.checked','one','bit_index')
    f.op('selected','u64','bit.and','value','mask');f.op('nonzero','bool','compare.ne','selected','zero')
    f.op('next','u64','int.add.wrap','position','one');f.branch('nonzero','occupied',(),'loop',('bitmap','next','end'))
    f.block('empty');f.c('value',0);f.ret('value')
    f.block('occupied');f.c('value',1);f.ret('value')
    return f.finish()


def coordinator():
    pre=[('bitmap','mutbuf'),('raw_argument','u64'),('raw_order','u64'),('mode','u64')]
    f=Function('bitmap_region_commit_v1',pre,'read,write,trap')
    f.op('extent','usize','buffer.len','bitmap');f.op('length','u64','int.cast','extent',attrs={'mode':'wrap'})
    f.c('cap',4096);f.op('bounded','bool','compare.le','length','cap')
    f.branch('bounded','normalize',tuple(n for n,t in pre),'invalid')
    f.block('normalize',pre);f.c('mask',U32);f.c('maximum_order',31)
    f.op('argument','u64','bit.and','raw_argument','mask');f.op('order','u64','bit.and','raw_order','mask')
    f.op('order_ok','bool','compare.le','order','maximum_order')
    normalized=[('bitmap','mutbuf'),('argument','u64'),('order','u64'),('mode','u64')]
    nk=tuple(n for n,t in normalized)
    f.branch('order_ok','argument_bound',nk,'invalid')
    f.block('argument_bound',normalized);f.c('limit',32768);f.op('bounded','bool','compare.le','argument','limit')
    f.branch('bounded','geometry',nk,'invalid')
    f.block('geometry',normalized);f.c('one',1);f.c('zero',0)
    f.op('span','u64','int.shl.checked','one','order');f.op('find_mode','bool','compare.eq','mode','zero')
    geometry=normalized+[('span','u64')];gk=tuple(n for n,t in geometry)
    f.branch('find_mode','find_end',gk,'specified_end',gk)
    common=[('bitmap','mutbuf'),('argument','u64'),('mode','u64'),('span','u64'),('end','u64')]
    ck=tuple(n for n,t in common)
    f.block('find_end',geometry);f.op('groups','u64','int.shr.checked','argument','order')
    f.op('end','u64','int.shl.checked','groups','order');f.jump('range_bound',*ck)
    f.block('specified_end',geometry);f.op('end','u64','int.add.wrap','argument','span');f.jump('range_bound',*ck)
    f.block('range_bound',common);f.c('limit',32768);f.op('bounded','bool','compare.le','end','limit')
    f.branch('bounded','extent',ck,'invalid')
    f.block('extent',common);f.c('padding',63);f.c('word_shift',6);f.c('byte_shift',3)
    f.op('padded','u64','int.add.wrap','end','padding');f.op('words','u64','int.shr.checked','padded','word_shift')
    f.op('required','u64','int.shl.checked','words','byte_shift');f.op('length','usize','buffer.len','bitmap')
    f.op('available','u64','int.cast','length',attrs={'mode':'wrap'});f.op('complete','bool','compare.le','required','available')
    f.branch('complete','select_mode',ck,'invalid')
    f.block('select_mode',common);f.c('zero',0);f.op('is_find','bool','compare.eq','mode','zero')
    f.branch('is_find','find_begin',('bitmap','span','end'),'select_action',ck)
    f.block('select_action',common);f.c('two',2);f.op('is_release','bool','compare.eq','mode','two')
    f.branch('is_release','release',('bitmap','argument','span'),'allocate_probe',('bitmap','argument','span','end'))
    direct=[('bitmap','mutbuf'),('argument','u64'),('span','u64')]
    f.block('release',direct);f.c('zero',0)
    f.call('status','native_linux_bitmap_clear64_v1','bitmap','argument','span');f.ret('status')
    f.block('allocate_probe',direct+[('end','u64')]);f.c('zero',0)
    f.call('occupied','bitmap_region_any_set_v1','bitmap','argument','end')
    f.op('free','bool','compare.eq','occupied','zero')
    f.branch('free','allocate_commit',tuple(n for n,t in direct),'busy')
    f.block('allocate_commit',direct);f.call('status','native_linux_bitmap_set64_v1','bitmap','argument','span');f.ret('status')
    find=[('bitmap','mutbuf'),('span','u64'),('end','u64'),('position','u64')];fk=tuple(n for n,t in find)
    f.block('find_begin',find[:3]);f.c('zero',0);f.jump('find_scan','bitmap','span','end','zero')
    f.block('find_scan',find);f.op('following','u64','int.add.wrap','position','span')
    f.op('fits','bool','compare.le','following','end');f.branch('fits','find_probe',fk+('following',),'no_space')
    f.block('find_probe',find+[('following','u64')]);f.c('zero',0)
    f.call('occupied','bitmap_region_any_set_v1','bitmap','position','following')
    f.op('free','bool','compare.eq','occupied','zero')
    f.branch('free','find_commit',('bitmap','position','span'),'find_advance',fk)
    f.block('find_advance',find);f.c('one',1);f.op('next','u64','int.add.wrap','position','span')
    f.jump('find_scan','bitmap','span','end','next')
    f.block('find_commit',[('bitmap','mutbuf'),('position','u64'),('span','u64')]);f.c('zero',0)
    f.call('status','native_linux_bitmap_set64_v1','bitmap','position','span')
    f.op('ok','bool','compare.eq','status','zero');f.branch('ok','finished',('position',),'finished',('status',))
    f.block('finished',[('value','u64')]);f.ret('value')
    for label,value in [('no_space',-12),('busy',-16),('invalid',-22)]:
        f.block(label);f.c('value',value&MASK);f.ret('value')
    return f.finish()


def retained_functions():
    raw=(ROOT/PARENT).read_bytes()
    assert (len(raw),hashlib.sha256(raw).hexdigest())==PARENT_ID
    source=raw.decode();result=[]
    for name,identity in PROVIDERS.items():
        marker='fn '+name+'(';assert source.count(marker)==1
        start=source.index(marker);text=source[start:source.index('\nend\n',start)+5]
        assert (len(text.encode()),hashlib.sha256(text.encode()).hexdigest())==identity,name
        result.append(text)
    return result


def render():
    raw=(ROOT/PIN).read_bytes();assert (len(raw),hashlib.sha256(raw).hexdigest())==PIN_ID
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(EXPORTS)+')\n'+
            wrappers()+coordinator()+any_set()+''.join(retained_functions()))


def source_paths():return [Path(__file__).resolve(),SOURCE,CONTRACT,REFERENCE_LOCK,ROOT/PARENT,ROOT/PIN]


def check():
    assert SOURCE.read_text()==render(),'Region coordinator or complete range providers changed'
    assert json.loads(CONTRACT.read_text())==ABI,'Region ABI changed'
    return dict(status='SOURCE_PASS',hia_functions=7,exports=3,complete_providers=2,
                new_native_calls=0,new_compilers=0,default_runtime_integrated=False,full_linux_acceptance='HOLD')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--write',action='store_true');args=parser.parse_args()
    if args.write:
        SOURCE.write_text(render());CONTRACT.write_text(json.dumps(ABI,sort_keys=True,indent=2)+'\n')
    print(json.dumps(check(),sort_keys=True))

