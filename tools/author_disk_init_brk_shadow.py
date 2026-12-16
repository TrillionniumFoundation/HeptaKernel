#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author ordinary HIA exact heap shadow staging, without enabling a syscall."""
from __future__ import annotations
import argparse, hashlib, json, re
from pathlib import Path
from author_disk_init_vm_frame import Text as BaseText

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_brk_shadow.hepta'
ABI=ROOT/'compatibility/disk-init-brk-shadow-abi.json'
ORIGINAL=ROOT/'src/disk_init_brk_plan.hepta'
ORIGINAL_SHA='009f332cf3273ea6ae41663b3caef1a9cba2972f56dce538539b0ff078631c29'
PROFILE='hepta.hia.program.disjoint.v1'
EXPORT='native_disk_init_brk_shadow'
MASK=(1<<64)-1
BASE,END=0x40008000,0x40048000
BOOK_MAGIC=int.from_bytes(b'HKVM0001','little')
RETAINED=('brk_valid_state','brk_decision','brk_target','brk_page_end','brk_span',
    'brk_plan_word','brk_match_plan','brk_read_word','brk_write_word')
sha=lambda raw:hashlib.sha256(raw).hexdigest()

class Text(BaseText):
 def c(self,n,kind='u64'):return super().c(n,kind)
 def read(self,root,at):return self.call('u64','hsb_read_word',root,self.c(at,'usize') if isinstance(at,int) else at)
 def write(self,root,at,value):return self.call('u32','hsb_write_word',root,self.c(at,'usize') if isinstance(at,int) else at,value)
 def cast(self,value):return self.value('usize','int.cast('+value+') {"mode":"wrap"}')
 def borrow(self,kind,root,at,size):return self.op(kind,'borrow.read_range' if kind=='readbuf' else 'borrow.mut_range',root,self.c(at,'usize'),self.c(size,'usize'))
 def eq(self,a,b):return self.op('bool','compare.eq',a,self.c(b) if isinstance(b,int) else b)
 def add(self,a,b):return self.op('u64','int.add.wrap',a,self.c(b) if isinstance(b,int) else b)
 def sub(self,a,b):return self.op('u64','int.sub.wrap',a,self.c(b) if isinstance(b,int) else b)
 def all(self,values):
  result=values[0]
  for value in values[1:]:result=self.op('bool','bool.and',result,value)
  return result
 def fn(self,name,parameters,result='bool',effects='read,trap'):
  self.line('fn '+name+'('+parameters+') -> ('+result+') effects('+effects+') entry(start)');self.block('start',parameters)
 def block(self,name,parameters=''):self.line('block '+name+'('+parameters+')')
 def branch(self,test,yes,yes_args,no,no_args=()):self.line('  branch '+test+' '+yes+'('+','.join(yes_args)+') '+no+'('+','.join(no_args)+')')
 def jump(self,name,*args):self.line('  jump '+name+'('+','.join(args)+')')
 def ret(self,value):self.line('  ret('+value+')')
 def boolean_end(self):
  self.block('yes');self.ret(self.c(True,'bool'));self.block('no');self.ret(self.c(False,'bool'));self.line('end')

def unique_parameters(text):
 result=[];mapping={};function=''
 for line in text.splitlines():
  if line.startswith('fn '):function=line[3:].split('(')[0];mapping={}
  if line=='end':mapping={}
  if line.startswith('block '):
   match=re.fullmatch(r'block ([A-Za-z0-9_]+)\((.*)\)',line);assert match
   label,parameters=match.groups()
   mapping={} if label=='start' else {n:function+'__'+label+'__'+n for n in re.findall(r'([A-Za-z0-9_]+):',parameters)}
   for old,new in mapping.items():parameters=re.sub(r'\b'+old+r'\b',new,parameters)
   result.append('block '+label+'('+parameters+')');continue
  if mapping:
   prefix,marker,attributes=line.partition(' {')
   rename=lambda value:re.sub(r'\b('+'|'.join(map(re.escape,mapping))+r')\b',lambda m:mapping[m.group()],value)
   if prefix.startswith('  branch '):
    m=re.fullmatch(r'  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)',prefix);assert m
    condition,yes,yes_args,no,no_args=m.groups()
    prefix='  branch '+rename(condition)+' '+yes+'('+rename(yes_args)+') '+no+'('+rename(no_args)+')'
   elif prefix.startswith('  jump '):
    m=re.fullmatch(r'  jump (\w+)\(([^)]*)\)',prefix);assert m
    label,args=m.groups();prefix='  jump '+label+'('+rename(args)+')'
   else:prefix=rename(prefix)
   line=prefix+marker+attributes
  result.append(line)
 return '\n'.join(result)+'\n'

def entry(t):
 t.fn(EXPORT,'request:readbuf,reply:mutbuf,shadow:mutbuf','u64','read,write,trap')
 checks=[t.op('bool','compare.eq',t.op('usize','buffer.len',r),t.c(n,'usize')) for r,n in [('request',1280),('reply',32),('shadow',4096)]]
 t.branch(t.all(checks),'admit',('request','reply','shadow'),'shape')
 t.block('admit','request:readbuf,reply:mutbuf,shadow:mutbuf')
 t.branch(t.call('bool','hs_admit','request'),'emit',('request','reply','shadow'),'invalid')
 t.block('emit','request:readbuf,reply:mutbuf,shadow:mutbuf')
 t.ret(t.call('u64','hs_emit','request','reply','shadow'))
 t.block('shape');t.ret(t.c(MASK-21));t.block('invalid');t.ret(t.c(MASK-4));t.line('end')

def admission(t):
 t.fn('hs_admit','request:readbuf')
 state=t.borrow('readbuf','request',0,64)
 valid=t.call('bool','hsb_valid_state',state);t.endloan(state)
 geometry=t.all([t.eq(t.read('request',24),BASE),t.eq(t.read('request',48),BASE),t.eq(t.read('request',56),END)])
 t.branch(t.all([valid,geometry]),'plan',('request',),'no')
 t.block('plan','request:readbuf')
 requested=t.read('request',80)
 state=t.borrow('readbuf','request',0,64);plan=t.borrow('readbuf','request',64,128)
 valid=t.call('bool','hsb_match_plan',state,plan,requested);t.endloan(plan);t.endloan(state)
 t.branch(valid,'generation',('request',),'no')
 t.block('generation','request:readbuf')
 changed=t.op('bool','compare.ne',t.read('request',136),t.c(0))
 generation=t.read('request',208)
 blocked=t.op('bool','bool.and',changed,t.eq(generation,MASK))
 next_generation=t.op('u64','select',changed,t.add(generation,1),generation)
 old_pages=t.op('u64','int.shr.checked',t.sub(t.read('request',104),BASE),t.c(12))
 new_pages=t.op('u64','int.shr.checked',t.sub(t.read('request',112),BASE),t.c(12))
 t.branch(t.op('bool','bool.not',blocked),'books',('request',generation,next_generation,old_pages,new_pages),'no')
 t.block('books','request:readbuf,old_generation:u64,new_generation:u64,old_pages:u64,new_pages:u64')
 old_ok=t.call('bool','hs_book','request',t.c(192),'old_pages','old_generation')
 new_ok=t.call('bool','hs_book','request',t.c(736),'new_pages','new_generation')
 t.branch(t.all([old_ok,new_ok]),'transition',('request',),'no')
 t.block('transition','request:readbuf')
 amount=t.read('request',136)
 first=t.op('u64','select',t.eq(amount,0),t.c(0),t.op('u64','int.shr.checked',t.sub(t.read('request',120),BASE),t.c(12)))
 t.ret(t.call('bool','hs_transition','request',first,amount,t.read('request',88)))
 t.block('no');t.ret(t.c(False,'bool'));t.line('end')

def book_validation(t):
 t.fn('hs_book','request:readbuf,base:u64,pages:u64,generation:u64')
 read=lambda at:t.read('request',t.cast(t.add('base',at)))
 valid=t.all([t.eq(read(0),BOOK_MAGIC),t.eq(read(8),1),t.eq(read(16),'generation'),t.eq(read(24),64),
  t.op('bool','compare.ne','generation',t.c(0)),t.op('bool','compare.le','pages',t.c(64))])
 t.branch(valid,'scan',('request','base','pages',t.c(0)),'no')
 t.block('scan','request:readbuf,base:u64,pages:u64,index:u64')
 t.branch(t.op('bool','compare.lt','index',t.c(64)),'slot',('request','base','pages','index'),'yes')
 t.block('slot','request:readbuf,base:u64,pages:u64,index:u64')
 offset=t.add(t.add('base',32),t.op('u64','int.mul.wrap','index',t.c(8)))
 value=t.read('request',t.cast(offset))
 t.branch(t.op('bool','compare.lt','index','pages'),'live',('request','base','pages','index',value),'hole',('request','base','pages','index',value))
 t.block('hole','request:readbuf,base:u64,pages:u64,index:u64,value:u64')
 t.branch(t.eq('value',0),'scan',('request','base','pages',t.add('index',1)),'no')
 t.block('live','request:readbuf,base:u64,pages:u64,index:u64,value:u64')
 valid=t.all([t.op('bool','compare.ge','value',t.c(0xc01000)),t.op('bool','compare.lt','value',t.c(0x4000000)),t.eq(t.op('u64','bit.and','value',t.c(4095)),0)])
 t.branch(valid,'duplicates',('request','base','pages','index','value',t.c(0)),'no')
 t.block('duplicates','request:readbuf,base:u64,pages:u64,index:u64,value:u64,previous:u64')
 t.branch(t.op('bool','compare.lt','previous','index'),'previous',('request','base','pages','index','value','previous'),'scan',('request','base','pages',t.add('index',1)))
 t.block('previous','request:readbuf,base:u64,pages:u64,index:u64,value:u64,previous:u64')
 offset=t.add(t.add('base',32),t.op('u64','int.mul.wrap','previous',t.c(8)))
 other=t.read('request',t.cast(offset))
 t.branch(t.op('bool','compare.ne','value',other),'duplicates',('request','base','pages','index','value',t.add('previous',1)),'no')
 t.boolean_end()

def transition_validation(t):
 t.fn('hs_transition','request:readbuf,first:u64,pages:u64,decision:u64')
 t.jump('scan','request','first','pages','decision',t.c(0))
 t.block('scan','request:readbuf,first:u64,pages:u64,decision:u64,index:u64')
 t.branch(t.op('bool','compare.lt','index',t.c(64)),'slot',('request','first','pages','decision','index'),'yes')
 t.block('slot','request:readbuf,first:u64,pages:u64,decision:u64,index:u64')
 delta=t.op('u64','int.mul.wrap','index',t.c(8))
 old=t.read('request',t.cast(t.add(delta,224)));new=t.read('request',t.cast(t.add(delta,768)))
 changed=t.all([t.op('bool','compare.ge','index','first'),t.op('bool','compare.lt','index',t.add('first','pages'))])
 growth=t.all([t.eq('decision',2),t.eq(old,0),t.op('bool','compare.ne',new,t.c(0))])
 shrink=t.all([t.eq('decision',3),t.op('bool','compare.ne',old,t.c(0)),t.eq(new,0)])
 valid=t.op('bool','select',changed,t.op('bool','bool.or',growth,shrink),t.eq(old,new))
 t.branch(valid,'scan',('request','first','pages','decision',t.add('index',1)),'no')
 t.boolean_end()

def emission(t):
 t.fn('hs_emit','request:readbuf,reply:mutbuf,shadow:mutbuf','u64','read,write,trap')
 t.jump('loop','request','reply','shadow',t.c(0))
 t.block('loop','request:readbuf,reply:mutbuf,shadow:mutbuf,index:u64')
 t.branch(t.op('bool','compare.lt','index',t.c(512)),'word',('request','reply','shadow','index'),'reply',('request','reply'))
 t.block('word','request:readbuf,reply:mutbuf,shadow:mutbuf,index:u64')
 within=t.all([t.op('bool','compare.ge','index',t.c(8)),t.op('bool','compare.lt','index',t.c(72))])
 t.branch(within,'heap',('request','reply','shadow','index'),'zero',('request','reply','shadow','index'))
 t.block('zero','request:readbuf,reply:mutbuf,shadow:mutbuf,index:u64')
 t.jump('store','request','reply','shadow','index',t.c(0))
 t.block('heap','request:readbuf,reply:mutbuf,shadow:mutbuf,index:u64')
 delta=t.op('u64','int.mul.wrap',t.sub('index',8),t.c(8))
 physical=t.read('request',t.cast(t.add(delta,768)))
 pte=t.op('u64','select',t.eq(physical,0),t.c(0),t.op('u64','bit.or',physical,t.c((1<<63)|7)))
 t.jump('store','request','reply','shadow','index',pte)
 t.block('store','request:readbuf,reply:mutbuf,shadow:mutbuf,index:u64,value:u64')
 offset=t.cast(t.op('u64','int.mul.wrap','index',t.c(8)))
 t.write('shadow',offset,'value');t.jump('loop','request','reply','shadow',t.add('index',1))
 t.block('reply','request:readbuf,reply:mutbuf')
 pages=t.read('request',136)
 first=t.op('u64','select',t.eq(pages,0),t.c(0),t.op('u64','int.shr.checked',t.sub(t.read('request',120),BASE),t.c(12)))
 for offset,value in [(0,t.c(0)),(8,t.read('request',96)),(16,first),(24,pages)]:t.write('reply',offset,value)
 t.ret(t.c(0));t.line('end')

def compose():
 original=ORIGINAL.read_bytes();assert sha(original)==ORIGINAL_SHA
 retained=[];lineage={}
 for name in RETAINED:
  matches=re.findall(rb'^fn '+name.encode()+rb'\(.*?^end\n',original,re.M|re.S);assert len(matches)==1
  before=matches[0];after=before
  for old in RETAINED:
   new='hsb_'+old.removeprefix('brk_')
   after=after.replace(('fn '+old+'(').encode(),('fn '+new+'(').encode())
   after=after.replace(('"function":"'+old+'"').encode(),('"function":"'+new+'"').encode())
  retained.append(after)
  lineage[name]=dict(original_function_sha256=sha(before),adapted_function_sha256=sha(after))
 t=Text();t.line('hia-asm.v1 '+PROFILE+' selfhost_elf');t.line('exports('+EXPORT+')')
 for author in (entry,admission,book_validation,transition_validation,emission):author(t)
 authored=unique_parameters(t.text()).encode();source=authored+b''.join(retained)
 abi=dict(schema='heptakernel.disk-init-brk-shadow-abi.v1',source='src/disk_init_brk_shadow.hepta',
  source_sha256=sha(source),profile=PROFILE,export=EXPORT,parameters=['readbuf','mutbuf','mutbuf'],
  result='u64',effects=['read','write','trap'],root_bytes=[1280,32,4096],machine_argument_words=6,
  request=dict(state=[0,64],plan=[64,128],old_book=[192,544],new_book=[736,544]),
  reply=dict(fields=['status','result_break','first_heap_slot','changed_pages'],bytes=32),
  heap_window=[BASE,END],heap_table_entries=[8,72],unchanged_mmap_window=[0x40200000,0x40240000],
  physical_window=[0xc01000,0x4000000],page_bytes=4096,book_bytes=544,slots_per_book=64,
  status=dict(success=0,shape_error=MASK-21,integrity_error=MASK-4),
  shape_and_integrity_refusal_preserve_all_roots=True,complete_plan_words_recomputed=16,
  old_and_new_book_contiguous_from_initial_break=True,unchanged_slots_preserved=True,
  empty_span_preserves_book_generation=True,changed_span_increments_book_generation_once=True,
  book_epoch_exhaustion_refused=True,shadow_heap_flags=(1<<63)|7,
  all_shadow_entries_outside_heap_zero=True,shadow_is_private_scratch_not_a_complete_initial_user_table=True,
  initial_user_table_not_written=True,request_unchanged=True,
  retained=dict(source='src/disk_init_brk_plan.hepta',source_sha256=ORIGINAL_SHA,
   transformation='private function names and local call names only',functions=lineage),
  caller_obligations=['Authenticate both books against combined PMM ownership before publication.',
   'Allocate and clear every grown frame using the existing allocator and zero owner.',
   'Publish only the exact admitted heap span while preserving original user-table entries.',
   'Keep exclusive nonreentrant custody through physical publication and logical finish.'],
  runtime_qualified=False,physical_ownership_qualified=False,physical_commit_qualified=False,
  new_syscall_12_route_installed=False,full_linux_acceptance='HOLD')
 return source,(json.dumps(abi,indent=2,sort_keys=True)+'\n').encode()

def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--check',action='store_true')
 args=parser.parse_args();source,abi=compose()
 if args.check:assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
 else:
  SOURCE.parent.mkdir(parents=True,exist_ok=True);ABI.parent.mkdir(parents=True,exist_ok=True)
  SOURCE.write_bytes(source);ABI.write_bytes(abi)
 print(json.dumps(dict(status='PASS',source_bytes=len(source),source_sha256=sha(source),abi_sha256=sha(abi))))

if __name__=='__main__':main()
