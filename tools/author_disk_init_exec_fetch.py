#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author bounded init-file acquisition policy as ordinary native HIA."""
from __future__ import annotations
import argparse,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_exec_fetch.hepta'
ABI=ROOT/'compatibility/disk-init-exec-fetch-abi.json'
EXPORT='native_disk_init_exec_fetch'
PROFILE='hepta.hia.program.disjoint.v1'
WORK_BYTES=512;IMAGE_BYTES=65536;DISK_BYTES=4194304
PRIVATE=256
STAT_REQUEST,READ_REQUEST,STAT_REPLY=320,368,416

class Text:
    def __init__(self):self.lines=[];self.serial=0
    def line(self,value):self.lines.append(value)
    def value(self,kind,expression):
        self.serial+=1;name='fetch_v'+str(self.serial)
        self.line('  '+name+':'+kind+' = '+expression);return name
    def c(self,value,kind='usize'):return self.value(kind,'const() '+json.dumps({'value':value},separators=(',',':')))
    def op(self,kind,op,*args):return self.value(kind,op+'('+','.join(args)+')')
    def call(self,kind,name,*args):return self.value(kind,'call('+','.join(args)+') '+json.dumps({'function':name},separators=(',',':')))
    def cast(self,value,kind):return self.value(kind,'int.cast('+value+') {"mode":"wrap"}')
    def read(self,root,at):return self.call('u64','fetch_word',root,self.c(at))
    def write(self,root,at,value):return self.call('u32','fetch_put_word',root,self.c(at),value)
    def borrow(self,kind,root,at,size):return self.value(kind,'borrow.'+('read_range' if kind=='readbuf' else 'mut_range')+'('+','.join((root,self.c(at),self.c(size)))+')')
    def endloan(self,value):self.line('  _ = loan.end('+value+')')

def unique_block_parameters(text):
    result=[];mapping={}
    for line in text.splitlines():
        if line.startswith(('fn ','end')):mapping={}
        if line.startswith('block '):
            match=re.fullmatch(r'block ([A-Za-z0-9_]+)\((.*)\)',line);assert match
            label,parameters=match.groups()
            mapping={} if label=='start' else {name:'fetch_'+label+'_'+name for name in re.findall(r'([A-Za-z0-9_]+):',parameters)}
            for old,new in mapping.items():parameters=re.sub(r'\b'+old+r'\b',new,parameters)
            result.append('block '+label+'('+parameters+')');continue
        if mapping:
            pattern=r'\b('+'|'.join(map(re.escape,mapping))+r')\b'
            line=re.sub(pattern,lambda match:mapping[match.group()],line)
        result.append(line)
    return '\n'.join(result)+'\n'

def body():
    t=Text()
    t.line('fn '+EXPORT+'(disk:readbuf,work:mutbuf,image:mutbuf) -> (u32) effects(read,write,trap) entry(start)')
    t.line('block start(disk:readbuf,work:mutbuf,image:mutbuf)')
    checks=[t.op('bool','compare.eq',t.op('usize','buffer.len',root),t.c(size))
            for root,size in (('disk',DISK_BYTES),('work',WORK_BYTES),('image',IMAGE_BYTES))]
    good=t.op('bool','bool.and',checks[0],t.op('bool','bool.and',checks[1],checks[2]))
    t.line('  branch '+good+' empty(disk,work,image) bad_shape()')
    t.line('block empty(disk:readbuf,work:mutbuf,image:mutbuf)')
    empty=t.call('bool','fetch_empty','work')
    t.line('  branch '+empty+' initialize(disk,work,image) busy()')
    t.line('block initialize(disk:readbuf,work:mutbuf,image:mutbuf)')
    t.write('work',PRIVATE,t.c(1,'u64'));t.write('work',PRIVATE+8,t.c(5,'u64'));t.write('work',PRIVATE+16,t.c(1,'u64'))
    t.write('work',16,t.c(5,'u64'))
    t.write('work',64,t.op('u64','int.add.wrap',t.read('work',64),t.c(1,'u64')))
    t.call('u32','fetch_request','work',t.c(STAT_REQUEST),t.c(0,'u64'),t.c(0,'u64'))
    t.call('u32','fetch_request','work',t.c(READ_REQUEST),t.c(1,'u64'),t.c(IMAGE_BYTES,'u64'))
    result=t.call('u64','fetch_stat','disk','work');t.write('work',PRIVATE+32,result)
    good=t.op('bool','compare.eq',result,t.c(48,'u64'))
    t.line('  branch '+good+' size(disk,work,image) stat_refusal(work,'+result+')')
    t.line('block size(disk:readbuf,work:mutbuf,image:mutbuf)')
    size=t.read('work',STAT_REPLY+16);t.write('work',PRIVATE+24,size);t.write('work',160,size)
    bounded=t.op('bool','compare.le',size,t.c(IMAGE_BYTES,'u64'))
    t.line('  branch '+bounded+' read(disk,work,image,'+size+') too_large(work)')
    t.line('block read(disk:readbuf,work:mutbuf,image:mutbuf,size:u64)')
    t.write('work',PRIVATE+8,t.c(6,'u64'));t.write('work',PRIVATE+16,t.c(2,'u64'))
    t.write('work',16,t.c(6,'u64'))
    t.write('work',64,t.op('u64','int.add.wrap',t.read('work',64),t.c(1,'u64')))
    result=t.call('u64','fetch_read','disk','work','image');t.write('work',PRIVATE+40,result)
    complete=t.op('bool','compare.eq',result,'size')
    t.line('  branch '+complete+' success() read_refusal(work,'+result+')')
    t.line('block success()');t.line('  ret('+t.c(0,'u32')+')')
    for label,status in (('bad_shape',1),('busy',2)):
        t.line('block '+label+'()');t.line('  ret('+t.c(status,'u32')+')')
    for label,status in (('stat_refusal',3),('read_refusal',5)):
        t.line('block '+label+'(work:mutbuf,result:u64)');t.write('work',PRIVATE+48,'result');t.line('  ret('+t.c(status,'u32')+')')
    t.line('block too_large(work:mutbuf)');t.write('work',PRIVATE+48,t.c((1<<64)-27,'u64'));t.line('  ret('+t.c(4,'u32')+')');t.line('end')
    t.line('fn fetch_stat(disk:readbuf,work:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(disk:readbuf,work:mutbuf)')
    q=t.borrow('readbuf','work',STAT_REQUEST,41);reply=t.borrow('mutbuf','work',STAT_REPLY,48)
    result=t.call('u64','native_disk_exec_parser','disk',q,reply);t.endloan(reply);t.endloan(q)
    t.line('  ret('+result+')');t.line('end')
    t.line('fn fetch_read(disk:readbuf,work:mutbuf,image:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(disk:readbuf,work:mutbuf,image:mutbuf)')
    q=t.borrow('readbuf','work',READ_REQUEST,41)
    result=t.call('u64','native_disk_exec_parser','disk',q,'image');t.endloan(q)
    t.line('  ret('+result+')');t.line('end')
    t.line('fn fetch_request(work:mutbuf,at:usize,operation:u64,count:u64) -> (u32) effects(write,trap) entry(start)')
    t.line('block start(work:mutbuf,at:usize,operation:u64,count:u64)')
    for offset,value in ((0,'operation'),(8,t.c(0,'u64')),(16,'count'),(24,t.c(9,'u64'))):
        location=t.op('usize','int.add.wrap','at',t.c(offset));t.call('u32','fetch_put_word','work',location,value)
    for index,value in enumerate(b'/bin/init'):
        location=t.op('usize','int.add.wrap','at',t.c(32+index))
        t.line('  _ = buffer.store(work,'+location+','+t.c(value,'u8')+')')
    t.line('  ret('+t.c(0,'u32')+')');t.line('end')
    t.line('fn fetch_empty(work:mutbuf) -> (bool) effects(read,trap) entry(start)')
    t.line('block start(work:mutbuf)');t.line('  jump loop(work,'+t.c(PRIVATE)+')')
    t.line('block loop(work:mutbuf,index:usize)')
    more=t.op('bool','compare.lt','index',t.c(WORK_BYTES));t.line('  branch '+more+' byte(work,index) yes()')
    t.line('block byte(work:mutbuf,index:usize)')
    value=t.op('u8','buffer.load','work','index');zero=t.op('bool','compare.eq',value,t.c(0,'u8'))
    following=t.op('usize','int.add.wrap','index',t.c(1));t.line('  branch '+zero+' loop(work,'+following+') no()')
    t.line('block yes()');t.line('  ret('+t.c(True,'bool')+')')
    t.line('block no()');t.line('  ret('+t.c(False,'bool')+')');t.line('end')
    for writing in (False,True):
        name='fetch_put_word' if writing else 'fetch_word';params='work:mutbuf,at:usize'+(',value:u64' if writing else '')
        t.line('fn '+name+'('+params+') -> ('+('u32' if writing else 'u64')+') effects('+('write' if writing else 'read')+',trap) entry(start)')
        t.line('block start('+params+')');zero=t.c(0);word='value' if writing else t.c(0,'u64')
        t.line('  jump loop(work,at,'+zero+','+word+')')
        t.line('block loop(work:mutbuf,at:usize,index:usize,word:u64)')
        more=t.op('bool','compare.lt','index',t.c(8));t.line('  branch '+more+' byte(work,at,index,word) done(word)')
        t.line('block byte(work:mutbuf,at:usize,index:usize,word:u64)')
        location=t.op('usize','int.add.wrap','at','index')
        shift=t.cast(t.op('usize','int.mul.wrap','index',t.c(8)),'u64')
        if writing:
            value=t.cast(t.op('u64','int.shr.checked','word',shift),'u8');t.line('  _ = buffer.store(work,'+location+','+value+')');word='word'
        else:
            value=t.cast(t.op('u8','buffer.load','work',location),'u64')
            word=t.op('u64','bit.or','word',t.op('u64','int.shl.checked',value,shift))
        following=t.op('usize','int.add.wrap','index',t.c(1));t.line('  jump loop(work,at,'+following+','+word+')')
        t.line('block done(word:u64)');t.line('  ret('+ (t.c(0,'u32') if writing else 'word')+')');t.line('end')
    return unique_block_parameters('\n'.join(t.lines)+'\n')

def compose():
    source=('hia-asm.v1 '+PROFILE+' selfhost_elf\nexports('+EXPORT+')\n'
        'import native_disk_exec_parser(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n'+body()).encode()
    abi=dict(schema='heptakernel.disk-init-exec-fetch-abi.v1',source='src/disk_init_exec_fetch.hepta',source_sha256=hashlib.sha256(source).hexdigest(),
        profile=PROFILE,export=EXPORT,parameters=['readbuf','mutbuf','mutbuf'],result='u32',effects=['read','write','trap'],root_bytes=[DISK_BYTES,WORK_BYTES,IMAGE_BYTES],
        imports=['native_disk_exec_parser'],parser_call_sites=2,path='/bin/init',file_size_maximum=IMAGE_BYTES,
        status=dict(success=0,bad_shape=1,work_busy=2,stat_result=3,file_too_large=4,read_result=5),
        work_fields={'version':256,'phase':264,'parser_calls':272,'file_size':280,'stat_result':288,'read_result':296,'diagnostic':304,'reserved':312},
        runtime_prefix_bytes=256,private_work_bytes=256,private_work_offset=256,
        runtime_observation_fields={'phase':16,'parser_calls':64,'file_size':160},
        runtime_parser_calls_incremented_with_u64_wrap=True,
        runtime_phase_and_counter_published_before_provider=True,
        other_runtime_prefix_bytes_preserved=True,
        regions={'stat_request':[STAT_REQUEST,41],'read_request':[READ_REQUEST,41],'stat_reply':[STAT_REPLY,48]},
        stat_expected_result=48,stat_file_size_offset=16,read_requested_bytes=IMAGE_BYTES,read_result_must_equal_stat_size=True,
        refusal_diagnostic_full_width=True,large_file_diagnostic=-27,zero_sized_file_admitted_to_later_elf_validation=True,
        private_work_initially_zero=True,shape_and_busy_refusals_preserve_roots=True,readonly_disk_preserved=True,
        external_roots_disjoint=True,parser_refusal_may_partially_publish_work_or_image=True,
        success_is_file_acquisition_only=True,elf_admission_and_execve_qualified=False,runtime_qualified=False,full_linux_acceptance='HOLD')
    return source,(json.dumps(abi,indent=2,sort_keys=True)+'\n').encode()
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--check',action='store_true');args=parser.parse_args();source,abi=compose()
    if args.check:assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
    else:SOURCE.write_bytes(source);ABI.write_bytes(abi)
    print(json.dumps(dict(status='PASS',source_bytes=len(source),source_sha256=hashlib.sha256(source).hexdigest(),abi_sha256=hashlib.sha256(abi).hexdigest())))
if __name__=='__main__':main()
