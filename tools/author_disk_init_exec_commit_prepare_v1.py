#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit the explicit ordinary exec commit packet owner; no hardware publication."""
from pathlib import Path
import argparse,hashlib,json,re
ROOT=Path(__file__).resolve().parents[1]
MAGIC=0x3130504358454b48
class Function:
    def __init__(self,name,args,result,effects='read,write,trap'):
        self.lines=[f'fn {name}({args}) -> ({result}) effects({effects}) entry(start)',f'block start({args})'];self.counter=0
    def emit(self,line):self.lines.append(line)
    def v(self,kind,expression):
        self.counter+=1;n=f'v{self.counter}';self.emit(f'  {n}:{kind} = {expression}');return n
    def c(self,value,kind='u64'):return self.v(kind,'const() '+json.dumps({'value':value},separators=(',',':')))
    def op(self,kind,op,*args):return self.v(kind,f'{op}('+','.join(args)+')')
    def call(self,kind,name,*args):return self.v(kind,'call('+','.join(args)+') '+json.dumps({'function':name},separators=(',',':')))
    def read(self,p,offset):return self.call('u64','kp_read',p,self.c(offset))
    def mread(self,p,offset):return self.call('u64','kp_mut_word',p,self.c(offset))
    def write(self,p,offset,value):return self.call('u32','kp_write',p,self.c(offset),value)
    def eq(self,a,b):return self.op('bool','compare.eq',a,b)
    def all(self,tests):
        value=self.c(True,'bool')
        for test in tests:value=self.op('bool','bool.and',value,test)
        return value
    def ret(self,value):self.emit(f'  ret({value})')
    def block(self,name,args=''):self.emit(f'block {name}({args})')
    def end(self):return '\n'.join(self.lines+['end'])+'\n'
def generate():
    text=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf',
      'exports(native_disk_init_exec_commit_prepare_v1)',
      'import native_disk_init_nonblock_begin(mutbuf,mutbuf) -> (u64) effects(read,write,trap)',
      'import native_disk_init_production_exec_plan_v1(readbuf,mutbuf) -> (u64) effects(read,write,trap)',
      'import native_disk_init_production_exec_plan_v1_validate(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)',
      'import vfs_exec_return_frame(readbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)',
      'import native_disk_init_nonblock_end(mutbuf,mutbuf,u32) -> (u64) effects(read,write,trap)']
    def add(f):text.append(f.end().rstrip())
    f=Function('native_disk_init_exec_commit_prepare_v1','raw:readbuf,context:readbuf,packet:mutbuf','u64')
    tests=[f.eq(f.op('usize','buffer.len',r),f.c(n,'usize')) for r,n in [('raw',160),('context',122880),('packet',390704)]]
    good=f.all(tests);f.emit(f'  branch {good} initialize(raw,context,packet) shape()')
    f.block('initialize','ir:readbuf,ic:readbuf,ip:mutbuf')
    f.call('u32','kp_initialize','ir','ic','ip');f.call('u32','kp_stage','ip',f.c(1))
    ok=f.call('bool','kp_initial','ip');f.emit(f'  branch {ok} begin(ip) invalid()')
    for block,helper,slot,stage,nextblock in [('begin','kp_begin',96,2,'plan'),('plan','kp_plan',104,3,'validate'),('validate','kp_validate',112,4,'stage_canonical')]:
        p=block+'_p';f.block(block,p+':mutbuf')
        status=f.call('u64',helper,p);f.write(p,slot,status)
        ok=f.eq(status,f.c(0));f.emit(f'  branch {ok} {block}_done({p}) forward({status})')
        d=block+'_d';f.block(block+'_done',d+':mutbuf');f.call('u32','kp_stage',d,f.c(stage))
        if block=='begin':f.call('u32','kp_save_begin',d)
        f.emit(f'  jump {nextblock}({d})')
    f.block('stage_canonical','sp:mutbuf');f.call('u32','kp_copy_staged_canonical','sp')
    fs=f.call('u32','kp_frame','sp');fs64=f.v('u64',f'int.cast({fs}) '+ '{"mode":"wrap"}');f.write('sp',120,fs64)
    ok=f.eq(fs64,f.c(0));f.emit(f'  branch {ok} end_nonblock(sp) io()')
    f.block('end_nonblock','ep:mutbuf');f.call('u32','kp_stage','ep',f.c(5))
    status=f.call('u64','kp_end','ep');f.write('ep',128,status)
    ok=f.eq(status,f.c(0));f.emit(f'  branch {ok} bindings(ep) forward({status})')
    f.block('bindings','bp:mutbuf');f.call('u32','kp_stage','bp',f.c(6))
    view=f.op('readbuf','borrow.read','bp');ok=f.call('bool','kp_bindings',view);f.emit(f'  _ = loan.end({view})')
    f.emit(f'  branch {ok} publish(bp) io()')
    f.block('publish','pp:mutbuf');result=f.call('u64','kp_publish','pp');f.ret(result)
    f.block('forward','code:u64');f.ret('code')
    for block,code in [('shape',-22),('invalid',-22),('io',-5)]:
        f.block(block);f.ret(f.c(code%(1<<64)))
    add(f)
    f=Function('kp_initialize','r:readbuf,c:readbuf,p:mutbuf','u32')
    for start,size in [(0,256),(13440,377264)]:
        x,n,z=f.c(start,'usize'),f.c(size,'usize'),f.c(0,'u8');f.emit(f'  _ = buffer.fill_range(p,{x},{n},{z})')
    for source,src,dst,count in [('r',0,390080,160),('r',0,390240,160),('c',0,144320,122880),('c',0,267200,122880),('c',70112,304,9024)]:
        f.call('u32','kp_copy',source,'p',f.c(src),f.c(dst),f.c(count))
    f.ret(f.c(0,'u32'));add(f)
    f=Function('kp_initial','p:mutbuf','bool','read,trap')
    r=f.op('readbuf','borrow.read','p');tests=[]
    for at,value in [(390192,59),(390208,67),(390232,59)]:
        actual=f.read(r,at)
        if at==390192:actual=f.op('u64','bit.and',actual,f.c(0xffffffff))
        tests.append(f.eq(actual,f.c(value)))
    for at,low,high,inclusive in [(390200,0x40000000,0x40001000,False),(390224,0x40002000,0x40003000,True)]:
        value=f.read(r,at);tests+=[f.op('bool','compare.ge',value,f.c(low)),f.op('bool','compare.le' if inclusive else 'compare.lt',value,f.c(high))]
    tests.append(f.call('bool','kp_zero',r,f.c(223600),f.c(32)))
    good=f.all(tests);f.emit(f'  _ = loan.end({r})');f.ret(good);add(f)
    for name,kind,args,export in [
      ('kp_begin','u64',[(390240,160,'mutbuf'),(267200,122880,'mutbuf')],'native_disk_init_nonblock_begin'),
      ('kp_plan','u64',[(256,13184,'readbuf'),(13440,65440,'mutbuf')],'native_disk_init_production_exec_plan_v1'),
      ('kp_validate','u64',[(256,13184,'readbuf'),(13440,65440,'readbuf'),(78880,65440,'mutbuf')],'native_disk_init_production_exec_plan_v1_validate'),
      ('kp_end','u64',[(390240,160,'mutbuf'),(267200,122880,'mutbuf')],'native_disk_init_nonblock_end'),
      ('kp_frame','u32',[(390560,16,'readbuf'),(390576,128,'mutbuf'),(390240,160,'mutbuf')],'vfs_exec_return_frame')]:
        f=Function(name,'p:mutbuf',kind)
        if name=='kp_frame':
            f.write('p',390568,f.mread('p',13512))
            f.write('p',390680,f.mread('p',13496));f.write('p',390688,f.c(514))
        views=[]
        for at,size,type_ in args:
            views.append(f.op(type_,'borrow.read_range' if type_=='readbuf' else 'borrow.mut_range','p',f.c(at,'usize'),f.c(size,'usize')))
        callargs=views+([f.c(0,'u32')] if name=='kp_end' else [])
        code=f.call(kind,export,*callargs)
        for view in reversed(views):f.emit(f'  _ = loan.end({view})')
        f.ret(code);add(f)
    def fixed_move(f,source,target,count):
        r=f.op('readbuf','borrow.read_range','p',f.c(source,'usize'),f.c(count,'usize'))
        w=f.op('mutbuf','borrow.mut_range','p',f.c(target,'usize'),f.c(count,'usize'))
        code=f.call('u32','kp_copy',r,w,f.c(0),f.c(0),f.c(count))
        f.emit(f'  _ = loan.end({w})');f.emit(f'  _ = loan.end({r})');return code
    f=Function('kp_save_begin','p:mutbuf','u32')
    value=fixed_move(f,386240,390400,160);f.ret(value);add(f)
    f=Function('kp_copy_staged_canonical','p:mutbuf','u32')
    fixed_move(f,36016,337312,9024)
    old=f.mread('p',13488);new=f.op('u64','int.add.wrap',old,f.c(1));f.write('p',346312,new)
    for dest,source in [(346320,13472),(346328,13480)]:f.write('p',dest,f.mread('p',source))
    f.ret(f.c(0,'u32'));add(f)
    f=Function('kp_stage','p:mutbuf,stage:u64','u32');result=f.write('p',152,'stage');f.ret(result);add(f)
    f=Function('kp_match','p:readbuf,a:u64,b:u64,count:u64','bool','read,trap')
    z=f.c(0);f.emit(f'  jump loop(p,a,b,count,{z})')
    f.block('loop','lp:readbuf,la:u64,lb:u64,ln:u64,li:u64')
    more=f.op('bool','compare.lt','li','ln');f.emit(f'  branch {more} compare(lp,la,lb,ln,li) yes()')
    f.block('compare','cp:readbuf,ca:u64,cb:u64,cn:u64,ci:u64')
    aa=f.op('u64','int.add.wrap','ca','ci');bb=f.op('u64','int.add.wrap','cb','ci')
    av=f.call('u64','kp_read','cp',aa);bv=f.call('u64','kp_read','cp',bb);same=f.eq(av,bv)
    ni=f.op('u64','int.add.wrap','ci',f.c(8));f.emit(f'  branch {same} loop(cp,ca,cb,cn,{ni}) no()')
    f.block('yes');f.ret(f.c(True,'bool'));f.block('no');f.ret(f.c(False,'bool'));add(f)
    f=Function('kp_zero','p:readbuf,start:u64,count:u64','bool','read,trap')
    z=f.c(0);f.emit(f'  jump loop(p,start,count,{z})')
    f.block('loop','lp:readbuf,ls:u64,ln:u64,li:u64')
    more=f.op('bool','compare.lt','li','ln');f.emit(f'  branch {more} check(lp,ls,ln,li) yes()')
    f.block('check','cp:readbuf,cs:u64,cn:u64,ci:u64')
    at=f.op('u64','int.add.wrap','cs','ci');value=f.call('u64','kp_read','cp',at);ok=f.eq(value,f.c(0));ni=f.op('u64','int.add.wrap','ci',f.c(8))
    f.emit(f'  branch {ok} loop(cp,cs,cn,{ni}) no()')
    f.block('yes');f.ret(f.c(True,'bool'));f.block('no');f.ret(f.c(False,'bool'));add(f)
    f=Function('kp_context_preserved','p:readbuf','bool','read,trap')
    tests=[]
    for start,size in [(0,70112),(70880,8232),(79136,39904),(119104,3776)]:
        tests.append(f.call('bool','kp_match','p',f.c(144320+start),f.c(267200+start),f.c(size)))
    f.ret(f.all(tests));add(f)
    f=Function('kp_canonical','p:readbuf','bool','read,trap')
    tests=[f.call('bool','kp_match','p',f.c(337312),f.c(36016),f.c(8992)),
           f.eq(f.read('p',346304),f.read('p',45008)),
           f.eq(f.read('p',346312),f.op('u64','int.add.wrap',f.read('p',13488),f.c(1))),
           f.eq(f.read('p',346320),f.read('p',13472)),
           f.eq(f.read('p',346328),f.read('p',13480))]
    f.ret(f.all(tests));add(f)
    f=Function('kp_frame_valid','p:readbuf','bool','read,trap')
    entry=f.read('p',13496);rsp=f.read('p',13512);tests=[]
    for i in range(20):
        value=entry if i in (12,15) else rsp if i==18 else f.c(514 if i in (4,17) else 67 if i==16 else 59 if i==19 else 0)
        tests.append(f.eq(f.read('p',390240+i*8),value))
    f.ret(f.all(tests));add(f)
    f=Function('kp_nonblock','p:readbuf','bool','read,trap')
    tests=[f.call('bool','kp_match','p',f.c(263360),f.c(390400),f.c(64)),
           f.call('bool','kp_zero','p',f.c(386304),f.c(96)),
           f.call('bool','kp_zero','p',f.c(390536),f.c(24))]
    for at,value in [(390464,1),(390472,59),(390496,0),(390504,0),(390520,0),(390528,0)]:
        tests.append(f.eq(f.read('p',at),f.c(value)))
    for at,rawat in [(390480,390160),(390488,390152)]:
        tests.append(f.eq(f.read('p',at),f.op('u64','bit.and',f.read('p',rawat),f.c(0xffffffff))))
    mask=f.c(0)
    for i in range(8):
        old=f.read('p',214856+48*i);new=f.read('p',337736+48*i);flag=f.read('p',263360+8*i)
        oldlive=f.op('bool','compare.ne',old,f.c(0));newlive=f.op('bool','compare.ne',new,f.c(0));both=f.op('bool','bool.and',oldlive,newlive)
        wanted=f.op('u64','select',both,flag,f.c(0));tests.append(f.eq(f.read('p',386240+8*i),wanted))
        bit=f.op('u64','select',oldlive,f.c(1<<i),f.c(0));mask=f.op('u64','bit.or',mask,bit)
    tests.append(f.eq(f.read('p',390512),mask));f.ret(f.all(tests));add(f)
    f=Function('kp_bindings','p:readbuf','bool','read,trap')
    tests=[f.call('bool','kp_match','p',f.c(256),f.c(13568),f.c(13184)),
           f.call('bool','kp_match','p',f.c(13440),f.c(78880),f.c(65440)),
           f.call('bool','kp_match','p',f.c(304),f.c(214432),f.c(9024))]
    for helper in ['kp_context_preserved','kp_canonical','kp_frame_valid','kp_nonblock']:tests.append(f.call('bool',helper,'p'))
    f.ret(f.all(tests));add(f)
    f=Function('kp_publish','p:mutbuf','u64')
    fixed={8:1,16:390704,24:122880,32:160,40:65440,136:0,144:0,152:7}
    for at,value in fixed.items():f.write('p',at,f.c(value))
    for dst,src in [(48,13488),(64,13472),(72,13480),(80,13496),(88,13512)]:f.write('p',dst,f.mread('p',src))
    new=f.op('u64','int.add.wrap',f.mread('p',13488),f.c(1));f.write('p',56,new)
    f.write('p',0,f.c(MAGIC));f.ret(f.c(0));add(f)
    prior=(ROOT/'src/disk_init_production_exec_plan_v1.hepta').read_text()
    assert hashlib.sha256(prior.encode()).hexdigest()=='196c8b80a79dba4456b5b0065a8ef32d0b82047754360112e7784c8d2296a4dd'
    for name in ['cx_read','cx_mut_word','cx_write','cx_copy']:
        match=re.search(r'^fn '+name+r'\([\s\S]*?^end$',prior,re.M);assert match
        text.append(match[0].replace('cx_','kp_'))
    return '\n'.join(text)+'\n'
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);parser.add_argument('--check',action='store_true')
    args=parser.parse_args();source=generate().encode()
    if args.check:assert args.output.read_bytes()==source
    else:
        with args.output.open('xb') as stream:stream.write(source)
    print(json.dumps({'source_bytes':len(source),'source_sha256':hashlib.sha256(source).hexdigest(),'hardware_publication':False}))
if __name__=='__main__':main()
