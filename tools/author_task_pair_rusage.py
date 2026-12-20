#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the staged task-pair resource caller from its unchanged authority."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from author_task_rusage_values import Function,shape
ORIGINAL=ROOT/'src/task_pair_authority.hepta'
ORIGINAL_SHA='e1a020f99ca0ec2204828738672fb8044891f4e9e038a20d171674f79804b193'
EXPORTS=('native_task_pair_rusage_init','native_task_pair_rusage_pit_capture','native_task_pair_rusage_syscall')
LIVE=1488;STAGE=3048;PAGE=4096;AUTHORITY=8632
STEP_LIVE=1488;STEP_WORK=1824;STAGED_PAGE=4536
INVALID=(1<<64)-22;BAD=(1<<64)-5;SCOPE=(1<<64)-95
PENDING=int.from_bytes(b'TPRWAIT1','little')

def original_functions():
    raw=ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==ORIGINAL_SHA
    functions=dict(re.findall(r'^(fn ([A-Za-z0-9_]+)\([^\n]+\n.*?^end\n)',raw.decode('ascii'),re.M|re.S))
    return {name:text for text,name in functions.items()}

def borrow(f,root,at,length,mutable=False):
    return f.op('borrow.mut_range' if mutable else 'borrow.read_range','mutbuf' if mutable else 'readbuf',
        (root,f.const(at,'usize'),f.const(length,'usize')))
def end(f,*views):
    for view in views:f.lines.append('  _ = loan.end('+view+')')
def read(f,root,at,mutable=True):
    return f.call('tp_mut_read' if mutable else 'tp_read','u64',root,f.const(at,'usize'))
def write(f,root,at,value):return f.call('tp_write','u32',root,f.const(at,'usize'),value)
def copy(f,source,at,destination,to,length):
    view=borrow(f,source,at,length)
    out=borrow(f,destination,to,length,True)
    f.call('tp_copy_into','u32',view,out,f.const(0,'usize'));end(f,out,view)
def equal(f,a,b):return f.op('compare.eq','bool',(a,b))
def accept(f,status,block,args=()):f.branch(equal(f,status,f.const(0)),block,args,'refused',(status,))
def error_tail(f):
    f.block('refused',(('error_status','u64'),))
    f.ret(f.call('tp_refusal','u64','error_status'));f.invalid()
def clear_binding(f,a):
    for at in range(1456,1488,8):write(f,a,at,f.const(0))

def values_check():
    f=Function('tpr_values_check',(('a','mutbuf'),))
    left=borrow(f,'a',1280,88);out=borrow(f,'a',STEP_WORK+1080,144,True)
    status=f.call('tpr_snapshot','u64',left,out);end(f,out,left)
    accept(f,status,'child',('a',))
    f.block('child',(('b','mutbuf'),))
    child=borrow(f,'b',1368,88);out=borrow(f,'b',STEP_WORK+1080,144,True)
    status=f.call('tpr_snapshot','u64',child,out);end(f,out,child)
    accept(f,status,'pages',('b',))
    f.block('pages',(('c','mutbuf'),))
    f.branch(equal(f,read(f,'c',1288),read(f,'c',1376)),'valid',(),'invalid')
    f.block('valid');f.ret(f.const(0));error_tail(f)
    return f.finish()

def snapshot_wrapper():
    f=Function('tpr_snapshot',(('v','readbuf'),('o','mutbuf')))
    f.ret(f.call('native_task_rusage_snapshot','u64','v','o'));return f.finish()

def event_check():
    f=Function('tpr_event_check',(('a','mutbuf'),))
    state=read(f,'a',720)
    f.branch(equal(f,state,f.const(1)),'live',('a',),'terminal',('a',state))
    f.block('live',(('b','mutbuf'),))
    checks=[equal(f,read(f,'b',at),f.const(0)) for at in range(1456,1488,8)]
    f.branch(f.all(checks),'valid',(),'invalid')
    f.block('terminal',(('c','mutbuf'),('state','u64')))
    states=f.op('bool.or','bool',(equal(f,'state',f.const(2)),equal(f,'state',f.const(3))))
    checks=[states,equal(f,read(f,'c',1456),f.const(1))]
    checks += [equal(f,read(f,'c',at),read(f,'c',other)) for at,other in ((1464,256),(1472,264),(1480,736))]
    checks += [equal(f,read(f,'c',1480),f.const(2))]
    f.branch(f.all(checks),'valid',(),'invalid')
    f.block('valid');f.ret(f.const(0));f.invalid();return f.finish()

def init():
    params=(('c','readbuf'),('f','readbuf'),('a','mutbuf'))
    fn=Function(EXPORTS[0],params);shape(fn,params,(304,320,AUTHORITY))
    fn.block('valid',params)
    live=borrow(fn,'a',0,LIVE,True);zero=fn.call('tp_all_zero','bool',live);end(fn,live)
    fn.branch(zero,'stage',('c','f','a'),'invalid')
    fn.block('stage',params);copy(fn,'a',0,'a',LIVE,LIVE)
    cfg=borrow(fn,'c',0,128);stage=borrow(fn,'a',LIVE,1280,True)
    status=fn.call('tpr_base_init','u64',cfg,'f',stage);end(fn,stage,cfg)
    accept(fn,status,'seed',('c','a'))
    fn.block('seed',(('c','readbuf'),('a','mutbuf')))
    copy(fn,'c',128,'a',LIVE+1280,176)
    stage=borrow(fn,'a',LIVE,STAGE,True);status=fn.call('tpr_values_check','u64',stage);end(fn,stage)
    accept(fn,status,'publish',('a',))
    fn.block('publish',(('a','mutbuf'),));copy(fn,'a',LIVE,'a',0,LIVE);fn.ret(fn.const(0))
    error_tail(fn);return fn.finish()

def entry(syscall):
    params=(('r','readbuf'),('a','mutbuf'))+((('p','mutbuf'),) if syscall else ())
    fn=Function(EXPORTS[2 if syscall else 1],params)
    shape(fn,params,(160,AUTHORITY,4096) if syscall else (160,AUTHORITY))
    args=tuple(n for n,_ in params)
    fn.block('valid',params);copy(fn,'a',0,'a',LIVE,LIVE)
    if syscall:copy(fn,'p',0,'a',STAGED_PAGE,PAGE)
    stage=borrow(fn,'a',LIVE,STAGE,True);status=fn.call('tpr_event_check','u64',stage);end(fn,stage)
    accept(fn,status,'values',args)
    fn.block('values',params)
    stage=borrow(fn,'a',LIVE,STAGE,True);status=fn.call('tpr_values_check','u64',stage);end(fn,stage)
    accept(fn,status,'execute',args)
    fn.block('execute',params)
    if syscall:
        for at in range(STEP_WORK,STEP_WORK+32,8):write(fn,'a',LIVE+at,fn.const(0))
    stage=borrow(fn,'a',LIVE,STAGE if syscall else 1280,True)
    if syscall:
        page=borrow(fn,'a',STAGED_PAGE,PAGE,True)
        status=fn.call('tpr_base_syscall','u64','r',stage,page);end(fn,page,stage)
    else:status=fn.call('tpr_base_pit','u64','r',stage);end(fn,stage)
    fn.branch(fn.op('compare.le','bool',(status,fn.const(2 if syscall else 1))),
        'publish',('a',)+(('p',) if syscall else ())+(status,),
        'resume_check' if syscall else 'refused',('a','p',status) if syscall else (status,))
    if syscall:
        fn.block('resume_check',(('a','mutbuf'),('p','mutbuf'),('status','u64')))
        fn.branch(equal(fn,'status',fn.const(3)),'resume',('a','p'),'refused',('status',))
        fn.block('resume',(('a','mutbuf'),('p','mutbuf')))
        stage=borrow(fn,'a',LIVE,STAGE,True);page=borrow(fn,'a',STAGED_PAGE,PAGE,True)
        result=fn.call('tpr_resume','u64',stage,page);end(fn,page,stage)
        fn.branch(equal(fn,result,fn.const(0)),'publish',('a','p',result),'refused',(result,))
    publish=(('a','mutbuf'),)+((('p','mutbuf'),) if syscall else ())+(('result','u64'),)
    fn.block('publish',publish);copy(fn,'a',LIVE,'a',0,LIVE)
    if syscall:copy(fn,'a',STAGED_PAGE,'p',0,PAGE)
    fn.ret('result');error_tail(fn);return fn.finish()

EQUAL_BYTES='''fn tpr_equal(a:readbuf,b:readbuf) -> (bool) effects(read,trap) entry(start)
block start(a:readbuf,b:readbuf)
  n:usize = buffer.len(a)
  m:usize = buffer.len(b)
  same:bool = compare.eq(n,m)
  zero:usize = const() {"value":0}
  branch same loop(a,b,n,zero) bad()
block loop(a:readbuf,b:readbuf,n:usize,i:usize)
  more:bool = compare.lt(i,n)
  branch more byte(a,b,n,i) good()
block byte(a:readbuf,b:readbuf,n:usize,i:usize)
  x:u8 = buffer.load(a,i)
  y:u8 = buffer.load(b,i)
  byte_same:bool = compare.eq(x,y)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(i,one)
  branch byte_same loop(a,b,n,next) bad()
block good()
  yes:bool = const() {"value":true}
  ret(yes)
block bad()
  no:bool = const() {"value":false}
  ret(no)
end
'''

def consume():
    f=Function('tpr_consume',(('a','mutbuf'),))
    for source,to,length in ((640,STEP_LIVE,128),(1280,STEP_LIVE+128,88),
                             (1456,STEP_LIVE+216,32),(1368,STEP_LIVE+248,88)):
        copy(f,'a',source,'a',to,length)
    raw=borrow(f,'a',768,64);live=borrow(f,'a',STEP_LIVE,336,True);work=borrow(f,'a',STEP_WORK,1224,True)
    status=f.call('native_task_wait4_rusage_step','u64',raw,live,work);end(f,work,live,raw)
    accept(f,status,'compare',('a',))
    f.block('compare',(('b','mutbuf'),))
    old=borrow(f,'b',832,352);new=borrow(f,'b',STEP_WORK+608,352)
    same=f.call('tpr_equal','bool',old,new);end(f,new,old)
    f.branch(same,'publish',('b',),'mismatch')
    f.block('publish',(('c','mutbuf'),))
    for source,to,length in ((STEP_LIVE,640,128),(STEP_LIVE+128,1280,88),(STEP_WORK+960,1248,32)):
        copy(f,'c',source,'c',to,length)
    f.ret(f.const(0))
    f.block('mismatch');f.ret(f.const(BAD))
    f.block('refused',(('error_status','u64'),));f.ret('error_status');return f.finish()

def usage_copy():
    f=Function('tpr_usage_copy',(('a','mutbuf'),('p','mutbuf')),result='u32')
    valid=equal(f,read(f,'a',STEP_WORK+112),f.const(1))
    address=equal(f,read(f,'a',360),f.const(0x600200))
    f.branch(f.all((valid,address)),'copy',('a','p'),'done')
    f.block('copy',(('b','mutbuf'),('q','mutbuf')))
    copy(f,'b',STEP_WORK+128,'q',512,144)
    f.lines.append('  jump done()')
    f.block('done');f.ret(f.const(0,'u32'));return f.finish()

def resume():
    f=Function('tpr_resume',(('a','mutbuf'),('p','mutbuf')))
    disposition=read(f,'a',STEP_WORK+8);waking=read(f,'a',STEP_WORK+16)
    pointer=read(f,'a',STEP_WORK+24)
    checks=[equal(f,read(f,'a',STEP_WORK),f.const(PENDING)),
        f.op('compare.ge','bool',(disposition,f.const(1))),f.op('compare.le','bool',(disposition,f.const(3))),
        equal(f,disposition,read(f,'a',936)),equal(f,pointer,read(f,'a',392)),
        equal(f,waking,read(f,'a',40)),equal(f,read(f,'a',432),f.const(61)),
        equal(f,read(f,'a',896),f.const(0x3130505754414948))]
    f.branch(f.all(checks),'kind',('a','p',waking),'invalid')
    f.block('kind',(('a','mutbuf'),('p','mutbuf'),('wake_flag','u64')))
    f.branch(equal(f,'wake_flag',f.const(0)),'immediate',('a','p'),'waking',('a','p','wake_flag'))
    f.block('immediate',(('a','mutbuf'),('p','mutbuf')))
    checks=[equal(f,read(f,'a',24),f.const(0)),equal(f,read(f,'a',232),f.const(1))]
    f.branch(f.all(checks),'consume',('a','p'),'invalid')
    f.block('waking',(('a','mutbuf'),('p','mutbuf'),('wake_flag','u64')))
    number=read(f,'a',592)
    exiting=f.op('bool.or','bool',(equal(f,number,f.const(60)),equal(f,number,f.const(231))))
    checks=[equal(f,'wake_flag',f.const(1)),equal(f,read(f,'a',24),f.const(1)),
        equal(f,read(f,'a',232),f.const(3)),equal(f,read(f,'a',296),f.const(4)),exiting]
    f.branch(f.all(checks),'consume',('a','p'),'invalid')
    f.block('consume',(('a','mutbuf'),('p','mutbuf')))
    status=f.call('tpr_consume','u64','a');accept(f,status,'finish',('a','p'))
    f.block('finish',(('a','mutbuf'),('p','mutbuf')));f.ret(f.call('tpr_finish','u64','a','p'))
    f.block('refused',(('status','u64'),));f.ret(f.call('tp_refusal','u64','status'))
    f.block('invalid');f.ret(f.const(BAD));return f.finish()

def finish(wait):
    f=Function('tpr_finish',(('a','mutbuf'),('p','mutbuf')))
    waking=equal(f,read(f,'a',40),f.const(1));pointer=read(f,'a',392);disposition=read(f,'a',936)
    f.lines.append('  jump reaped(a,p,'+','.join((waking,pointer,disposition))+')')
    blocks=wait[wait.index('block reaped('):wait.index('block errno(')]
    return '\n'.join(f.lines)+'\n'+blocks+'end\n'

def defer_consume():
    f=Function('unused',(('ca','mutbuf'),('cp','mutbuf'),('cw','bool'),('cptr','u64'),('cdisp','u64')))
    for at,value in ((STEP_WORK,f.const(PENDING)),(STEP_WORK+8,'cdisp'),
        (STEP_WORK+16,f.op('select','u64',('cw',f.const(1),f.const(0)))),(STEP_WORK+24,'cptr')):
        write(f,'ca',at,value)
    f.ret(f.const(3))
    return re.sub(r'\bv([0-9]+)\b',r'tpr_pending_\1','\n'.join(f.lines[2:])+'\n')

def replacements(old):
    replacements={}
    for name,new in (('native_task_pair_init','tpr_base_init'),
                     ('native_task_pair_pit_capture','tpr_base_pit'),
                     ('native_task_pair_syscall','tpr_base_syscall')):
        replacements[name]=old[name].replace('fn '+name+'(','fn '+new+'(',1)
    syscall=replacements['native_task_pair_syscall']
    anchor='  v5:usize = const() {"value":1280}\n';assert syscall.count(anchor)==1
    replacements['native_task_pair_syscall']=syscall.replace(anchor,'  v5:usize = const() {"value":3048}\n')
    wait=old['tp_wait_apply']
    anchor='  v16:bool = compare.eq(v7,v15)\n';assert wait.count(anchor)==1
    wait=wait.replace(anchor,'  tpr_null:bool = compare.eq(v7,v15)\n'
        '  tpr_address:u64 = const() {"value":6291968}\n'
        '  tpr_exact:bool = compare.eq(v7,tpr_address)\n'
        '  v16:bool = bool.or(tpr_null,tpr_exact)\n')
    anchor='{"function":"tp_consume_provider"}';assert wait.count(anchor)==1
    wait=wait.replace(anchor,'{"function":"tpr_consume"}')
    for before,after in (('finish(oa,ow)','finish(oa,op,ow)'),('finish(sa,sw)','finish(sa,sp,sw)'),
        ('block finish(fa:mutbuf,fw:bool)\n','block finish(fa:mutbuf,fp:mutbuf,fw:bool)\n'
         '  tpr_copied:u32 = call(fa,fp) {"function":"tpr_usage_copy"}\n')):
        assert wait.count(before)==1;wait=wait.replace(before,after)
    completion=finish(wait)
    begin=wait.index('block consume(');signature=wait[begin:wait.index('\n',begin)+1]
    wait=wait[:begin]+signature+defer_consume()+wait[wait.index('block errno('):]
    replacements['tp_wait_apply']=wait
    child=old['tp_child_exit'];anchor='block published(pa:mutbuf,pp:mutbuf)\n';assert child.count(anchor)==1
    f=Function('unused',(('pa','mutbuf'),('pp','mutbuf')))
    for at,value in ((1456,f.const(1)),(1464,read(f,'pa',256)),
                     (1472,read(f,'pa',264)),(1480,read(f,'pa',736))):write(f,'pa',at,value)
    addition='\n'.join(f.lines[2:])+'\n'
    addition=re.sub(r'\bv([0-9]+)\b',r'tpr_publish_\1',addition)
    replacements['tp_child_exit']=child.replace(anchor,anchor+addition)
    return replacements,completion

def unique_blocks(text):
    """Use distinct SSA names for each non-entry block parameter."""
    result=[];mapping={}
    for line in text.splitlines(keepends=True):
        if line.startswith('fn '):mapping={}
        match=re.fullmatch(r'block (\w+)\(([^\n]*)\)\n',line)
        if match:
            name,params=match.groups()
            mapping={} if name=='start' else {p.split(':')[0]:name+'_'+p.split(':')[0] for p in params.split(',') if p}
        if mapping:line=re.sub(r'\b[A-Za-z][A-Za-z0-9_]*\b',lambda m:mapping.get(m[0],m[0]),line)
        result.append(line)
    return ''.join(result)

def render():
    old=original_functions();changed,completion=replacements(old)
    header='hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(EXPORTS)+')\n'
    imports='\n'.join(line for line in ORIGINAL.read_text().splitlines() if line.startswith('import '))+'\n'
    imports+='import native_task_wait4_rusage_step(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n'
    imports+='import native_task_rusage_snapshot(readbuf,mutbuf) -> (u64) effects(read,write,trap)\n'
    body=''.join(changed.get(name,text) for name,text in old.items())
    for name,replacement in changed.items():assert body.count(replacement)==1
    restored=body
    for name,replacement in changed.items():restored=restored.replace(replacement,old[name],1)
    assert restored==''.join(old.values())
    new=init()+entry(False)+entry(True)+values_check()+snapshot_wrapper()+event_check()+consume()+usage_copy()+resume()+completion+EQUAL_BYTES
    return header+imports+body+unique_blocks(new)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);m=p.add_mutually_exclusive_group(required=True)
    m.add_argument('--write-to',type=Path);m.add_argument('--check',type=Path)
    args=p.parse_args();raw=render().encode('ascii')
    if args.write_to:
        with args.write_to.open('xb') as stream:stream.write(raw)
    else:assert args.check.read_bytes()==raw
    print(json.dumps(dict(status='SOURCE_TEXT_MATCH',bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        subject_entries=0,guest_executions=0),sort_keys=True))
