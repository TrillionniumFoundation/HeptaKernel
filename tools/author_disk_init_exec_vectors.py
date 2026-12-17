#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author bounded owned-user argv/envp capture; never emit machine code.

The default mode recomposes and verifies the exact HIA source and ABI bytes.
--write materializes those two files. Both modes require Python assertions.
"""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Exec-vector author requires assertions')
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_exec_vectors.hepta'
ABI=ROOT/'compatibility/disk-init-exec-vectors-abi.json'
HELPERS=ROOT/'src/disk_init_callback_finish.hepta'
HELPER_SHA='ae67bf920330d8a1dca46ad774cacd2f74caf999d649c0e327ce40afb0558330'
EXPORT='native_disk_init_exec_vectors'
PLAN='native_disk_init_usercopy_plan'
COPY='native_disk_init_usercopy'
PROFILE='hepta.hia.program.userviews.v1'
MASK=(1<<64)-1
REQUEST_BYTES=96
OWNERS_BYTES=65600
WORK_BYTES=20864
OUTPUT_BYTES=4160
STRINGS=4160
OFFSETS=8256
STAGE=12352
PLAN_AT=16448
REQUEST_AT=16640
BOUNCE=16704
META=20800
LIMIT=441
MIN_RSP_HEADROOM=128
STACK_BASE=0x40002000
REQUEST_MAGIC=int.from_bytes(b'HKEXA001','little')
READY_MAGIC=int.from_bytes(b'HKEXV001','little')
sha=lambda raw:hashlib.sha256(raw).hexdigest()

class Text:
    def __init__(self):self.lines=[];self.serial=0
    def line(self,s):self.lines.append(s)
    def value(self,typ,expression):
        self.serial+=1;name='ev_v'+str(self.serial)
        self.line('  '+name+':'+typ+' = '+expression);return name
    def c(self,n,typ='u64'):return self.value(typ,'const() '+json.dumps({'value':n},separators=(',',':')))
    def op(self,typ,name,*args):return self.value(typ,name+'('+','.join(args)+')')
    def call(self,typ,name,*args):return self.value(typ,'call('+','.join(args)+') '+json.dumps({'function':name},separators=(',',':')))
    def eq(self,value,n):return self.op('bool','compare.eq',value,self.c(n))
    def all(self,*values):
        result=values[0]
        for v in values[1:]:result=self.op('bool','bool.and',result,v)
        return result
    def cast(self,typ,v):return self.value(typ,'int.cast('+v+') {"mode":"wrap"}')
    def borrow(self,root,at,size,mutable=False):
        return self.op('mutbuf' if mutable else 'readbuf','borrow.mut_range' if mutable else 'borrow.read_range',root,self.c(at,'usize'),self.c(size,'usize'))
    def end(self,*views):
        for view in views:self.line('  _ = loan.end('+view+')')
    def read(self,root,at):return self.call('u64','ev_read',root,self.c(at,'usize') if isinstance(at,int) else at)
    def rmut(self,root,at):
        view=self.op('readbuf','borrow.read',root);value=self.read(view,at);self.end(view);return value
    def write(self,root,at,value):return self.call('u32','ev_write',root,self.c(at,'usize') if isinstance(at,int) else at,value)
    def ret(self,value):self.line('  ret('+value+')')
    def fail(self,label,value):self.line('block '+label+'()');self.ret(self.c(value&MASK))
    def bytes(self):return ('\n'.join(self.lines)+'\n').encode()

def public(t):
    t.line('fn '+EXPORT+'(request:readbuf,owners:readbuf,work:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(request:readbuf,owners:readbuf,work:mutbuf)')
    checks=[t.op('bool','compare.eq',t.op('usize','buffer.len',root),t.c(size,'usize')) for root,size in [('request',REQUEST_BYTES),('owners',OWNERS_BYTES),('work',WORK_BYTES)]]
    t.line('  branch '+t.all(*checks)+' request_check(request,owners,work) invalid()')
    t.line('block request_check(q:readbuf,o:readbuf,w:mutbuf)')
    checks=[t.eq(t.read('q',at),value) for at,value in [(0,REQUEST_MAGIC),(8,1),(16,59),(40,STACK_BASE),(56,0x40000040),(64,56),(72,2),(80,0),(88,0)]]
    entry=t.read('q',48)
    checks += [t.op('bool','compare.ge',entry,t.c(0x40000000)),t.op('bool','compare.lt',entry,t.c(0x40001000))]
    t.line('  branch '+t.all(*checks)+' initialize(q,o,w) invalid()')
    t.line('block initialize(iq:readbuf,io:readbuf,iw:mutbuf)')
    start=t.c(OUTPUT_BYTES,'usize');size=t.c(WORK_BYTES-OUTPUT_BYTES,'usize');zero=t.c(0,'u8')
    t.line('  _ = buffer.fill_range(iw,'+start+','+size+','+zero+')')
    status=t.call('u64','ev_copy','io','iw',t.c(0),t.c(0))
    t.line('  branch '+t.eq(status,0)+' arguments(iq,io,iw) diagnostic('+status+')')
    t.line('block arguments(aq:readbuf,ao:readbuf,aw:mutbuf)')
    pointer=t.read('aq',24);status=t.call('u64','ev_vector','ao','aw',pointer,t.c(0))
    t.line('  branch '+t.eq(status,0)+' environment(aq,ao,aw) diagnostic('+status+')')
    t.line('block environment(eq:readbuf,eo:readbuf,ew:mutbuf)')
    pointer=t.read('eq',32);status=t.call('u64','ev_vector','eo','ew',pointer,t.c(1))
    t.line('  branch '+t.eq(status,0)+' materialize(eq,ew) diagnostic('+status+')')
    t.line('block materialize(mq:readbuf,mw:mutbuf)');t.ret(t.call('u64','ev_render','mq','mw'))
    t.line('block diagnostic(ds:u64)');t.ret('ds')
    t.fail('invalid',-22);t.line('end')

def copy_user(t):
    t.line('fn ev_copy(owners:readbuf,work:mutbuf,address:u64,count:u64) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(owners:readbuf,work:mutbuf,address:u64,count:u64)')
    for i,value in enumerate((int.from_bytes(b'HKUCQ001','little'),1,0,'address','count',0,0,0)):
        t.write('work',REQUEST_AT+8*i,value if isinstance(value,str) else t.c(value))
    q=t.borrow('work',REQUEST_AT,64);p=t.borrow('work',PLAN_AT,192,True)
    status=t.call('u64',PLAN,q,'owners',p);t.end(p,q)
    t.line('  branch '+t.eq(status,0)+' admitted(owners,work,count) diagnostic('+status+')')
    t.line('block admitted(ao:readbuf,aw:mutbuf,ac:u64)')
    prefix=t.rmut('aw',PLAN_AT+40)
    t.line('  branch '+t.op('bool','compare.eq',prefix,'ac')+' transfer(ao,aw,ac) prefix_error('+prefix+',ac)')
    t.line('block prefix_error(ep:u64,ec:u64)')
    t.line('  branch '+t.op('bool','compare.lt','ep','ec')+' efault() internal()')
    t.line('block transfer(to:readbuf,tw:mutbuf,tc:u64)')
    plan=t.borrow('tw',PLAN_AT,192);stage=t.borrow('tw',BOUNCE,4096,True)
    copied=t.call('u64',COPY,plan,'to',stage);t.end(stage,plan)
    t.line('  branch '+t.op('bool','compare.eq',copied,'tc')+' success() diagnostic('+copied+')')
    t.line('block diagnostic(dd:u64)')
    t.line('  branch '+t.op('bool','compare.ge','dd',t.c(1<<63))+' forward(dd) internal()')
    t.line('block forward(fd:u64)');t.ret('fd')
    t.fail('success',0);t.fail('efault',-14);t.fail('internal',-5);t.line('end')

def capture_string(t):
    t.line('fn ev_string(owners:readbuf,work:mutbuf,pointer:u64) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(owners:readbuf,work:mutbuf,pointer:u64)')
    old=t.rmut('work',META+24);t.line('  jump scan(owners,work,pointer,'+old+','+t.c(0)+')')
    t.line('block scan(so:readbuf,sw:mutbuf,sp:u64,sb:u64,si:u64)')
    dest=t.op('u64','int.add.wrap','sb','si')
    t.line('  branch '+t.op('bool','compare.lt',dest,t.c(4096))+' address(so,sw,sp,sb,si,'+dest+') too_big()')
    t.line('block address(ao:readbuf,aw:mutbuf,ap:u64,ab:u64,ai:u64,ad:u64)')
    user=t.op('u64','int.add.wrap','ap','ai')
    t.line('  branch '+t.op('bool','compare.ge',user,'ap')+' fetch(ao,aw,ap,ab,ai,ad,'+user+') efault()')
    t.line('block fetch(fo:readbuf,fw:mutbuf,fp:u64,fb:u64,fi:u64,fd:u64,fu:u64)')
    status=t.call('u64','ev_copy','fo','fw','fu',t.c(1))
    t.line('  branch '+t.eq(status,0)+' keep(fo,fw,fp,fb,fi,fd) diagnostic('+status+')')
    t.line('block keep(ko:readbuf,kw:mutbuf,kp:u64,kb:u64,ki:u64,kd:u64)')
    view=t.op('readbuf','borrow.read','kw');byte=t.op('u8','buffer.load',view,t.c(BOUNCE,'usize'));t.end(view)
    pos=t.cast('usize',t.op('u64','int.add.wrap',t.c(STRINGS),'kd'))
    t.line('  _ = buffer.store(kw,'+pos+','+byte+')')
    next_index=t.op('u64','int.add.wrap','ki',t.c(1));end=t.op('u64','int.add.wrap','kd',t.c(1))
    t.line('  branch '+t.op('bool','compare.eq',byte,t.c(0,'u8'))+' terminated(kw,'+end+') scan(ko,kw,kp,kb,'+next_index+')')
    t.line('block terminated(zw:mutbuf,zn:u64)');t.write('zw',META+24,'zn');t.ret(t.c(0))
    t.line('block diagnostic(ds:u64)');t.ret('ds')
    t.fail('too_big',-7);t.fail('efault',-14);t.line('end')

def capture_vector(t):
    t.line('fn ev_vector(owners:readbuf,work:mutbuf,vector:u64,kind:u64) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(owners:readbuf,work:mutbuf,vector:u64,kind:u64)')
    z=t.c(0);t.line('  branch '+t.eq('vector',0)+' finish(work,kind) scan(owners,work,vector,kind,'+z+')')
    t.line('block scan(so:readbuf,sw:mutbuf,sv:u64,sk:u64,si:u64)')
    t.line('  branch '+t.op('bool','compare.le','si',t.c(LIMIT))+' address(so,sw,sv,sk,si) too_big()')
    t.line('block address(ao:readbuf,aw:mutbuf,av:u64,ak:u64,ai:u64)')
    offset=t.op('u64','int.mul.wrap','ai',t.c(8));address=t.op('u64','int.add.wrap','av',offset)
    t.line('  branch '+t.op('bool','compare.ge',address,'av')+' fetch(ao,aw,av,ak,ai,'+address+') efault()')
    t.line('block fetch(fo:readbuf,fw:mutbuf,fv:u64,fk:u64,fi:u64,fa:u64)')
    status=t.call('u64','ev_copy','fo','fw','fa',t.c(8))
    t.line('  branch '+t.eq(status,0)+' pointer(fo,fw,fv,fk,fi) diagnostic('+status+')')
    t.line('block pointer(po:readbuf,pw:mutbuf,pv:u64,pk:u64,pi:u64)')
    pointer=t.rmut('pw',BOUNCE)
    t.line('  branch '+t.eq(pointer,0)+' finish(pw,pk) capacity(po,pw,pv,pk,pi,'+pointer+')')
    t.line('block capacity(co:readbuf,cw:mutbuf,cv:u64,ck:u64,ci:u64,cp:u64)')
    count=t.rmut('cw',META)
    t.line('  branch '+t.op('bool','compare.lt',count,t.c(LIMIT))+' capture(co,cw,cv,ck,ci,cp,'+count+') too_big()')
    t.line('block capture(xo:readbuf,xw:mutbuf,xv:u64,xk:u64,xi:u64,xp:u64,xn:u64)')
    begin=t.rmut('xw',META+24);index=t.cast('usize',t.op('u64','int.add.wrap',t.c(OFFSETS),t.op('u64','int.mul.wrap','xn',t.c(8))))
    t.write('xw',index,begin);status=t.call('u64','ev_string','xo','xw','xp')
    t.line('  branch '+t.eq(status,0)+' increment(xo,xw,xv,xk,xi,xn) diagnostic('+status+')')
    t.line('block increment(no:readbuf,nw:mutbuf,nv:u64,nk:u64,ni:u64,nn:u64)')
    count=t.op('u64','int.add.wrap','nn',t.c(1));index=t.op('u64','int.add.wrap','ni',t.c(1));t.write('nw',META,count)
    t.line('  jump scan(no,nw,nv,nk,'+index+')')
    t.line('block finish(zw:mutbuf,zk:u64)');t.ret(t.call('u64','ev_finish_vector','zw','zk'))
    t.line('block diagnostic(ds:u64)');t.ret('ds')
    t.fail('too_big',-7);t.fail('efault',-14);t.line('end')

def finish_vector(t):
    t.line('fn ev_finish_vector(work:mutbuf,kind:u64) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(work:mutbuf,kind:u64)');total=t.rmut('work',META)
    t.line('  branch '+t.eq('kind',0)+' argv(work,'+total+') env(work,'+total+')')
    t.line('block argv(aw:mutbuf,an:u64)')
    t.line('  branch '+t.eq('an',0)+' normalize(aw) arguments_done(aw,an)')
    t.line('block normalize(nw:mutbuf)')
    z=t.c(0,'u8');at=t.c(STRINGS,'usize');t.line('  _ = buffer.store(nw,'+at+','+z+')')
    t.write('nw',OFFSETS,t.c(0));t.write('nw',META,t.c(1));t.write('nw',META+24,t.c(1))
    t.line('  jump arguments_done(nw,'+t.c(1)+')')
    t.line('block arguments_done(dw:mutbuf,dn:u64)');t.write('dw',META+8,'dn');t.ret(t.c(0))
    t.line('block env(ew:mutbuf,en:u64)');argc=t.rmut('ew',META+8)
    envc=t.op('u64','int.sub.wrap','en',argc);t.write('ew',META+16,envc);t.ret(t.c(0));t.line('end')

def copy_bytes(t):
    t.line('fn ev_bytes(source:readbuf,target:mutbuf,offset:u64,count:u64) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(source:readbuf,target:mutbuf,offset:u64,count:u64)')
    t.line('  jump loop(source,target,offset,count,'+t.c(0)+')')
    t.line('block loop(ls:readbuf,lt:mutbuf,lo:u64,ln:u64,li:u64)')
    t.line('  branch '+t.op('bool','compare.lt','li','ln')+' byte(ls,lt,lo,ln,li) done()')
    t.line('block byte(bs:readbuf,bt:mutbuf,bo:u64,bn:u64,bi:u64)')
    byte=t.op('u8','buffer.load','bs',t.cast('usize','bi'));at=t.cast('usize',t.op('u64','int.add.wrap','bo','bi'))
    t.line('  _ = buffer.store(bt,'+at+','+byte+')');following=t.op('u64','int.add.wrap','bi',t.c(1))
    t.line('  jump loop(bs,bt,bo,bn,'+following+')');t.fail('done',0);t.line('end')

def render(t):
    t.line('fn ev_render(request:readbuf,work:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(request:readbuf,work:mutbuf)')
    total=t.rmut('work',META);argc=t.rmut('work',META+8);envc=t.rmut('work',META+16);chars=t.rmut('work',META+24)
    checks=[t.op('bool','compare.ge',argc,t.c(1)),t.op('bool','compare.le',total,t.c(LIMIT)),t.op('bool','compare.eq',total,t.op('u64','int.add.wrap',argc,envc)),t.op('bool','compare.ge',chars,t.c(1)),t.op('bool','compare.le',chars,t.c(4096))]
    t.line('  branch '+t.all(*checks)+' geometry(request,work,'+total+','+argc+','+envc+','+chars+') internal()')
    t.line('block geometry(gq:readbuf,gw:mutbuf,gn:u64,ga:u64,ge:u64,gc:u64)')
    vector=t.op('u64','int.mul.wrap',t.op('u64','int.add.wrap','gn',t.c(15)),t.c(8));strings=t.op('u64','int.sub.wrap',t.c(4096),'gc')
    t.line('  branch '+t.op('bool','compare.le',vector,strings)+' headroom(gq,gw,gn,ga,ge,gc,'+vector+','+strings+') too_big()')
    t.line('block headroom(hq:readbuf,hw:mutbuf,hn:u64,ha:u64,he:u64,hc:u64,hv:u64,hs:u64)')
    delta=t.op('u64','int.sub.wrap','hs','hv');rsp=t.op('u64','bit.and',delta,t.c(MASK-15))
    t.line('  branch '+t.op('bool','compare.ge',rsp,t.c(MIN_RSP_HEADROOM))+' strings(hq,hw,hn,ha,he,hc,hv,hs,'+rsp+') too_big()')
    t.line('block strings(sq:readbuf,sw:mutbuf,sn:u64,sa:u64,se:u64,sc:u64,sv:u64,ss:u64,sr:u64)')
    source=t.borrow('sw',STRINGS,4096);target=t.borrow('sw',STAGE,4096,True)
    copied=t.call('u64','ev_bytes',source,target,'ss','sc');t.end(target,source)
    at=t.cast('usize',t.op('u64','int.add.wrap',t.c(STAGE),'sr'));t.write('sw',at,'sa')
    t.line('  jump pointers(sq,sw,sn,sa,se,sc,sv,ss,sr,'+t.c(0)+')')
    t.line('block pointers(pq:readbuf,pw:mutbuf,pn:u64,pa:u64,pe:u64,pc:u64,pv:u64,ps:u64,pr:u64,pi:u64)')
    t.line('  branch '+t.op('bool','compare.lt','pi','pn')+' pointer(pq,pw,pn,pa,pe,pc,pv,ps,pr,pi) auxiliary(pq,pw,pn,pa,pe,pc,pv,pr)')
    t.line('block pointer(iq:readbuf,iw:mutbuf,in_:u64,ia:u64,ie:u64,ic:u64,iv:u64,is_:u64,ir:u64,ii:u64)')
    byteindex=t.op('u64','int.mul.wrap','ii',t.c(8));offset=t.rmut('iw',t.cast('usize',t.op('u64','int.add.wrap',t.c(OFFSETS),byteindex)))
    address=t.op('u64','int.add.wrap',t.c(STACK_BASE),t.op('u64','int.add.wrap','is_',offset))
    slotbase=t.op('u64','select',t.op('bool','compare.lt','ii','ia'),t.c(8),t.c(16))
    slot=t.cast('usize',t.op('u64','int.add.wrap',t.c(STAGE),t.op('u64','int.add.wrap','ir',t.op('u64','int.add.wrap',slotbase,byteindex))))
    t.write('iw',slot,address);following=t.op('u64','int.add.wrap','ii',t.c(1))
    t.line('  jump pointers(iq,iw,in_,ia,ie,ic,iv,is_,ir,'+following+')')
    t.line('block auxiliary(uq:readbuf,uw:mutbuf,un:u64,ua:u64,ue:u64,uc:u64,uv:u64,ur:u64)')
    aux=t.op('u64','int.add.wrap',t.c(STAGE+24),t.op('u64','int.add.wrap','ur',t.op('u64','int.mul.wrap','un',t.c(8))))
    values=[t.c(3),t.read('uq',56),t.c(4),t.c(56),t.c(5),t.c(2),t.c(6),t.c(4096),t.c(9),t.read('uq',48),t.c(0),t.c(0)]
    for i,value in enumerate(values):t.write('uw',t.cast('usize',t.op('u64','int.add.wrap',aux,t.c(i*8))),value)
    source=t.borrow('uw',STAGE,4096);target=t.borrow('uw',0,4096,True)
    copied=t.call('u64','ev_bytes',source,target,t.c(0),t.c(4096));t.end(target,source)
    for at,value in [(4104,t.c(1)),(4112,t.c(STACK_BASE)),(4120,t.op('u64','int.add.wrap',t.c(STACK_BASE),'ur')),(4128,'ua'),(4136,'ue'),(4144,'uc'),(4152,'uv')]:t.write('uw',at,value)
    t.write('uw',4096,t.c(READY_MAGIC));t.ret(t.c(0))
    t.fail('too_big',-7);t.fail('internal',-5);t.line('end')

def compose():
    original=HELPERS.read_bytes();assert sha(original)==HELPER_SHA
    bodies={name.decode():body for body,name in re.findall(rb'^(fn ([A-Za-z0-9_]+)\(.*?^end\n)',original,re.M|re.S)}
    t=Text();t.line('hia-asm.v1 '+PROFILE+' selfhost_elf');t.line('exports('+EXPORT+')')
    t.line('import '+PLAN+'(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)')
    t.line('import '+COPY+'(readbuf,readbuf,mutbuf) -> (u64) effects(privilege,read,write,trap)')
    public(t);copy_user(t);capture_string(t);capture_vector(t);finish_vector(t);copy_bytes(t);render(t)
    raw=t.bytes();retained={}
    for before,after in [('callback_finish_read_word','ev_read'),('callback_finish_write_word','ev_write')]:
        body=bodies[before];raw+=body.replace(before.encode(),after.encode())
        retained[after]=dict(source=str(HELPERS.relative_to(ROOT)),function=before,bytes=len(body),sha256=sha(body),only_function_name_renamed=True)
    contract=dict(schema='heptakernel.disk-init-exec-vectors-abi.v1',source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),
        profile=PROFILE,export=EXPORT,arguments=['request:readbuf','owners:readbuf','work:mutbuf'],result='u64',effect_mask=30,register_words=6,
        exact_root_bytes=dict(request=REQUEST_BYTES,owners=OWNERS_BYTES,work=WORK_BYTES),full_usize_shapes_before_payload=True,
        request=dict(bytes=96,magic=REQUEST_MAGIC,version=1,syscall=59,fields=['magic','version','syscall','argv','envp','stack_base','entry','phdr','phent','phnum','reserved0','reserved1'],reserved_zero=True,all_fields_full_u64=True),
        layout=dict(stack_base=STACK_BASE,stack_bytes=4096,entry_interval=[0x40000000,0x40001000],phdr=0x40000040,phent=56,phnum=2,rsp_alignment=16,
            auxiliary_vector=['AT_PHDR','AT_PHENT','AT_PHNUM','AT_PAGESZ','AT_ENTRY','AT_NULL'],argv_null_or_empty='one-empty-argv0',envp_null_or_empty='zero-envc',maximum_captured_strings=LIMIT,
            maximum_successful_total_strings=427,minimum_rsp_headroom_bytes=MIN_RSP_HEADROOM,headroom_checked_after_alignment_before_output_publication=True,
            automatic_stack_growth=False,vector_bytes_formula='8*(argc+envc+15)',string_start_formula='4096-string_bytes',rsp_offset_formula='(string_start-vector_bytes)&~15',
            successful_rsp_offset_predicate='rsp_offset>=128'),
        work_regions=dict(output_page=[0,4096],receipt=[4096,64],captured_strings=[STRINGS,4096],string_offsets=[OFFSETS,4096],private_stack=[STAGE,4096],copy_plan=[PLAN_AT,192],copy_request=[REQUEST_AT,64],copy_stage=[BOUNCE,4096],private_counts=[META,64]),
        receipt=dict(magic=READY_MAGIC,fields=['magic','version','stack_base','user_rsp','argc','envc','string_bytes','vector_bytes'],magic_written_last=True,
            consumption_requires_current_return_zero=True,preserved_magic_on_failure_is_not_authority=True),
        imports={PLAN:dict(parameters=['readbuf','readbuf','mutbuf'],result='u64',effects=14,call_sites=1),COPY:dict(parameters=['readbuf','readbuf','mutbuf'],result='u64',effects=30,call_sites=1)},
        graph=dict(objects=4,roles=['caller','usercopy_plan','ownership','transfer'],caller_import_sites=2,transitive_import_sites=3,userview_records=3,new_privileged_import_names=0),
        capture=dict(direction=0,pointer_bytes=8,string_read_bytes=1,zero_count_owner_and_terminal_admission=True,complete_prefix_required_before_transfer=True,exact_transfer_count_required=True,
            stop_at_first_nul_no_prefetch=True,unaligned_vector_pointers_supported=True,repeated_and_overlapping_string_pointers_supported=True,each_logical_string_copied_once=True,
            user_address_addition_overflow_checked_before_read=True,legacy_copy_window_supported=False,initial_owned_and_anonymous_windows=True),
        failure=dict(output_prefix_bytes_preserved=OUTPUT_BYTES,readonly_roots_preserved=True,private_scratch_may_change=True,live_image_or_fd_or_pte_writes=False,
            preserved_old_receipt_is_not_authority=True,insufficient_aligned_rsp_headroom_status=-7,
            statuses={'invalid_shape_or_request':-22,'inaccessible_user_or_incomplete_prefix':-14,'bounded_stack_capacity':-7,'inconsistent_provider':-5},negative_provider_diagnostics_preserved=True),
        caller_preconditions=['The three exact roots are resident, stable and pairwise physically disjoint; work is exclusively owned and unpublished.',
            'owners is the genuine aligned65600-byte current default usercopy ownership root, not a host pointer invented from numeric metadata.',
            'work is16-byte aligned and its full extent is inside the admitted kernel writable interval; the actual transfer binds plan/owners/stage addresses.',
            'One BSP, IF/DF clear, no concurrent user execution, PTE writer, NMI user-memory actor or reentrant capture.',
            'Selected ELF metadata and the eventual exclusive exec transaction independently bind this request; this component does not select or publish an executable.',
            'Only a zero return from this invocation permits consuming its output; a retained ready magic after failure never authorizes a later exec commit.'],
        standalone_materialization_only=True,multiword_atomic_visibility_claimed=False,hardware_fault_rollback_claimed=False,physical_authority_proved_by_ordinary_source=False,
        arbitrary_linux_auxv=False,AT_RANDOM_or_AT_EXECFN=False,live_exec_transaction_integrated=False,mixed_profile_prelink_claimed=False,runtime_qualified=False,
        retained_helpers=retained,full_linux_acceptance='HOLD')
    return raw,contract

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--write',action='store_true');args=parser.parse_args()
    raw,contract=compose();abi=(json.dumps(contract,indent=2,sort_keys=True)+'\n').encode()
    if args.write:SOURCE.write_bytes(raw);ABI.write_bytes(abi)
    else:assert SOURCE.read_bytes()==raw and ABI.read_bytes()==abi
    print(json.dumps(dict(source_bytes=len(raw),source_sha256=sha(raw),export=EXPORT,mode='written' if args.write else 'verified'),sort_keys=True))
if __name__=='__main__':main()
