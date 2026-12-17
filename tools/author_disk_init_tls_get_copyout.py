#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author one released User-view GET copyout caller; never emit native code."""
from __future__ import annotations
import argparse,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_tls_get_copyout.hepta'
ABI=ROOT/'compatibility/disk-init-tls-get-copyout-abi.json'
HELPERS=ROOT/'src/disk_init_callback_finish.hepta'
HELPER_SHA='ae67bf920330d8a1dca46ad774cacd2f74caf999d649c0e327ce40afb0558330'
EXPORT='native_disk_init_tls_get_copyout'
VALIDATE='native_disk_init_arch_prctl_validate'
PLAN='native_disk_init_usercopy_plan'
COPY='native_disk_init_usercopy'
MASK=(1<<64)-1
PROFILE='hepta.hia.program.userviews.v1'
REGIONS={'owners':(0,65600),'stage':(66016,4096),'request':(79448,64),'plan':(79512,192)}
sha=lambda raw:hashlib.sha256(raw).hexdigest()

class Text:
    def __init__(self):self.lines=[];self.serial=0
    def line(self,s):self.lines.append(s)
    def value(self,typ,expr):
        self.serial+=1;n='tg_v'+str(self.serial);self.line('  '+n+':'+typ+' = '+expr);return n
    def c(self,n,typ='u64'):return self.value(typ,'const() '+json.dumps({'value':n},separators=(',',':')))
    def op(self,typ,op,*args):return self.value(typ,op+'('+','.join(args)+')')
    def call(self,typ,name,*args):return self.value(typ,'call('+','.join(args)+') '+json.dumps({'function':name},separators=(',',':')))
    def eq(self,v,n):return self.op('bool','compare.eq',v,self.c(n))
    def all(self,*vs):
        result=vs[0]
        for v in vs[1:]:result=self.op('bool','bool.and',result,v)
        return result
    def either(self,*vs):
        result=vs[0]
        for v in vs[1:]:result=self.op('bool','bool.or',result,v)
        return result
    def read(self,root,at):return self.call('u64','tg_read',root,self.c(at,'usize') if isinstance(at,int) else at)
    def write(self,root,at,value):return self.call('u32','tg_write',root,self.c(at,'usize') if isinstance(at,int) else at,value)
    def cast(self,typ,value):return self.value(typ,'int.cast('+value+') {"mode":"wrap"}')
    def borrow(self,root,at,size,mutable=False):
        return self.op('mutbuf' if mutable else 'readbuf','borrow.mut_range' if mutable else 'borrow.read_range',
                       root,self.c(at,'usize'),self.c(size,'usize'))
    def end(self,*views):
        for view in views:self.line('  _ = loan.end('+view+')')
    def ret(self,v):self.line('  ret('+v+')')
    def failure(self,label,value):
        self.line('block '+label+'()');self.ret(self.c(value&MASK))
    def bytes(self):return ('\n'.join(self.lines)+'\n').encode()

def zero(t):
    t.line('fn tg_zero(view:readbuf) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(view:readbuf)');index=t.c(0,'usize');t.line('  jump scan(view,'+index+')')
    t.line('block scan(zs:readbuf,zi:usize)')
    more=t.op('bool','compare.lt','zi',t.op('usize','buffer.len','zs'))
    t.line('  branch '+more+' byte(zs,zi) done()')
    t.line('block byte(zb:readbuf,zj:usize)')
    b=t.op('u8','buffer.load','zb','zj');good=t.op('bool','compare.eq',b,t.c(0,'u8'))
    following=t.op('usize','int.add.wrap','zj',t.c(1,'usize'))
    t.line('  branch '+good+' scan(zb,'+following+') nonzero()')
    t.failure('done',1);t.failure('nonzero',0);t.line('end')

def healthy(t):
    t.line('fn tg_healthy(root:readbuf) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(root:readbuf)')
    checks=[t.eq(t.read('root',at),value) for at,value in
            ((0,1),(8,1),(16,1),(24,0),(32,1),(56,0),
             (272,1),(288,1),(296,1),(304,0),(312,1),(584,0))]
    active=t.read('root',48)
    checks += [t.op('bool','compare.eq',active,t.read('root',328)),
               t.op('bool','compare.gt',active,t.c(0)),
               t.eq(t.op('u64','bit.and',active,t.c(15)),0),
               t.op('bool','compare.eq',t.read('root',40),t.read('root',320))]
    checks += [t.op('bool','compare.eq',t.read('root',80+8*i),t.read('root',336+8*i)) for i in range(4)]
    t.line('  branch '+t.all(*checks)+' phase(root) stale()')
    t.line('block phase(hp:readbuf)');phase=t.read('hp',280)
    t.line('  branch '+t.eq(phase,1)+' busy() failed_phase(hp,'+phase+')')
    t.line('block failed_phase(hf:readbuf,hphase:u64)')
    t.line('  branch '+t.eq('hphase',3)+' failed() valid_phase(hf,hphase)')
    t.line('block valid_phase(hv:readbuf,hvalue:u64)')
    generation=t.read('hv',320)
    idle=t.all(t.eq('hvalue',0),t.eq(generation,0))
    complete=t.all(t.eq('hvalue',2),t.op('bool','compare.gt',generation,t.c(0)))
    status=t.eq(t.read('hv',576),0)
    t.line('  branch '+t.all(t.either(idle,complete),status)+' done() invalid()')
    for name,value in [('done',0),('invalid',-22),('stale',-116),('busy',-16),('failed',-5)]:t.failure(name,value)
    t.line('end')

def plan_valid(t):
    t.line('fn tg_validate(root:mutbuf) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(root:mutbuf)')
    q=t.borrow('root',64,16);s=t.borrow('root',80,32);p=t.borrow('root',112,160)
    status=t.call('u64',VALIDATE,q,s,p);t.end(p,s,q);t.ret(status);t.line('end')

def identity(t):
    t.line('fn tg_request(raw:readbuf,root:readbuf,mode:u64) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(raw:readbuf,root:readbuf,mode:u64)')
    nr=t.op('u64','bit.and',t.read('raw',112),t.c(0xffffffff))
    option=t.read('raw',72);destination=t.read('raw',80)
    low=t.op('u64','bit.and',option,t.c(0xffffffff))
    get=t.either(t.eq(low,4099),t.eq(low,4100))
    request=t.all(t.op('bool','compare.eq',option,t.read('root',64)),
                  t.op('bool','compare.eq',destination,t.read('root',72)))
    legacy=t.all(t.op('bool','compare.ge',destination,t.c(0x600000)),
                 t.op('bool','compare.lt',destination,t.c(0x602000)))
    wanted=t.op('u64','select',legacy,t.c(3),t.c(2))
    token=t.all(t.op('bool','compare.eq','mode',wanted),
                t.op('bool','compare.eq','mode',t.read('root',928)))
    # Reserved tail is checked separately before this function; all input words
    # remain full u64 apart from Linux's explicit nr and option normalization.
    t.line('  branch '+t.all(t.eq(nr,158),get,request,token)+' done() stale()')
    t.failure('done',0);t.failure('stale',-116);t.line('end')

def request_plan(t):
    t.line('fn tg_plan(work:mutbuf,destination:u64) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(work:mutbuf,destination:u64)')
    for i,value in enumerate((int.from_bytes(b'HKUCQ001','little'),1,1,None,8,0,0,0)):
        t.write('work',79448+i*8,'destination' if value is None else t.c(value))
    q=t.borrow('work',79448,64);o=t.borrow('work',0,65600);p=t.borrow('work',79512,192,True)
    status=t.call('u64',PLAN,q,o,p);t.end(p,o,q);t.ret(status);t.line('end')

def transfer(t):
    t.line('fn tg_copy(work:mutbuf,value:u64) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(work:mutbuf,value:u64)')
    # Staging is performed only after the complete eight-byte permission plan.
    t.write('work',66016,'value')
    p=t.borrow('work',79512,192);o=t.borrow('work',0,65600);s=t.borrow('work',66016,4096,True)
    copied=t.call('u64',COPY,p,o,s);t.end(s,o,p);t.ret(copied);t.line('end')

def public(t):
    t.line(f'fn {EXPORT}(raw:mutbuf,root:mutbuf,work:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(raw:mutbuf,root:mutbuf,work:mutbuf)')
    length=t.op('usize','buffer.len','work')
    owned=t.op('bool','compare.eq',length,t.c(122880,'usize'))
    legacy=t.op('bool','compare.eq',length,t.c(8192,'usize'))
    shapes=t.all(t.op('bool','compare.eq',t.op('usize','buffer.len','raw'),t.c(160,'usize')),
                 t.op('bool','compare.eq',t.op('usize','buffer.len','root'),t.c(1024,'usize')),
                 t.either(owned,legacy))
    mode=t.op('u64','select',legacy,t.c(3),t.c(2))
    t.line('  branch '+shapes+' reserved(raw,root,work,'+mode+') invalid()')
    t.line('block reserved(rr:mutbuf,rt:mutbuf,rw:mutbuf,rm:u64)')
    tail=t.borrow('rt',936,88);allzero=t.call('u64','tg_zero',tail);t.end(tail)
    t.line('  branch '+t.eq(allzero,1)+' authenticate(rr,rt,rw,rm) stale()')
    t.line('block authenticate(ar:mutbuf,at:mutbuf,aw:mutbuf,am:u64)')
    view=t.op('readbuf','borrow.read','at');status=t.call('u64','tg_healthy',view);t.end(view)
    t.line('  branch '+t.eq(status,0)+' request(ar,at,aw,am) diagnostic('+status+')')
    t.line('block request(qr:mutbuf,qt:mutbuf,qw:mutbuf,qm:u64)')
    raw=t.op('readbuf','borrow.read','qr');root=t.op('readbuf','borrow.read','qt')
    status=t.call('u64','tg_request',raw,root,'qm');t.end(root,raw)
    t.line('  branch '+t.eq(status,0)+' plan(qr,qt,qw,qm) diagnostic('+status+')')
    t.line('block plan(pr:mutbuf,pt:mutbuf,pw:mutbuf,pm:u64)')
    status=t.call('u64','tg_validate','pt')
    t.line('  branch '+t.eq(status,0)+' consume(pr,pt,pw,pm) diagnostic('+status+')')
    t.line('block consume(cr:mutbuf,ct:mutbuf,cw:mutbuf,cm:u64)')
    view=t.op('readbuf','borrow.read','ct')
    destination=t.read(view,224);value=t.read(view,232);t.end(view)
    t.write('ct',928,t.c(0))
    t.line('  branch '+t.eq('cm',3)+f' legacy(cr,cw,{destination},{value}) owned(cr,cw,{destination},{value})')
    t.line('block legacy(lr:mutbuf,lw:mutbuf,ld:u64,lv:u64)')
    full=t.all(t.op('bool','compare.ge','ld',t.c(0x600000)),
               t.op('bool','compare.le','ld',t.c(0x602000-8)))
    t.line('  branch '+full+' legacy_write(lr,lw,ld,lv) efault(lr)')
    t.line('block legacy_write(wr:mutbuf,ww:mutbuf,wd:u64,wv:u64)')
    offset=t.cast('usize',t.op('u64','int.sub.wrap','wd',t.c(0x600000)))
    t.write('ww',offset,'wv');t.line('  jump publish(wr,'+t.c(0)+')')
    t.line('block owned(orr:mutbuf,ow:mutbuf,od:u64,ov:u64)')
    status=t.call('u64','tg_plan','ow','od')
    t.line('  branch '+t.eq(status,0)+' prefix(orr,ow,ov) plan_error(orr,'+status+')')
    t.line('block plan_error(er:mutbuf,es:u64)')
    t.line('  branch '+t.eq('es',(-14)&MASK)+' efault(er) diagnostic(es)')
    t.line('block prefix(fr:mutbuf,fw:mutbuf,fv:u64)')
    view=t.op('readbuf','borrow.read','fw');prefix=t.read(view,79512+40);t.end(view)
    t.line('  branch '+t.eq(prefix,8)+' transfer(fr,fw,fv) short_prefix(fr,'+prefix+')')
    t.line('block short_prefix(sr:mutbuf,sp:u64)')
    t.line('  branch '+t.op('bool','compare.lt','sp',t.c(8))+' efault(sr) internal()')
    t.line('block transfer(xr:mutbuf,xw:mutbuf,xv:u64)')
    count=t.call('u64','tg_copy','xw','xv')
    t.line('  branch '+t.eq(count,8)+' success(xr) copy_error('+count+')')
    t.line('block copy_error(ce:u64)')
    # No positive/short terminal result can become a resumable Linux success.
    negative=t.op('bool','compare.ge','ce',t.c(1<<63))
    t.line('  branch '+negative+' diagnostic(ce) internal()')
    t.line('block success(yr:mutbuf)');t.line('  jump publish(yr,'+t.c(0)+')')
    t.line('block efault(br:mutbuf)');t.line('  jump publish(br,'+t.c((-14)&MASK)+')')
    t.line('block publish(zr:mutbuf,zs:u64)');t.write('zr',112,'zs');t.ret(t.c(0))
    t.line('block diagnostic(ds:u64)')
    # Structural providers have no successful nonzero control result.
    negative=t.op('bool','compare.ge','ds',t.c(1<<63))
    t.line('  branch '+negative+' return_diagnostic(ds) internal()')
    t.line('block return_diagnostic(rd:u64)');t.ret('rd')
    for label,value in [('invalid',-22),('stale',-116),('internal',-5)]:t.failure(label,value)
    t.line('end')

def compose():
    old=HELPERS.read_bytes();assert sha(old)==HELPER_SHA
    bodies={name.decode():body for body,name in re.findall(rb'^(fn ([A-Za-z0-9_]+)\(.*?^end\n)',old,re.M|re.S)}
    t=Text();t.line('hia-asm.v1 '+PROFILE+' selfhost_elf');t.line('exports('+EXPORT+')')
    t.line('import '+VALIDATE+'(readbuf,readbuf,readbuf) -> (u64) effects(read,trap)')
    t.line('import '+PLAN+'(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)')
    t.line('import '+COPY+'(readbuf,readbuf,mutbuf) -> (u64) effects(privilege,read,write,trap)')
    public(t);zero(t);healthy(t);plan_valid(t);identity(t);request_plan(t);transfer(t)
    raw=t.bytes();retained={}
    for before,after in [('callback_finish_read_word','tg_read'),('callback_finish_write_word','tg_write')]:
        body=bodies[before];raw+=body.replace(before.encode(),after.encode())
        retained[after]=dict(source=str(HELPERS.relative_to(ROOT)),function=before,sha256=sha(body),
            bytes=len(body),only_function_name_renamed=True)
    c=dict(schema='heptakernel.disk-init-tls-get-copyout-abi.v1',
        source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),profile=PROFILE,export=EXPORT,
        arguments=['raw:mutbuf','tls:mutbuf','work:mutbuf'],result='u64',effect_mask=30,register_words=6,
        exact_root_bytes={'raw':160,'tls':1024,'owned_work':122880,'legacy_work':8192},
        work_modes={'122880':{'token':2,'kind':'owned-initial-or-anonymous'},'8192':{'token':3,'kind':'retained-user-copy-window'}},
        full_usize_shapes_before_payload=True,whole_source_has_no_hardware_intrinsics=True,
        imports={VALIDATE:dict(parameters=['readbuf','readbuf','readbuf'],result='u64',effect_mask=10,call_sites=1),
                 PLAN:dict(parameters=['readbuf','readbuf','mutbuf'],result='u64',effect_mask=14,call_sites=1),
                 COPY:dict(parameters=['readbuf','readbuf','mutbuf'],result='u64',effect_mask=30,call_sites=1)},
        ordinary_provider_objects=3,original_kernel_transfer_objects=1,caller_objects=1,
        typed_metadata={'section':'.hia.uabi','magic':'HIAUVW01','contract':4,'records':4,'bytes':1312},
        tls_prelink_records_added=0,new_privileged_import_names=0,released_compiler_profile_unchanged=True,
        original_copy_terminal_profile='hepta.hia.program.kernel-tlb.v1',
        original_copy_terminal_has_typed_kernel_buffer_metadata=False,
        original_copy_terminal_machine_words=6,
        new_private_resident_bytes=0,owned_regions={k:dict(offset=v[0],bytes=v[1]) for k,v in REGIONS.items()},
        get_options=[4099,4100],syscall_number=158,syscall_number_low32=True,option_low32=True,
        destination_full_u64=True,copy_value_full_u64=True,copy_bytes=8,
        raw={'number_offset':112,'option_offset':72,'destination_offset':80,'result_offset':112},
        tls={'request_offset':64,'snapshot_offset':80,'plan_offset':112,'owner_offset':272,'owner_bytes':320,
             'copy_target_offset':224,'copy_value_offset':232,'pending_token_offset':928,'reserved_tail_offset':936,
             'reserved_tail_bytes':88,'preserved_last_set_evidence_offsets':[912,920]},
        token={'healthy_owner_required':True,'current_snapshot_equals_entire_owner_cache':True,
               'entire_arch_plan_validated':True,'raw_request_identity_full_width':True,
               'mode_matches_full_destination_start':True,'consume_to_zero_before_work_or_user_publication':True,
               'replay_rejected':True,'owner_generation_never_incremented_or_reset':True},
        legacy={'virtual_range':[0x600000,0x602000],'maximum_complete_start':0x602000-8,
                'original_resident_roots':['user_first','user_second'],'page_bytes':4096,'page_count':2,
                'actual_cpl3_present_writable_nonexecutable_mapping_required':True,
                'loader_aliases_distinct':[0x610000,0x615000],
                'all_later_page_table_writers_must_preserve_mapping':True,
                'bytewise_store_only_after_full_interval_check':True},
        owned={'direction':1,'request_count':8,'required_complete_prefix':8,'plan_before_staging':True,
               'stage_prefix_bytes_overwritten_from_this_snapshot':8,'required_terminal_return':8,
               'all_segments_privilegedly_validated_before_first_store':True,
               'all_readonly_or_unmapped_partial_prefixes_rejected_without_terminal_call':True},
        publication={'handled_return':0,'successful_linux_result':0,'user_address_failure_linux_result':-14,
                     'raw_result_only_other_raw_bytes_unchanged':True,'complete_owner_unchanged':True,
                     'frozen_plan_and_receipt_208_bytes_unchanged':True,'tls_only_write':[928,936],
                     'owned_private_write_ranges':[[79448,79704],[66016,66024]],
                     'known_user_refusal_preserves_complete_user_backing':True,
                     'kernel_inconsistency_returns_diagnostic_without_linux_result_publication':True},
        diagnostic_statuses={'invalid_shape_or_owner_phase':-22,'stale_identity_token_request_snapshot_or_plan':-116,
                             'owner_pending':-16,'failed_owner_or_inconsistent_provider':-5},
        caller_preconditions=['Three complete actual roots are exclusive, resident and pairwise disjoint.',
            'The current callback completed real process and active-GS authorization and a fresh hardware snapshot.',
            'The HIA frame prepared this GET plan and the matching one-use token after consuming authorization.',
            'The owned terminal sees the genuine initialized owners and actual page-table mappings.',
            'Legacy mode borrows exactly the two original mapped user pages; complete default-runtime PTE writer closure proves mapping lifetime.',
            'One BSP, IF/DF clear, no concurrent PTE writer, NMI user-memory actor, reentrant callback or user execution during copyout.'],
        multiword_atomic_visibility_claimed=False,faultable_copy_recovery_claimed=False,
        mixed_profile_prelink_claimed=False,runtime_qualified=False,guest_executions=0,full_linux_acceptance='HOLD',
        retained_helpers=retained)
    return raw,c

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--write',action='store_true');a=p.parse_args()
    raw,c=compose();abi=(json.dumps(c,indent=2,sort_keys=True)+'\n').encode()
    if a.write:SOURCE.write_bytes(raw);ABI.write_bytes(abi)
    else:assert SOURCE.read_bytes()==raw and ABI.read_bytes()==abi
    print(json.dumps(dict(source_bytes=len(raw),source_sha256=sha(raw),export=EXPORT,
        mode='written' if a.write else 'verified'),sort_keys=True))
if __name__=='__main__':main()
