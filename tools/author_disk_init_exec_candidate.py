#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author complete user pathname capture and a private executable-candidate capsule.

Default mode recomposes and verifies exact HIA/ABI bytes. --write materializes
those two files. This author never emits or executes machine code.
"""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Exec candidate author requires assertions')
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_exec_candidate.hepta'
ABI=ROOT/'compatibility/disk-init-exec-candidate-abi.json'
HELPERS=ROOT/'src/disk_init_exec_vectors.hepta'
HELPER_SHA='d592d34108610e9879aa33e934f1a4179c4c71d373445a72c943cffd169878ce'
PATH_SOURCE=ROOT/'src/vfs_open_existing_path.hepta'
PATH_SHA='7451b033ccea52c11979af8152cc918610c96453991e81c59227e957dd048d11'
FD_SOURCE=ROOT/'src/disk_init_exec_fd_plan.hepta'
FD_SHA='8469921b5baddbdc105a92c79531c1a93c67472355e9f00b78cc1461181e4134'
IMAGE_ABI=ROOT/'compatibility/disk-init-exec-image-plan-abi.json'
IMAGE_ABI_SHA='48bfd330b1e60758fa9ce8568dc597c9a525b3e06b5d8c5749dfd286641d911c'
FRAME_SOURCE=ROOT/'src/x86_vfs_syscall_frame.hepta'
FRAME_SHA='4200da03b659909e884e78c4fb2ce05ec30275a18670cdf96efbb5454c704326'
EXPORT='native_disk_init_exec_candidate'
PLAN='native_disk_init_usercopy_plan'
COPY='native_disk_init_usercopy'
OPEN='open_path'
FD='native_disk_init_exec_fd_plan'
PROFILE='hepta.hia.program.userviews.v1'
MASK=(1<<64)-1
INPUT_BYTES=9280
OWNERS_BYTES=65600
WORK_BYTES=61216
OUTPUT_BYTES=13552
PLAN_AT=16448
REQUEST_AT=16640
BOUNCE=16704
META=20800
PATH_AT=20864
PATH_REQUEST=24960
PATH_REPLY=29088
DIRECTORY=29136
FD_REQUEST=29232
FD_PLAN=29280
PRIVATE=47664
READY_MAGIC=int.from_bytes(b'HKEXC001','little')
sha=lambda raw:hashlib.sha256(raw).hexdigest()

class Text:
    def __init__(self):self.lines=[];self.serial=0
    def line(self,s):self.lines.append(s)
    def value(self,typ,expression):
        self.serial+=1;name='ec_v'+str(self.serial)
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
    def read(self,root,at):return self.call('u64','ec_read',root,self.c(at,'usize') if isinstance(at,int) else at)
    def rmut(self,root,at):
        view=self.op('readbuf','borrow.read',root);value=self.read(view,at);self.end(view);return value
    def write(self,root,at,value):return self.call('u32','ec_write',root,self.c(at,'usize') if isinstance(at,int) else at,value)
    def ret(self,value):self.line('  ret('+value+')')
    def fail(self,label,value):self.line('block '+label+'()');self.ret(self.c(value&MASK))
    def bytes(self):return ('\n'.join(self.lines)+'\n').encode()
    def move(self,source,source_at,target,target_at,count):
        r=self.borrow(source,source_at,count);w=self.borrow(target,target_at,count,True)
        self.call('u64','ec_bytes',r,w,self.c(0),self.c(count));self.end(w,r)

def public(t):
    t.line('fn '+EXPORT+'(input:readbuf,owners:readbuf,work:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(input:readbuf,owners:readbuf,work:mutbuf)')
    checks=[t.op('bool','compare.eq',t.op('usize','buffer.len',root),t.c(size,'usize')) for root,size in [('input',INPUT_BYTES),('owners',OWNERS_BYTES),('work',WORK_BYTES)]]
    t.line('  branch '+t.all(*checks)+' request(input,owners,work) invalid()')
    t.line('block request(rq:readbuf,ro:readbuf,rw:mutbuf)')
    nr=t.read('rq',112)
    t.line('  branch '+t.eq(nr,59)+' initialize(rq,ro,rw) unsupported()')
    t.line('block initialize(iq:readbuf,io:readbuf,iw:mutbuf)')
    t.line('  _ = buffer.fill_range(iw,'+t.c(OUTPUT_BYTES,'usize')+','+t.c(WORK_BYTES-OUTPUT_BYTES,'usize')+','+t.c(0,'u8')+')')
    status=t.call('u64','ec_copy','io','iw',t.c(0),t.c(0))
    t.line('  branch '+t.eq(status,0)+' pathname(iq,io,iw) diagnostic('+status+')')
    t.line('block pathname(pq:readbuf,po:readbuf,pw:mutbuf)')
    pointer=t.read('pq',72);status=t.call('u64','ec_capture','po','pw',pointer)
    t.line('  branch '+t.eq(status,0)+' resolve(pq,pw) diagnostic('+status+')')
    t.line('block resolve(nq:readbuf,nw:mutbuf)')
    status=t.call('u64','ec_resolve','nq','nw')
    t.line('  branch '+t.eq(status,0)+' candidate(nq,nw) diagnostic('+status+')')
    t.line('block candidate(cq:readbuf,cw:mutbuf)')
    status=t.call('u64','ec_fd','cq','cw')
    t.line('  branch '+t.eq(status,0)+' publish(cq,cw) diagnostic('+status+')')
    t.line('block publish(sq:readbuf,sw:mutbuf)');t.ret(t.call('u64','ec_publish','sq','sw'))
    t.line('block diagnostic(ds:u64)');t.ret('ds')
    t.fail('invalid',-22);t.fail('unsupported',-38);t.line('end')

def capture(t):
    t.line('fn ec_capture(owners:readbuf,work:mutbuf,pointer:u64) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(owners:readbuf,work:mutbuf,pointer:u64)')
    t.line('  jump scan(owners,work,pointer,'+t.c(0)+')')
    t.line('block scan(so:readbuf,sw:mutbuf,sp:u64,si:u64)')
    t.line('  branch '+t.op('bool','compare.lt','si',t.c(4096))+' address(so,sw,sp,si) long_name()')
    t.line('block address(ao:readbuf,aw:mutbuf,ap:u64,ai:u64)')
    at=t.op('u64','int.add.wrap','ap','ai')
    t.line('  branch '+t.op('bool','compare.ge',at,'ap')+' fetch(ao,aw,ap,ai,'+at+') fault()')
    t.line('block fetch(fo:readbuf,fw:mutbuf,fp:u64,fi:u64,fa:u64)')
    status=t.call('u64','ec_copy','fo','fw','fa',t.c(1))
    t.line('  branch '+t.eq(status,0)+' keep(fo,fw,fp,fi) diagnostic('+status+')')
    t.line('block keep(ko:readbuf,kw:mutbuf,kp:u64,ki:u64)')
    view=t.op('readbuf','borrow.read','kw');byte=t.op('u8','buffer.load',view,t.c(BOUNCE,'usize'));t.end(view)
    at=t.cast('usize',t.op('u64','int.add.wrap',t.c(PATH_AT),'ki'))
    t.line('  _ = buffer.store(kw,'+at+','+byte+')')
    following=t.op('u64','int.add.wrap','ki',t.c(1))
    t.line('  branch '+t.op('bool','compare.eq',byte,t.c(0,'u8'))+' finish(kw,'+following+') scan(ko,kw,kp,'+following+')')
    t.line('block finish(zw:mutbuf,zn:u64)');t.write('zw',META,'zn');t.ret(t.c(0))
    t.line('block diagnostic(ds:u64)');t.ret('ds')
    t.fail('long_name',-36);t.fail('fault',-14);t.line('end')

def resolve(t):
    t.line('fn ec_resolve(input:readbuf,work:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(input:readbuf,work:mutbuf)')
    for at,value in [(0,MASK-99),(8,0),(16,4096),(24,4096)]:t.write('work',PATH_REQUEST+at,t.c(value))
    t.move('work',PATH_AT,'work',PATH_REQUEST+32,4096)
    t.move('input',160,'work',DIRECTORY,96)
    q=t.borrow('work',PATH_REQUEST,4128);r=t.borrow('work',PATH_REPLY,48,True);d=t.borrow('work',DIRECTORY,96,True)
    status=t.call('u32',OPEN,q,r,d);t.end(d,r,q)
    t.line('  branch '+t.op('bool','compare.eq',status,t.c(0,'u32'))+' result(input,work) internal()')
    t.line('block result(rq:readbuf,rw:mutbuf)')
    original=t.borrow('rq',160,96);saved=t.borrow('rw',DIRECTORY,96)
    unchanged=t.call('bool','ec_equal',original,saved,t.c(96));t.end(saved,original)
    code=t.rmut('rw',PATH_REPLY)
    t.line('  branch '+t.all(unchanged,t.eq(code,0))+' errno(rw) internal()')
    t.line('block errno(ew:mutbuf)')
    error=t.rmut('ew',PATH_REPLY+8)
    t.line('  branch '+t.eq(error,0)+' selected(ew) diagnostic('+error+')')
    t.line('block selected(cw:mutbuf)')
    inode=t.rmut('cw',PATH_REPLY+16);mode=t.rmut('cw',PATH_REPLY+24)
    append=t.rmut('cw',PATH_REPLY+32);clo=t.rmut('cw',PATH_REPLY+40)
    okay=t.all(t.op('bool','compare.ge',inode,t.c(1)),t.op('bool','compare.le',inode,t.c(2)),t.eq(mode,1),t.eq(append,0),t.eq(clo,0))
    t.line('  branch '+okay+' remember(cw,'+inode+') internal()')
    t.line('block remember(mw:mutbuf,mi:u64)');t.write('mw',META+8,'mi');t.ret(t.c(0))
    t.line('block diagnostic(ds:u64)')
    t.line('  branch '+t.op('bool','compare.ge','ds',t.c(1<<63))+' forward(ds) internal()')
    t.line('block forward(fs:u64)');t.ret('fs')
    t.fail('internal',-5);t.line('end')

def fd_prepare(t):
    t.line('fn ec_fd(input:readbuf,work:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(input:readbuf,work:mutbuf)')
    inode=t.rmut('work',META+8)
    index=t.op('u64','int.add.wrap',t.c(256+768),t.op('u64','int.mul.wrap',t.op('u64','int.sub.wrap',inode,t.c(1)),t.c(4112)))
    epoch=t.read('input',t.cast('usize',index));exec_epoch=t.read('input',256+9000)
    size=t.read('input',t.cast('usize',t.op('u64','int.add.wrap',index,t.c(8))))
    for at,value in [(0,t.c(1)),(8,t.c(59)),(16,exec_epoch),(24,inode),(32,epoch),(40,t.c(0))]:t.write('work',FD_REQUEST+at,value)
    for at,value in [(16,epoch),(24,exec_epoch),(32,size)]:t.write('work',META+at,value)
    request=t.borrow('work',FD_REQUEST,48);canonical=t.borrow('input',256,9024);plan=t.borrow('work',FD_PLAN,18384,True)
    status=t.call('u64',FD,request,canonical,plan);t.end(plan,canonical,request)
    t.line('  branch '+t.eq(status,0)+' success() diagnostic('+status+')')
    t.line('block diagnostic(ds:u64)')
    t.line('  branch '+t.op('bool','compare.ge','ds',t.c(1<<63))+' forward(ds) internal()')
    t.line('block forward(fs:u64)');t.ret('fs')
    t.fail('success',0);t.fail('internal',-5);t.line('end')

def publish(t):
    t.line('fn ec_publish(input:readbuf,work:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(input:readbuf,work:mutbuf)')
    values=[t.c(READY_MAGIC),t.c(1),t.c(INPUT_BYTES),t.c(OUTPUT_BYTES),t.rmut('work',META),
        t.read('input',72),t.read('input',80),t.read('input',88),t.rmut('work',META+8),
        t.rmut('work',META+16),t.rmut('work',META+24),t.rmut('work',META+32),t.c(59),t.c(4480),t.c(9072),t.c(0)]
    for i,value in enumerate(values):t.write('work',PRIVATE+8*i,value)
    for source,at,dest,count in [('input',0,128,160),('input',160,288,96),('work',PATH_AT,384,4096),
                                  ('work',FD_REQUEST,4480,48),('input',256,4528,9024)]:
        t.move(source,at,'work',PRIVATE+dest,count)
    source=t.borrow('work',PRIVATE+8,OUTPUT_BYTES-8);target=t.borrow('work',0,OUTPUT_BYTES,True)
    t.call('u64','ec_bytes',source,target,t.c(8),t.c(OUTPUT_BYTES-8));t.end(target,source)
    t.write('work',0,t.c(READY_MAGIC));t.ret(t.c(0));t.line('end')

def equal(t):
    t.line('fn ec_equal(left:readbuf,right:readbuf,count:u64) -> (bool) effects(read,trap) entry(start)')
    t.line('block start(left:readbuf,right:readbuf,count:u64)')
    t.line('  jump loop(left,right,count,'+t.c(0)+')')
    t.line('block loop(ll:readbuf,lr:readbuf,ln:u64,li:u64)')
    t.line('  branch '+t.op('bool','compare.lt','li','ln')+' byte(ll,lr,ln,li) yes()')
    t.line('block byte(bl:readbuf,br:readbuf,bn:u64,bi:u64)')
    at=t.cast('usize','bi');left=t.op('u8','buffer.load','bl',at);right=t.op('u8','buffer.load','br',at)
    following=t.op('u64','int.add.wrap','bi',t.c(1))
    t.line('  branch '+t.op('bool','compare.eq',left,right)+' loop(bl,br,bn,'+following+') no()')
    t.line('block yes()');t.ret(t.c(True,'bool'));t.line('block no()');t.ret(t.c(False,'bool'));t.line('end')

def functions(raw):
    matches=list(re.finditer(rb'^(fn ([A-Za-z0-9_]+)\(.*?^end\n)',raw,re.M|re.S))
    result={m[2].decode():m[1] for m in matches}
    assert len(result)==len(matches)
    return result

def path_provider_source():
    raw=PATH_SOURCE.read_bytes();assert sha(raw)==PATH_SHA
    header,body=raw.split(b'\n',1)
    assert header==b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
    assert set(functions(body))=={'open_path','path_resolve','directory_valid','component_supported',
        'refuse','response','read_request_u64','read_table_u64','write_u64','path_name_admit'}
    return b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(open_path)\n'+body

def compose():
    original=HELPERS.read_bytes();assert sha(original)==HELPER_SHA
    fd=FD_SOURCE.read_bytes();assert sha(fd)==FD_SHA
    image=IMAGE_ABI.read_bytes();assert sha(image)==IMAGE_ABI_SHA
    frame=FRAME_SOURCE.read_bytes();assert sha(frame)==FRAME_SHA
    assert b'capture__source_3:usize = const() {"value":72}' in frame
    assert b'capture__source_4:usize = const() {"value":80}' in frame
    assert b'capture__source_5:usize = const() {"value":88}' in frame
    helpers=functions(original);selected=('ev_copy','ev_bytes','ev_read','ev_write')
    t=Text();t.line('hia-asm.v1 '+PROFILE+' selfhost_elf');t.line('exports('+EXPORT+')')
    t.line('import '+PLAN+'(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)')
    t.line('import '+COPY+'(readbuf,readbuf,mutbuf) -> (u64) effects(privilege,read,write,trap)')
    t.line('import '+OPEN+'(readbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)')
    t.line('import '+FD+'(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)')
    public(t);capture(t);resolve(t);fd_prepare(t);publish(t);equal(t)
    raw=t.bytes();retained={}
    for name in selected:
        body=helpers[name];adapted=body
        calls={x.decode() for x in re.findall(rb'"function":"([A-Za-z0-9_]+)"',body)}
        assert calls<=set(selected)|{PLAN,COPY}
        for before in selected:
            adapted=re.sub(rb'(?<![A-Za-z0-9_])'+before.encode()+rb'(?![A-Za-z0-9_])',('ec_'+before[3:]).encode(),adapted)
        raw+=adapted
        retained['ec_'+name[3:]]=dict(source=str(HELPERS.relative_to(ROOT)),function=name,original_sha256=sha(body),
            adapted_sha256=sha(adapted),only_private_function_names_changed=True)
    provider=path_provider_source();original_path=PATH_SOURCE.read_bytes()
    contract=dict(schema='heptakernel.disk-init-exec-candidate-abi.v1',source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),
        profile=PROFILE,export=EXPORT,arguments=['input:readbuf','owners:readbuf','work:mutbuf'],result='u64',effect_mask=30,register_words=6,
        exact_root_bytes=dict(input=INPUT_BYTES,owners=OWNERS_BYTES,work=WORK_BYTES),full_usize_shapes_before_payload=True,
        input=dict(raw_frame=[0,160],directory=[160,96],canonical=[256,9024],
            raw_offsets=dict(syscall=112,filename=72,argv=80,envp=88),full_syscall=59,
            raw_source=str(FRAME_SOURCE.relative_to(ROOT)),raw_source_sha256=FRAME_SHA,complete_input_readonly=True),
        output=dict(bytes=OUTPUT_BYTES,header=[0,128],raw_frame=[128,160],directory=[288,96],pathname=[384,4096],image_input=[4480,9072],
            image_input_request=[4480,48],image_input_canonical=[4528,9024],ready_magic=READY_MAGIC,
            header_fields=['magic','version','input_bytes','output_bytes','path_bytes_including_nul','filename_pointer','argv_pointer','envp_pointer',
                'candidate_inode','candidate_inode_epoch','exec_epoch','candidate_file_bytes','syscall','image_input_offset','image_input_bytes','reserved'],
            all_header_words_full_u64=True,version=1,reserved=0,magic_written_last=True,
            consumption_requires_current_return_zero=True,preserved_old_magic_never_authorizes_consumption=True,
            candidate_file_format_not_yet_validated=True),
        work_regions=dict(output=[0,OUTPUT_BYTES],reserved=[OUTPUT_BYTES,PLAN_AT-OUTPUT_BYTES],copy_plan=[PLAN_AT,192],
            copy_request=[REQUEST_AT,64],copy_stage=[BOUNCE,4096],counts=[META,64],captured_path=[PATH_AT,4096],
            path_request=[PATH_REQUEST,4128],path_reply=[PATH_REPLY,48],private_directory=[DIRECTORY,96],
            fd_request=[FD_REQUEST,48],private_fd_plan=[FD_PLAN,18384],private_capsule=[PRIVATE,OUTPUT_BYTES]),
        capture=dict(direction=0,maximum_bytes_including_nul=4096,each_read_bytes=1,stop_at_first_nul_no_prefetch=True,
            length_and_address_addition_checked_before_read=True,complete_capture_before_namespace_resolution=True,
            zero_count_owner_and_terminal_admission=True,complete_prefix_required_before_transfer=True,exact_transfer_count_required=True,
            initial_owned_and_anonymous_windows=True,legacy_copy_window_supported=False),
        namespace=dict(provider=OPEN,original_source=str(PATH_SOURCE.relative_to(ROOT)),original_sha256=PATH_SHA,
            whole_body_sha256=sha(original_path.split(b'\n',1)[1]),derived_source_sha256=sha(provider),
            retained_complete_functions=10,allowed_changes=['program profile header','export declaration'],
            flags=0,dirfd=-100,synthetic_captured_base_and_address=4096,rebasing_never_grants_user_memory_authority=True,
            original_scan_bytes=64,one_optional_leading_slash=True,single_component_only=True,
            names_maximum_bytes=31,root_dot_dotdot_and_nested_components_unsupported=True,
            complete_directory_copy_preserved_after_provider=True,namespace_is_existing_bounded_policy_not_general_linux_vfs=True),
        candidate=dict(provider=FD,source=str(FD_SOURCE.relative_to(ROOT)),source_sha256=FD_SHA,
            request_words=['version1','syscall59','current_exec_epoch','resolved_inode','current_candidate_epoch','reserved0'],
            complete_canonical_fd_ofd_pin_preflight=True,existing_writable_ofd_ETXTBSY_and_epoch_headroom_checks=True,
            live_descriptor_closes=False,image_plan_abi=str(IMAGE_ABI.relative_to(ROOT)),image_plan_abi_sha256=IMAGE_ABI_SHA,
            exact_image_input_bytes=9072,all_canonical_bytes_retained=True,directory_and_path_retained=True),
        imports={PLAN:dict(parameters=['readbuf','readbuf','mutbuf'],result='u64',effects=14,call_sites=1),
            COPY:dict(parameters=['readbuf','readbuf','mutbuf'],result='u64',effects=30,call_sites=1),
            OPEN:dict(parameters=['readbuf','mutbuf','mutbuf'],result='u32',effects=14,call_sites=1),
            FD:dict(parameters=['readbuf','readbuf','mutbuf'],result='u64',effects=14,call_sites=1)},
        graph=dict(objects=7,roles=['caller','usercopy_plan','ownership','transfer','path','fd_plan','fd_close'],
            caller_import_sites=4,transitive_import_sites=6,userview_records=5,new_privileged_import_names=0,
            reused_qualified_provider_objects=5,whole_source_derived_path_providers=1),
        failure=dict(output_prefix_bytes_preserved=OUTPUT_BYTES,readonly_roots_preserved=True,
            shape_or_syscall_refusal_preserves_entire_work=True,private_scratch_may_change_after_header_admission=True,
            statuses={'invalid_shape':-22,'unsupported_full_syscall':-38,'inaccessible_or_short_user_copy':-14,
                'no_nul_in_4096_bytes_or_existing_path_scan_limit':-36,'empty_or_missing_path':-2,
                'existing_bounded_namespace_unsupported':-95,'inconsistent_provider_or_bad_directory':-5,
                'candidate_text_busy':-26,'fd_or_epoch_generation_exhausted':-75},
            negative_provider_diagnostics_preserved=True,live_image_or_stack_or_fd_or_pte_writes=False),
        retained_helpers=retained,
        caller_preconditions=['All three roots are resident, stable and pairwise physically disjoint; work is exclusive and unpublished.',
            'The actual aligned ownership root and full 61216-byte aligned work root have independent physical admission. A numeric host fixture is not physical authority.',
            'Only the existing owned initial and anonymous user windows are admitted; no legacy fixed-copy shortcut is added.',
            'One BSP, IF/DF clear, no concurrent user execution, filesystem writer, PTE writer, NMI user-memory actor or reentrant capture.',
            'Input is a trusted current snapshot of raw160, directory96 and canonical9024. Arbitrary supplied bytes do not become current-task or filesystem authority.',
            'Future live exec must independently bind current input, pathname resolution, selected image, argv/envp, physical allocation and commit generation.',
            'Only return zero from this invocation authorizes consuming the private capsule; a retained old ready magic after failure does not.'],
        standalone_private_candidate_only=True,physical_authority_proved_by_ordinary_source=False,
        multiword_atomic_visibility_claimed=False,hardware_fault_rollback_claimed=False,
        future_placement='execve syscall path; no boot-stack admission is claimed',
        live_exec_transaction_integrated=False,runtime_qualified=False,mixed_profile_prelink_claimed=False,
        full_linux_acceptance='HOLD')
    return raw,contract

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--write',action='store_true');a=p.parse_args()
    raw,c=compose();abi=(json.dumps(c,indent=2,sort_keys=True)+'\n').encode()
    if a.write:SOURCE.write_bytes(raw);ABI.write_bytes(abi)
    else:assert SOURCE.read_bytes()==raw and ABI.read_bytes()==abi
    print(json.dumps(dict(source_bytes=len(raw),source_sha256=sha(raw),export=EXPORT,
        mode='written' if a.write else 'verified'),sort_keys=True))
if __name__=='__main__':main()
