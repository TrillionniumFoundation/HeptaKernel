#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a single-process TLS SET/GET frame owner using the released TLS-call profile.

The original SET function bodies are retained byte for byte. Current hardware
GS is supplied by a separately compiled HIA leaf after actual syscall capture.
The scalar alone is not authority: the runtime must bind that call, the real
process root, the descriptor symbol, exclusive CPU ownership and both returns.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
from pathlib import Path
import author_disk_init_tls_set as original

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_tls_frame.hepta'
ABI=ROOT/'compatibility/disk-init-tls-frame-abi.json'
ORIGINAL_SOURCE=ROOT/'src/disk_init_tls_set.hepta'
ORIGINAL_SHA='70e94e1f17ce9137f4c0bb2e089383be8f96203c52012ed79c8fc3dce3a5967d'
AUTHORIZE='native_disk_init_tls_authorize'
FRAME='native_disk_init_tls_frame'
ACCEPT='native_disk_init_tls_accept_user_snapshot'
EXPORTS=(*original.EXPORTS,AUTHORIZE,FRAME)
EXPORT_RECORDS={
    original.EXPORTS[0]:([7],1,30,0),
    original.EXPORTS[1]:([7],1,62,0),
    AUTHORIZE:([7,6,1,1],1,30,0),
    FRAME:([7,7],1,62,0),
}
IMPORTS={**original.IMPORTS,ACCEPT:([6,6,7],1,14,1)}
MASK=(1<<64)-1
BASE_LIMIT=0x7ffffffff000
TOKEN_OFFSET=928
LEGACY_USER_START=0x600000
LEGACY_USER_BYTES=8192
sha=lambda raw:hashlib.sha256(raw).hexdigest()


class Text(original.Text):
    def value(self,kind,expression):
        self.serial+=1
        name='tf_v'+str(self.serial)
        self.line(f'  {name}:{kind} = {expression}')
        return name

    def mread(self,root,at):
        view=self.op('readbuf','borrow.read',root)
        value=self.read(view,at)
        self.end(view)
        return value


def zero_helper(t):
    t.fn('tf_zero','view:readbuf',result='u64')
    t.line('  jump scan(view,'+t.c(0,'usize')+')')
    t.line('block scan(sv:readbuf,si:usize)')
    pending=t.op('bool','compare.lt','si',t.op('usize','buffer.len','sv'))
    t.line('  branch '+pending+' byte(sv,si) success()')
    t.line('block byte(bv:readbuf,bi:usize)')
    value=t.op('u8','buffer.load','bv','bi')
    zero=t.op('bool','compare.eq',value,t.c(0,'u8'))
    following=t.op('usize','int.add.wrap','bi',t.c(1,'usize'))
    t.line('  branch '+zero+' scan(bv,'+following+') failure()')
    t.line('block success()');t.ret(t.c(1))
    t.line('block failure()');t.ret(t.c(0));t.line('end')


def existing_helper(t):
    t.fn('tf_existing','root:readbuf,active:u64')
    # The fixed identity is justified only by the bound, current single-task
    # runtime; it is never inferred from arbitrary caller-provided bytes.
    checks=[t.eq(t.read('root',at),wanted) for at,wanted in
        ((0,1),(8,1),(16,1),(24,0),(32,1),(56,0),
         (272,1),(288,1),(296,1),(304,0),(312,1),(584,0))]
    checks += [
        t.op('bool','compare.eq',t.read('root',48),'active'),
        t.op('bool','compare.eq',t.read('root',328),'active'),
        t.op('bool','compare.eq',t.read('root',40),t.read('root',320)),
    ]
    t.line('  branch '+t.all(*checks)+' phase(root) stale()')
    t.line('block phase(pr:readbuf)')
    phase=t.read('pr',280)
    t.line('  branch '+t.eq(phase,1)+' busy() failed_phase(pr,'+phase+')')
    t.line('block failed_phase(fr:readbuf,fp:u64)')
    t.line('  branch '+t.eq('fp',3)+' failed() healthy(fr,fp)')
    t.line('block healthy(hr:readbuf,hp:u64)')
    generation=t.read('hr',320)
    idle=t.all(t.eq('hp',0),t.eq(generation,0))
    complete=t.all(t.eq('hp',2),t.op('bool','compare.gt',generation,t.c(0)))
    healthy=t.all(t.either(idle,complete),t.eq(t.read('hr',576),0))
    t.line('  branch '+healthy+' success() invalid()')
    t.result('success',0);t.result('stale',-116);t.result('busy',-16)
    t.result('failed',-5);t.result('invalid',-22);t.line('end')


def authorize(t):
    args='root:mutbuf,process:readbuf,observed_gs:u64,expected_gs:u64'
    t.fn(AUTHORIZE,args,effects='privilege,read,write,trap')
    t.shape((('root',1024),('process',32)),
        'context(root,process,observed_gs,expected_gs)')
    t.line('block context(cr:mutbuf,cp:readbuf,co:u64,ce:u64)')
    alive=t.eq(t.call('u64','tf_zero','cp'),1)
    equal=t.op('bool','compare.eq','co','ce')
    nonzero=t.op('bool','compare.gt','ce',t.c(0))
    low=t.op('bool','compare.lt','ce',t.c(1<<47))
    aligned=t.eq(t.op('u64','bit.and','ce',t.c(7)),0)
    t.line('  branch '+t.all(alive,equal,nonzero,low,aligned)+' token(cr,co) stale()')
    t.line('block token(tr:mutbuf,ta:u64)')
    tail=t.view('tr',TOKEN_OFFSET,96)
    available=t.eq(t.call('u64','tf_zero',tail),1)
    t.end(tail)
    t.line('  branch '+available+' version(tr,ta) busy()')
    t.line('block version(vr:mutbuf,va:u64)')
    version=t.mread('vr',0)
    t.line('  branch '+t.eq(version,0)+' virgin(vr,va) existing(vr,va)')
    t.line('block virgin(zr:mutbuf,za:u64)')
    root=t.op('readbuf','borrow.read','zr')
    empty=t.eq(t.call('u64','tf_zero',root),1)
    t.end(root)
    t.line('  branch '+empty+' initialize(zr,za) invalid()')
    t.line('block initialize(ir:mutbuf,ia:u64)')
    for at,value in ((0,1),(8,1),(16,1),(24,0),(32,1),(40,0),(56,0)):
        t.write('ir',at,t.c(value))
    t.write('ir',48,'ia')
    status=t.call('u64',original.EXPORTS[0],'ir')
    t.line('  branch '+t.eq(status,0)+' publish(ir) refused('+status+')')
    t.line('block existing(er:mutbuf,ea:u64)')
    root=t.op('readbuf','borrow.read','er')
    status=t.call('u64','tf_existing',root,'ea')
    t.end(root)
    t.line('  branch '+t.eq(status,0)+' snapshot(er) refused('+status+')')
    t.line('block snapshot(sr:mutbuf)')
    status=t.call('u64','ts_snapshot','sr')
    t.line('  branch '+t.eq(status,0)+' accept(sr) refused('+status+')')
    t.line('block accept(ar:mutbuf)')
    status=t.call('u64','tf_accept','ar')
    t.line('  branch '+t.eq(status,0)+' publish(ar) refused('+status+')')
    t.line('block publish(pr:mutbuf)')
    t.write('pr',TOKEN_OFFSET,t.c(1))
    t.ret(t.c(0))
    t.line('block refused(rs:u64)');t.ret('rs')
    t.result('invalid',-22);t.result('stale',-116);t.result('busy',-16);t.line('end')


def frame(t):
    t.fn(FRAME,'raw:mutbuf,root:mutbuf',effects='privilege,atomic,read,write,trap')
    t.shape((('raw',160),('root',1024)),'token(raw,root)')
    t.line('block token(traw:mutbuf,tr:mutbuf)')
    token=t.mread('tr',TOKEN_OFFSET)
    reserved=t.view('tr',TOKEN_OFFSET+8,88)
    clean=t.eq(t.call('u64','tf_zero',reserved),1);t.end(reserved)
    t.line('  branch '+t.all(t.eq(token,1),clean)+' identity(traw,tr) stale()')
    t.line('block identity(iraw:mutbuf,ir:mutbuf)')
    active=t.mread('ir',48)
    root=t.op('readbuf','borrow.read','ir')
    status=t.call('u64','tf_existing',root,active);t.end(root)
    t.line('  branch '+t.eq(status,0)+' consume(iraw,ir) refused('+status+')')
    t.line('block consume(craw:mutbuf,cr:mutbuf)')
    t.write('cr',TOKEN_OFFSET,t.c(0))
    number=t.op('u64','bit.and',t.mread('craw',112),t.c(0xffffffff))
    t.line('  branch '+t.eq(number,158)+' option(craw,cr) unhandled()')
    t.line('block option(oraw:mutbuf,orr:mutbuf)')
    raw_option=t.mread('oraw',72)
    option=t.op('u64','bit.and',raw_option,t.c(0xffffffff))
    is_set=t.either(t.eq(option,4097),t.eq(option,4098))
    t.line('  branch '+is_set+' request(oraw,orr,'+raw_option+') get_option(oraw,orr,'+raw_option+','+option+')')
    t.line('block get_option(get_raw:mutbuf,get_root:mutbuf,get_raw_option:u64,get_low_option:u64)')
    is_get=t.either(t.eq('get_low_option',4099),t.eq('get_low_option',4100))
    t.line('  branch '+is_get+' get_request(get_raw,get_root,get_raw_option) unhandled()')
    t.line('block get_request(get_request_raw:mutbuf,get_request_root:mutbuf,get_request_option:u64)')
    destination=t.mread('get_request_raw',80)
    t.write('get_request_root',64,'get_request_option')
    t.write('get_request_root',72,destination)
    planned=t.call('u64','ts_plan','get_request_root')
    t.line('  branch '+t.eq(planned,0)+' get_route(get_request_root,'+destination+') refused('+planned+')')
    t.line('block get_route(route_root:mutbuf,route_destination:u64)')
    legacy=t.all(t.op('bool','compare.ge','route_destination',t.c(LEGACY_USER_START)),
                 t.op('bool','compare.lt','route_destination',t.c(LEGACY_USER_START+LEGACY_USER_BYTES)))
    t.line('  branch '+legacy+' get_legacy(route_root) get_owned(route_root)')
    t.line('block get_legacy(legacy_root:mutbuf)')
    t.write('legacy_root',TOKEN_OFFSET,t.c(3));t.ret(t.c(3))
    t.line('block get_owned(owned_root:mutbuf)')
    t.write('owned_root',TOKEN_OFFSET,t.c(2));t.ret(t.c(2))
    t.line('block request(qraw:mutbuf,qr:mutbuf,qo:u64)')
    desired=t.mread('qraw',80)
    t.write('qr',64,'qo');t.write('qr',72,desired)
    status=t.call('u64',original.EXPORTS[1],'qr')
    t.line('  jump status(qraw,qr,'+status+','+desired+')')
    t.line('block status(sraw:mutbuf,sr:mutbuf,ss:u64,sd:u64)')
    t.line('  branch '+t.eq('ss',0)+' success_state(sraw,sr,ss,sd) denied(sraw,sr,ss,sd)')
    t.line('block denied(draw:mutbuf,dr:mutbuf,ds:u64,dd:u64)')
    legitimate=t.all(t.eq('ds',MASK),t.op('bool','compare.ge','dd',t.c(BASE_LIMIT)))
    t.line('  branch '+legitimate+' healthy(draw,dr,ds) refused(ds)')
    t.line('block success_state(praw:mutbuf,pr:mutbuf,ps:u64,pd:u64)')
    valid=t.all(t.op('bool','compare.lt','pd',t.c(BASE_LIMIT)),t.eq(t.mread('pr',280),2))
    t.line('  branch '+valid+' healthy(praw,pr,ps) internal()')
    t.line('block healthy(hraw:mutbuf,hr:mutbuf,hs:u64)')
    active=t.mread('hr',48)
    root=t.op('readbuf','borrow.read','hr')
    status=t.call('u64','tf_existing',root,active);t.end(root)
    t.line('  branch '+t.eq(status,0)+' publish(hraw,hs) refused('+status+')')
    t.line('block publish(final_raw:mutbuf,final_status:u64)')
    t.write('final_raw',112,'final_status');t.ret(t.c(0))
    t.line('block refused(rs:u64)')
    # No unexpected positive SET/plan status may select a continuation route.
    reserved_status=t.either(t.either(t.eq('rs',1),t.eq('rs',2)),t.eq('rs',3))
    t.line('  branch '+reserved_status+' internal() diagnostic(rs)')
    t.line('block diagnostic(diagnostic_status:u64)');t.ret('diagnostic_status')
    t.result('unhandled',1);t.result('invalid',-22);t.result('stale',-116)
    t.result('internal',-5);t.line('end')


def compose():
    before=ORIGINAL_SOURCE.read_bytes()
    assert sha(before)==ORIGINAL_SHA
    functions=re.findall(rb'^(fn ([A-Za-z0-9_]+)\(.*?^end\n)',before,re.M|re.S)
    assert len(functions)==14
    prefix=before.replace(
        ('exports('+','.join(original.EXPORTS)+')\n').encode(),
        ('exports('+','.join(EXPORTS)+')\n').encode(),1)
    declaration=('import '+ACCEPT+'(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n').encode()
    position=prefix.index(b'fn ')
    prefix=prefix[:position]+declaration+prefix[position:]
    t=Text()
    zero_helper(t);existing_helper(t);authorize(t);frame(t)
    original.imported_helper(t,'tf_accept',ACCEPT,
        [('binding',False),('snapshot',False),('owner',True)])
    raw=prefix+t.bytes()
    retained={name.decode():dict(bytes=len(body),sha256=sha(body)) for body,name in functions}
    for body,name in functions:
        matches=re.findall(rb'^fn '+re.escape(name)+rb'\(.*?^end\n',raw,re.M|re.S)
        assert matches==[body]
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address',b'mmio.'))
    spec=dict(schema='heptakernel.disk-init-tls-frame-abi.v1',
        source=str(SOURCE.relative_to(ROOT)),source_bytes=len(raw),source_sha256=sha(raw),
        profile='hepta.hia.program.tlscall.v1',metadata_contract=9,
        exports={name:dict(parameters=p,result=r,effects=e,call_sites=c,
                          machine_argument_words=sum(2 if x in (6,7) else 1 for x in p))
                 for name,(p,r,e,c) in EXPORT_RECORDS.items()},
        imports={name:dict(parameters=p,result=r,effects=e,call_sites=c)
                 for name,(p,r,e,c) in IMPORTS.items()},
        graph=dict(objects=5,abi_records=22,external_relocations=9,native_gate_capacity=24),
        separate_active_gs_leaf=dict(export='native_disk_init_tls_active_gs',
            root_bytes=[],machine_argument_words=0,actual_msr=0xc0000101,
            imported_by_tlscall=False,objects=1),
        original_set_source=dict(path=str(ORIGINAL_SOURCE.relative_to(ROOT)),
            bytes=len(before),sha256=ORIGINAL_SHA,functions=retained,
            all_original_function_bodies_unchanged=True),
        root_bytes=1024,raw_frame_bytes=160,process_bytes=32,
        token=dict(offset=TOKEN_OFFSET,bytes=8,available=0,authorized=1,
            get_owned=2,get_legacy=3,get_continuation_consumes_once=True,
            remaining_tail=[936,88],remaining_tail_required_zero=True,
            consumed_before_syscall_dispatch=True,reentry_or_replay_refused=True),
        binding_words=['version','task','incarnation','cpu','ownership_epoch',
                       'actual_owner_generation','observed_active_gs','reserved_zero'],
        single_task_binding=dict(version=1,task=1,incarnation=1,cpu=0,ownership_epoch=1,
            actual_process_root_required=True,all_four_process_words_zero_required=True,
            exact_default_runtime_graph_required=True),
        raw_frame_offsets=dict(syscall_number=112,option=72,desired=80,get_destination=80,result=112),
        syscall_number_low_bits=32,option_low_bits=32,desired_bits=64,
        exclusive_base_limit=BASE_LIMIT,
        control_returns=dict(handled=0,unhandled=1,get_owned=2,get_legacy=3,
            unhandled_includes=['non-158','unsupported_arch_prctl_option'],
            legacy_start=LEGACY_USER_START,legacy_bytes=LEGACY_USER_BYTES,
            route_classifies_start_only=True,copyout_must_admit_complete_eight_bytes=True,
            copyout_root_bytes_by_control={'2':122880,'3':8192},
            all_other_full_u64_values_require_fail_stop=True),
        linux_results=dict(success=0,invalid_SET_base=-1,
            raw_result_bytes=8,other_raw_frame_bytes_preserved=152),
        ordering=['shape','actual_process_and_full_GS_authority','unconsumed_token',
            'virgin_root_initialize_or_healthy_owner_fresh_snapshot_accept',
            'publish_one_call_token','consume_token','low32_syscall_and_option',
            'SET_original_coordinator_or_GET_original_plan_and_one_use_route',
            'SET_healthy_current_owner_after_result',
            'full_u64_raw_RAX_publication'],
        rules=dict(no_owner_reset=True,pending_and_failed_never_return_to_user=True,
            generation_not_reset_or_wrapped=True,valid_user_selector_changes_accepted=True,
            unknown_internal_status_one_cannot_escape_to_bridge=True,
            internal_status_2_or_3_cannot_escape_as_GET_route=True,
            GET_retains_raw_frame_and_SET_evidence=True,GET_no_hardware_SET=True,
            GET_owner_all_320_bytes_unchanged=True,GET_plan_uses_current_authorized_snapshot=True,
            GET_uses_existing_planner_import_site=True,GET_copyout_requires_separate_bound_owner=True,
            provider_EPERM_from_FAILED_owner_not_a_normal_syscall_result=True,
            entire_original_SET_functions_retained=True,
            original_privileged_import_allowlist_unchanged=True,
            no_new_privileged_import=True),
        external_preconditions=[
            'The actual native capture has completed SWAPGS and established the live raw160 frame.',
            'The separately compiled HIA active-GS leaf was called on this CPU immediately before authorize; its complete RAX reaches observed_gs.',
            'expected_gs is the exact resident gs_descriptor symbol; process is the exact original32-byte process_state.',
            'The current default graph has one BSP and one initial task, no scheduling/migration/reentrant syscall or successful exec/fork/clone path.',
            'All roots are exclusive resident allocations; raw160 excludes its parent callback return address and saved-register frame.',
            'IF and DF are clear. Any asynchronous intervention preserves the tuple and GS-domain invariants or takes a terminal path.',
            'No authority follows from passing invented bytes or an expected scalar as an observed value.',
            'Every nonzero authorize status and every frame control other than0/1/2/3 reaches the original nonreturning fatal path.',
            'Control2 binds the original122880-byte VM work root; control3 binds exactly the existing0x600000..0x602000 user window.',
            'Both GET continuations validate and consume their matching one-use token, validate all160 plan bytes, and admit the complete8-byte destination before any user write.',
        ],
        scope=dict(SET_FS_and_SET_GS=True,GET_FS_and_GET_GS_plan_and_authorization=True,
            GET_copyout=False,GET_copyout_is_separate_component=True,
            source_contract_only=True,actual_runtime_qualified=False,
            NMI_SMI_MCE_or_SMP_qualified=False,full_linux_acceptance='HOLD'))
    return raw,spec


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--write',action='store_true');args=p.parse_args()
    raw,spec=compose();abi=(json.dumps(spec,indent=2,sort_keys=True)+'\n').encode()
    if args.write:
        SOURCE.write_bytes(raw);ABI.write_bytes(abi)
    else:
        assert SOURCE.read_bytes()==raw and ABI.read_bytes()==abi
    print(json.dumps(dict(source_bytes=len(raw),source_sha256=sha(raw),exports=EXPORTS,
        original_function_count=len(spec['original_set_source']['functions']))))

if __name__=='__main__':
    main()
