#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent full-buffer replay of actual domain route capture boundaries."""
from __future__ import annotations
import argparse,json,struct,sys,types
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_route_physical_cpl3_profiles_qualify as build
import directory_route_physical_cpl3_profiles as profiles
import ext2_dir_whole_call_cpl3_cases as prior_cases
import default_task_domain_usercopy_plan_v1_reference as domain
import default_task_domain_owner_oracle as owner_model
import default_task_pool_pair_cases as pair_model
import ext2_dir_whole_call_dispatch_v1_cpl3_build as base
import ext2_dir_whole_call_reference as ref
import test_directory_workspace327_owner_v2_adoption_guest as prev
L=prev.L;MASK=(1<<64)-1
def plan(request,owners,before):
    status,after,detail=domain.predict('plan',(request,owners,before))
    output=after[2]
    segments=tuple(struct.unpack_from('<8Q',output,64+64*i) for i in range(domain.word(output,48))) if not status else ()
    return dict(status=status,output=output,prefix=domain.word(output,40),segments=segments)
def apply(plan,stage,memory):
    magic,version,direction,address,count,prefix,segments,generation=struct.unpack_from('<8Q',plan)
    assert magic==domain.PLAN_MAGIC and version==1 and direction==1 and generation==1
    assert 0<=prefix<=count<=4096 and segments<=2
    result={page:bytearray(payload) for page,payload in memory.items()};stores=[];written=0
    for i in range(segments):
        virtual,physical,offset,length,source,kind,role,pte=struct.unpack_from('<8Q',plan,64+64*i)
        assert kind==0 and 0<=role<6 and physical%4096==0 and physical in result
        assert source==written and 0<length and offset+length<=4096
        payload=stage[source:source+length];assert len(payload)==length
        result[physical][offset:offset+length]=payload;written+=length
        stores.append(dict(virtual=virtual+offset,physical=physical+offset,bytes=length,payload=payload))
    assert written==prefix
    return {page:bytes(payload) for page,payload in result.items()},stores
def equal(actual,expected,label):
    assert len(actual)==len(expected),(label,len(actual),len(expected))
    if actual!=expected:
        at=next(i for i,(x,y) in enumerate(zip(actual,expected)) if x!=y)
        raise AssertionError((label,at,actual[at:at+16].hex(),expected[at:at+16].hex()))
def data(row,path):
    result={}
    for name,r in row['dumps'].items():
        file=path/(name+'.bin');assert build.identity(file)==r['file'];result[name]=file.read_bytes()
    return result
def replay(out,linked):
    out=Path(out).resolve();r=json.loads((out/'report.json').read_bytes());assert r['status']=='TERMINAL_DUMPED'
    profile=r['profile'];case=profiles.get(profile['profile']);req=profiles.requests(case);count=len(req)
    assert [list(x) for x in req]==profile['requests'] and r['terminal_marker']=='D327ROUTEDONE' and len(r['live_capture_stops'])==2*count+1
    assert all(x['kind']=='entry' if i%2==0 else x['kind']=='return' for i,x in enumerate(r['live_capture_stops']))
    # Read-only hardware breakpoint protocol, no guest code/data patch commands.
    transcript=[json.loads(x) for x in (out/'hardware-breakpoints.jsonl').read_text().splitlines()]
    requests=[x['payload'] for x in transcript if x['direction']=='request']
    controls=r.get('live_transfer_stops',[])
    assert len(controls) in (0,4)
    assert not controls
    assert len(requests)==3*(2*count+1)+1 and all(x=='c' or x.startswith(('Z1,','z1,')) for x in requests)
    final=data(r,out);disk=final['disk']
    equal(disk,case['image'].ljust(4194304,b'\0'),'actual virtio snapshot')
    boot=final['boot'];assert prev.support.handoff(final['low'],final['extra'],boot[:32],boot)['result']==0
    pair,_=pair_model.modeled_ready(boot);dom=pair[16640:33024]
    init=bytearray(122880);init[40960:57344]=dom
    status,roots,_=owner_model.predict('domain_init',(dom,bytes(4640)));assert status==0
    init[4096:8736]=roots[1]
    config=domain.configuration(0);system=domain.initial_vm(config,bytes(init))
    status,roots,_=domain.predict('bind',(config,system[:65600]));assert status==0
    system=roots[1]+system[65600:]
    owner=bytearray(L.OWNER_BYTES);owner[704:9696]=base.fd_guest.canonical();owner=bytes(owner)
    f=ref.enumeration.fd
    for entry,n,descriptor,arg,num in case['setup']:
        owner=f.request(owner,n,descriptor,arg,num)
        status,owner,stage=f.oracle(f.EXPORTS[entry],disk,owner,system[ref.STAGE:ref.STAGE+4096],
            linear_return=len(case['payload']),linear_payload=case['payload']);assert status==(1 if entry==2 else 0)
        s=bytearray(system);s[ref.STAGE:ref.STAGE+4096]=stage;system=bytes(s)
    frames=struct.unpack_from('<6Q',system,41088)
    parsed=build.elf(Path(linked).read_bytes());syms=parsed['symbols']
    lo,hi=(syms[n]['value'] for n in ('directory_route_user','directory_route_user_end'))
    code=next(s['data'][lo-s['address']:hi-s['address']] for s in parsed['sections'].values()
        if s['flags']&2 and s['address']<=lo<hi<=s['address']+s['size'])
    assert build.sha(code)==profile['user_sha256']
    pages={frame:bytes(4096) for frame in frames};pages[frames[0]]=code.ljust(4096,b'\0')
    raw=bytes(160);refs=(final['final0'],final['final1']);claim=final['claim']
    initial_config=final['config'];assert initial_config==L.lease_config()
    ctl=final['control'];regs=dict(cr0=prev.Q(ctl,20),cr4=prev.Q(ctl,21),efer=prev.Q(ctl,22))
    seed_state=bytes(256)
    for operation,expected in ((0,0),(1,0),(3,1)):
        code,seed_state,_=prev.lease.predict(initial_config,seed_state,(final['root0'],final['root1']),refs,claim,
            config_address=L.LEASE_CONFIG,state_address=L.LEASE_STATE,expected=expected,operation=operation,
            cr3=L.IMAGES[0],**regs)
        assert code==0
    control_status=[]
    if controls:
        dom1=pair[33024:49408];init1=bytearray(122880);init1[40960:57344]=dom1
        code,roots,_=owner_model.predict('domain_init',(dom1,bytes(4640)));assert code==0
        init1[4096:8736]=roots[1];cfg1=domain.configuration(1);ctx1=domain.initial_vm(cfg1,bytes(init1))
        code,roots,_=domain.predict('bind',(cfg1,ctx1[:65600]));assert code==0;ctx1=roots[1]+ctx1[65600:]
        equal(final['context1'],ctx1,'other actual domain context')
        data_index=2560+4;foreign=domain.word(ctx1,41104);active=domain.word(system,41104)
        actual_statuses={}
        for point in controls:
            tag=point['tag'];seen=data(point,out/f'transfer-{tag}')
            equal(seen['context'],system[:65600],'active immutable domain prefix')
            equal(seen['context1'],ctx1[:65600],'inactive immutable domain prefix')
            equal(seen['stage'],bytes([0x6b])*4096,'refused transfer entire stage')
            for i in range(2):equal(seen[f'data-{i}'],bytes(4096),'refused transfer entire physical data')
            assert seen['request']==domain.request(0x40004200,64,1)
            expected_plan=bytearray(domain.publish(system,0x40004200,64,1))
            if tag==71:struct.pack_into('<Q',expected_plan,0,domain.PLAN_MAGIC^1)
            if tag==72:struct.pack_into('<Q',expected_plan,56,2)
            if tag==74:
                assert foreign!=active
                struct.pack_into('<Q',expected_plan,72,foreign)
                struct.pack_into('<Q',expected_plan,120,foreign|0x8000000000000007)
            equal(seen['plan'],bytes(expected_plan),'actual damaged plan')
            root0,root1=seen['root0'],seen['root1']
            for i in range(3072):
                if i==data_index and tag in (73,74):continue
                assert prev.lease._same_current(prev.Q(root0,i),prev.Q(refs[0],i),i)
            assert prev.lease._table(root1,refs[1],L.IMAGES[1])
            if tag==73:
                assert prev.Q(root0,data_index)&~96==(active|0x8000000000000007)^2
            if tag==74:
                assert prev.Q(root0,data_index)==foreign|0x8000000000000007
            assert prev.Q(seen['state'],8)==1
            assert seen['state'][:64]+seen['state'][72:]==seed_state[:64]+seed_state[72:]
            status=point['cpu']['rax'];assert status==((-22 if tag==71 else -5)&MASK)
            control_status.append((tag,status))
        assert [tag for tag,_ in control_status]==list(range(71,75))
        trace=final['trace']
        rows=[struct.unpack_from('<16Q',trace,i*128) for i in range(prev.Q(ctl,8))]
        actual_statuses={x[0]:x[9] for x in rows}
        assert all(actual_statuses[tag]==status for tag,status in control_status)
        assert actual_statuses[70]==actual_statuses[75]==0
        assert domain.word(ctl,1368)==active and domain.word(ctl,1384)==foreign and domain.word(ctl,1392)==4
        equal(final['control_stage'],bytes([0x6b])*4096,'final control stage')
        equal(ctl[1024:1216],domain.publish(system,0x40004200,64,1),'restored original plan')
    token=4;results=[];public=[];walked=[];stops=r['live_capture_stops']
    old_model,old_apply,old_ref=ref.base.usercopy,ref.base.apply_plan,ref.usercopy
    domain_model=types.SimpleNamespace(model=plan,owner_model=lambda c:dict(initial=tuple(struct.unpack_from('<6Q',c,41088)),anonymous=[]))
    ref.base.usercopy=domain_model;ref.usercopy=domain_model;ref.base.apply_plan=apply
    def check(point,index,kind,system,raw,owner,pages,state):
        assert point['index']==index and point['kind']==kind
        seen=data(point,out/f'{index}-{kind}')
        equal(seen['context'],system+raw,'complete context '+kind+str(index))
        equal(seen['workspace'],bytes([0x5c])*4096+owner+bytes(3200)+bytes([0x5c])*4096,'complete retained owner/tail/guards '+kind)
        equal(seen['config'],initial_config,'immutable config')
        equal(seen['state'],state,'complete state '+kind)
        for j,frame in enumerate(frames):equal(seen[f'user-{j}'],pages[frame],'complete physical user page '+str(j)+' '+kind)
        roots=(seen['root0'],seen['root1'])
        assert all(prev.lease._table(a,b,root) for a,b,root in zip(roots,refs,L.IMAGES,strict=True))
        runtime=seen['control'][512:1024]
        assert prev.Q(runtime,4)==index+1 and prev.Q(runtime,5)==index+int(kind=='return')
        assert point['cpu']['cr3']==L.IMAGES[0] and point['cpu']['cpl']==0
        return seen
    try:
        for i,(number,fd,address,num) in enumerate(req):
            before=check(stops[2*i],i,'entry',system,raw,owner,pages,seed_state)
            entry=before['raw'];assert (ref.get(entry,112),ref.get(entry,72),ref.get(entry,80),ref.get(entry,88))==(number,fd,address,num)
            before_pages=dict(pages)
            independently=ref.drive(entry,disk,case['payload'],system,owner,pages)
            assert independently['action']==0
            raw,system,owner,pages=(independently[k] for k in ('raw','system','owner','pages'))
            result=ref.get(raw,112);assert result==case['expected_transactions'][i]['result'];results.append(result)
            view=dict(raw=raw,system=system,owner=owner,physical=pages)
            transaction,records=prior_cases.transaction_check(case,i,entry,before_pages,view,independently['operations'])
            public.append(transaction);walked.extend(records)
            for operation,expected in ((1,token),(2,token|1),(2,token|1),(3,token|1)):
                status,seed_state,_=prev.lease.predict(initial_config,seed_state,
                    (before['root0'],before['root1']),refs,claim,
                    config_address=L.LEASE_CONFIG,state_address=L.LEASE_STATE,expected=expected,
                    operation=operation,cr3=L.IMAGES[0],**regs)
                assert status==0
            token+=4
            returned=check(stops[2*i+1],i,'return',system,raw,owner,pages,seed_state)
            equal(returned['raw'],raw,'actual Capture frame result')
            assert prev.Q(returned['control'][512:1024],14)==result
            # Only the user code writes its actual returned RAX after IRET.
            page=bytearray(pages[frames[5]]);struct.pack_into('<Q',page,(profiles.RESULT_ADDRESS&4095)+8*i,result);pages[frames[5]]=bytes(page)
        terminal=check(stops[2*count],count,'entry',system,raw,owner,pages,seed_state)
        assert ref.get(terminal['raw'],112)==0x7fff1234
        equal(final['context'],system+raw,'terminal retained context')
        equal(final['workspace'],bytes([0x5c])*4096+owner+bytes(3200)+bytes([0x5c])*4096,'terminal retained owner/tail')
        equal(final['state'],seed_state,'terminal lease free')
        for i,frame in enumerate(frames):equal(final[f'user-{i}'],pages[frame],'terminal user memory')
        assert prev.Q(final['state'],8)==4+4*count
        assert walked==case['expected_records']
    finally:
        ref.base.usercopy=old_model;ref.usercopy=old_ref;ref.base.apply_plan=old_apply
    return dict(status='PASS',board=r['board'],profile=case['name'],actual_capture_boundaries=2*count+1,actual_selected_syscalls=count,actual_user_returns=results,
        complete_directory_records=len(walked),public_transactions=public,
        actual_legacy_sentinel=1,actual_new_guest_executions=0,actual_new_native_executions=0,
        full_context_owner_payload_user_frames_equal=True,physical_lease_state_equal=True,domain_initial_only=True,
        actual_negative_transfer_boundaries=len(controls),negative_transfer_results=control_status)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--guest',required=True);p.add_argument('--linked',required=True);p.add_argument('--output',required=True);a=p.parse_args()
    result=replay(a.guest,a.linked);assert not Path(a.output).exists();prev.write(a.output,result);print(json.dumps(result))
