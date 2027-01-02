#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reobserve frozen prepared guests and reject corrupted copied observations."""
from __future__ import annotations
import argparse,copy,hashlib,json,re,shutil,struct,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Saved replay requires assertions')
SCHEMA='heptakernel.prepared-shared-vm-guest-saved.v1'

def pairs(rows):
    out={}
    for key,value in rows:
        assert key not in out,('duplicate JSON key',key);out[key]=value
    return out

def read(path):return json.loads(Path(path).read_bytes(),object_pairs_hook=pairs)
def canonical(value):return json.loads(json.dumps(value,sort_keys=True))
def save(path,value):Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')

def qmp_journal(machine,folder):
    rows=[json.loads(raw,object_pairs_hook=pairs) for raw in (folder/'qmp.jsonl').read_bytes().splitlines()]
    assert rows and rows[0]['kind']=='greeting' and 'QMP' in rows[0]['value']
    version=rows[0]['value']['QMP']['version']['qemu']
    assert version==dict(major=10,minor=0,micro=13)
    requests={};replies={};last_time=0;next_id=1
    for row in rows:
        assert type(row['monotonic_ns']) is int and row['monotonic_ns']>=last_time
        last_time=row['monotonic_ns'];value=row['value'];kind=row['kind']
        if kind=='greeting':assert row is rows[0];continue
        if kind=='request':
            assert value['id']==next_id;next_id+=1
            assert value['execute'] in ('qmp_capabilities','stop','cont','query-status','quit','human-monitor-command')
            if value['execute']=='human-monitor-command':
                text=value['arguments']['command-line']
                assert text in ('info registers','info pic') or re.fullmatch(r'xp /[1-9][0-9]*gx 0x[0-9a-f]+',text) or re.fullmatch(r'pmemsave 0x[0-9a-f]+ [1-9][0-9]* "[^"]+"',text)
            requests[value['id']]=value
        else:
            assert kind=='response'
            if 'event' in value:continue
            ident=value['id'];assert ident in requests and ident not in replies and 'return' in value and 'error' not in value
            replies[ident]=value['return']
    assert set(requests)==set(replies) and requests[max(requests)]['execute']=='quit'
    human={i:r['arguments']['command-line'] for i,r in requests.items() if r['execute']=='human-monitor-command'}
    for command,key in (('info registers','cpu_registers_snapshot'),('info pic','pic_registers_snapshot')):
        matches=[i for i,text in human.items() if text==command];assert matches
        assert replies[max(matches)].encode()==Path(machine[key]['path']).read_bytes()
    for row in machine['dumps'].values():
        command=f'pmemsave 0x{row["address"]:x} {row["bytes"]} "{row["file"]["path"]}"'
        matches=[i for i,text in human.items() if text==command];assert len(matches)==1
        assert replies[matches[0]]==row['monitor_response']
    statuses=[replies[i] for i,r in requests.items() if r['execute']=='query-status']
    assert statuses and statuses[-1]['running'] is False
    return dict(status='PASS',requests=len(requests),read_only_human_requests=len(human),
        complete_cpu_snapshot_bound=True,complete_dump_commands_bound=True,
        terminal_qmp_quit=True,guest_mutation_commands=0)

def replay(args):
    root=Path(args.source_root).resolve(strict=True)
    sys.path[:0]=[str(root/'tools'),str(root/'tests')]
    import run_disk_init_prepared_shared_vm_guest_v1 as runner
    assert runner.ROOT==root
    before=Path(args.report).read_bytes();report=read(args.report)
    assert report['schema']==runner.SCHEMA and report['status']=='PASS'
    assert report['prepared_campaign_complete'] is True
    assert report['old_runtime109_qualification_inherited'] is False
    assert report['full_linux_acceptance']=='HOLD' and report['default_runtime_integrated'] is False
    assert report['controller_subject_native_calls']==report['controller_hia_compiler_invocations']==0
    assert report['remote_original_build_reader_reexecuted'] is False
    assert report['cases']==runner.cases() and len(report['results'])==35
    assert (report['guest_executions'],report['positive_guests'],report['refusal_guests'],report['completed_returns'])==(35,27,8,372)
    runner.verify_inputs(report)
    out=Path(args.output).resolve();out.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='RUNNING',source_report=runner.identity(args.report),
        source_root=str(root),source_verifier=runner.identity(__file__),observations=[],
        new_guest_executions=0,new_native_calls=0,new_hia_compiler_invocations=0,
        heap_cpl3_load_store_qualified=False,heap_backed_usercopy_qualified=False,full_linux_acceptance='HOLD')
    save(out/'report.json',result)
    for case,saved in zip(report['cases'],report['results'],strict=True):
        assert saved['case']==case and saved['status']=='PASS' and saved['guest_executions']==1
        folder=Path(report['output'])/case['name'];assert read(folder/'report.json')==saved
        fixture=saved['fixture'];program=fixture['program'];machine=saved['machine']
        assert read(folder/'machine.json')==machine
        assert program['plan']==runner.oracle.plan(case['variant'],case['prefix'])
        assert program['actual_syscall_goal']==case['prefix'] and program['created_monotonic_ns']>report['frozen_monotonic_ns']
        for name in ('source','object','linked'):assert runner.identity(program[name]['path'])==program[name]
        assert Path(folder/'program/syscall-plan.bin').read_bytes()==runner.support.syscall_plan_bytes(program['plan'])
        disk=Path(fixture['image']).read_bytes()
        assert runner.sha(disk)==fixture['image_sha256']==saved['disk_before_sha256']==saved['disk_after_sha256']
        assert saved['disk_unchanged'] is True and saved['backing_disk_bytes_compared']==len(disk)
        if saved['module'] is not None:assert runner.identity(saved['module']['path'])==saved['module']
        runner.machine_custody(machine,fixture,case,report['view'])
        assert machine['command'][0]==str(Path(report['qemu_qualification']['runtime'])/'run-qemu')
        journal=qmp_journal(machine,folder)
        target=out/case['name'];target.mkdir()
        for name in ('debug.log','hardware.log','pic-registers.txt'):shutil.copy2(folder/name,target/name)
        observed=runner.observer.observe(target,report['view'],fixture,machine,case['kind'],
            None if saved['module'] is None else saved['module']['path'])
        assert canonical(observed)==canonical(saved['observations']),('changed saved observation',case['name'])
        result['observations'].append(dict(case=case['name'],status='PASS',qmp=journal,
            completed_returns=observed['completed_returns'],full_owner_bytes=65600))
        save(out/'report.json',result)
    result['controls']=controls(runner,report,out/'controls')
    runner.verify_inputs(report);assert Path(args.report).read_bytes()==before
    result.update(status='SAVED_REPLAY_PASS',replayed_guests=35,replayed_returns=372,
        original_report_unchanged=True,rejected_controls=sum(not r['accepted'] for r in result['controls']))
    save(out/'report.json',result);return result

def controls(runner,report,output):
    output.mkdir();symbols=report['view']['physical_binding']['symbols']
    base=symbols['__kernel_start'];by_name={r['case']['name']:r for r in report['results']}
    def k(name,offset=0):return symbols[name]-base+offset
    common='pc-prefix-11'
    specs=[
        ('prepared-policy',common,'kernel-memory',k('anon_context',1280),1,1,False),
        ('prepared-capture',common,'kernel-memory',k('anon_context',1408),1,1,False),
        ('official-heap-frame',common,'kernel-memory',k('anon_context',8768),8,4096,False),
        ('official-heap-generation',common,'kernel-memory',k('anon_context',8752),8,1,False),
        ('allocator-metadata',common,'kernel-memory',k('anon_context',4112),1,1,False),
        ('private-publish-root',common,'kernel-memory',k('anon_context',2080),8,4096,False),
        ('zeroed-physical-heap',common,'prepared-heap-frame-0',17,1,1,False),
        ('returned-user-register',common,'allocated-user-data0',624,1,1,False),
        ('retained-VFS-state',common,'kernel-memory',k('state',48),1,1,False),
        ('retained-device-DMA',common,'dma-reservation',4096,1,1,False),
        ('immutable-native-code',common,'kernel-memory',k('native_disk_init_anon_publish',3),1,1,False),
        ('nonleaf-dirty-forbidden',common,'kernel-memory',k('kernel_pd',24),8,64,False),
        ('absent-user-leaf-AD-forbidden',common,'kernel-memory',k('user_pt',8),8,32,False),
        ('copy-guard-wrong-physical-page',common,'kernel-memory',k('copy_pt',511*8),8,4096,False),
        ('retired-loader-leaf-AD-forbidden',common,'kernel-memory',k('copy_pt',16*8),8,32,False),
        ('heap-leaf-wrong-backing',common,'kernel-memory',k('user_pt',8*8),8,4096,False),
        ('allowed-nonleaf-access',common,'kernel-memory',k('kernel_pd',24),8,32,True),
        ('allowed-present-heap-AD',common,'kernel-memory',k('user_pt',8*8),8,96,True),
        ('early-refusal-prepared-private-state','pc-low-ram','kernel-memory',k('anon_context',1280),1,1,False)]
    result=[]
    for name,case_name,dump_name,offset,width,mask,admitted in specs:
        saved=by_name[case_name];case=saved['case'];folder=Path(report['output'])/case_name
        target=output/name;target.mkdir();machine=copy.deepcopy(saved['machine'])
        for label in ('debug.log','hardware.log','pic-registers.txt'):shutil.copy2(folder/label,target/label)
        row=machine['dumps'][dump_name];original=Path(row['file']['path']).read_bytes()
        changed=bytearray(original);assert 0<=offset and offset+width<=len(changed)
        old=int.from_bytes(changed[offset:offset+width],'little');new=old^mask
        changed[offset:offset+width]=new.to_bytes(width,'little')
        path=target/'changed-dump.bin';path.write_bytes(changed);row['file']=runner.identity(path)
        accepted=False;error=None
        try:
            runner.observer.observe(target,report['view'],saved['fixture'],machine,case['kind'],
                None if saved['module'] is None else saved['module']['path'])
            accepted=True
        except AssertionError as caught:error=str(caught)
        assert accepted is admitted,(name,accepted,admitted,error)
        assert Path(saved['machine']['dumps'][dump_name]['file']['path']).read_bytes()==original
        result.append(dict(name=name,case=case_name,dump=dump_name,offset=offset,width=width,
            old=old,new=new,accepted=accepted,expected_accepted=admitted,
            original= saved['machine']['dumps'][dump_name]['file'],changed=runner.identity(path),
            error=error,guest_executions=0,original_bytes_unchanged=True))
    assert sum(not r['accepted'] for r in result)==17 and sum(r['accepted'] for r in result)==2
    save(output/'report.json',dict(status='CONTROLS_PASS',controls=result));return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('report','source-root','output'):p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args();result=replay(args)
    print(json.dumps({k:result[k] for k in ('schema','status','replayed_guests','replayed_returns','rejected_controls','new_guest_executions','new_native_calls','full_linux_acceptance')}))

if __name__=='__main__':main()
