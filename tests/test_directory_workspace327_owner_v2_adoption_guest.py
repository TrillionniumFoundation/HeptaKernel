#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Physical BSP Multiboot-to-two-root adoption observations, no host writes.

This independent diagnostic does not adopt the default kernel syscall route.
"""
from __future__ import annotations
import argparse,json,socket,struct,subprocess,sys,time
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_workspace327_owner_v2_adoption_reference as L
import directory_workspace327_owner_v2_adoption_stack as linked
import directory_workspace327_lease_reference as lease
import directory_workspace327_cases as cases
import directory_workspace327_mapping_reference as mapping
import directory_workspace327_retirement_reference as retirement
import disk_init_runtime_support as support
import test_x86_ext2_dir_emit as q
MASK=(1<<64)-1
identity,sha=linked.identity,linked.sha
SPANS=dict(boot=(L.BOOT,L.BOOT_BYTES),control=(L.CONTROL,4096),trace=(L.TRACE,L.TRACE_BYTES),
    claim=(L.CLAIM,L.CLAIM_BYTES),config=(L.LEASE_CONFIG,128),state=(L.LEASE_STATE,256),
    root0=(L.IMAGES[0],L.TABLE_BYTES),root1=(L.IMAGES[1],L.TABLE_BYTES),
    ref0=(L.INITIAL_REFERENCES[0],L.TABLE_BYTES),ref1=(L.INITIAL_REFERENCES[1],L.TABLE_BYTES),
    ret0=(L.ALIAS_CANDIDATES[0],L.TABLE_BYTES),ret1=(L.ALIAS_CANDIDATES[1],L.TABLE_BYTES),
    final0=(L.LEASE_REFERENCES[0],L.TABLE_BYTES),final1=(L.LEASE_REFERENCES[1],L.TABLE_BYTES),
    map_input=(L.MAPPING_INPUT,L.MAPPING_INPUT_BYTES),map_record=(L.MAPPING_RECORD,L.MAPPING_RECORD_BYTES),
    retirement_input=(L.RETIREMENT_INPUT,L.RETIREMENT_INPUT_BYTES),
    retirement_record=(L.RETIREMENT_RECORD,L.RETIREMENT_RECORD_BYTES),
    workspace=(L.PAYLOAD_GUARDS[0],L.PAYLOAD_BYTES+8192),
    dma=(0x400000,0x9000),device=(0x500000,4096),
    low=(0,1048576),extra=(L.RESIDENT_END,4096))
def write(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def Q(raw,index):return struct.unpack_from('<Q',raw,index*8)[0]
def observe(output,case):
    data={name:(output/(name+'.bin')).read_bytes() for name in SPANS}
    assert all(len(data[n])==size for n,(_,size) in SPANS.items())
    ctl=data['control'];trace=data['trace'];success=case not in (2,3)
    assert Q(ctl,0)==0x3141443732334448 and Q(ctl,4)==case and Q(ctl,2)==0x2badb002
    assert Q(ctl,8)==Q(ctl,9)
    count=Q(ctl,8);assert 0<count<=512
    rows=[struct.unpack_from('<16Q',trace,i*128) for i in range(count)]
    assert trace[128*count:]==bytes(len(trace)-128*count)
    assert all(r[0] and r[7]==r[10] and not (r[8]&512 or r[11]&512)
        and 0x200000<=r[14]<0x210000 and r[15]==0 for r in rows)
    expected=list(range(1,19))
    expected += [20,21,22,23,24,25,26,27,28,*range(40,51)] if success else [20]
    if case>=4:expected[expected.index(42):expected.index(42)]=[51,52]
    assert [r[0] for r in rows]==expected,('actual ordered calls',[r[0] for r in rows],expected)
    expected_status={42:-11,43:-11,45:-11,48:-11,50:-16,51:-5}
    if not success:expected_status[20]=10 if case==2 else 9
    assert all(r[9]==(expected_status.get(r[0],0)&MASK) for r in rows),[(r[0],r[9]) for r in rows]
    assert Q(ctl,12)==(0 if success else expected_status[20]) and Q(ctl,14)==int(success)
    assert Q(ctl,1)==(5 if success else 3) and Q(ctl,13)==0
    boot=data['boot'];handoff=support.handoff(data['low'],data['extra'],boot[:32],boot)
    assert handoff['result']==0
    assert boot[:16]==ctl[16:32]
    code,after,_=cases.claim_predict((boot,bytes(L.CLAIM_BYTES),bytes([0x5c])*L.PAYLOAD_BYTES),cases.CLAIM_SIZES)
    assert code==0 and after[1]==data['claim'] and after[2]==bytes(L.PAYLOAD_BYTES)
    assert Q(ctl,15)==L.PAYLOAD_BYTES
    code,after,_=mapping.predict('prepare',(data['map_input'],bytes(L.MAPPING_RECORD_BYTES),bytes(L.RAM_WORK_BYTES)))
    assert code==0 and after[1]==data['map_record']
    assert data['dma']==(output/'poweron-dma.bin').read_bytes() and data['device']==(output/'poweron-device.bin').read_bytes()
    roots=(data['root0'],data['root1']);refs=(data['final0'],data['final1'])
    assert data['workspace'][:4096]==data['workspace'][-4096:]==bytes([0x5c])*4096
    assert data['workspace'][4096:-4096]==bytes([0xa5 if success else 0])*L.PAYLOAD_BYTES
    if success:
        assert Q(ctl,17)==L.PAYLOAD_BYTES
        assert data['config']==L.lease_config()
        assert all(lease._table(a,b,root) for a,b,root in zip(roots,refs,L.IMAGES,strict=True))
        assert all(Q(ref,idx)==0 for ref in refs for idx in (1552,1553,1554,1555,1556,1567,1895))
        if case>=4:
            idx={4:1568,5:1567,6:1552}[case]
            original,seen_index,damaged=Q(ctl,23),Q(ctl,24),Q(ctl,25)
            assert seen_index==idx and damaged==original^1
            assert lease._same_current(Q(roots[1],idx),original,idx)
        state=bytes(256)
        for row in rows:
            if row[0]!=28 and row[0]<40:continue
            assert row[1:3]==(L.LEASE_CONFIG,L.LEASE_STATE)
            assert Q(state,8)==row[12]
            observed_roots=roots if row[0]!=51 else (roots[0],lease.changed(roots[1],idx,damaged))
            if row[0] in (51,52):assert row[7]==L.IMAGES[0] and row[12:14]==(1,1)
            status,state,_=lease.predict(data['config'],state,observed_roots,refs,data['claim'],
                config_address=L.LEASE_CONFIG,state_address=L.LEASE_STATE,expected=row[3],
                operation=row[4],cr3=row[7],cr3_after=row[10],rflags=row[8],
                cr0=Q(ctl,20),cr4=Q(ctl,21),efer=Q(ctl,22))
            assert status==row[9] and Q(state,8)==row[13]
        assert state==data['state'] and Q(state,8)==8
        assert data['retirement_record'][320576:345152]==refs[0] and data['retirement_record'][345152:369728]==refs[1]
        snapshot=data['retirement_record'][256:320576]
        status,after,_=retirement.predict('prepare',(snapshot,bytes(L.RETIREMENT_RECORD_BYTES),bytes(L.RAM_WORK_BYTES)))
        assert status==0 and after[1]==data['retirement_record']
        status,_,_=retirement.predict('validate',(snapshot,data['retirement_record'],bytes(L.RAM_WORK_BYTES)))
        assert status==0
        status,_,_=retirement.predict('check',(data['retirement_input'],bytes(L.RAM_WORK_BYTES)))
        assert status==0
        assert data['ret0']==snapshot[271168:295744] and data['ret1']==snapshot[295744:320320]
    else:
        assert data['state']==bytes(256) and data['config']==bytes(128)
        # No alias retirement commit or workspace publication happened.
        for root,ref in zip(roots,(data['ref0'],data['ref1']),strict=True):
            assert all(lease._same_current(Q(root,i),Q(ref,i),i) for i in range(3072))
            assert all(Q(root,i)&1 for i in range(1552,1557))
            assert all(Q(root,i)==0 for i in range(1567,1896))
    return dict(actual_direct_returns=count,actual_privileged_returns=sum(r[0] in (20,21,25,26,28) or r[0]>=40 for r in rows),
                actual_two_root_activation=success,actual_lease_diagnostics=success,
                actual_inactive_root_damage_control=case>=4,physical_payload_checked=L.PAYLOAD_BYTES,
                actual_multiboot_admitted=True,complete_claim_reference_equal=True,complete_mapping_record_equal=True,
                complete_retirement_reference_equal=success,
                statuses=[(r[0],r[9]) for r in rows],terminal_status=Q(ctl,12),default_runtime_adopted=False)
def run_board(out,case,image,board,qemu):
    out.mkdir();qp,qc=socket.socketpair()
    command=[str(qemu),'-machine',board,'-accel','tcg','-cpu','qemu64','-smp','1','-m','128M',
       '-nodefaults','-no-user-config','-display','none','-serial','none','-no-reboot','-S','-kernel',str(image),
       '-chardev','socket,id=qmp,fd='+str(qc.fileno()),'-mon','chardev=qmp,mode=control',
       '-chardev','file,id=debug,path='+str(out/'debug.log'),'-device','isa-debugcon,iobase=0xe9,chardev=debug',
       '-d','int','-D',str(out/'hardware.log')]
    row=dict(status='FAIL',board=board,case=case,command=command,timeout=600,image=identity(image),guest_started=False)
    proc=monitor=None
    try:
        with (out/'qemu.stdout').open('wb') as stdout,(out/'qemu.stderr').open('wb') as stderr:
            proc=subprocess.Popen(command,stdout=stdout,stderr=stderr,pass_fds=(qc.fileno(),));row['guest_started']=True
            qc.close();monitor=support.QMP(qp,out/'qmp.jsonl')
            assert not monitor.command('query-status')['running']
            for name in ('dma','device'):
                monitor.dump(*SPANS[name],out/('poweron-'+name+'.bin'))
            monitor.command('cont');deadline=time.monotonic()+600
            while time.monotonic()<deadline:
                assert proc.poll() is None,('QEMU exited',proc.returncode)
                debug=(out/'debug.log').read_bytes()
                if debug in (b'D327DONE\n',b'D327FAIL\n'):
                    monitor.command('stop');cpu=support.cpu_registers(monitor.human('info registers'))
                    if cpu['hlt'] and not cpu['smm']:break
                    monitor.command('cont')
                time.sleep(.1)
            else:raise TimeoutError('guest terminal marker/halt')
            row['cpu']=cpu
            row['dumps']={n:monitor.dump(a,z,out/(n+'.bin')) for n,(a,z) in SPANS.items()}
            monitor.command('quit');proc.wait(timeout=20)
            assert debug==(b'D327DONE\n' if case not in (2,3) else b'D327FAIL\n')
            row['observation']=observe(out,case);assert proc.returncode==0
            row['status']='PASS'
    except BaseException as e:
        row['error']=repr(e);raise
    finally:
        if proc is not None and proc.poll() is None:proc.kill();proc.wait(timeout=20)
        if monitor is not None:monitor.close()
        else:qp.close();qc.close()
        write(out/'report.json',row)
    return row
def verify_saved(output):
    root=Path(output).resolve()
    prior=json.loads((root/'report.json').read_bytes());assert prior['status']=='PASS'
    rows=[]
    for old in prior['guests']:
        out=root/f"case-{old['case']}-{old['board']}"
        assert old['status']=='PASS' and old['guest_started']
        assert json.loads((out/'report.json').read_bytes())==old
        assert identity(old['image']['path'])==old['image']
        for name,r in old['dumps'].items():
            assert identity(out/(name+'.bin'))==r['file'] and (r['address'],r['bytes'])==SPANS[name]
        requests=[r['value'] for r in map(json.loads,(out/'qmp.jsonl').read_text().splitlines()) if r['kind']=='request']
        assert all(r['execute'] in ('qmp_capabilities','query-status','human-monitor-command','cont','stop','quit') for r in requests)
        commands=[r['arguments']['command-line'] for r in requests if r['execute']=='human-monitor-command']
        assert all(x=='info registers' or x.startswith('pmemsave ') for x in commands)
        observation=observe(out,old['case'])
        assert all(observation[k]==v or json.loads(json.dumps(observation[k]))==v
                   for k,v in old['observation'].items() if k in observation)
        assert old['cpu']['hlt'] and not old['cpu']['smm']
        rows.append(dict(case=old['case'],board=old['board'],observation=observation))
    return dict(status='PASS',actual_new_guests=0,actual_new_native_calls=0,replayed_observations=rows)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--linked');p.add_argument('--qemu');p.add_argument('--verify-saved')
    p.add_argument('--output');p.add_argument('--case',type=int,choices=range(7),action='append')
    p.add_argument('--board',choices=('pc','q35'),action='append');a=p.parse_args()
    if a.verify_saved:
        assert not (a.linked or a.qemu or a.case or a.board) and a.output
        dest=Path(a.output);assert not dest.exists();write(dest,verify_saved(a.verify_saved));return
    assert a.linked and a.qemu and a.output
    graph=json.loads(Path(a.linked).read_bytes());assert graph['status']=='LINKED'
    out=Path(a.output).resolve();out.mkdir(parents=True,exist_ok=False);qemu=Path(a.qemu).resolve()
    qualification=q.qemu_qualification(qemu,qemu.parent/'usr/bin/qemu-system-x86_64')
    rows=[];status='FAIL'
    try:
        case_rows={c['case']:c for c in graph['cases']}
        for case in a.case or sorted(case_rows):
            c=case_rows[case];assert c['stack']['status']=='PASS'
            path=Path(graph['output'])/f'case-{case}'/'image.elf32'
            for board in a.board or ('pc','q35'):
                rows.append(run_board(out/f'case-{case}-{board}',case,path,board,qemu))
        status='PASS'
    finally:write(out/'report.json',dict(status=status,qualification=qualification,guests=rows,actual_guests=len(rows),default_runtime_adopted=False))
if __name__=='__main__':main()
