#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual native SCE capture, canonical VFS publication and full user returns."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'tests')]
from build_guest_open import sha,symbols
from build_guest_vfs_syscall_capture import CASES,PREFIX,verify_linked
from guest_open_iov_scenario import observations
from test_guest_open_iov import linux_sequence,check_fault as check_positive_fault,SUCCESS,ADMITTED,REFUSED,USER_FAIL
from test_guest_native_vfs_return import SEEDS
from test_vfs_syscall_capture_native import CAPTURE,RESTORED,LEGACY,model as adapter_model
from test_x86_user_return_frame import model as frame_model
from test_x86_syscall_capture import hardware_events,tools_identity

U64=(1<<64)-1
HIGH=0xffff800000000000
SIZES={'A':160,'G':112,'K':168,'L':128,'E':16,'J':24,'B':8992,'V':8992,
       'Y':4096,'U':4096,'C':176,'R':160,'H':40,'T':160,'F':160}
REFUSALS={'bad-context':(1,3),'bad-rsp':(2,5),'bad-rcx':(2,6),
          'bad-r11':(2,7),'bad-site':(2,2),'ignore-rcx':(3,9)}


def words(data):
    return struct.unpack('<'+'Q'*(len(data)//8),data)


def parse(raw):
    records=[];at=0
    while at<len(raw):
        assert at+9<=len(raw)
        kind=chr(raw[at]);size=struct.unpack_from('<Q',raw,at+1)[0]
        assert kind in SIZES and size==SIZES[kind] and at+9+size<=len(raw),(kind,size,at)
        records.append((kind,raw[at+9:at+9+size]));at+=9+size
    return records


def patch(data,index,value):
    out=bytearray(data);struct.pack_into('<Q',out,index*8,value&U64);return bytes(out)


def expected_input(table,index,row):
    nr,a1,a2,a3=row['abi']
    target=0x400000+table[f'gopen_return_{index}']-table['gopen_user_start']
    regs=dict(SEEDS,rax=nr,rdi=a1,rsi=a2,rdx=a3,r10=0x5051525354555657,rcx=target,r11=0x202)
    raw=struct.pack('<20Q',*(regs[n]&U64 for n in RESTORED),target,0x43,0x202,0x602000,0x3b)
    return raw,struct.pack('<Q',target)+raw,regs,target


def adapted(case,q):
    code,request,capture=adapter_model(q,b'\0'*176,b'\0'*128)
    if case in ('ignore-rsp','ignore-rcx'):
        frame=words(q)[1:];regs=dict(zip(RESTORED,frame[:15]));rip,cs,flags,rsp,ss=frame[15:]
        request=struct.pack('<22Q',1,0,rip,cs,flags,rsp,ss,*(regs[n] for n in CAPTURE))
        regs['rsp']=rsp;capture=struct.pack('<16Q',*(regs[n] for n in LEGACY));code=0
    if case=='wrong-r10':request=patch(request,14,words(request)[13])
    if case=='wrong-rdi':capture=patch(capture,3,words(capture)[5])
    return code,request,capture


def check(raw,trace,table,case,qualification):
    records=parse(raw);cursor=0;all_rows=observations();rows=all_rows if case=='ok' else all_rows[:1]
    calls=[];guard=None
    def take(k):
        nonlocal cursor
        assert cursor<len(records) and records[cursor][0]==k,(case,cursor,k,records[cursor:cursor+1])
        data=records[cursor][1];cursor+=1;return data
    for index,row in enumerate(rows):
        actual_raw=take('A');g=words(take('G'));q=take('K');legacy=take('L');admission=words(take('E'))
        want_raw,want_q,regs,target=expected_input(table,index,row)
        assert actual_raw==want_raw,(case,index,'all 20 native capture words')
        if case in ('bad-rsp','ignore-rsp'):want_q=patch(want_q,19,words(want_q)[19]^1)
        if case in ('bad-rcx','ignore-rcx'):want_q=patch(want_q,13,words(want_q)[13]^1)
        if case=='bad-r11':want_q=patch(want_q,5,words(want_q)[5]^1)
        if case=='bad-site':want_q=patch(want_q,0,words(want_q)[0]^1)
        assert q==want_q
        descriptor=table['gopen_sce_descriptor'];top=table['stack_top']
        assert g[:9]==(index,top-160,descriptor,table['gopen_sce_callback'],top,top,top-224,8,0x10),g
        assert g[9]&0x600==0 and g[10]&0x10000==0
        assert g[11:]==(descriptor,0x601ff8,table['native_syscall_capture']+HIGH)
        code,request,want_legacy=adapted(case,q)
        if case=='bad-context':request=b'\0'*176;want_legacy=b'\0'*128
        assert legacy==want_legacy,(case,index,'adapted full VFS capture')
        if case in REFUSALS:
            assert admission==REFUSALS[case]
            before,after,user_before,user_after=(take(k) for k in ('B','V','Y','U'))
            assert before==after==row['before'] and user_before==user_after==row['user_before']
            assert take('C')==request
            assert take('R')==b'\0'*160
            guard='post-frame-null'
            calls.append({'phase':index,'capture_sha256':sha(actual_raw),'context':g,'admission':admission,
                'canonical_before_after_sha256':sha(before),'user_before_after_sha256':sha(user_before),
                'dispatch_executed':False,'actual_user_return':False})
            break
        assert code==0 and admission==(0,0)
        j=words(take('J'));before,after,user_before,user_after=(take(k) for k in ('B','V','Y','U'))
        result=-9 if case=='wrong-rdi' else row['result']
        expected_after=row['before'] if case=='wrong-rdi' else row['after']
        assert j==(index,row['abi'][0],result&U64)
        assert before==row['before'] and after==expected_after
        assert user_before==row['user_before'] and user_after==row['user_after']
        if result<0 or row['abi'][0] in (19,20) and result==0:
            assert before==after and user_before==user_after
        request=patch(request,1,result)
        actual_request=take('C');frame=take('R');h=words(take('H'));selected=take('T')
        assert actual_request==request
        status,receipt,expected_frame=frame_model(request,16,b'?'*160)
        assert status==0 and receipt==struct.pack('<2Q',0,20) and frame==expected_frame
        assert h[:3]==(index+1,8,0x10) and h[3]&0x200==0 and h[4]==top-240
        want_selected=patch(frame,16,0x33) if case=='selected-cs' else frame
        assert selected==want_selected
        if case=='selected-cs':guard='post-saved-cs'
        calls.append({'phase':index,'capture_sha256':sha(actual_raw),'context':g,'admission':admission,
            'syscall':row['abi'][0],'result':result,'request_sha256':sha(request),'frame_sha256':sha(frame),
            'selected_sha256':sha(selected),'canonical_before_sha256':sha(before),'canonical_after_sha256':sha(after),
            'user_before_sha256':sha(user_before),'user_after_sha256':sha(user_after),
            'dispatch_executed':True,'actual_user_return':case!='selected-cs'})
    events=hardware_events(trace.read_text());assert len(events)==1,events;event=events[0]
    if guard:
        observed=words(take('F'))
        offset=qualification['guard_offsets'][guard]-qualification['lowering_offset']
        assert (event['vector'],event['error'],event['cpl'],event['cs'],event['rip'])==(
            6,0,0,8,table['native_syscall_capture']+HIGH+offset)
        assert observed[:15]==tuple(event['registers'][n] for n in RESTORED)
        assert observed[15:17]==(event['rip'],8)
        assert observed[18:]==(table['stack_top']-160,0x10)
        assert event['registers']['rsp']==observed[18]
        assert (observed[17]^event['rflags'])&~0x10000==0
    elif case=='ok':
        check_positive_fault(trace,table,all_rows)
    else:
        regs=dict(regs);regs['rax']=result&U64;regs['rsp']=0x602000
        if case=='wrong-r10':regs['rax']=0x5051525354555657;regs['r10']=regs['r9']
        if case=='ignore-rsp':regs['rsp']=0x602001
        assert (event['vector'],event['error'],event['cpl'],event['cs'],event['rip'])==(
            6,0,3,0x43,0x400000+table['gopen_user_bad']-table['gopen_user_start'])
        for name,value in regs.items():assert event['registers'][name]==value&U64,(case,name,event['registers'][name],value)
    assert cursor==len(records),(case,'unparsed records',cursor,len(records))
    return {'calls':calls,'raw_capture_frames':len(calls),
        'full_canonical_before_after_and_user_pages':len(calls),
        'constructed_selected_frames':sum(c['dispatch_executed'] for c in calls),
        'actual_user_returns':sum(c['actual_user_return'] for c in calls),
        'guard':guard,'exact_hardware_event':event,'actual_mov_gs_and_return_witness':case=='ok'}


def main(qemu,output,qemu_binary):
    os.chdir(ROOT);output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    manifest_path=Path('build',PREFIX+'-build-report.json');manifest=json.loads(manifest_path.read_text())
    report={'schema':'heptakernel.vfs-native-syscall-capture-guest.v1','status':'FAIL','qemu_runs':[],
            'build_manifest_sha256':sha(manifest_path.read_bytes()),'inputs':manifest['inputs'],
            'tools':tools_identity(qemu,qemu_binary),'full_linux_acceptance':'HOLD','all_target_code_hia':False}
    def save():
        (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    def sources():
        for p,h in manifest['inputs'].items():assert sha(Path(p).read_bytes())==h,p
        for case in manifest['cases'].values():
            for obj in case['objects'].values():
                for field in ('object','source'):assert sha(Path(obj[field]).read_bytes())==obj[field+'_sha256'],obj[field]
    save();sources()
    report['linux_sequence']=linux_sequence();save()
    try:
        for case in CASES:
            item=manifest['cases'][case];elf,image=Path(item['elf']),Path(item['image'])
            assert sha(elf.read_bytes())==item['elf_sha256'] and sha(image.read_bytes())==item['image_sha256']
            bound=verify_linked(elf,image,item['objects']);table=symbols(elf)
            for board in ('pc','q35'):
                stem=output/(board+'-'+case);frames=stem.with_suffix('.frames');trace=stem.with_suffix('.trace')
                log=stem.with_suffix('.log');process_path=stem.with_suffix('.process.json')
                cmd=[str(qemu),'-accel','tcg','-machine',board,'-cpu','max','-m','128M','-display','none',
                     '-monitor','none','-serial','stdio','-no-reboot','-device','isa-debug-exit,iobase=0xf4,iosize=0x04',
                     '-kernel',str(image),'-debugcon','file:'+str(frames),'-d','int','-D',str(trace)]
                try:
                    p=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=45,check=False)
                    log.write_bytes(p.stdout)
                    process={'command':cmd,'returncode':p.returncode,'stdout_sha256':sha(p.stdout)}
                except subprocess.TimeoutExpired as exc:
                    log.write_bytes(exc.stdout or b'');process={'command':cmd,'returncode':None,'status':'TIMEOUT_FAILURE'}
                    process_path.write_text(json.dumps(process,indent=2)+'\n');raise
                process_path.write_text(json.dumps(process,indent=2)+'\n')
                result=check(frames.read_bytes(),trace,table,case,manifest['capture_qualification'])
                assert p.returncode==(45 if case=='ok' else 35),(board,case,p.returncode,p.stdout[-2000:])
                lines=p.stdout.splitlines();dispatches=result['constructed_selected_frames']
                assert lines.count(ADMITTED)==dispatches
                assert lines.count(REFUSED)==sum(c.get('result',0)<0 for c in result['calls'])
                marker=SUCCESS if case=='ok' else b'HIA GUEST OPEN STATE MISMATCH' if result['guard'] else USER_FAIL
                assert lines.count(marker)==1 and (case=='ok' or SUCCESS not in lines)
                report['qemu_runs'].append({'board':board,'case':case,**process,**result,
                    'image_sha256':item['image_sha256'],'native_objects_bound':bound['native_objects_bound'],
                    'retained':{str(p):sha(p.read_bytes()) for p in (frames,trace,log,process_path)}})
                save();print(board,case,result['raw_capture_frames'],'complete captures;',result['actual_user_returns'],'actual returns')
        sources();assert sha(manifest_path.read_bytes())==report['build_manifest_sha256']
        report['totals']={key:sum(r[key] for r in report['qemu_runs']) for key in
            ('raw_capture_frames','full_canonical_before_after_and_user_pages','constructed_selected_frames','actual_user_returns')}
        report.update(status='PASS',qemu_executions=len(report['qemu_runs']),
            physical_hardware_execution=False,mixed_irq_nmi_entry_qualified=False,
            scope='single-owner bounded RAM VFS/iovec with direct native SCE capture and full-register IRET')
    finally:save()


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('qemu');p.add_argument('output')
    p.add_argument('--qemu-binary',type=Path);args=p.parse_args();main(args.qemu,args.output,args.qemu_binary)
