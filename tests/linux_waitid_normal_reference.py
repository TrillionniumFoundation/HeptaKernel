#!/usr/bin/env python3
"""Normal waitid observations on the executing Linux kernel; no HIA or guest."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import struct
import subprocess
import sys
import time
import traceback

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'tests/linux_reference/waitid_normal_host.c'
SCHEMA='heptakernel.linux-waitid-normal-host-reference.v1'
LINUX_COMMIT='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
C_SHA256='07064f8ddf9d93ae599611fc27d2387a11b2e92e27c07952d09dd41f0d345981'
LINUX_FILES={
 'kernel/exit.c':(51385,'f544201997253c81d5446dec93eba74aa588efacacb05d3415ddf736d2642a68',
  '25a68e1a960529dbeb2dd3f966d81a21f8fe1399'),
 'include/uapi/linux/wait.h':(697,'5aef6849976f461a6a202d92c4f37de8d0550b66699efc398ada9e906047fdc3',
  '85b809fc9f118414a33eb730c21b62c35a91dd12'),
 'include/uapi/asm-generic/siginfo.h':(10783,'22b270974fa6db12d9278a58bf412411f15c2c4e90ad861e4e0e54e662356e52',
  '5a1ca43b5fc60623d9c229f91447f83460bf77b1')}
MASK=(1<<64)-1
WEXITED=4
WNOHANG=1
WNOWAIT=0x01000000
EXIT_CODES=(0,1,2,63,127,128,254,255)
CASE_COUNT=32
WAIT_COUNT=256
RAW_BYTES=178790
STDERR_SUCCESS=b'WAITID_NORMAL COMPLETE children=32 waitid=256\n'

def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def git_blob(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def write_json(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def checked():
    if not __debug__:raise RuntimeError('Assertions must remain enabled')
def scope():
    return dict(hia_entries=0,guest_executions=0,pinned_kernel_executed=False,
        pinned_kernel_qualification=False,default_waitid_qualified=False,
        default_x32_waitid_qualified=False,caller_siginfo_copyout_qualified=False,
        full_linux_acceptance='HOLD',reference_kind='executing-host-kernel-own-child-normal-events')

def options_for(stage,nohang):
    return (5,WNOWAIT|5,WNOWAIT|4,WNOWAIT|5,WNOWAIT|4,
        WEXITED|(WNOHANG if nohang else 0),5,WNOWAIT|5)[stage]

def case_plan():
    return [dict(index=index,which=which,exit_code=code,consume_nohang=bool(nohang),
        options=[options_for(stage,nohang) for stage in range(8)])
        for index,(which,code,nohang) in enumerate(
            (w,c,n) for w in (0,1) for c in EXIT_CODES for n in (0,1))]

def source_paths():return (Path(__file__).resolve(),SOURCE.resolve())
def save_sources(output):
    rows={}
    for index,path in enumerate(source_paths()):
        row=identity(path);copy=output/'inputs'/('source-'+str(index)+path.suffix)
        copy.parent.mkdir(parents=True,exist_ok=True);copy.write_bytes(path.read_bytes())
        assert identity(copy)['sha256']==row['sha256']
        rows[str(path)]=dict(original=row,preserved=identity(copy))
    assert identity(SOURCE)['sha256']==C_SHA256
    return rows
def verify_sources(rows):
    assert set(rows)=={str(p) for p in source_paths()}
    for key,row in rows.items():
        assert identity(key)==row['original']
        assert identity(row['preserved']['path'])==row['preserved']
        assert row['original']['bytes']==row['preserved']['bytes']
        assert row['original']['sha256']==row['preserved']['sha256']
    assert identity(SOURCE)['sha256']==C_SHA256

def save_linux_sources(root,output):
    root=Path(root).resolve();rows={}
    for relative,(size,digest,blob) in LINUX_FILES.items():
        path=root/relative;raw=path.read_bytes()
        assert len(raw)==size and sha(raw)==digest and git_blob(raw)==blob
        copy=output/'pinned-source'/relative;copy.parent.mkdir(parents=True,exist_ok=True)
        copy.write_bytes(raw)
        rows[relative]=dict(original=identity(path),preserved=identity(copy),
            linux_commit=LINUX_COMMIT,git_blob=blob)
    return rows
def verify_linux_sources(rows):
    assert set(rows)==set(LINUX_FILES)
    for relative,(size,digest,blob) in LINUX_FILES.items():
        row=rows[relative]
        assert row['linux_commit']==LINUX_COMMIT and row['git_blob']==blob
        for name in ('original','preserved'):
            assert identity(row[name]['path'])==row[name]
            raw=Path(row[name]['path']).read_bytes()
            assert len(raw)==size and sha(raw)==digest and git_blob(raw)==blob

def take(raw,cursor,size):
    assert cursor>=0 and size>=0 and cursor+size<=len(raw),(cursor,size,len(raw))
    return raw[cursor:cursor+size],cursor+size
def tag(raw,cursor,wanted):
    value,cursor=take(raw,cursor,8);assert value==wanted,(cursor-8,value,wanted)
    return cursor
def words_at(raw,cursor,count):
    data,cursor=take(raw,cursor,8*count)
    return list(struct.unpack('<'+'Q'*count,data)),cursor
def signed64(word):return word-(1<<64) if word&(1<<63) else word
def field_bytes(after,offset,unsigned=False):
    return struct.unpack_from('<I' if unsigned else '<i',after,64+offset)[0]

def decode(raw):
    """Decode actual complete records. Padding is retained, never prescribed."""
    assert len(raw)==RAW_BYTES,(len(raw),RAW_BYTES)
    cursor=tag(raw,0,b'WIDN1001');head,cursor=words_at(raw,cursor,12)
    assert head[:9]==[1,32,8,128,64,256,390,6,4] and head[11]==4
    parent,uid=head[9:11]
    assert 1<=parent<=0x7fffffff and uid<=0xffffffff
    uts,cursor=take(raw,cursor,390);offsets,cursor=words_at(raw,cursor,6)
    assert offsets==[0,4,8,16,20,24]
    names=('sysname','nodename','release','version','machine','domainname')
    uname={}
    for index,name in enumerate(names):
        value=uts[index*65:(index+1)*65]
        assert b'\0' in value
        uname[name]=value.split(b'\0',1)[0].decode('utf-8','strict')
    assert uname['sysname']=='Linux' and uname['machine']=='x86_64'
    cases=[];attempts=returns=0
    for plan in case_plan():
        index=plan['index'];start=cursor;cursor=tag(raw,cursor,b'WIDCASE1')
        h,cursor=words_at(raw,cursor,7)
        child=h[5]
        assert h==[index,plan['which'],plan['exit_code'],int(plan['consume_nohang']),parent,child,1]
        assert 1<=child<=0x7fffffff and child!=parent
        calls=[]
        for stage in range(8):
            begin=cursor;cursor=tag(raw,cursor,b'WIDTRY01')
            enter,cursor=words_at(raw,cursor,8);before,cursor=take(raw,cursor,256)
            attempts+=1;options=plan['options'][stage]
            target=child if plan['which']==1 else 0
            assert enter==[index,stage,plan['which'],target,options,child,parent,attempts]
            assert before==bytes((0x5b+13*index+29*stage+7*i)&255 for i in range(256))
            cursor=tag(raw,cursor,b'WIDRET01')
            done,cursor=words_at(raw,cursor,12);after,cursor=take(raw,cursor,256);returns+=1
            assert done[:2]==[index,stage] and done[10:]==[returns,attempts]
            assert after[:64]==before[:64] and after[192:]==before[192:]
            decoded=[field_bytes(after,offset,unsigned=(i==4)) for i,offset in enumerate(offsets)]
            assert [v&MASK for v in decoded]==done[4:10]
            ret=signed64(done[2]);err=done[3]
            signo,si_errno,code,pid,observed_uid,status=decoded
            if stage<2:
                assert ret==0 and err==0 and (signo,code,pid)==(0,0,0)
                normal=dict(kind='LIVE_NO_EVENT',linux_return=0,event_present=False,pid=0,status=0,code=0)
            elif stage<6:
                assert ret==0 and err==0
                assert (signo,si_errno,code,pid,observed_uid,status)==(17,0,1,child,uid,plan['exit_code'])
                normal=dict(kind='NORMAL_EVENT',linux_return=0,event_present=True,
                    pid=child,status=plan['exit_code'],code=1)
            else:
                assert ret==-1 and err==10
                normal=dict(kind='CONSUMED_ECHILD',linux_return=-10,event_present=False,pid=0,status=0,code=0)
            calls.append(dict(stage=stage,which=plan['which'],target=target,options=options,
                return_value=ret,errno=err,decoded_siginfo=dict(zip(
                    ('signo','errno','code','pid','uid','status'),decoded)),
                normal=normal,attempt_number=attempts,return_number=returns,
                raw_offset=begin,raw_bytes=cursor-begin,before=before.hex(),after=after.hex(),
                before_sha256=sha(before),after_sha256=sha(after),
                complete_allocated_bytes=256,siginfo_bytes=128,guards_bytes=128,
                unspecified_siginfo_bytes_preserved_without_constraints=True))
        cases.append(dict(**plan,parent_pid=parent,child_pid=child,
            ready_handshake=True,raw_offset=start,raw_bytes=cursor-start,calls=calls))
    cursor=tag(raw,cursor,b'WIDEND01');tail,cursor=words_at(raw,cursor,8)
    assert tail==[32,32,256,256,32,0,0,0] and cursor==len(raw)
    assert attempts==returns==WAIT_COUNT and len(cases)==CASE_COUNT
    return dict(schema='heptakernel.linux-waitid-normal-host-observations.v1',
        uname=uname,uname_raw=uts.hex(),parent_pid=parent,uid=uid,
        siginfo_abi=dict(bytes=128,guard_bytes_each=64,offsets=offsets,
            caller_consumes_uid_or_signo=False,padding_interpreted=False),
        cases=cases,actual_forks=32,actual_children=32,actual_waitid_attempts=256,
        actual_waitid_returns=256,consumed_children=32,cleanup_waits=0,cleanup_kills=0,
        owned_children_remaining=0,complete_buffer_bytes=256*256,
        before_and_after_buffer_bytes=2*256*256,raw_bytes=len(raw),raw_sha256=sha(raw),
        host_kernel_release_is_7_3_4=uname['release']=='7.3.4',
        pinned_kernel_executed=False)

def recorded_progress(raw):
    """Only whole sequential protocol records count; partial bytes never imply PASS."""
    out=dict(complete_attempt_records=0,complete_return_records=0,
        complete_case_headers=0,cursor=0,complete_success_footer=False)
    try:
        cursor=tag(raw,0,b'WIDN1001');head,cursor=words_at(raw,cursor,12)
        assert head[:9]==[1,32,8,128,64,256,390,6,4]
        _,cursor=take(raw,cursor,390+48)
        for index in range(32):
            cursor=tag(raw,cursor,b'WIDCASE1');h,cursor=words_at(raw,cursor,7)
            assert h[0]==index
            out['complete_case_headers']+=1;out['cursor']=cursor
            for stage in range(8):
                cursor=tag(raw,cursor,b'WIDTRY01');a,cursor=words_at(raw,cursor,8)
                _,cursor=take(raw,cursor,256)
                assert a[:2]==[index,stage] and a[-1]==out['complete_attempt_records']+1
                out['complete_attempt_records']+=1;out['cursor']=cursor
                cursor=tag(raw,cursor,b'WIDRET01');r,cursor=words_at(raw,cursor,12)
                _,cursor=take(raw,cursor,256)
                assert r[:2]==[index,stage] and r[-2]==out['complete_return_records']+1
                out['complete_return_records']+=1;out['cursor']=cursor
        cursor=tag(raw,cursor,b'WIDEND01');tail,cursor=words_at(raw,cursor,8)
        assert tail==[32,32,256,256,32,0,0,0] and cursor==len(raw)
        out['complete_success_footer']=True;out['cursor']=cursor
    except (AssertionError,ValueError,struct.error) as error:
        out['incomplete_or_failed_record']=repr(error)
    return out

def resolve_tool(value):
    found=shutil.which(str(value))
    if found is None:raise FileNotFoundError(value)
    path=Path(found).resolve()
    assert path.is_file() and os.access(path,os.X_OK)
    return path

def run_command(output,name,argv,timeout):
    """Private session; bounded termination only of this command's own process group."""
    stem=output/'commands'/name;stem.parent.mkdir(parents=True,exist_ok=True)
    request=dict(argv=[str(x) for x in argv],cwd=str(output),timeout_seconds=timeout,
        stdin='DEVNULL',stdout=str(stem)+'.stdout',stderr=str(stem)+'.stderr',
        start_new_session=True,close_fds=True,
        environment_observed={k:os.environ.get(k) for k in ('PATH','LANG','LC_ALL')})
    write_json(str(stem)+'.command.json',request)
    status=dict(status='STARTING',returncode=None,pid=None,timeout=False,cleanup=[])
    write_json(str(stem)+'.status.json',status)
    begun=time.monotonic();process=None;cleanup_attempted=False
    def stop_owned(reason):
        nonlocal cleanup_attempted
        cleanup_attempted=True
        for sig,grace in ((signal.SIGTERM,3),(signal.SIGKILL,3)):
            if process.poll() is not None:break
            # This leader is still our unreaped child: its session id cannot be reused.
            try:
                os.killpg(process.pid,sig)
                status['cleanup'].append(dict(signal=int(sig),sent=True,reason=reason))
            except ProcessLookupError:
                status['cleanup'].append(dict(signal=int(sig),already_gone=True,reason=reason))
            try:process.wait(timeout=grace);break
            except subprocess.TimeoutExpired:continue
        status['returncode']=process.poll()
        if status['returncode'] is None:status['cleanup_incomplete']=True
    try:
        with Path(request['stdout']).open('xb') as stdout,Path(request['stderr']).open('xb') as stderr:
            process=subprocess.Popen(request['argv'],cwd=output,stdin=subprocess.DEVNULL,
                stdout=stdout,stderr=stderr,start_new_session=True,close_fds=True)
            status.update(status='RUNNING',pid=process.pid)
            write_json(str(stem)+'.status.json',status)
            try:status['returncode']=process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                status['timeout']=True
                try:stop_owned('timeout')
                except BaseException as cleanup_error:status['cleanup_error']=repr(cleanup_error)
                raise
            status['status']='RETURNED'
    except BaseException as error:
        status.update(status='FAILED',error=repr(error),traceback=traceback.format_exc())
        if process is not None and process.poll() is None and not cleanup_attempted:
            try:stop_owned('exception')
            except BaseException as cleanup_error:status['cleanup_error']=repr(cleanup_error)
        raise
    finally:
        active=sys.exception()
        try:
            status['elapsed_seconds']=time.monotonic()-begun
            for stream in ('stdout','stderr'):
                path=Path(request[stream])
                if path.is_file():status[stream]=identity(path)
            write_json(str(stem)+'.status.json',status)
        except BaseException as log_error:
            if active is None:raise
            if hasattr(active,'add_note'):active.add_note('Command evidence save also failed: '+repr(log_error))
    assert status['returncode']==0,(name,status)
    return status

def static_elf(path):
    raw=Path(path).read_bytes()
    assert raw[:7]==b'\x7fELF\x02\x01\x01'
    assert struct.unpack_from('<HH',raw,16)==(2,62)
    entry=struct.unpack_from('<Q',raw,24)[0];phoff=struct.unpack_from('<Q',raw,32)[0]
    ents,count=struct.unpack_from('<HH',raw,54)
    assert ents==56 and count>0 and phoff+ents*count<=len(raw) and entry!=0
    kinds=[struct.unpack_from('<I',raw,phoff+i*ents)[0] for i in range(count)]
    assert 3 not in kinds and 1 in kinds
    return dict(elf64_x86_64_executable=True,program_headers=count,
        program_header_types=kinds,interpreter_present=False,entry=entry)

def artifact_manifest(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*'))
        if p.is_file() and p!=output/'report.json'}

def verify_commands(output,report):
    tools=report['tools']
    assert set(tools)=={'python','cc','as','ld','cc1','collect2'}
    compiler=tools['cc']['path']
    source=report['source_inputs'][str(SOURCE.resolve())]['preserved']['path']
    observer=report['observer']['path']
    commands={
        'cc-version':([compiler,'--version'],30),
        'cc-machine':([compiler,'-dumpmachine'],30),
        'cc-as':([compiler,'-print-prog-name=as'],30),
        'cc-ld':([compiler,'-print-prog-name=ld'],30),
        'cc-cc1':([compiler,'-print-prog-name=cc1'],30),
        'cc-collect2':([compiler,'-print-prog-name=collect2'],30),
        'compile-observer':([compiler,'-std=c11','-O2','-Wall','-Wextra','-Werror',
            '-fno-pie','-no-pie','-static','-Wl,--build-id=none','-Wl,-z,noexecstack',
            source,'-o',observer],120),
        'observe-normal-children':([observer],60)}
    assert set(report['commands'])==set(commands)
    for name,(argv,budget) in commands.items():
        stem=output/'commands'/name
        request=json.loads(Path(str(stem)+'.command.json').read_bytes())
        assert request['argv']==argv and request['timeout_seconds']==budget
        assert request['cwd']==str(output) and request['stdin']=='DEVNULL'
        assert request['start_new_session'] is request['close_fds'] is True
        assert request['stdout']==str(stem)+'.stdout' and request['stderr']==str(stem)+'.stderr'
        assert set(request['environment_observed'])=={'PATH','LANG','LC_ALL'}
    assert json.loads((output/'case-plan.json').read_bytes())==case_plan()

def verify_saved(path):
    checked();path=Path(path).resolve()
    report_path=path/'report.json' if path.is_dir() else path
    report=json.loads(report_path.read_bytes());output=Path(report['output']).resolve()
    assert report_path==output/'report.json'
    assert report['schema']==SCHEMA and report['status'] in ('OBSERVED_PENDING_REPLAY','PASS')
    for key,value in scope().items():assert report[key]==value
    assert artifact_manifest(output)==report['artifacts']
    verify_sources(report['source_inputs']);verify_linux_sources(report['linux_primary_sources'])
    for row in report['tools'].values():assert identity(row['path'])==row
    assert report['linux_primary_commit']==LINUX_COMMIT
    assert report['linux_primary_is_source_comparison_only'] is True
    verify_commands(output,report)
    commands=report['commands']
    assert set(commands)=={'cc-version','cc-machine','cc-as','cc-ld','cc-cc1','cc-collect2',
        'compile-observer','observe-normal-children'}
    for name,row in commands.items():
        status_path=output/'commands'/(name+'.status.json')
        status=json.loads(status_path.read_bytes())
        assert row==identity(status_path)
        assert status['status']=='RETURNED' and status['returncode']==0
        assert status['timeout'] is False and status['cleanup']==[]
        for key in ('stdout','stderr'):assert identity(status[key]['path'])==status[key]
    observer=report['observer']
    assert identity(observer['path'])==observer
    assert static_elf(observer['path'])==report['observer_elf']
    actual=decode(Path(report['raw']['path']).read_bytes())
    assert actual==json.loads(Path(report['observations']['path']).read_bytes())
    assert identity(report['raw']['path'])==report['raw']
    assert identity(report['observations']['path'])==report['observations']
    launch=json.loads((output/'commands/observe-normal-children.status.json').read_bytes())
    assert launch['pid']==actual['parent_pid']
    assert Path(launch['stderr']['path']).read_bytes()==STDERR_SUCCESS
    assert report['actual_uname']==actual['uname']
    for key in ('actual_forks','actual_children','actual_waitid_attempts','actual_waitid_returns',
            'consumed_children','cleanup_waits','cleanup_kills','owned_children_remaining'):
        assert report[key]==actual[key]
    assert report['complete_progress']==recorded_progress(Path(report['raw']['path']).read_bytes())
    assert report['complete_progress']['complete_success_footer'] is True
    answer=dict(status='SAVED_HOST_OBSERVATIONS_VERIFIED',cases=32,waitid_records=256,
        full_raw_bytes=RAW_BYTES,all_guarded_buffer_bytes=256*256,
        before_and_after_guarded_buffer_bytes=2*256*256,
        actual_uname=actual['uname'],normal_event_records=128,live_no_event_records=64,
        echild_records=64,repeat_wnowait_records_preserved=True,
        uid_signo_observed_only_in_linux_reference=True,unspecified_siginfo_padding_interpreted=False,
        source_tool_and_all_artifact_identities_rechecked=True,
        fork_calls_added=0,waitid_calls_added=0,hia_entries_added=0,guest_executions=0)
    if report['status']=='PASS':assert report['complete_readback']==answer
    return answer

def run(output,linux_source_root,cc='gcc'):
    checked()
    assert platform.system()=='Linux' and platform.machine()=='x86_64'
    assert struct.calcsize('P')==8
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='STARTED',output=str(output),**scope(),
        planned_children=CASE_COUNT,planned_linux_waitid_calls=WAIT_COUNT,
        actual_forks=None,actual_children=None,actual_waitid_attempts=None,
        actual_waitid_returns=None,linux_primary_commit=LINUX_COMMIT,
        linux_primary_is_source_comparison_only=True,
        no_invalid_pointer_or_permission_or_fault_cases=True)
    def save():write_json(output/'report.json',report)
    save()
    try:
        sources=save_sources(output);linux=save_linux_sources(linux_source_root,output)
        tools=dict(python=identity(Path(sys.executable)),cc=identity(resolve_tool(cc)))
        report.update(source_inputs=sources,linux_primary_sources=linux,tools=tools)
        write_json(output/'case-plan.json',case_plan());save()
        compiler=tools['cc']['path'];commands={}
        specifications=(('cc-version',[compiler,'--version']),
            ('cc-machine',[compiler,'-dumpmachine']),('cc-as',[compiler,'-print-prog-name=as']),
            ('cc-ld',[compiler,'-print-prog-name=ld']),('cc-cc1',[compiler,'-print-prog-name=cc1']),
            ('cc-collect2',[compiler,'-print-prog-name=collect2']))
        for name,argv in specifications:
            run_command(output,name,argv,30)
            commands[name]=identity(output/'commands'/(name+'.status.json'))
        assert (output/'commands/cc-machine.stdout').read_text().strip().startswith('x86_64')
        for role in ('as','ld','cc1','collect2'):
            value=(output/'commands'/('cc-'+role+'.stdout')).read_text().strip()
            assert value and '\n' not in value and '\0' not in value
            tools[role]=identity(resolve_tool(value))
        report.update(tools=tools,commands=commands);save()
        source=Path(sources[str(SOURCE.resolve())]['preserved']['path'])
        observer=output/'waitid-normal-host'
        argv=[compiler,'-std=c11','-O2','-Wall','-Wextra','-Werror',
            '-fno-pie','-no-pie','-static','-Wl,--build-id=none','-Wl,-z,noexecstack',
            str(source),'-o',str(observer)]
        run_command(output,'compile-observer',argv,120)
        commands['compile-observer']=identity(output/'commands/compile-observer.status.json')
        report.update(observer=identity(observer),observer_elf=static_elf(observer));save()
        run_command(output,'observe-normal-children',[str(observer)],60)
        commands['observe-normal-children']=identity(output/'commands/observe-normal-children.status.json')
        raw_path=output/'commands/observe-normal-children.stdout';raw=raw_path.read_bytes()
        observations=decode(raw)
        assert (output/'commands/observe-normal-children.stderr').read_bytes()==STDERR_SUCCESS
        write_json(output/'observations.json',observations)
        verify_sources(sources);verify_linux_sources(linux)
        for row in tools.values():assert identity(row['path'])==row
        report.update(status='OBSERVED_PENDING_REPLAY',commands=commands,
            raw=identity(raw_path),observations=identity(output/'observations.json'),
            actual_uname=observations['uname'],complete_progress=recorded_progress(raw),
            host_kernel_release_is_7_3_4=observations['host_kernel_release_is_7_3_4'])
        for key in ('actual_forks','actual_children','actual_waitid_attempts','actual_waitid_returns',
                'consumed_children','cleanup_waits','cleanup_kills','owned_children_remaining'):
            report[key]=observations[key]
        report['artifacts']=artifact_manifest(output);save()
        replay=verify_saved(output);report.update(status='PASS',complete_readback=replay);save()
        assert verify_saved(output)==replay
        return report
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        raw_path=output/'commands/observe-normal-children.stdout'
        if raw_path.is_file():
            report['partial_raw']=identity(raw_path)
            report['partial_record_progress']=recorded_progress(raw_path.read_bytes())
        try:report['artifacts']=artifact_manifest(output);save()
        except BaseException as save_error:
            if hasattr(error,'add_note'):error.add_note('Failure evidence save also failed: '+repr(save_error))
        raise

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--linux-source-root',type=Path)
    parser.add_argument('--cc',default='gcc')
    parser.add_argument('--verify-only',type=Path)
    args=parser.parse_args();checked()
    if args.verify_only:
        assert args.output is None and args.linux_source_root is None
        print(json.dumps(verify_saved(args.verify_only),sort_keys=True));return
    assert args.output is not None and args.linux_source_root is not None
    report=run(args.output,args.linux_source_root,args.cc)
    print(json.dumps(dict(status=report['status'],report=str(args.output/'report.json'),
        children=report['actual_children'],waitid_calls=report['actual_waitid_returns'],
        actual_uname=report['actual_uname'],pinned_kernel_executed=False),sort_keys=True))

if __name__=='__main__':main()
