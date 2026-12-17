#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe fresh input-only dup3/close_range/exit_group histories on Linux.

The old604 reference is a separately verified baseline. Its executions do not
count as these histories. This observer always executes the new raw requests;
the pinned replay later uses this exact compiled ELF and exact input bytes.
"""
from __future__ import annotations
import argparse,copy,json,shutil,struct,subprocess,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('NONBLOCK lifecycle reference requires assertions')
import linux_ofd_nonblock_reference as baseline
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'tests/linux_reference/nonblock_lifecycle_runtime_init.c'
SCHEMA='heptakernel.linux-nonblock-lifecycle-runtime-reference.v1'
FIELDS=('nr','rdi','rsi','rdx','r10','r8','r9','action')
MASK=(1<<64)-1
sha,identity,save=baseline.sha,baseline.identity,baseline.save


def encoded_row(row):
    assert set(FIELDS)<=set(row)
    assert all(type(row[key]) is int and 0<=row[key]<=MASK for key in FIELDS)
    assert row['action']==0
    return struct.pack('<8Q',*(row[key] for key in FIELDS))


def validate_rows(rows):
    assert type(rows) is list and 3<=len(rows)<=41
    assert len({row['label'] for row in rows})==len(rows)
    for index,row in enumerate(rows):
        assert set(row)=={'label',*FIELDS}
        assert type(row['label']) is str and row['label'] and len(row['label'])<=96
        encoded_row(row)
        if index==0:
            assert [row[key] for key in FIELDS]==[9,0,(len(rows)-1)*4096,3,0x22,MASK,0,0]
        elif index==len(rows)-1:
            assert row['nr']==231 and row['rdi']&255<=124
            assert all(row[key]==0 for key in ('rsi','rdx','r10','r8','r9','action'))
        else:
            assert row['nr'] in (0,1,2,3,8,72,292,436)
            if row['nr'] in (0,1,3,8,72,292,436):
                assert row['rdi']&0xffffffff<8
            if row['nr'] in (292,436):assert row['rsi']&0xffffffff<8
            if row['nr']==72:assert row['rsi']&0xffffffff in (1,2,3,4)
            if row['nr'] in (0,1):
                assert 0x600000<=row['rsi']<0x601000
                assert row['rdx']<=0x601000-row['rsi']
            if row['nr']==2:assert row['rdi'] in (0x600020,0x600040)
    assert any(row['nr']==292 for row in rows) and any(row['nr']==436 for row in rows)
    return rows


def encode(rows,payloads):
    validate_rows(rows)
    assert len(payloads)==2 and all(type(raw) is bytes and 0<len(raw)<=4096 for raw in payloads)
    return struct.pack('<8s7Q',b'NBLREQ01',1,len(rows),64,
        len(payloads[0]),len(payloads[1]),4096,0)+b''.join(encoded_row(row) for row in rows)+b''.join(payloads)


def signed(value):
    return value-(1<<64) if value>>63 else value


def decode(raw,rows):
    validate_rows(rows)
    offset=0
    def take(size):
        nonlocal offset
        value=raw[offset:offset+size]
        assert len(value)==size,('short Linux observation',offset,size,len(raw))
        offset+=size
        return value
    assert struct.unpack('<8s7Q',take(64))==(b'NBLOBS01',1,len(rows),len(rows)-1,64,4096,390,8)
    uts=take(390)
    kernel={key:uts[index*65:(index+1)*65].split(b'\0',1)[0].decode('ascii','replace')
        for index,key in enumerate(('sysname','nodename','release','version','machine','domainname'))}
    assert kernel['sysname']=='Linux' and kernel['machine']=='x86_64'
    observations=[]
    for index,row in enumerate(rows[:-1]):
        record_offset=offset
        assert struct.unpack('<Q',take(8))[0]==index
        assert take(64)==encoded_row(row),('echoed input differs',index)
        returned=struct.unpack('<Q',take(8))[0]
        memory_offset=offset;memory=take(4096)
        observations.append(dict(index=index,label=row['label'],result=returned,
            signed_result=signed(returned),record_offset=record_offset,
            memory_offset=memory_offset,memory_bytes=4096,memory_sha256=sha(memory)))
    assert observations[0]['signed_result']>=0 and observations[0]['result']%4096==0
    terminal_offset=offset
    assert take(8)==b'NBLTERM1' and take(64)==encoded_row(rows[-1])
    descriptors=[]
    for fd in range(8):
        status,cloexec,cursor=struct.unpack('<3Q',take(24))
        descriptors.append(dict(fd=fd,status_flags=signed(status),
            descriptor_flags=signed(cloexec),cursor=signed(cursor)))
    terminal_memory_offset=offset
    terminal_memory=take(4096)
    assert take(8)==b'NBLEND01' and offset==len(raw)
    return dict(kernel=kernel,rows=observations,completed_returns=len(rows)-1,
        input_syscalls=len(rows),terminal_input_offset=terminal_offset,
        terminal_memory_offset=terminal_memory_offset,terminal_memory_sha256=sha(terminal_memory),
        final_descriptors=descriptors,raw_bytes=len(raw),raw_sha256=sha(raw),
        exit_return_fabricated=False,observations_from_real_Linux_syscalls=True)


def corruption_controls(raw,rows):
    terminal=454+(len(rows)-1)*4176
    cases=[]
    for label,at in (('magic',0),('version',8),('row-count',16),('completed-count',24),
                     ('memory-size',40),('first-index',454),('echoed-input',462),
                     ('terminal-marker',terminal)):
        changed=bytearray(raw);changed[at]^=1;cases.append((label,bytes(changed)))
    cases.extend((('truncated',raw[:-1]),('trailing',raw+b'\0')))
    rejected=[]
    for label,changed in cases:
        try:decode(changed,rows)
        except (AssertionError,struct.error):rejected.append(label)
        else:raise AssertionError(('malformed observation accepted',label))
    assert len(rejected)==10
    return dict(count=10,rejected=rejected,changed_observations_executed=False,
        valid_but_different_syscall_returns_are_not_parser_errors=True)


def source_paths(selected):
    paths={Path(__file__).resolve(),SOURCE.resolve(),Path(baseline.__file__).resolve(),
        *[Path(name).resolve() for name in selected['source_inputs']]}
    assert all(path.is_absolute() and path.is_file() for path in paths)
    return sorted(paths)


def freeze_sources(output,selected):
    sources={}
    for index,path in enumerate(source_paths(selected)):
        item=identity(path);raw=path.read_bytes()
        assert item['bytes']==len(raw) and item['sha256']==sha(raw)
        target=Path(output)/'sources'/('%04d-'%index+path.name)
        target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
        sources[str(path)]=dict(item,snapshot=identity(target))
    return sources


def verify_sources(report,selected):
    paths=source_paths(selected)
    assert set(report['source_inputs'])=={str(path) for path in paths}
    for index,path in enumerate(paths):
        item=report['source_inputs'][str(path)]
        assert set(item)=={'path','bytes','sha256','snapshot'}
        assert identity(path)=={key:item[key] for key in ('path','bytes','sha256')}
        target=Path(report['output'])/'sources'/('%04d-'%index+path.name)
        assert item['snapshot']['path']==str(target) and identity(target)==item['snapshot']
        assert target.read_bytes()==path.read_bytes()
    return dict(files=len(paths),actual_absolute_source_paths=True,
        frozen_baseline_sources_rebased=False,all_source_snapshot_bytes_reread=True)


def _artifact_files(output):
    output=Path(output).resolve();files={}
    for path in sorted(output.rglob('*')):
        assert not path.is_symlink()
        if path.is_dir():continue
        assert path.is_file()
        name=path.relative_to(output).as_posix()
        if name in ('report.json','artifacts.json'):continue
        files[name]=identity(path)
    return files


def verify_artifacts(report):
    output=Path(report['output']).resolve()
    item=report['artifact_manifest']
    assert item['path']==str(output/'artifacts.json') and identity(item['path'])==item
    saved=json.loads(Path(item['path']).read_bytes())
    current=_artifact_files(output)
    assert saved==current
    return dict(files=len(current),bytes=sum(row['bytes'] for row in current.values()),
        exact_saved_file_set_reread=True)


def _static_observer(path):
    raw=Path(path).read_bytes()
    assert raw[:7]==b'\x7fELF\x02\x01\x01'
    assert struct.unpack_from('<HH',raw,16)==(2,62)
    entry,programs=struct.unpack_from('<QQ',raw,24)
    stride,count=struct.unpack_from('<HH',raw,54)
    assert stride==56 and count>0 and programs+stride*count<=len(raw)
    headers=[struct.unpack_from('<IIQQQQQQ',raw,programs+stride*index) for index in range(count)]
    assert not any(row[0]==3 for row in headers)
    assert sum(row[0]==1 and row[1]&1 and row[3]<=entry<row[3]+row[5] for row in headers)==1
    return dict(elf_bits=64,machine=62,type=2,no_dynamic_interpreter=True,entry=entry)


def verify_command_bindings(report):
    output=Path(report['output']).resolve()
    tools=report['tools'];program=report['init']['path']
    expected=[
        dict(label='compile',argv=[tools['gcc']['path'],'-O2','-fno-builtin','-fno-stack-protector',
            '-fno-pie','-no-pie','-nostdlib','-static','-Wl,--build-id=none',
            '-o',program,str(SOURCE)],cwd=str(output),returncode=0,stdin=None,
            stdout=str(output/'compile.stdout'),stderr=str(output/'compile.stderr')),
        dict(label='observe',argv=[program],cwd=str(output/'filesystem'),
            returncode=report['terminal_status_input']&255,stdin=report['inputs'],
            stdout=str(output/'observed.bin'),stderr=str(output/'run.stderr'))]
    commands=report['commands'];assert type(commands) is list and len(commands)==2
    previous=0
    for item,wanted in zip(commands,expected,strict=True):
        assert set(item)=={'label','argv','cwd','returncode','stdin','stdout','stderr',
            'started_monotonic_ns','finished_monotonic_ns','timed_out'}
        for key in ('label','argv','cwd','returncode','stdin'):assert item[key]==wanted[key],key
        assert type(item['returncode']) is int and item['timed_out'] is False
        start,finish=item['started_monotonic_ns'],item['finished_monotonic_ns']
        assert type(start) is int and type(finish) is int and previous<=start<finish
        previous=finish
        for stream in ('stdout','stderr'):
            assert item[stream]['path']==wanted[stream]
            assert identity(item[stream]['path'])==item[stream]
    assert commands[0]['finished_monotonic_ns']<=report['input_freeze_monotonic_ns']
    assert report['input_freeze_monotonic_ns']<=commands[1]['started_monotonic_ns']
    assert commands[1]['started_monotonic_ns']==report['started_monotonic_ns']
    assert commands[1]['finished_monotonic_ns']==report['finished_monotonic_ns']
    assert commands[1]['stdout']==report['observation'] and commands[1]['stderr']==report['stderr']
    assert commands[1]['returncode']==report['actual_process_returncode']
    return dict(commands=2,exact_argv_cwd_stdin_and_returncodes_bound=True,
        complete_stdout_stderr_identities_reread=True,input_freeze_precedes_actual_history=True)


def command_binding_controls(report):
    names=('omit-compile','command-order','compiler-source','compiler-output','compiler-return',
        'observer-program','observer-input','observer-cwd','compiler-cwd','actual-exit-status',
        'observation-stdout','observation-stderr','before-freeze','wrong-terminal-status')
    rejected=[]
    for name in names:
        value=copy.deepcopy(report);commands=value['commands']
        if name=='omit-compile':value['commands']=commands[-1:]
        elif name=='command-order':commands.reverse()
        elif name=='compiler-source':commands[0]['argv'][-1]+='.changed'
        elif name=='compiler-output':commands[0]['argv'][-2]+='.changed'
        elif name=='compiler-return':commands[0]['returncode']=1
        elif name=='observer-program':commands[1]['argv'][0]+='.changed'
        elif name=='observer-input':commands[1]['stdin']['sha256']='0'*64
        elif name=='observer-cwd':commands[1]['cwd']+='.changed'
        elif name=='compiler-cwd':commands[0]['cwd']+='.changed'
        elif name=='actual-exit-status':commands[1]['returncode']^=1
        elif name=='observation-stdout':commands[1]['stdout']['path']+='.changed'
        elif name=='observation-stderr':commands[1]['stderr']['path']+='.changed'
        elif name=='before-freeze':commands[1]['started_monotonic_ns']=value['input_freeze_monotonic_ns']-1
        else:value['terminal_status_input']^=1
        try:verify_command_bindings(value)
        except (AssertionError,KeyError,TypeError,ValueError,OSError):rejected.append(name)
        else:raise AssertionError(('changed execution metadata accepted',name))
    assert len(rejected)==14
    return dict(count=14,rejected=rejected,changed_executions=0,original_files_unchanged=True)


def verify_saved(report):
    if isinstance(report,(str,Path)):report=json.loads(Path(report).read_bytes())
    assert report['schema']==SCHEMA and report['status']=='OBSERVED'
    output=Path(report['output']);assert output.is_absolute() and output.resolve()==output
    assert json.loads((output/'report.json').read_bytes())==report
    assert report['runtime_qualified'] is False and report['full_linux_acceptance']=='HOLD'
    assert report['new_pinned_kernel_executions']==report['heptakernel_guest_executions']==0
    assert report['expected_responses_in_input'] is False and report['descriptor_numbers_rebased'] is False
    assert report['terminal_syscall_number']==231
    for row in report['tools'].values():assert identity(row['path'])==row
    assert set(report['tools'])=={'gcc','python'}
    for key,name in (('init','linux-observer'),('inputs','inputs.bin'),('plan','plan.json'),
        ('observation','observed.bin'),('stderr','run.stderr')):
        assert report[key]['path']==str(output/name)
        assert identity(report[key]['path'])==report[key]
    assert identity(report['selected_reference']['path'])==report['selected_reference']
    selected=json.loads(Path(report['selected_reference']['path']).read_bytes())
    checked=baseline.verify_saved(selected)
    assert selected['status']=='PASS' and selected['development_host_only'] is False
    assert selected['selected_pinned_reference_qualified'] is True and selected['host_effects_match_pinned'] is True
    assert checked==report['selected_reference_reverification']
    assert verify_sources(report,selected)==report['source_binding']
    rows=json.loads(Path(report['plan']['path']).read_bytes());validate_rows(rows)
    assert rows[-1]['rdi']==report['terminal_status_input']
    assert [item['name'] for item in report['files']]==['alpha','beta']
    initial=[]
    for item in report['files']:
        assert item['initial']['path']==str(output/(item['name']+'-initial.bin'))
        assert item['final']['path']==str(output/'filesystem'/item['name'])
        for key in ('initial','final'):assert identity(item[key]['path'])==item[key]
        initial.append(Path(item['initial']['path']).read_bytes())
        final=Path(item['final']['path']).read_bytes()
        assert len(final)<=4096 and sha(final)==item['final_sha256'] and final.hex()==item['final_hex']
    assert Path(report['inputs']['path']).read_bytes()==encode(rows,initial)
    raw=Path(report['observation']['path']).read_bytes()
    observed=decode(raw,rows)
    assert observed==report['observed'] and corruption_controls(raw,rows)==report['corruption_controls']
    for key in ('sysname','release','version','machine'):
        assert observed['kernel'][key]==selected['campaigns']['host']['kernel'][key]
    assert report['actual_process_returncode']==rows[-1]['rdi']&255
    assert report['target_history_syscalls']==len(rows) and report['extra_final_fd_query_syscalls']==24
    assert report['started_monotonic_ns']<report['finished_monotonic_ns']
    assert report['static_observer']==_static_observer(report['init']['path'])
    assert report['command_binding']==verify_command_bindings(report)
    assert report['command_binding_controls']==command_binding_controls(report)
    artifacts=verify_artifacts(report)
    return dict(status='VERIFIED',actual_host_history_syscalls=len(rows),
        full_buffer_observations=len(rows),final_fd_queries=24,terminal_syscall_number=231,
        terminal_status_input=rows[-1]['rdi'],actual_exit_status=rows[-1]['rdi']&255,
        selected_pinned_cases_reverified=604,new_pinned_kernel_executions=0,
        host_kernel_identity_matches_selected_host_observation=True,
        exact_saved_command_count=2,execution_metadata_rejections=14,artifact_readback=artifacts)


def run(output,rows,payloads,reference_report):
    validate_rows(rows)
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    reference_report=Path(reference_report).resolve()
    report=dict(schema=SCHEMA,status='FAIL',runtime_qualified=False,full_linux_acceptance='HOLD',
        output=str(output),new_pinned_kernel_executions=0,heptakernel_guest_executions=0,
        expected_responses_in_input=False,descriptor_numbers_rebased=False,commands=[],
        terminal_syscall_number=231,terminal_status_input=rows[-1]['rdi'])
    def checkpoint():save(output/'report.json',report)
    def command(label,argv,*,cwd,input_path=None):
        argv=list(map(str,argv));started=time.monotonic_ns()
        input_bytes=None if input_path is None else Path(input_path).read_bytes()
        input_identity=None if input_path is None else identity(input_path)
        try:
            process=subprocess.run(argv,input=input_bytes,capture_output=True,cwd=cwd,timeout=60)
            out,err,returncode,timed_out=process.stdout,process.stderr,process.returncode,False
        except subprocess.TimeoutExpired as error:
            out,err=error.stdout or b'',error.stderr or b''
            returncode,timed_out=None,True
        finished=time.monotonic_ns()
        stdout=output/('compile.stdout' if label=='compile' else 'observed.bin')
        stderr=output/('compile.stderr' if label=='compile' else 'run.stderr')
        stdout.write_bytes(out);stderr.write_bytes(err)
        row=dict(label=label,argv=argv,cwd=str(Path(cwd).resolve()),returncode=returncode,
            stdin=input_identity,stdout=identity(stdout),stderr=identity(stderr),
            started_monotonic_ns=started,finished_monotonic_ns=finished,timed_out=timed_out)
        report['commands'].append(row);checkpoint()
        assert not timed_out,('Linux lifecycle command timed out',label)
        return row
    checkpoint()
    try:
        selected=json.loads(reference_report.read_bytes());checked=baseline.verify_saved(selected)
        assert selected['status']=='PASS' and selected['development_host_only'] is False
        assert selected['selected_pinned_reference_qualified'] is True and selected['host_effects_match_pinned'] is True
        report.update(selected_reference=identity(reference_report),selected_reference_reverification=checked,
            source_inputs=freeze_sources(output,selected))
        report['source_binding']=verify_sources(report,selected)
        gcc=Path(shutil.which('gcc') or '').resolve();assert gcc.is_file()
        report['tools']=dict(gcc=identity(gcc),python=identity(Path(sys.executable).resolve()))
        program=output/'linux-observer'
        compiled=command('compile',[gcc,'-O2','-fno-builtin','-fno-stack-protector','-fno-pie','-no-pie',
            '-nostdlib','-static','-Wl,--build-id=none','-o',program,SOURCE],cwd=output)
        assert compiled['returncode']==0,Path(compiled['stderr']['path']).read_text(errors='replace')
        report.update(init=identity(program),static_observer=_static_observer(program))
        plan=output/'plan.json';save(plan,rows)
        inputs=output/'inputs.bin';inputs.write_bytes(encode(rows,payloads))
        files=[]
        for name,payload in zip(('alpha','beta'),payloads,strict=True):
            path=output/(name+'-initial.bin');path.write_bytes(payload)
            files.append(dict(name=name,initial=identity(path)))
        work=output/'filesystem';work.mkdir()
        report.update(inputs=identity(inputs),plan=identity(plan),input_freeze_monotonic_ns=time.monotonic_ns())
        checkpoint()
        observed_command=command('observe',[program],cwd=work,input_path=inputs)
        report.update(started_monotonic_ns=observed_command['started_monotonic_ns'],
            finished_monotonic_ns=observed_command['finished_monotonic_ns'],
            actual_process_returncode=observed_command['returncode'],
            observation=observed_command['stdout'],stderr=observed_command['stderr'])
        checkpoint()
        assert observed_command['returncode']==rows[-1]['rdi']&255,('actual exit_group status differs',observed_command)
        observed=decode(Path(report['observation']['path']).read_bytes(),rows)
        for item in files:
            path=work/item['name'];content=path.read_bytes();assert len(content)<=4096
            item.update(final=identity(path),final_hex=content.hex(),final_sha256=sha(content))
        report.update(status='OBSERVED',observed=observed,files=files,
            target_history_syscalls=len(rows),extra_final_fd_query_syscalls=24,
            corruption_controls=corruption_controls(Path(report['observation']['path']).read_bytes(),rows),
            selected_pinned_same_history_equivalence_claimed=False,
            selected_pinned_reference_cases=604,host_history_is_separate_fresh_execution=True)
        report['command_binding']=verify_command_bindings(report)
        report['command_binding_controls']=command_binding_controls(report)
        save(output/'artifacts.json',_artifact_files(output))
        report['artifact_manifest']=identity(output/'artifacts.json')
        checkpoint();report['reverification']=verify_saved(report)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:checkpoint()
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('plan','alpha','beta','linux-reference','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    report=run(args.output,json.loads(args.plan.read_bytes()),
        [args.alpha.read_bytes(),args.beta.read_bytes()],args.linux_reference)
    print(json.dumps(dict(status=report['status'],actual_host_history_syscalls=report['target_history_syscalls'],
        terminal_syscall_number=231,actual_exit_status=report['actual_process_returncode'],
        new_pinned_kernel_executions=0,report=str(args.output/'report.json'))))


if __name__=='__main__':main()
