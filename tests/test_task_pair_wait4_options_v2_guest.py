#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Normal CPL3 task-pair qualification with read-only post-halt observation.

Preparation and replay execute zero native subjects and zero guests.
A runtime PASS requires every source-bound normal PC/Q35 case; no failure
entry, protected-page experiment, debugger write or instruction mutation is
an execution mechanism.
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, shutil, selectors, subprocess, sys, tempfile, time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_pair_wait4_options_v2_build as images
import task_pair_wait4_options_v2_oracle as oracle
import task_wait4_plan_v2_linux as linux
import task_wait4_plan_v2_cases as linux_cases
from virtio_blk_legacy_support import elf,section_bytes_at
SCHEMA='heptakernel.task-pair-wait4-options-guest.v2'
PREPARED_SCHEMA='heptakernel.task-pair-wait4-options-prepared-observation.v2'
DOC=ROOT/'docs/native-task-pair-wait4-options-v2.md'
TR_TEXT_TEST=ROOT/'tests/test_task_pair_syscall32_tr_cache.py'
QMP_STDIO_TEST=ROOT/'tests/test_task_pair_syscall32_qmp_stdio.py'
SOURCE_CLOSURE_TOOL=ROOT/'tools/verify_task_pair_source_closure.py'
SOURCE_CLOSURE_TEST=ROOT/'tests/test_task_pair_source_closure.py'
WORKFLOW=ROOT/'.github/workflows/task-pair-syscall32-guest-source.yml'
PASS=b'HIA TASK PAIR NORMAL EXIT WAIT PASS\r\n'
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    p=Path(path).resolve();raw=p.read_bytes()
    return dict(path=str(p),bytes=len(raw),sha256=sha(raw))
def write_json(path,value):Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def read_saved_registers(path,expected):
    """Bind exact UTF-8 bytes before decoding; preserve every line ending."""
    raw=Path(path).read_bytes();encoded=expected.encode('utf-8')
    assert raw==encoded,('QMP register bytes changed',len(raw),sha(raw),len(encoded),sha(encoded))
    return raw.decode('utf-8')
def source_paths():
    return sorted(set(images.source_paths())|{Path(__file__).resolve(),Path(oracle.__file__).resolve(),Path(linux.__file__).resolve(),Path(linux_cases.__file__).resolve(),DOC,WORKFLOW,TR_TEXT_TEST,QMP_STDIO_TEST,SOURCE_CLOSURE_TOOL,SOURCE_CLOSURE_TEST})
def snapshot_sources(output):
    result={}
    for p in source_paths():
        name=str(p.relative_to(ROOT));target=output/'inputs'/name
        target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(p.read_bytes())
        result[name]=identity(p)
    return result
def reread_sources(output,rows):
    assert set(rows)=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in rows.items():
        assert identity(ROOT/name)==row and (output/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
def run_saved(directory,label,command,*,timeout=1200):
    directory.mkdir(parents=True,exist_ok=True)
    r=subprocess.run(list(map(str,command)),capture_output=True,timeout=timeout)
    (directory/(label+'.stdout')).write_bytes(r.stdout);(directory/(label+'.stderr')).write_bytes(r.stderr)
    write_json(directory/(label+'.command.json'),dict(arguments=list(map(str,command)),returncode=r.returncode))
    assert r.returncode==0,(label,r.returncode,r.stderr[-32768:])
    return r.stdout
def verify_images(path,directory):
    """Keep the original report's absolute identities and original verifier."""
    path=Path(path).resolve();raw=path.read_bytes();r=json.loads(raw)
    assert r['schema']==images.SCHEMA and r['status']=='STATIC_PROVED'
    assert not r['development_filtered'] and [x['case'] for x in r['images']]==images.cases()
    expected={str(p.relative_to(ROOT)) for p in images.source_paths()}
    assert set(r['source_inputs'])==expected
    key='tests/task_pair_wait4_options_v2_build.py'
    producer=Path(r['source_inputs'][key]['path']).parents[1]
    for name,row in r['source_inputs'].items():
        assert Path(row['path']).resolve()==producer/name
        assert identity(row['path'])==row and (producer/name).read_bytes()==(ROOT/name).read_bytes()
    code=('import sys,json;from pathlib import Path;'
          'sys.path[:0]=[str(Path(sys.argv[1])/"tests")];'
          'import task_pair_wait4_options_v2_build as b;'
          'assert b.ROOT==Path(sys.argv[1]);'
          'r=json.loads(Path(sys.argv[2]).read_bytes());'
          'print(json.dumps(b.verify(r),sort_keys=True))')
    answer=run_saved(directory,'original-image-verify',
        [sys.executable,'-I','-S','-B','-c',code,producer,path])
    assert json.loads(answer)==dict(status='PASS',component_entry_calls=0,guest_executions=0,images=72)
    assert path.read_bytes()==raw
    for name,row in r['source_inputs'].items():assert identity(row['path'])==row
    return r

class QMPStdio:
    """Bounded JSON-line I/O on private QEMU subprocess pipes, with raw custody."""
    def __init__(self,reader,writer,capture,*,timeout=5,max_line_bytes=1048576):
        assert 0<timeout<=60 and max_line_bytes>0
        self.reader=reader;self.writer=writer;self.capture=capture
        self.timeout=timeout;self.max_line_bytes=max_line_bytes
        self.pending=bytearray();self.selector=selectors.DefaultSelector()
        self.selector.register(reader,selectors.EVENT_READ)
    def readline(self):
        deadline=time.monotonic()+self.timeout
        while True:
            end=self.pending.find(b'\n')
            if end>=0:
                assert end+1<=self.max_line_bytes,'QMP line exceeded its byte bound'
                result=bytes(self.pending[:end+1]);del self.pending[:end+1]
                return result
            assert len(self.pending)<self.max_line_bytes,'QMP line exceeded its byte bound'
            remaining=deadline-time.monotonic()
            if remaining<=0 or not self.selector.select(remaining):
                raise TimeoutError('QMP stdio read timed out')
            raw=os.read(self.reader.fileno(),65536)
            if not raw:
                assert not self.pending,'QMP stdio ended inside a JSON line'
                return b''
            self.capture.write(raw);self.capture.flush();self.pending.extend(raw)
    def write(self,raw):
        pending=memoryview(raw)
        while pending:
            count=self.writer.write(pending)
            assert count is not None and count>0,'QMP stdio write made no progress'
            pending=pending[count:]
        self.writer.flush()
    def close(self):
        self.selector.close()
        try:self.reader.close()
        finally:self.writer.close()

class ReadOnlyQMP:
    """Capability negotiation, final stop/quit and explicit read-only commands."""
    def __init__(self,stream,path):
        self.stream=stream;self.log=Path(path).open('w')
        self.sequence=0;self.stopped=False
        try:
            greeting=json.loads(self.stream.readline());assert 'QMP' in greeting
            self.record('greeting',greeting);self.command('qmp_capabilities')
        except BaseException:
            self.close();raise
    def record(self,kind,value):
        self.log.write(json.dumps(dict(kind=kind,value=value,monotonic_ns=time.monotonic_ns()))+'\n')
        self.log.flush()
    def command(self,execute,arguments=None):
        assert execute in ('qmp_capabilities','query-status','stop','quit','human-monitor-command')
        if execute=='human-monitor-command':
            text=arguments['command-line']
            assert text=='info registers' or (self.stopped and re.fullmatch(
                r'pmemsave 0x[0-9a-f]+ [0-9]+ "[^"\\\r\n]+"',text))
        self.sequence+=1;request=dict(execute=execute,id=self.sequence)
        if arguments is not None:request['arguments']=arguments
        self.record('request',request);self.stream.write(json.dumps(request).encode()+b'\n')
        while True:
            line=self.stream.readline();assert line,'QMP ended before reply'
            response=json.loads(line);self.record('response',response)
            if response.get('id')==self.sequence:
                assert 'return' in response,response
                if execute=='stop':self.stopped=True
                return response['return']
    def registers(self):return self.command('human-monitor-command',{'command-line':'info registers'})
    def dump(self,address,size,path):
        path=Path(path).resolve();assert self.stopped and not path.exists()
        assert '"' not in str(path) and '\\' not in str(path) and '\n' not in str(path)
        answer=self.command('human-monitor-command',
            {'command-line':f'pmemsave 0x{address:x} {size} "{path}"'})
        assert path.is_file() and path.stat().st_size==size,(address,size,answer)
        return dict(address=address,bytes=size,file=identity(path),response=answer)
    def close(self):
        try:self.stream.close()
        finally:self.log.close()
def parsed_image(image):
    binding=image['executable_binding']
    assert identity(binding['linked']['path'])==binding['linked']
    assert identity(binding['image']['path'])==binding['image']
    parsed=elf(Path(binding['linked']['path']).read_bytes())
    assert parsed['bits']==64 and parsed['kind']==2
    return parsed
def read_attempt(directory):
    row=json.loads((directory/'attempt.json').read_bytes())
    assert row['status']=='CAPTURED' and row['guest_executions']==1
    assert row['qemu_returncode']==0
    for identity_row in row['files'].values():assert identity(identity_row['path'])==identity_row
    dumps={}
    for name,d in row['dumps'].items():
        assert identity(d['file']['path'])==d['file'];dumps[name]=Path(d['file']['path']).read_bytes()
    return row,dumps

def run_normal(image,board,qemu,directory,*,timeout=60):
    assert board in ('pc','q35')
    directory.mkdir(parents=True,exist_ok=False)
    parsed=parsed_image(image);symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    serial=directory/'serial.log';trace=directory/'interrupt.log'
    record=dict(schema='heptakernel.task-pair-normal-attempt.v1',status='STARTED',
        case=image['case'],board=board,guest_executions=0,owner_entries_observed=None,
        qmp_transport='stdio',qemu=identity(qemu),
        image=image['executable_binding']['image'],linked=image['executable_binding']['linked'])
    command=[str(qemu),'-accel','tcg','-machine',board,'-cpu','qemu64','-m','64','-smp','1',
        '-icount','shift=7,align=off,sleep=off','-nodefaults','-display','none','-monitor','none',
        '-serial','file:'+str(serial),'-qmp','stdio',
        '-no-reboot','-no-shutdown','-kernel',record['image']['path'],'-d','int','-D',str(trace)]
    record['command']=command;write_json(directory/'attempt.json',record)
    monitor=None;stream=None;process=None
    try:
        with (directory/'qemu.stdout').open('wb') as stdout,(directory/'qemu.stderr').open('wb') as stderr:
            process=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=stderr,bufsize=0)
            record['guest_executions']=1;write_json(directory/'attempt.json',record)
            deadline=time.monotonic()+timeout
            stream=QMPStdio(process.stdout,process.stdin,stdout)
            monitor=ReadOnlyQMP(stream,directory/'qmp.jsonl')
            while True:
                data=serial.read_bytes() if serial.exists() else b''
                assert b'FAIL' not in data,('guest failed',data[-4096:])
                assert process.poll() is None and time.monotonic()<deadline,'normal completion timed out'
                if PASS in data:
                    assert data.count(PASS)==1
                    # This read-only poll waits for the actual architectural
                    # HLT. It does not stop/resume the live task or add a trap.
                    text=monitor.registers();cpu=oracle.cpu_registers(text)
                    if cpu['hlt']==1:
                        assert cpu['rip']==symbols['task_pair_halt64']+2
                        break
                time.sleep(0.01)
            record['hlt_observed_before_host_stop']=True
            monitor.command('stop')
            state=monitor.command('query-status');assert state['status']=='paused' and not state['running']
            cpu_text=monitor.registers();(directory/'cpu.txt').write_bytes(cpu_text.encode('utf-8'))
            low,high=symbols['__kernel_start'],symbols['__kernel_end']
            size=symbols['pit_cpl3_user_end']-symbols['pit_cpl3_user_a']
            regions={'kernel':(low,high-low),'parent':(0x600000,12288),
                     'child':(0x800000,12288),'user':(0x400000,size)}
            record['dumps']={name:monitor.dump(at,size,directory/(name+'.bin'))
                             for name,(at,size) in regions.items()}
            monitor.command('quit');process.wait(timeout=10)
            record['qemu_returncode']=process.returncode;assert process.returncode==0
            monitor.close();monitor=None;stream=None

        assert identity(qemu)==record['qemu']
        parsed_image(image)
        record['status']='CAPTURED'
        record['files']={name:identity(directory/name) for name in
            ('serial.log','interrupt.log','cpu.txt','qmp.jsonl','qemu.stdout','qemu.stderr')}
        record['readonly_monitor_commands_only']=True
        write_json(directory/'attempt.json',record)
        return record
    except BaseException as error:
        record['status']='FAIL';record['error']=repr(error)
        if process is not None:record['qemu_returncode']=process.poll()
        write_json(directory/'attempt.json',record)
        raise
    finally:
        if monitor is not None:
            try:monitor.command('quit')
            except Exception:pass
            monitor.close();stream=None
        if stream is not None:stream.close()
        if process is not None and process.poll() is None:
            process.terminate()
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.wait()
def validate_attempt(image,directory,objdump):
    record,dumps=read_attempt(directory)
    assert record['case']==image['case'] and record['board'] in ('pc','q35')
    assert record['image']==image['executable_binding']['image']
    assert record['linked']==image['executable_binding']['linked']
    assert record['hlt_observed_before_host_stop'] and record['readonly_monitor_commands_only']
    assert identity(record['qemu']['path'])==record['qemu']
    qmp=record['command'][record['command'].index('-qmp')+1]
    assert qmp=='stdio' and record['qmp_transport']=='stdio'
    assert record['command']==[record['qemu']['path'],'-accel','tcg','-machine',record['board'],
        '-cpu','qemu64','-m','64','-smp','1','-icount','shift=7,align=off,sleep=off',
        '-nodefaults','-display','none','-monitor','none','-serial','file:'+str(directory/'serial.log'),
        '-qmp',qmp,'-no-reboot','-no-shutdown','-kernel',record['image']['path'],
        '-d','int','-D',str(directory/'interrupt.log')]
    log=[json.loads(line) for line in (directory/'qmp.jsonl').read_text().splitlines()]
    requests=[row['value'] for row in log if row['kind']=='request']
    assert [q['execute'] for q in requests].count('stop')==1
    assert [q['execute'] for q in requests].count('quit')==1
    assert all(q['execute'] in ('qmp_capabilities','query-status','stop','quit','human-monitor-command') for q in requests)
    stopped=False;dumps_seen=[]
    for q in requests:
        if q['execute']=='stop':stopped=True
        if q['execute']=='human-monitor-command':
            cmd=q['arguments']['command-line']
            if cmd=='info registers':continue
            assert stopped and re.fullmatch(r'pmemsave 0x[0-9a-f]+ [0-9]+ "[^"\\\r\n]+"',cmd)
            dumps_seen.append(cmd)
    assert len(dumps_seen)==4
    parsed=parsed_image(image);symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    regions={'kernel':(symbols['__kernel_start'],symbols['__kernel_end']-symbols['__kernel_start']),
        'parent':(0x600000,12288),'child':(0x800000,12288),
        'user':(0x400000,symbols['pit_cpl3_user_end']-symbols['pit_cpl3_user_a'])}
    expected_commands=[]
    for name,(address,size) in regions.items():
        d=record['dumps'][name];target=(directory/(name+'.bin')).resolve()
        assert (d['address'],d['bytes'],d['file']['path'])==(address,size,str(target))
        expected_commands.append(f'pmemsave 0x{address:x} {size} "{target}"')
    assert dumps_seen==expected_commands and set(record['dumps'])==set(regions)
    response_rows=[row['value'] for row in log
        if row['kind']=='response' and 'id' in row['value']]
    assert len(response_rows)==len(requests)
    responses={row['id']:row for row in response_rows}
    assert [q['id'] for q in requests]==list(range(1,len(requests)+1))
    assert set(responses)==set(range(1,len(requests)+1))
    assert all('return' in v and 'error' not in v for v in responses.values())
    stop_at=next(i for i,q in enumerate(requests) if q['execute']=='stop')
    pre=[q for q in requests[:stop_at] if q['execute']=='human-monitor-command']
    assert pre and all(q['arguments']['command-line']=='info registers' for q in pre)
    before_cpu=oracle.cpu_registers(responses[pre[-1]['id']]['return'])
    assert before_cpu['hlt']==1 and before_cpu['rip']==symbols['task_pair_halt64']+2
    final_registers=[q for q in requests[stop_at+1:] if q['execute']=='human-monitor-command'
                     and q['arguments']['command-line']=='info registers']
    assert len(final_registers)==1
    cpu_text=read_saved_registers(directory/'cpu.txt',responses[final_registers[0]['id']]['return'])
    data=(directory/'serial.log').read_bytes()
    assert data.count(PASS)==1 and b'FAIL' not in data
    answer=oracle.observe(parsed_image(image),image['case'],objdump,dumps,
        cpu_text,(directory/'interrupt.log').read_text())
    answer.update(board=record['board'],qemu=record['qemu'],guest_executions=1)
    return answer
def output_inventory(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*'))
            if p.is_file() and p!=output/'report.json'}
def sum_results(rows):
    fields=('owner_entry_calls','init_entries','pit_entries','syscall_entries','completed_syscall_returns',
        'complete_trace_rows','complete_trace_bytes_compared','complete_final_authority_bytes_compared',
        'complete_parent_and_child_bytes_compared','fixed_mapped_page_status_copyout_bytes')
    result={name:sum(row[name] for row in rows) for name in fields}
    imports={}
    for row in rows:
        for name,count in row['original_imports_in_bound_control_flow'].items():imports[name]=imports.get(name,0)+count
    result['original_imports_in_bound_control_flow']=imports
    result['blocked_parent_continuations_restored']=sum(row['blocked_parent_continuation_restored'] for row in rows)
    result['bounded_children_terminated']=len(rows)
    return result

def modeled_image(image,objdump):
    answer=oracle.history(parsed_image(image),image['case'],objdump)
    return dict(case=image['case'],rows=answer['rows'],imports=answer['imports'],
        owner_entries=answer['owner_entries'],authority_hex=answer['authority'].hex(),
        parent_hex=answer['parent'].hex(),child_hex=answer['child'].hex())
def prepare(output,built,source_rows,image_report):
    models=[]
    objdump=built['tools']['objdump']['path']
    for image in built['images']:
        model=modeled_image(image,objdump)
        target=output/(image['case']['name']+'.model.json');write_json(target,model);models.append(identity(target))
    result=dict(schema=PREPARED_SCHEMA,status='PREPARED',image_report=identity(image_report),
        source_inputs=source_rows,models=models,model_cases=72,modeled_owner_entries=528,
        planned_guest_matrix=dict(boards=['pc','q35'],cases=72,boots=144,owner_entries=1056),
        actual_owner_entry_calls=0,guest_executions=0,privileged_host_executions=0,
        runtime_qualified=False,bounded_task_pair_runtime_qualified=False,default_wait4_qualified=False)
    reread_sources(output,source_rows)
    result['output_files']=output_inventory(output);write_json(output/'report.json',result)
    verify_prepared_observation(output)
    return result
def verify_prepared_observation(output):
    output=Path(output).resolve();report=json.loads((output/'report.json').read_bytes())
    assert report['schema']==PREPARED_SCHEMA and report['status']=='PREPARED'
    reread_sources(output,report['source_inputs'])
    assert identity(report['image_report']['path'])==report['image_report']
    assert output_inventory(output)==report['output_files']
    with tempfile.TemporaryDirectory(prefix='hepta-task-pair-model-readback-') as temp:
        built=verify_images(report['image_report']['path'],Path(temp))
    assert len(report['models'])==report['model_cases']==72
    entries=0
    for image,saved in zip(built['images'],report['models'],strict=True):
        target=output/(image['case']['name']+'.model.json')
        assert identity(target)==saved
        actual=json.loads(target.read_bytes())
        assert actual==modeled_image(image,built['tools']['objdump']['path'])
        entries+=actual['owner_entries']
    assert entries==report['modeled_owner_entries']==528
    assert report['planned_guest_matrix']==dict(boards=['pc','q35'],cases=72,boots=144,owner_entries=1056)
    for name in ('actual_owner_entry_calls','guest_executions','privileged_host_executions'):
        assert report[name]==0
    assert report['runtime_qualified'] is report['bounded_task_pair_runtime_qualified'] is False
    assert report['default_wait4_qualified'] is False
    assert output_inventory(output)==report['output_files']
    return dict(status='PASS',model_cases=72,modeled_owner_entries=528,new_owner_entries=0,new_guest_executions=0)
def compare_linux(answers,reference):
    """Compare observed guest outcomes with issued normal-child Linux syscalls.

    Child PIDs and exit codes differ between installations. Match Linux return
    class, status-write decision and normal-exit encoding; the complete guest
    byte oracle separately binds the actual fixed PID and configured code.
    Blocking requests are not reported as Linux observations.
    """
    assert reference['schema']=='heptakernel.task-wait4-options-linux.v2'
    assert reference['status']=='PASS' and reference['actual_wait4_subject_calls']==576
    assert reference['actual_forks']==576 and reference['actual_waitid_observations']==384
    assert reference['actual_waitpid_cleanup_calls']==384
    for key in ('source','library'):assert identity(reference[key]['path'])==reference[key]
    rows=[]
    for answer in answers:
        case=answer['case'];selection='exact' if case['exact_pid'] else 'any'
        for event in answer['rows']:
            name=event['event']
            if name not in ('nohang','wait','clone_wall'):continue
            if name=='wait' and case['wait_before_exit']:continue
            state='live' if name=='nohang' else 'waitable'
            raw=bytes.fromhex(event['raw_hex']);options=oracle.word(raw,96)&0xffffffff
            candidates=[(i,r) for i,r in enumerate(reference['rows'])
                if (r['state'],r['selection'],r['options'])==(state,selection,options)]
            assert len(candidates)==2 and {r['raw_options']>>32 for _,r in candidates}=={0,0xffffffff}
            a=bytes.fromhex(event['after_authority_hex']);actual=oracle.word(a,432)
            guest_class='child' if actual==2 else (actual if actual<1<<63 else actual-(1<<64))
            before=bytes.fromhex(event['before_parent_page_hex']);after=bytes.fromhex(event['after_parent_page_hex'])
            changed=before[256:260]!=after[256:260]
            for _,r in candidates:
                linux_class='child' if r['result']==r['child_pid'] else r['result']
                assert guest_class==linux_class
                assert changed==(r['status_after']!=r['status_before'])
                if changed:
                    assert r['status_after']==0x5a00
                    assert int.from_bytes(after[256:260],'little')==(case['exit_code']&255)<<8
                else:assert after==before
            rows.append(dict(board=answer['board'],case=case['name'],event=name,state=state,
                options=options,return_class=guest_class,status_written=changed,
                linux_record_indices=[i for i,_ in candidates]))
    return dict(status='PASS',actual_linux_wait4_subject_calls=576,actual_linux_forks=576,
        observed_guest_outcomes_compared=len(rows),host=reference['host'],
        compared_fields=['return_class','status_write','normal_exit_status_encoding'],
        blocking_requests_counted_as_linux_calls=False,pinned_linux_guest_comparison=False,rows=rows)

def qualify(output,built,source_rows,image_report,qemu,boards,case_name):
    chosen=[i for i in built['images'] if case_name in (None,i['case']['name'])]
    filtered=boards!=['pc','q35'] or len(chosen)!=72
    assert chosen and boards and len(set(boards))==len(boards)
    results=[];result=dict(schema=SCHEMA,status='STARTED',source_inputs=source_rows,
        image_report=identity(image_report),qemu=identity(qemu),qmp_transport='stdio',boards=boards,
        cases=[i['case'] for i in chosen],development_filtered=filtered,
        runtime_qualified=False,bounded_task_pair_runtime_qualified=False,default_wait4_qualified=False,
        privileged_host_executions=0,native_host_subject_entries=0,full_linux_acceptance='HOLD')
    write_json(output/'report.json',result)
    try:
        linux_report=linux.run(output/'linux')
        for board in boards:
            for image in chosen:
                directory=output/'guests'/board/image['case']['name']
                run_normal(image,board,qemu,directory)
                answer=validate_attempt(image,directory,built['tools']['objdump']['path'])
                write_json(directory/'observation.json',answer)
                results.append(dict(board=board,case=image['case']['name'],
                    attempt=identity(directory/'attempt.json'),observation=identity(directory/'observation.json')))
        verify_images(image_report,output/'after')
        reread_sources(output,source_rows);assert identity(qemu)==result['qemu']
        answers=[json.loads(Path(row['observation']['path']).read_bytes()) for row in results]
        totals=sum_results(answers)
        linux_comparison=compare_linux(answers,linux_report)

        if not filtered:
            assert totals==dict(owner_entry_calls=1056,init_entries=144,pit_entries=144,syscall_entries=768,
                completed_syscall_returns=480,complete_trace_rows=912,complete_trace_bytes_compared=25657344,
                complete_final_authority_bytes_compared=184320,complete_parent_and_child_bytes_compared=3538944,
                fixed_mapped_page_status_copyout_bytes=576,
                original_imports_in_bound_control_flow=dict(raw_wait=480,terminal_plan=480,terminal_consume=464,terminal_publish=144),
                blocked_parent_continuations_restored=16,bounded_children_terminated=144)
        result.update(status='SMOKE' if filtered else 'PASS',results=results,totals=totals,
            linux_reference=identity(output/'linux/linux-report.json'),linux_comparison=linux_comparison,
            guest_executions=len(results),actual_owner_entry_calls=totals['owner_entry_calls'],
            bounded_task_pair_runtime_qualified=not filtered,
            resource_reclamation_qualified=False,fork_qualified=False,general_scheduler_qualified=False,
            deliberate_guest_faults=0,protected_memory_probes=0,modified_machine_code_executions=0,
            observed_kernel_or_user_exceptions=0,all_sources_images_and_tools_reread=True,
            complete_trace_oracle='independent normal state model plus bounded user instruction interpreter',
            original_provider_attribution='bound control-flow imports; no independent provider-entry counters')
        result['output_files']=output_inventory(output);write_json(output/'report.json',result)
        replay(output)
        return result
    except BaseException as error:
        attempts=[]
        for path in sorted((output/'guests').rglob('attempt.json')):
            row=json.loads(path.read_bytes())
            assert row['guest_executions'] in (0,1)
            attempts.append(dict(file=identity(path),guest_executions=row['guest_executions'],
                status=row['status'],owner_entries_observed=row['owner_entries_observed']))
        completed=[json.loads(Path(row['observation']['path']).read_bytes()) for row in results]
        result.update(status='FAIL',error=repr(error),completed_results=results,attempts=attempts,
            guest_executions=sum(row['guest_executions'] for row in attempts),
            completed_owner_entry_calls=sum(row['owner_entry_calls'] for row in completed),
            actual_owner_entry_calls=None,partial_owner_entry_count_unknown=True,
            bounded_task_pair_runtime_qualified=False)
        write_json(output/'report.json',result);raise
def replay(output):
    output=Path(output).resolve();report=json.loads((output/'report.json').read_bytes())
    assert report['schema']==SCHEMA and report['status'] in ('PASS','SMOKE')
    assert report['qmp_transport']=='stdio'
    reread_sources(output,report['source_inputs'])
    assert identity(report['image_report']['path'])==report['image_report']
    assert identity(report['qemu']['path'])==report['qemu']
    assert output_inventory(output)==report['output_files']
    with tempfile.TemporaryDirectory(prefix='hepta-task-pair-replay-') as temp:
        built=verify_images(report['image_report']['path'],Path(temp))
    images_by_name={i['case']['name']:i for i in built['images']}
    answers=[]
    for row in report['results']:
        for key in ('attempt','observation'):assert identity(row[key]['path'])==row[key]
        directory=Path(row['attempt']['path']).parent
        fresh=validate_attempt(images_by_name[row['case']],directory,built['tools']['objdump']['path'])
        assert fresh==json.loads(Path(row['observation']['path']).read_bytes())
        assert fresh['board']==row['board'];answers.append(fresh)
    assert sum_results(answers)==report['totals']
    assert identity(report['linux_reference']['path'])==report['linux_reference']
    linux_report=json.loads(Path(report['linux_reference']['path']).read_bytes())
    assert compare_linux(answers,linux_report)==report['linux_comparison']
    assert report['actual_owner_entry_calls']==report['totals']['owner_entry_calls']
    assert report['guest_executions']==len(answers)
    expected=[(b,c['name']) for b in report['boards'] for c in report['cases']]
    assert [(x['board'],x['case']) for x in report['results']]==expected
    filtered=report['boards']!=['pc','q35'] or report['cases']!=images.cases()
    assert report['development_filtered']==filtered
    assert report['bounded_task_pair_runtime_qualified']==(not filtered)
    assert report['status']==('SMOKE' if filtered else 'PASS')
    assert report['runtime_qualified'] is report['default_wait4_qualified'] is False
    assert report['full_linux_acceptance']=='HOLD'
    for name in ('privileged_host_executions','native_host_subject_entries','deliberate_guest_faults',
                 'protected_memory_probes','modified_machine_code_executions','observed_kernel_or_user_exceptions'):
        assert report[name]==0
    assert report['resource_reclamation_qualified'] is report['fork_qualified'] is False
    assert report['general_scheduler_qualified'] is False and report['all_sources_images_and_tools_reread']
    assert report['original_provider_attribution']=='bound control-flow imports; no independent provider-entry counters'
    assert output_inventory(output)==report['output_files']
    return dict(status='PASS',replayed_original_owner_entries=report['actual_owner_entry_calls'],
                new_owner_entries=0,new_guest_executions=0)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image-report',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--qemu','--qemu-binary',dest='qemu_binary',type=Path)
    parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--replay','--verify-existing',dest='verify_existing',type=Path)
    parser.add_argument('--verify-prepared',type=Path)
    parser.add_argument('--board',action='append',choices=('pc','q35'))
    parser.add_argument('--case',choices=[x['name'] for x in images.cases()])
    args=parser.parse_args()
    if args.verify_existing or args.verify_prepared:
        assert not (args.verify_existing and args.verify_prepared)
        assert args.image_report is args.output is args.qemu_binary is None
        assert not args.prepare_only and args.board is args.case is None
        answer=replay(args.verify_existing) if args.verify_existing else verify_prepared_observation(args.verify_prepared)
        print(json.dumps(answer,sort_keys=True));return
    assert args.image_report is not None and args.output is not None
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    source_rows=snapshot_sources(output)
    built=verify_images(args.image_report,output/'before')
    if args.prepare_only:
        assert args.qemu_binary is args.board is args.case is None
        result=prepare(output,built,source_rows,args.image_report)
    else:
        qemu=args.qemu_binary or Path(shutil.which('qemu-system-x86_64') or '')
        assert qemu.is_file();qemu=qemu.resolve()
        run_saved(output/'tools','qemu-version',[qemu,'--version'])
        result=qualify(output,built,source_rows,args.image_report,qemu,args.board or ['pc','q35'],args.case)
    print(json.dumps({k:result[k] for k in ('schema','status','guest_executions',
        'runtime_qualified','bounded_task_pair_runtime_qualified','default_wait4_qualified')},sort_keys=True))
if __name__=='__main__':main()
