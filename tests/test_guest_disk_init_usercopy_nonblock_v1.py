#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the complete fixed usercopy/NONBLOCK graph on PC and Q35.

Positive cases use the unchanged original QMP runner and independent full
process/VFS observers. The declared busy-transaction control alone stops at a
hardware execution breakpoint and writes context[119104] = 1. It changes no
instruction, register, argument, runtime root, or expected native result.
"""
from __future__ import annotations
import argparse, ast, importlib, json, re, socket, struct, sys, tempfile, time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Full-bridge guest qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_usercopy_nonblock_v1_runtime as runtime
sha,identity,write_json=runtime.sha,runtime.identity,runtime.write_json
SCHEMA='heptakernel.disk-init-usercopy-nonblock-guests.v1'
MODES=('exit60','normal','exit231','busy-control')

def json_value(value):
    """Compare the serialized schema, including the old observers' tuples."""
    return json.loads(json.dumps(value,allow_nan=False))

def configure(built):
    global support, process, observer, qemu_archive, fixture_tools
    runtime.configure(built['baseline']['report']['path'])
    support=importlib.import_module('disk_init_runtime_support')
    process=importlib.import_module('test_disk_init_process')
    observer=importlib.import_module('disk_init_usercopy_nonblock_v1_guest_observer')
    qemu_archive=importlib.import_module('archive_qualified_qemu')
    fixture_tools=importlib.import_module('ext2_fixture_support')
    importlib.import_module('test_disk_boot_memory')
    observer.configure()
    assert support.ROOT==runtime.BASELINE_ROOT
    assert Path(observer.__file__).resolve()==ROOT/'tests/disk_init_usercopy_nonblock_v1_guest_observer.py'

class HardwareBreakpoints:
    """Recorded RSP subset: one Z1, one exact data-byte M, no register writes."""
    def __init__(self,connection,path):
        self.connection=connection;connection.settimeout(180)
        self.log=Path(path).open('x');self.armed=set();self.data_writes=0
    def record(self,direction,payload):
        self.log.write(json.dumps(dict(direction=direction,payload=payload,monotonic_ns=time.monotonic_ns()))+'\n');self.log.flush()
    def byte(self):
        value=self.connection.recv(1);assert len(value)==1,'RSP connection ended';return value
    def response(self):
        assert self.byte()==b'$';payload=bytearray()
        while True:
            value=self.byte()
            if value==b'#':break
            payload+=value
        assert sum(payload)&255==int(self.byte()+self.byte(),16)
        self.connection.sendall(b'+');text=payload.decode('ascii');self.record('response',text);return text
    def command(self,text,*,wait=True):
        payload=text.encode('ascii');self.record('request',text)
        self.connection.sendall(b'$'+payload+b'#'+f'{sum(payload)&255:02x}'.encode())
        assert self.byte()==b'+'
        return self.response() if wait else None
    def add(self,address):
        assert not self.armed and self.command(f'Z1,{address:x},1')=='OK';self.armed.add(address)
    def remove(self,address):
        assert self.armed=={address} and self.command(f'z1,{address:x},1')=='OK';self.armed.remove(address)
    def continue_to_stop(self):
        assert self.armed;reply=self.command('c');assert reply.startswith(('T05','S05')),reply
    def inject(self,address):
        assert self.armed and self.data_writes==0
        assert self.command(f'M{address:x},1:01')=='OK';self.data_writes=1
    def continue_without_stop(self):
        assert not self.armed;self.command('c',wait=False)
    def close(self):
        self.connection.close();self.log.close()

def before_bridge(monitor,debugger,record,symbols,output):
    assert monitor.command('query-status')['running'] is False
    site=symbols['bridge_call_site'];debugger.add(site);debugger.continue_to_stop()
    assert monitor.command('query-status')['running'] is False
    text=monitor.human('info registers');path=output/'before-bridge-registers.txt';path.write_bytes(text.encode())
    cpu=support.cpu_registers(text)
    assert cpu['rip']==site and cpu['cpl']==0 and cpu['cr3']==symbols['pml4'] and not cpu['smm']
    assert (cpu['rdi'],cpu['rsi'],cpu['rdx'],cpu['rcx'],cpu['r8'],cpu['r9'])==(
        symbols['syscall_top']-160,160,0x600000,4096,symbols['system_context'],122880)
    row=dict(cpu=cpu,cpu_registers_snapshot=identity(path))
    for name,address,size in (('raw',symbols['syscall_top']-160,160),('context',symbols['system_context'],122880),
            ('user',symbols['user_first'],4096),('runtime',symbols['runtime_state'],512)):
        row[name]=monitor.dump(address,size,output/('before-bridge-'+name+'.bin'))
    context=observer.saved(row['context']);assert context[119040:]==bytes(122880-119040)
    record['before_bridge']=row
    debugger.inject(symbols['system_context']+119104)
    record['after_injection_context']=monitor.dump(symbols['system_context'],122880,output/'after-injection-context.bin')
    expected=bytearray(context);expected[119104]=1
    assert observer.saved(record['after_injection_context'])==expected
    debugger.remove(site)
    record.update(control_data_writes=debugger.data_writes,software_breakpoints=0,register_writes=0,
                  all_hardware_breakpoints_removed=not debugger.armed)
    debugger.continue_without_stop()

RUNNER_REPLACEMENTS=[
    ("    program=fixture['program'];parent,child=socket.socketpair()\n",
     "    program=fixture['program'];parent,child=socket.socketpair();gparent,gchild=socket.socketpair()\n"),
    ("    if module is not None:argv+=['-initrd',str(module)]\n",
     "    argv+=['-S','-chardev','socket,id=gdb,fd='+str(gchild.fileno()),'-gdb','chardev:gdb']\n    if module is not None:argv+=['-initrd',str(module)]\n"),
    ("    process=None;monitor=None\n","    process=None;monitor=None;debugger=None\n"),
    ("        process=subprocess.Popen(argv,cwd=ROOT,stdout=stdout,stderr=stderr,pass_fds=(child.fileno(),));child.close()\n",
     "        process=subprocess.Popen(argv,cwd=ROOT,stdout=stdout,stderr=stderr,pass_fds=(child.fileno(),gchild.fileno()));child.close();gchild.close()\n"),
    ("        monitor=QMP(parent,output/'qmp.jsonl');deadline=time.monotonic()+timeout\n",
     "        monitor=QMP(parent,output/'qmp.jsonl');debugger=HardwareBreakpoints(gparent,output/'gdb.jsonl')\n        before_bridge(monitor,debugger,record,symbols,output)\n        deadline=time.monotonic()+timeout\n"),
    ("        stdout.close();stderr.close();write_json(output/'machine.json',record)\n",
     "        if debugger is not None:debugger.close()\n        else:gparent.close();gchild.close()\n        stdout.close();stderr.close();write_json(output/'machine.json',record)\n")]

def control_runner_source():
    source=Path(support.__file__).read_text()
    nodes=[n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef) and n.name=='run_machine']
    assert len(nodes)==1;original=ast.get_source_segment(source,nodes[0])+'\n';result=original
    for before,after in RUNNER_REPLACEMENTS:
        assert result.count(before)==1;result=result.replace(before,after,1)
    inverse=result
    for before,after in reversed(RUNNER_REPLACEMENTS):
        assert inverse.count(after)==1;inverse=inverse.replace(after,before,1)
    assert inverse==original
    return original,result

def control_runner():
    _,source=control_runner_source()
    namespace=dict(vars(support),HardwareBreakpoints=HardwareBreakpoints,before_bridge=before_bridge)
    exec(compile(source,str(Path(__file__).resolve())+':derived-control-runner','exec'),namespace)
    return namespace['run_machine']

def runner_binding():
    original,derived=control_runner_source()
    return dict(original_file=identity(support.__file__),original_function_sha256=sha(original.encode()),
        control_function_sha256=sha(derived.encode()),forward_and_inverse_equal=True,
        positive_runner_unchanged=True,original_stop_dump_quit_and_failure_cleanup_retained=True,
        control_only_changes=['paused start and hardware breakpoint transport','one declared idle-transaction data byte',
                              'before/after full-root observations and breakpoint cleanup'])

def check_qemu(wrapper):
    wrapper=Path(wrapper).resolve();assert wrapper.read_bytes()==qemu_archive.WRAPPER.encode()
    path=wrapper.parent/'manifest.json';manifest=json.loads(path.read_bytes())
    assert manifest['schema']=='heptakernel.qualified-qemu-runtime.v1'
    assert manifest['qemu_sha256']==qemu_archive.QEMU_SHA256 and manifest['wrapper_sha256']==sha(wrapper.read_bytes())
    binary=wrapper.parent/manifest['binary'];assert sha(binary.read_bytes())==qemu_archive.QEMU_SHA256
    paths=set()
    for row in manifest['files']:
        p=wrapper.parent/row['path'];assert row['path'] not in paths;paths.add(row['path'])
        assert p.resolve().is_relative_to(wrapper.parent) and not p.is_symlink()
        assert p.stat().st_mode&0o777==row['mode']
        raw=p.read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
    return dict(wrapper=identity(wrapper),binary=identity(binary),manifest=identity(path),files=len(paths),
                complete_runtime_manifest_verified=True)

def source_inputs(built):
    rows=dict(built['source_inputs'])
    selected={Path(__file__).resolve(),Path(observer.__file__).resolve(),support.disk.USER_PROGRAM_TEMPLATE}
    for module in tuple(sys.modules.values()):
        name=getattr(module,'__file__',None)
        if name:
            p=Path(name).resolve()
            if p.is_file() and any(p.is_relative_to(r) for r in (ROOT,runtime.BASELINE_ROOT)):selected.add(p)
    rows.update({str(p):identity(p) for p in selected})
    return dict(sorted(rows.items()))

def source_snapshots(output,rows):
    target=output/'inputs';target.mkdir();snapshots={}
    for index,(name,row) in enumerate(rows.items()):
        path=target/('%04d-%s'%(index,Path(name).name));path.write_bytes(runtime.read_receipt(row));snapshots[name]=identity(path)
    return snapshots

def artifact_files(output):
    rows={}
    for p in sorted(output.rglob('*')):
        assert not p.is_symlink()
        if p.is_file() and p!=output/'report.json':
            b=p.read_bytes();rows[p.relative_to(output).as_posix()]=dict(bytes=len(b),sha256=sha(b))
    return rows

def expected_cases(selected=None):
    rows=[dict(name=board+'-'+mode,board=board,mode=mode,variant='b' if mode=='exit231' else 'a',
               block_size=4096 if mode=='exit231' else 1024,ram_mib=64)
          for mode in MODES for board in ('pc','q35')]
    if selected:
        assert len(selected)==len(set(selected)) and set(selected)<={r['name'] for r in rows}
        rows=[r for r in rows if r['name'] in selected]
    return rows

def plan_for(case):
    if case['mode']=='normal':return None
    return process.process_plan(231,-1) if case['mode']=='exit231' else process.process_plan(60,257)

def program_binding(program,case):
    image=Path(program['path']).read_bytes();parsed=support.elf(runtime.read_receipt(program['linked']))
    code=parsed['sections']['.text']['data'];entry=parsed['symbols']['_start']['value']
    expected=support.stimulus(case['variant']) if case['mode']=='normal' else plan_for(case)
    assert program['plan']==expected and program['variant']==case['variant']
    assert program['entry']==entry==support.CODE+program['entry_offset']
    assert len(image)==program['bytes']==4352 and sha(image)==program['sha256']
    assert code==image[program['entry_offset']:program['entry_offset']+len(code)]
    assert len(code)==program['code_bytes'] and sha(code)==program['code_sha256']
    assert program['code_file_bytes']==program['entry_offset']+len(code)
    assert program['actual_syscall_goal']==(66 if case['mode']=='normal' else 25)
    symbols={n:parsed['symbols'][n]['value'] for n in program['symbols']};assert symbols==program['symbols']
    at=parsed['symbols']['user_plan']['value']-entry;plan=support.syscall_plan_bytes(expected)
    assert code[at:at+len(plan)]==plan
    assert (Path(program['path']).parent/'syscall-plan.bin').read_bytes()==plan
    assert code[symbols['user_syscall']-entry:symbols['user_return']-entry]==b'\x0f\x05'
    assert program['full_stat_records_observed']==(case['mode']!='normal')
    assert len(image[4096:])==256 and sha(image[4096:])==program['data_sha256']
    value=program['nonce']
    for word, in struct.iter_unpack('<Q',image[4096:]):value=(((value<<7)|(value>>57))&support.MASK)^word
    assert value^entry==program['expected_hash'] and program['token']&1
    for name in ('source','object','linked'):runtime.read_receipt(program[name])
    assert json.loads((Path(program['path']).parent/'program.json').read_bytes())==program
    return dict(complete_user_text_bound=True,actual_syscall_plan_bytes=len(plan),syscall_instruction_sites=1,
                actual_goal=program['actual_syscall_goal'],image_sha256=sha(image))

def fixture_binding(fixture,program,case):
    assert fixture['program']==program and fixture['missing_second'] is False
    image=Path(fixture['image']);assert sha(image.read_bytes())==fixture['image_sha256']
    assert json.loads((image.parent/'runtime-fixture.json').read_bytes())==fixture
    assert (image.parent/'init-debugfs-dump.elf').read_bytes()==Path(program['path']).read_bytes()
    for row in fixture['files'].values():
        raw=Path(row['payload_path']).read_bytes();assert len(raw)==row['size'] and sha(raw)==row['sha256']
    return dict(image=identity(image),complete_disk_unchanged=True,full_payloads_reread=True)

def machine_binding(case_dir,case,machine,built,fixture,qemu):
    assert json.loads((case_dir/'machine.json').read_bytes())==machine
    assert machine['returncode']==0 and machine['image']==built['executable']['image'] and machine['readonly_media'] is True
    argv=machine['command'];bus='pci.0' if case['board']=='pc' else 'pcie.0'
    def one(flag):
        assert argv.count(flag)==1;return argv[argv.index(flag)+1]
    assert argv[0]==qemu['wrapper']['path'] and one('-machine')==case['board']
    assert one('-kernel')==built['executable']['image']['path'] and one('-m')=='64M'
    assert one('-accel')=='tcg' and one('-cpu')=='qemu64' and one('-smp')=='1'
    assert one('-D')==str(case_dir/'hardware.log') and one('-d')=='int'
    assert all(flag in argv for flag in ('-nodefaults','-no-user-config','-no-reboot'))
    assert not any(flag in argv for flag in ('-initrd','-drive','-incoming','-loadvm'))
    blocks=[json.loads(argv[i+1]) for i,a in enumerate(argv) if a=='-blockdev']
    assert blocks==[dict(driver='file',filename=fixture['image'],**{'node-name':'ext2-file','read-only':True,'auto-read-only':False}),
                    dict(driver='raw',file='ext2-file',**{'node-name':'ext2','read-only':True,'auto-read-only':False})]
    devices=[argv[i+1] for i,a in enumerate(argv) if a=='-device']
    assert devices==['virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus='+bus+',addr=4',
                     'isa-debugcon,iobase=0xe9,chardev=debug']
    chars=[argv[i+1] for i,a in enumerate(argv) if a=='-chardev']
    assert chars[0]=='file,id=debug,path='+str(case_dir/'debug.log')
    assert re.fullmatch(r'socket,id=qmp,fd=\d+',chars[1]) and one('-mon')=='chardev=qmp,mode=control'
    control=case['mode']=='busy-control'
    if control:assert len(chars)==3 and re.fullmatch(r'socket,id=gdb,fd=\d+',chars[2]) and one('-gdb')=='chardev:gdb' and argv.count('-S')==1
    else:assert len(chars)==2 and '-gdb' not in argv and '-S' not in argv
    expected_args=[qemu['wrapper']['path'],'-machine',case['board'],'-accel','tcg','-cpu','qemu64','-smp','1','-m','64M',
        '-nodefaults','-no-user-config','-display','none','-serial','none','-no-reboot','-kernel',built['executable']['image']['path']]
    expected_args+=sum((['-blockdev',json.dumps(b)] for b in blocks),[])
    expected_args+=['-device',devices[0],'-chardev',chars[0],'-device',devices[1],'-chardev',chars[1],
                    '-mon','chardev=qmp,mode=control','-d','int','-D',str(case_dir/'hardware.log')]
    if control:expected_args+=['-S','-chardev',chars[2],'-gdb','chardev:gdb']
    assert argv==expected_args,'Guest command has unaccounted arguments'
    launch=json.loads((case_dir/'launch.json').read_bytes())
    for name in ('command','readonly_media','image','started_monotonic_ns','timeout_seconds','termination_method'):
        assert launch[name]==machine[name]
    assert launch['dumps']=={} and machine['timeout_seconds']==180
    assert machine['started_monotonic_ns']<machine['stopped_monotonic_ns']<machine['finished_monotonic_ns']
    text=runtime.read_receipt(machine['cpu_registers_snapshot']).decode()
    assert support.cpu_registers(text)==machine['cpu']
    runtime.read_receipt(machine['pic_registers_snapshot'])
    assert (case_dir/'qemu.stdout').read_bytes()==b'' and (case_dir/'qemu.stderr').read_bytes()==b''
    qmp=[json.loads(line) for line in (case_dir/'qmp.jsonl').read_text().splitlines()]
    requests=[r['value'] for r in qmp if r['kind']=='request']
    answers={r['value']['id']:r['value']['return'] for r in qmp if r['kind']=='response' and 'id' in r['value'] and 'return' in r['value']}
    assert [r['id'] for r in requests]==list(range(1,len(requests)+1)) and set(answers)==set(range(1,len(requests)+1))
    assert requests[0]['execute']=='qmp_capabilities' and requests[-1]['execute']=='quit'
    read_pairs=[]
    for request in requests:
        assert request['execute'] in ('qmp_capabilities','query-status','stop','cont','quit','human-monitor-command')
        if request['execute']=='human-monitor-command':
            command=request['arguments']['command-line'];assert command.startswith(('xp /','pmemsave ','info registers','info pic'))
            read_pairs.append((command,answers[request['id']]))
    assert ('info registers',text) in read_pairs
    assert ('info pic',Path(machine['pic_registers_snapshot']['path']).read_bytes().decode()) in read_pairs
    def bind_dump(row):
        observer.saved(row)
        assert (f'pmemsave 0x{row["address"]:x} {row["bytes"]} "{row["file"]["path"]}"',row['monitor_response']) in read_pairs
    for row in machine['dumps'].values():bind_dump(row)
    if control:
        before=machine['before_bridge'];before_text=runtime.read_receipt(before['cpu_registers_snapshot']).decode()
        assert support.cpu_registers(before_text)==before['cpu'] and ('info registers',before_text) in read_pairs
        for name in ('raw','context','user','runtime'):bind_dump(before[name])
        bind_dump(machine['after_injection_context'])
        gdb=[json.loads(line) for line in (case_dir/'gdb.jsonl').read_text().splitlines()]
        actions=[r['payload'] for r in gdb if r['direction']=='request'];s=built['physical_binding']['symbols']
        assert actions==[f'Z1,{s["bridge_call_site"]:x},1','c',f'M{s["system_context"]+119104:x},1:01',f'z1,{s["bridge_call_site"]:x},1','c']
        replies=[r['payload'] for r in gdb if r['direction']=='response']
        assert len(replies)==4 and replies[0]==replies[2]==replies[3]=='OK' and replies[1].startswith(('T05','S05'))
    return dict(exact_guest_command_bound=True,qmp_requests=len(requests),all_saved_dumps_bound_to_qmp=True,
        final_cpu_bound_to_qmp=True,explicit_hardware_control=control,production_text_patch_commands=0)

def run_case(output,case,built,qemu,frozen):
    output.mkdir();row=dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
    try:
        plan=plan_for(case)
        program=support.user_program(output/'program',frozen,case['variant'],plan=plan,observe_fstat=plan is not None)
        fixture=support.make_disk(output/'disk',program,case['block_size'],frozen)
        row.update(program=program,fixture=fixture,disk_before=identity(fixture['image']))
        row['program_binding']=program_binding(program,case);row['fixture_binding']=fixture_binding(fixture,program,case)
        runner=control_runner() if case['mode']=='busy-control' else support.run_machine
        machine=runner(output,case['board'],64,qemu['wrapper']['path'],built,fixture,readonly=True)
        row['machine']=machine
        row['machine_binding']=machine_binding(output,case,machine,built,fixture,qemu)
        if case['mode']=='busy-control':row['observations']=observer.begin_refusal(output,built,fixture,machine)
        else:
            prior=json.loads(runtime.read_receipt(built['baseline']['report']))
            prior_dir=output/'original101';prior_dir.mkdir()
            original_machine=support.run_machine(prior_dir,case['board'],64,qemu['wrapper']['path'],prior,fixture,readonly=True)
            row['baseline']=dict(runtime_report=built['baseline']['report'],image=prior['executable']['image'],machine=original_machine,
                machine_binding=machine_binding(prior_dir,case,original_machine,prior,fixture,qemu))
            original_observation=(support.observe(prior_dir,prior,fixture,original_machine,'positive') if case['mode']=='normal'
                                  else process.observe(prior_dir,prior,fixture,original_machine))
            row['baseline']['observations']=original_observation
            row['observations']=observer.positive(output,built,fixture,machine,case['mode'],prior,original_machine)
        assert identity(fixture['image'])==row['disk_before']
        row.update(status='PASS',disk_unchanged=True)
    except BaseException as error:row['error']=repr(error);raise
    finally:write_json(output/'report.json',row)
    return row

def verify(report,*,rerun_stack=True):
    report=json_value(report)
    assert report['schema']==SCHEMA and report['status']=='PASS'
    assert report['full_linux_acceptance']=='HOLD' and report['task_pair_completion_integrated'] is False
    built=json.loads(runtime.read_receipt(report['runtime_report']));configure(built)
    runtime.verify(built,rerun_stack=rerun_stack)
    assert report['runtime_image']==built['executable']['image'] and report['runner_binding']==runner_binding()
    assert report['qemu']==check_qemu(report['qemu']['wrapper']['path'])
    assert report['source_inputs']==source_inputs(built) and set(report['input_snapshots'])==set(report['source_inputs'])
    for name,row in report['source_inputs'].items():assert runtime.read_receipt(row)==runtime.read_receipt(report['input_snapshots'][name])
    for row in report['tools'].values():runtime.read_receipt(row)
    output=Path(report['output']);assert report['artifact_files']==artifact_files(output)
    assert (output/'derived-control-runner.py').read_text()==control_runner_source()[1]
    cases=expected_cases(report['selected_cases']);assert [r['case'] for r in report['results']]==cases
    with tempfile.TemporaryDirectory(prefix='usercopy-nonblock-saved-') as temp:
        for row in report['results']:
            case=row['case'];case_dir=output/case['name'];assert row['status']=='PASS'
            assert json.loads((case_dir/'report.json').read_bytes())==row
            assert row['runtime_image']==built['executable']['image']
            assert row['program_binding']==program_binding(row['program'],case)
            assert row['fixture_binding']==fixture_binding(row['fixture'],row['program'],case)
            assert identity(row['fixture']['image'])==row['disk_before'] and row['disk_unchanged'] is True
            assert row['program']['created_monotonic_ns']>report['all_inputs_frozen_monotonic_ns']>built['image_frozen_monotonic_ns']
            assert row['program']['frozen_monotonic_ns']==report['all_inputs_frozen_monotonic_ns']
            assert row['machine_binding']==machine_binding(case_dir,case,row['machine'],built,row['fixture'],report['qemu'])
            target=Path(temp)/case['name'];target.mkdir();(target/'debug.log').write_bytes((case_dir/'debug.log').read_bytes())
            if case['mode']=='busy-control':
                assert 'baseline' not in row
                observed=observer.begin_refusal(target,built,row['fixture'],row['machine'])
            else:
                baseline=row['baseline'];assert baseline['runtime_report']==built['baseline']['report']
                prior=json.loads(runtime.read_receipt(baseline['runtime_report']));assert baseline['image']==prior['executable']['image']
                assert baseline['machine_binding']==machine_binding(case_dir/'original101',case,baseline['machine'],prior,row['fixture'],report['qemu'])
                prior_target=target/'original101';prior_target.mkdir()
                (prior_target/'debug.log').write_bytes((case_dir/'original101/debug.log').read_bytes())
                prior_observation=(support.observe(prior_target,prior,row['fixture'],baseline['machine'],'positive') if case['mode']=='normal'
                                   else process.observe(prior_target,prior,row['fixture'],baseline['machine']))
                assert json_value(prior_observation)==baseline['observations']
                observed=observer.positive(target,built,row['fixture'],row['machine'],case['mode'],prior,baseline['machine'])
            assert json_value(observed)==row['observations']
    positives=[r for r in report['results'] if r['case']['mode']!='busy-control']
    controls=[r for r in report['results'] if r['case']['mode']=='busy-control']
    assert report['boots']==len(cases) and report['positive_boots']==len(positives) and report['control_boots']==len(controls)
    assert report['positive_syscalls']==sum(r['observations']['actual_syscalls'] for r in positives)
    assert report['completed_returns']==sum(r['observations']['completed_returns'] for r in positives)
    assert report['control_observed_entries']==len(controls)
    assert report['baseline_boots']==len(positives) and report['total_boots']==len(cases)+len(positives)
    assert report['baseline_syscalls']==sum(r['baseline']['observations']['actual_syscalls'] for r in positives)
    assert report['full_matrix_qualified']==(cases==expected_cases())
    if report['full_matrix_qualified']:assert (report['boots'],report['baseline_boots'],report['total_boots'],report['positive_syscalls'],report['completed_returns'])==(8,6,14,232,228)
    return dict(status='PASS',saved_cases=len(cases),saved_baseline_guests=len(positives),new_guest_executions=0,new_native_host_calls=0,new_compiler_executions=0,
                complete_native_image_readback=True,full_saved_observations_rechecked=True)

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path);parser.add_argument('--qemu',type=Path);parser.add_argument('--output',type=Path)
    parser.add_argument('--case',action='append',dest='cases');parser.add_argument('--verify-report',type=Path)
    args=parser.parse_args(argv)
    if args.verify_report:
        assert not any((args.runtime_report,args.qemu,args.output,args.cases))
        print(json.dumps(verify(json.loads(args.verify_report.read_bytes()))));return
    assert all((args.runtime_report,args.qemu,args.output))
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_report=identity(args.runtime_report),results=[],
        selected_cases=args.cases,full_matrix_qualified=False,default_profile_changed=False,task_pair_completion_integrated=False,
        nonzero_tls_qualified=False,general_full_linux_exit_qualified=False,privileged_host_calls=0,actual_new_compiler_executions=0,
        full_linux_acceptance='HOLD',single_default_runtime_only=True,one_production_image_for_all_cases=True,
        positive_original_observer_unchanged=True,internal_call_counts_directly_traced=False,
        matched_original101_baseline_for_every_positive=True)
    try:
        built=json.loads(runtime.read_receipt(report['runtime_report']));configure(built);runtime.verify(built)
        qemu=check_qemu(args.qemu);sources=source_inputs(built)
        tools={n:identity(fixture_tools.executable(n)) for n in ('as','ld','objdump','mke2fs','debugfs','e2fsck')}
        tools['python']=identity(sys.executable)
        snapshots=source_snapshots(output,sources);(output/'derived-control-runner.py').write_text(control_runner_source()[1])
        frozen=time.monotonic_ns();assert frozen>built['image_frozen_monotonic_ns']
        report.update(runtime_image=built['executable']['image'],qemu=qemu,tools=tools,source_inputs=sources,input_snapshots=snapshots,
                      runner_binding=runner_binding(),all_inputs_frozen_monotonic_ns=frozen)
        write_json(output/'report.json',report)
        for case in expected_cases(args.cases):
            row=run_case(output/case['name'],case,built,qemu,frozen);report['results'].append(row)
            write_json(output/'report.json',report);print(case['name']+' PASS',flush=True)
        assert source_inputs(built)==sources
        positives=[r for r in report['results'] if r['case']['mode']!='busy-control']
        report.update(status='PASS',boots=len(report['results']),positive_boots=len(positives),
            baseline_boots=len(positives),total_boots=len(report['results'])+len(positives),
            baseline_syscalls=sum(r['baseline']['observations']['actual_syscalls'] for r in positives),
            control_boots=len(report['results'])-len(positives),control_observed_entries=len(report['results'])-len(positives),
            positive_syscalls=sum(r['observations']['actual_syscalls'] for r in positives),
            completed_returns=sum(r['observations']['completed_returns'] for r in positives),
            full_matrix_qualified=expected_cases(args.cases)==expected_cases(),artifact_files=artifact_files(output))
        report['saved_replay']=verify(report,rerun_stack=False)
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    print(json.dumps({name:report[name] for name in ('status','boots','positive_syscalls','completed_returns','full_matrix_qualified')}))

if __name__=='__main__':main()
