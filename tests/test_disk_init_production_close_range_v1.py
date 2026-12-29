#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise actual default101 close_range and expose its missing execve route."""
from __future__ import annotations
import argparse,copy,gc,json,secrets,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Default close_range observation requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_runtime_support as support
import disk_init_production_close_range_v1_support as oracle
import test_disk_init_owned_stat_runtime as common
import test_disk_init_runtime as ordinary
import disk_init_pmm_observer as pmm
import ext2_fixture_support as fixture_tools
from test_x86_virtio_blk_legacy import artifact_manifest,command,executable
SCHEMA='heptakernel.disk-init-production-close-range.v1'
QEMU_SHA256='fa552a45c337a88fe71e1e1af9ebace875f30e88685a6986d9406c92efaf44cb'
sha,identity,write_json=support.sha,support.identity,support.write_json

def source_paths():
    return set(ordinary.source_paths())|{Path(__file__).resolve(),Path(oracle.__file__).resolve()}

def verify_identities(report):
    for group in ('source_inputs','tools'):
        for row in report[group].values():assert identity(row['path'])==row,('changed',row['path'])
    for key in ('runtime_report','runtime_image'):assert identity(report[key]['path'])==report[key]
    assert report['tools']['qemu']['sha256']==QEMU_SHA256
    assert report['scope']==dict(default_close_range_adopted=True,default_execve_adopted=False,
        successful_default_execs=0,execve_enosys_observed=True,all_linux_acceptance='HOLD')
    if 'artifact_manifest' in report:
        receipt=report['artifact_manifest'];path=Path(receipt['path'])
        assert path.parent==Path(report['output'])
        raw=path.read_bytes();assert sha(raw)==receipt['sha256']
        manifest=json.loads(raw);assert len(manifest)==receipt['files']
        for name,row in manifest.items():
            artifact=path.parent/name
            assert artifact.is_relative_to(path.parent) and not artifact.is_symlink()
            data=artifact.read_bytes()
            assert dict(bytes=len(data),sha256=sha(data))==row,('changed artifact',name)
    for case in report['results']:
        program=case['program']
        assert identity(program['path'])=={key:program[key] for key in ('path','bytes','sha256')}
        for name in ('source','object','linked','syscall_plan','pathname_inputs'):assert identity(program[name]['path'])==program[name]
        assert sha(Path(case['fixture']['image']).read_bytes())==case['disk_before_sha256']==case['disk_after_sha256']
        if case['module'] is not None:assert identity(case['module']['path'])==case['module']

def observe(output,built,fixture,machine,module=None):
    result=common.observe(output,built,fixture,machine,module,memory_oracle=oracle,qualify_metadata=False)
    _,get=common.memory_reader(machine,built['physical_binding']['symbols'])
    support.compare(get('system_context',122880)[81920:],bytes(40960),'unused vector/RWF scratch')
    _,_,_,expected=common.predictions(machine,built['physical_binding']['symbols'],fixture,memory_oracle=oracle)
    rows=expected['rows'];data=b''.join(Path(machine['dumps']['allocated-user-data'+str(i)]['file']['path']).read_bytes() for i in range(4))
    summaries=[]
    for row in rows:
        at=support.RESULT_OFFSET+160*row['index'];actual=data[at:at+160]
        support.compare(actual,row['registers'],'actual complete CPL3 return '+row['label'])
        summaries.append(dict(index=row['index'],label=row['label'],number=row['number'],full_number=row['full_number'],
            result=row['signed_result'],actual_registers_hex=actual.hex(),range_call=row['range_call'],execve_call=row['execve_call'],
            descriptor_flags_before=row['descriptor_flags_before'],descriptor_flags_after=row['descriptor_flags_after'],
            state_before_sha256=sha(row['state_before']),state_after_sha256=sha(row['state_after'])))
    ranges=[r for r in rows if r['range_call']];execs=[r for r in rows if r['execve_call']]
    assert len(rows)==41 and len(ranges)==7 and len(execs)==2
    assert all(r['signed_result']==-38 and r['state_before']==r['state_after'] for r in execs)
    result.update(range_calls=len(ranges),successful_ranges=sum(r['signed_result']==0 for r in ranges),
        rejected_ranges=sum(r['signed_result']==-22 for r in ranges),execve_calls=len(execs),execve_enosys_returns=len(execs),
        default_execve_adopted=False,successful_execs=0,default_close_range_adopted=True,
        descriptor_alias_cursor_and_reuse_verified=True,failed_exec_descriptor_state_retained=True,
        expected_exec_failure_is_known_default_ENOSYS=True,
        complete_per_call_kernel_state_observed=False,full_linux_acceptance='HOLD')
    write_json(Path(output)/'close-range-calls.json',summaries)
    write_json(Path(output)/'observations.json',result)
    return result

def run_case(output,case,args,built,frozen):
    output.mkdir();report=dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
    def save():write_json(output/'report.json',report)
    try:
        program=oracle.user_program(output/'program',frozen,case['variant'])
        fixture=support.make_disk(output/'disk',program,case['block_size'],frozen)
        before=Path(fixture['image']).read_bytes();module=None
        if case['module_bytes']:
            module=output/'module.bin';module.write_bytes(secrets.token_bytes(case['module_bytes']))
        report.update(program=program,fixture=fixture,module=identity(module) if module else None,
            disk_before_sha256=sha(before),program_created_after_runtime_and_observer_freeze=True);save()
        machine=support.run_machine(output,case['board'],case['ram_mib'],args.qemu,built,fixture,module=module,
            timeout=300,frame_dumper=common.frame_dumper(fixture,memory_oracle=oracle))
        report['machine']=machine;save()
        observed=observe(output,built,fixture,machine,module)
        after=Path(fixture['image']).read_bytes();assert after==before
        report.update(status='PASS',observations=observed,disk_after_sha256=sha(after),
            disk_unchanged=True,external_qmp_quit=True,guest_memory_or_register_mutation=False)
    except BaseException as error:report.update(error=repr(error));raise
    finally:save()
    return report

def prepare(output):
    output.mkdir(parents=True,exist_ok=False);frozen=time.monotonic_ns()
    initial=pmm.reference.reference([(0,64*1024*1024,1,1)],[],kernel_start=0x100000,kernel_end=0x300000)
    claimed=pmm.claim_reference.reference(initial);results=[]
    for variant in 'abcd':
        directory=output/variant;directory.mkdir();program=oracle.user_program(directory/'program',frozen,variant);files={}
        for name,size,stride in (('alpha',2399,37),('beta',3073,43)):
            path=directory/(name+'.bin');path.write_bytes(bytes((i*stride+17)&255 for i in range(size)))
            files['/vfs/'+name+'.bin']=dict(payload_path=str(path),size=size,sha256=sha(path.read_bytes()))
        expected=oracle.expected(dict(program=program,files=files),initial,claimed)
        results.append(dict(variant=variant,code_bytes=program['code_bytes'],planned_calls=len(expected['rows']),
            expected=[dict(label=r['label'],result=r['signed_result']) for r in expected['rows']]))
    report=dict(status='PASS',guest_executions=0,default_execve_adopted=False,results=results)
    write_json(output/'report.json',report);print(json.dumps(report))

def stage_replay_logs(case,directory):
    command=case['machine']['command']
    hardware=Path(command[command.index('-D')+1])
    debug_rows=[value for value in command if value.startswith('file,id=debug,path=')]
    assert len(debug_rows)==1
    debug=Path(debug_rows[0].split('path=',1)[1])
    for name,path in (('debug.log',debug),('hardware.log',hardware)):
        (directory/name).write_bytes(path.read_bytes())

def replay(report_path,output,controls=False):
    report=json.loads(report_path.read_bytes());assert report['schema']==SCHEMA and report['status']=='PASS'
    assert 'artifact_manifest' in report
    verify_identities(report);built=support.runtime.verify_runtime(Path(report['runtime_report']['path']))
    assert built['native']['linked_object_count']==101
    output.mkdir(parents=True,exist_ok=False);results=[]
    for case in report['results']:
        directory=output/case['case']['name'];directory.mkdir();stage_replay_logs(case,directory)
        module=Path(case['module']['path']) if case['module'] else None
        observed=observe(directory,built,case['fixture'],case['machine'],module)
        assert json.loads(json.dumps(observed,sort_keys=True))==case['observations'];results.append(dict(case=case['case']['name'],status='PASS'))
    detected=[]
    if controls:
        bad=copy.deepcopy(report);bad['scope']['default_execve_adopted']=True
        try:verify_identities(bad)
        except AssertionError:detected.append('false-default-exec-adoption')
        else:raise AssertionError('scope control accepted')
        for label,offset in [('return-rax',support.RESULT_OFFSET+112),('return-r15',support.RESULT_OFFSET)]:
            case=report['results'][0];machine=copy.deepcopy(case['machine'])
            key='allocated-user-data0';row=machine['dumps'][key]
            raw=bytearray(Path(row['file']['path']).read_bytes());raw[offset]^=1
            path=output/(label+'.bin');path.write_bytes(raw);row['file']=identity(path)
            directory=output/label;directory.mkdir();stage_replay_logs(case,directory)
            try:observe(directory,built,case['fixture'],machine,None)
            except AssertionError:detected.append(label)
            else:raise AssertionError('raw return control accepted')
        assert len(detected)==3
    verify_identities(report)
    saved=dict(schema=SCHEMA+'.saved-replay',status='PASS',source_report=identity(report_path),
        results=results,controls_detected=detected,reexecuted_guests=0,
        full_original_runtime_verifier_used=True,complete_saved_memory_replayed=True,
        default_execve_adopted=False,full_linux_acceptance='HOLD')
    write_json(output/'report.json',saved);print(json.dumps(saved));return saved

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','qemu','replay-report'):p.add_argument('--'+name,type=Path)
    p.add_argument('--output',required=True,type=Path);p.add_argument('--prepare-only',action='store_true')
    p.add_argument('--smoke',action='store_true');p.add_argument('--controls',action='store_true');args=p.parse_args()
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    if args.replay_report:
        assert not args.prepare_only and not args.smoke and args.runtime_report is None and args.qemu is None
        replay(args.replay_report,args.output,args.controls);return
    if args.prepare_only:
        assert args.runtime_report is None and args.qemu is None and not args.smoke and not args.controls
        prepare(args.output);return
    assert args.runtime_report and args.qemu and not args.controls
    built=support.runtime.verify_runtime(args.runtime_report)
    assert built['status']=='BUILT' and built['runtime_qualified'] is False
    assert built['native']['linked_object_count']==101
    count=built['native']['linked_object_count']
    built={key:built[key] for key in ('executable','physical_binding','image_frozen_monotonic_ns','artifact_manifest')}
    gc.collect();output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_report=identity(args.runtime_report),
        runtime_image=built['executable']['image'],results=[],runtime_qualified=False,development_filtered=args.smoke,
        source_inputs={},tools={},one_runtime_image_for_all_cases=True,
        scope=dict(default_close_range_adopted=True,default_execve_adopted=False,successful_default_execs=0,
            execve_enosys_observed=True,all_linux_acceptance='HOLD'),
        live_guest_memory_modified=False,external_readonly_qmp_observation=True,privileged_host_executions=0,
        runtime_test_oracle=False,runtime_syscall_quota=False,retained_old_pinned_QEMU_gate_claimed=False)
    def save():write_json(output/'report.json',report)
    try:
        sources={str(path.relative_to(ROOT)):identity(path) for path in sorted(source_paths())}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        tools={name:identity(executable(name)) for name in ('as','ld','objdump')}
        tools.update(python=identity(Path(sys.executable).resolve()),qemu=identity(args.qemu))
        for name in ('mke2fs','debugfs','e2fsck'):tools[name]=identity(fixture_tools.executable(name))
        assert tools['qemu']['sha256']==QEMU_SHA256
        commands=[];version=command(output,'qemu-version',[args.qemu,'--version'],commands).decode()
        frozen=time.monotonic_ns();assert frozen>built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources,tools=tools,commands=commands,qemu_version=version,
            all_inputs_frozen_monotonic_ns=frozen,native_object_count=count);save()
        cases=[dict(name=board+'-'+variant,board=board,variant=variant,ram_mib=64 if variant in 'ac' else 32,
            block_size=1024 if variant in 'ac' else 4096,module_bytes=0 if variant in 'ac' else 1024)
            for board in ('pc','q35') for variant in 'abcd']
        if args.smoke:cases=cases[:1]
        for case in cases:report['results'].append(run_case(output/case['name'],case,args,built,frozen));save()
        verify_identities(report)
        observations=[case['observations'] for case in report['results']]
        totals={key:sum(row[key] for row in observations) for key in
            ('actual_syscalls','completed_returns','range_calls','successful_ranges','rejected_ranges','execve_calls','execve_enosys_returns')}
        assert totals['actual_syscalls']==totals['completed_returns']==41*len(cases)
        assert totals['range_calls']==7*len(cases) and totals['execve_enosys_returns']==2*len(cases)
        if not args.smoke:assert len(cases)==8
        support.runtime.verify_runtime(args.runtime_report)
        report.update(status='PASS',default_close_range_qualified=not args.smoke,boots=len(cases),**totals,
            artifact_manifest=artifact_manifest(output),full_original_runtime_verifier_used=True)
        verify_identities(report)
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:save()
    print(json.dumps({key:report.get(key) for key in ('status','boots','actual_syscalls','range_calls','execve_enosys_returns','scope')}))

if __name__=='__main__':main()
