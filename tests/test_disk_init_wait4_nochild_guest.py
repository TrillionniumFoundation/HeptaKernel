#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run real syscall61 and retained syscall workloads on the new default graph.

This consumer accepts only the separately qualified 102-object image schema.
It constructs a new observer view from that report's actual physical/image
bindings. It never edits an old101 report or passes off old guest observations
as execution of the new callback target.
"""
from __future__ import annotations
import argparse
import collections
import hashlib
import importlib
import inspect
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sys
import time
from types import SimpleNamespace

if sys.flags.optimize or not __debug__:
    raise SystemExit('Wait4 guest qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_wait4_nochild_runtime as image_owner
import disk_init_wait4_nochild_guest_sources as guest_sources
require,same,identity,sha=image_owner.require,image_owner.same,image_owner.identity,image_owner.sha
SCHEMA='heptakernel.disk-init-wait4-nochild-default102-guest.v1'
PINS=ROOT/'compatibility/disk-init-wait4-nochild-guest-source-pins.json'
QEMU_SHA='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
QEMU_WRAPPER_SHA='ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6'
FAMILIES=('test_disk_init_runtime','test_disk_init_anon_runtime','test_disk_init_mprotect_runtime',
          'test_disk_init_usercopy_runtime','test_disk_init_owned_pio_runtime','test_disk_init_owned_iovec_runtime',
          'test_disk_init_owned_piov_runtime','test_disk_init_owned_piov2_runtime','test_disk_init_owned_fstat_runtime',
          'test_disk_init_owned_stat_runtime','test_disk_init_owned_open_runtime','test_disk_init_owned_fionread_runtime',
          'test_disk_init_path_stat_runtime','test_disk_init_newfstatat_runtime')
HOST_TOOL_KEYS=(('python3','python'),('as','as'),('ld','ld'),('objdump','objdump'))
E2FS_TOOLS=('mke2fs','debugfs','e2fsck')


def import_observers():
    global support,wait4_oracle,guest_author,process_observer
    support=importlib.import_module('disk_init_runtime_support')
    wait4_oracle=importlib.import_module('disk_init_wait4_nochild_guest_oracle')
    guest_author=importlib.import_module('author_disk_init_wait4_nochild_guest')
    process_observer=importlib.import_module('test_disk_init_process')
    modules={name:importlib.import_module(name) for name in FAMILIES}
    require(wait4_oracle.original is support,'Wait4 observer rebound the original runtime helper')
    guest_author.check()
    return modules


def tools_binding(qualification_path,qemu,qemu_binary):
    qraw=Path(qualification_path).read_bytes();qualification=json.loads(qraw)
    require(qualification['schema']=='heptakernel.ai395-matrix-runtime-tool-qualification.v1' and
            qualification['status']=='PASS_CURRENT_TOOL_BINDINGS','Tool qualification differs')
    require(qualification['qemu_manifest_files']==len(qualification['qemu_complete_bindings'])==169,
            'Expected the complete original QEMU runtime')
    same(identity(qemu),qualification['qemu_wrapper'],'Actual QEMU wrapper differs')
    same(identity(qemu_binary),qualification['qemu_binary'],'Actual QEMU executable differs')
    require(qualification['qemu_wrapper']['sha256']==QEMU_WRAPPER_SHA and
            qualification['qemu_binary']['sha256']==QEMU_SHA,'Qualified QEMU pin differs')
    manifest_raw=image_owner.read_receipt(qualification['qemu_manifest']);manifest=json.loads(manifest_raw)
    receipt_raw=image_owner.read_receipt(qualification['qemu_bundle_receipt']);receipt=json.loads(receipt_raw)
    same(receipt,qualification['qemu_receipt_content'],'QEMU bundle receipt changed')
    require(manifest['schema']=='heptakernel.qualified-qemu-runtime.v1' and manifest['qemu_sha256']==QEMU_SHA and
            manifest['wrapper_sha256']==QEMU_WRAPPER_SHA and len(manifest['files'])==169,'QEMU runtime manifest differs')
    runtime_root=Path(qemu).resolve().parent
    bound=[]
    for row in manifest['files']:
        relative=Path(row['path']);require(not relative.is_absolute() and '..' not in relative.parts,'QEMU manifest path escaped')
        path=runtime_root/relative;require(path.is_file() and not path.is_symlink(),'QEMU captured file is missing')
        actual=identity(path);require(actual['bytes']==row['bytes'] and actual['sha256']==row['sha256'],
                                     'Complete QEMU tool binding changed: '+str(relative))
        bound.append(actual)
    same(bound,qualification['qemu_complete_bindings'],'169 complete QEMU bindings differ')
    e2fs={name:identity(row['tool']['path']) for name,row in qualification['e2fs'].items()}
    same(e2fs,{name:row['tool'] for name,row in qualification['e2fs'].items()},'e2fs fixture tools changed')
    dependencies={name:identity(name) for name in qualification['e2fs_dependencies']}
    same(dependencies,qualification['e2fs_dependencies'],'e2fs shared dependencies changed')
    require(Path(qualification_path).read_bytes()==qraw,'Tool report changed during complete read')
    return dict(qualification=identity(qualification_path),qemu_wrapper=identity(qemu),qemu_binary=identity(qemu_binary),
        manifest=identity(qualification['qemu_manifest']['path']),bundle_receipt=identity(qualification['qemu_bundle_receipt']['path']),
        qemu_files=bound,e2fs=e2fs,e2fs_dependencies=dependencies,qemu_payloads_fully_reread=169,
        archived_tar_payload_reread=False,guest_executions=0)


def qualified_guest_environment(image,qualified_tools):
    """Select only recorded tools, including portable fixture-tool wrappers.

    The image's Python wins over any system alias; the fixture wrappers precede
    system binutils directories.  Every command name must resolve to its exact
    qualified file.  A conflicting alias fails instead of silently selecting
    another executable or falling back to the caller's PATH.
    """
    require(set(qualified_tools['e2fs'])==set(E2FS_TOOLS),'Fixture tool inventory differs')
    host={name:image['tools'][key] for name,key in HOST_TOOL_KEYS}
    expected=dict(host,**qualified_tools['e2fs'])
    for row in expected.values():image_owner.read_receipt(row)
    ordered=[host['python3'],*(qualified_tools['e2fs'][name] for name in E2FS_TOOLS),
             *(host[name] for name,_ in HOST_TOOL_KEYS if name!='python3')]
    directories=[]
    for row in ordered:
        directory=str(Path(row['path']).parent)
        require(os.pathsep not in directory,'Qualified tool directory cannot be represented in PATH')
        if directory not in directories:directories.append(directory)
    environment=dict(PATH=os.pathsep.join(directories),LC_ALL='C',MKE2FS_CONFIG='/dev/null')
    for name,row in expected.items():
        selected=shutil.which(name,path=environment['PATH'])
        require(selected is not None,'Qualified guest command is missing: '+name)
        same(identity(selected),row,'Qualified guest command is shadowed or changed: '+name)
    return dict(environment=environment,host_tools=host,executables=expected)


def active_guest_environment(image,qualified_tools,expected):
    same(qualified_guest_environment(image,qualified_tools),expected,
         'Qualified guest tool selection changed')
    same({key:os.environ.get(key) for key in expected['environment']},expected['environment'],
         'Active guest tool environment changed')


def image_view(report,path):
    require(report['schema']==image_owner.SCHEMA and report['status']=='LINKED','Wrong image qualification schema')
    require(report['linked_object_count']==102 and report['preserved_object_count']==101 and report['appended_object_count']==1,
            'Guest image must preserve101 and append the single new caller')
    proof=report['static_proofs'];symbols=proof['physical_binding']['symbols']
    require(proof['syscall_stack']['status']==proof['fault_stack']['status']==proof['callback_dispatch_stack']['status']=='PASS',
            'A complete static image proof is missing')
    require(proof['syscall_stack']['callback']['bridge_export']==image_owner.EXPORT and
            symbols['system_context_end']-symbols['system_context']==122880 and
            symbols['frame_bridge_context']-symbols['system_context']==65600,
            'The actual guest callback target or root geometry changed')
    return dict(schema='heptakernel.disk-init-wait4-nochild-guest-image-view.v1',
        source_image_report=identity(path),native_object_count=102,preserved_object_count=101,
        selected_callback=image_owner.EXPORT,physical_binding=proof['physical_binding'],
        executable={key:report[key] for key in ('linked','image','executable_binding')},
        image_frozen_monotonic_ns=time.monotonic_ns(),default_runtime_integrated=False,
        source_report_is_unchanged_original101=False)


def source_binding(image,modules,domains=None):
    pins=json.loads(PINS.read_bytes());require(pins['commit']=='0956416dfd9789696ed1ccac06ba23f29cd96f2f',
                                            'Original guest source cohort differs')
    result=dict(image['source_inputs'])
    if domains is not None:
        domains.verify()
        for rows in (domains.baseline_inputs,domains.observer_inputs,domains.adapter_inputs):
            result.update((row['path'],row) for row in rows.values())
    for module in (() if domains is not None else tuple(sys.modules.values())):
        filename=getattr(module,'__file__',None)
        if not filename:continue
        path=Path(filename).resolve()
        if not path.is_file() or not (path.is_relative_to(ROOT) or path.is_relative_to(image_owner.BASELINE_ROOT)):
            continue
        root=ROOT if path.is_relative_to(ROOT) else image_owner.BASELINE_ROOT
        name=path.relative_to(root).as_posix()
        if name in pins['files']:
            row=pins['files'][name];data=path.read_bytes()
            require(len(data)==row['bytes'] and sha(data)==row['sha256'] and
                    hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()==row['gitblob'],
                    'Pinned original observer/model changed: '+name)
        elif str(path) in image['source_inputs']:
            same(identity(path),image['source_inputs'][str(path)],'Retained default source differs')
        else:
            require('wait4_nochild' in name or name in guest_sources.ADAPTERS,
                    'Unpinned original observer import: '+name)
        result[str(path)]=identity(path)
    for path in (Path(__file__).resolve(),PINS,support.disk.USER_PROGRAM_TEMPLATE):result[str(path)]=identity(path)
    derivations={name:dict(module=identity(module.__file__),
        run_case_sha256=sha(inspect.getsource(module.run_case).encode()),
        original_run_case_called_directly=True) for name,module in modules.items()}
    derivations['test_disk_init_process']=dict(module=identity(process_observer.__file__),
        process_plan_sha256=sha(inspect.getsource(process_observer.process_plan).encode()),
        observe_sha256=sha(inspect.getsource(process_observer.observe).encode()),original_functions_called_directly=True)
    return dict(sorted(result.items())),derivations


def case_inventory():
    rows=[]
    for index,name in enumerate(wait4_oracle.plans()):
        variant='a' if index%2==0 else 'b'
        rows.append(dict(name='wait4-'+name,kind='wait4',wait4_case=name,board='pc' if index%2==0 else 'q35',
                         variant=variant,block_size=1024 if variant=='a' else 4096,ram_mib=64,module_bytes=0))
    for family in FAMILIES:
        for board,variant,block in (('pc','a',1024),('q35','b',4096)):
            rows.append(dict(name=family.removeprefix('test_')+'-'+board+'-'+variant,kind='regression',
                module=family,board=board,variant=variant,block_size=block,ram_mib=64,
                module_bytes=0 if family in ('test_disk_init_path_stat_runtime','test_disk_init_newfstatat_runtime')
                else 1024 if variant=='b' else 0))
    for board in ('pc','q35'):
        for number,status in ((60,0),(60,257),(231,-1)):
            variant='a' if number==60 else 'b'
            rows.append(dict(name=f'process-{board}-{number}-{status}',kind='process',board=board,variant=variant,
                number=number,exit_status=status,block_size=1024 if variant=='a' else 4096,ram_mib=64,module_bytes=0))
    require(len(rows)==41 and len({r['name'] for r in rows})==41,'Guest campaign inventory differs')
    return rows


def run_wait4_case(output,case,args,built,frozen):
    output.mkdir();report=dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
    try:
        program=support.user_program(output/'program',frozen,case['variant'],plan=wait4_oracle.plans()[case['wait4_case']])
        program.update(wait4_case=case['wait4_case'],completion='guest-owned pause loop; no kernel completion service')
        support.write_json(output/'program/program.json',program)
        fixture=support.make_disk(output/'disk',program,case['block_size'],frozen)
        before=Path(fixture['image']).read_bytes();report.update(program=program,fixture=fixture,disk_before_sha256=sha(before))
        support.write_json(output/'report.json',report)
        machine=support.run_machine(output,case['board'],case['ram_mib'],args.qemu,built,fixture,timeout=300)
        report['machine']=machine;support.write_json(output/'report.json',report)
        observed=wait4_oracle.observe(output,built,fixture,machine,'positive')
        extra=wait4_oracle.extra_observations(output,built,fixture,machine,observed)
        require(Path(fixture['image']).read_bytes()==before,'Wait4 backing disk changed')
        report.update(status='PASS',observations=observed,wait4_observations=extra,disk_unchanged=True,
                      disk_after_sha256=sha(before),external_qmp_observation_stop_and_quit=True)
    except BaseException as error:report['error']=repr(error);raise
    finally:support.write_json(output/'report.json',report)
    return report


def run_process_case(output,case,args,built,frozen):
    output.mkdir();report=dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
    try:
        program=support.user_program(output/'program',frozen,case['variant'],
            plan=process_observer.process_plan(case['number'],case['exit_status']),observe_fstat=True)
        fixture=support.make_disk(output/'disk',program,case['block_size'],frozen)
        before=Path(fixture['image']).read_bytes();report.update(program=program,fixture=fixture,disk_before_sha256=sha(before))
        support.write_json(output/'report.json',report)
        machine=support.run_machine(output,case['board'],case['ram_mib'],args.qemu,built,fixture)
        report['machine']=machine;support.write_json(output/'report.json',report)
        observed=process_observer.observe(output,built,fixture,machine)
        require(Path(fixture['image']).read_bytes()==before,'Process backing disk changed')
        report.update(status='PASS',observations=observed,disk_unchanged=True,disk_after_sha256=sha(before))
    except BaseException as error:report['error']=repr(error);raise
    finally:support.write_json(output/'report.json',report)
    return report


def launch_binding(row,built,qemu):
    machine=row['machine'];command=machine['command'];case=row['case']
    require(machine['returncode']==0 and command[0]==str(qemu),'Actual guest process did not complete with qualified QEMU')
    require(command.count('-kernel')==1 and command[command.index('-kernel')+1]==built['executable']['image']['path'],
            'Actual launched image differs from separately verified102 image')
    require(command[command.index('-machine')+1]==case['board'] and command[command.index('-accel')+1]=='tcg' and
            command[command.index('-smp')+1]=='1' and command[command.index('-m')+1]=='64M','Actual guest machine differs')
    require(machine['image']==built['executable']['image'],'Machine image receipt differs')
    for forbidden in ('-loadvm','-incoming','-snapshot','-append'):
        require(forbidden not in command,'Unexpected guest state injection')
    require(not any('debug-exit' in argument for argument in command),'Guest exit oracle device is forbidden')
    for receipt in machine['dumps'].values():
        content=image_owner.read_receipt(receipt['file']);require(len(content)==receipt['bytes'],'Guest dump length differs')
    require(machine['started_monotonic_ns']>=row['program']['created_monotonic_ns'] and
            machine['finished_monotonic_ns']>machine['started_monotonic_ns'],'Actual guest ordering differs')
    journal=journal_binding(Path(machine['cpu_registers_snapshot']['path']).parent,machine,
                            built['physical_binding']['symbols'])
    return dict(qemu_command=command,image=built['executable']['image'],qemu_returncode=0,
        captured_kernel_memory_sha256=machine['dumps']['kernel-memory']['file']['sha256'],
        actual_syscalls=row['observations']['actual_syscalls'],completed_returns=row['observations']['completed_returns'],
        qmp_stop_dump_quit=True,guest_memory_mutation_by_observer=False,qmp_journal=journal)


def prediction_dump_binding(directory,machine,symbols):
    """Bind the original observer's four loader snapshots before live polling."""
    root=directory/'user-memory-prediction';path=root/'prediction.json'
    if not root.exists():
        require(machine['stopped_reason']!='user-owned-pause-loop','Missing live-user prediction snapshots')
        return [],None
    require(root.resolve()==root and path.is_file() and not path.is_symlink(),
            'Prediction source path escaped')
    prediction=json.loads(path.read_bytes())
    require(set(prediction)=={'physical_pages','inputs','from_actual_loader_records_and_independent_allocator',
                             'from_native_claim_receipt','physical_frame_contents_used_for_prediction'} and
            prediction['from_actual_loader_records_and_independent_allocator'] is True and
            prediction['from_native_claim_receipt'] is False and
            prediction['physical_frame_contents_used_for_prediction'] is False,
            'Original prediction premise differs')
    # This order is the unchanged predict_live_user_pages loop, whose source
    # is already part of the pinned original observer cohort.
    ranges=(('low-memory',0,1048576),
            ('extra-metadata',symbols['__kernel_end'],0x5df000-symbols['__kernel_end']),
            ('boot-request',symbols['boot_request'],32),('boot-work',symbols['boot_work'],16384))
    require(set(prediction['inputs'])=={name for name,_,_ in ranges},'Prediction dump inventory differs')
    records=[];payloads={}
    for name,address,size in ranges:
        row=prediction['inputs'][name];target=root/(name+'.bin')
        require(set(row)=={'address','bytes','file','monitor_response'} and
                type(row['address']) is int and row['address']==address and
                type(row['bytes']) is int and row['bytes']==size and
                row['file']['path']==str(target) and target.resolve()==target and
                row['monitor_response']=='','Prediction dump binding differs: '+name)
        content=image_owner.read_receipt(row['file'])
        require(len(content)==size,'Prediction dump size differs: '+name)
        payloads[name]=content;records.append(row)
    predicted=support.pmm_observer.predict_user_pages(payloads['low-memory'],payloads['extra-metadata'],
        payloads['boot-request'],payloads['boot-work'],symbols)
    same(prediction['physical_pages'],predicted,'Saved live-user prediction differs from the original model')
    same(machine['user_memory_dump_prediction']['physical_pages'],predicted,
         'Live-user and stopped-machine page predictions differ')
    return records,dict(report=identity(path),inputs=prediction['inputs'],physical_pages=predicted,
                        original_loader_model_reexecuted=True,physical_frame_contents_used_for_prediction=False)


def journal_binding(directory,machine,symbols):
    rows=[json.loads(line) for line in (directory/'qmp.jsonl').read_text().splitlines()]
    require(rows and rows[0]['kind']=='greeting' and 'QMP' in rows[0]['value'],'Missing real QMP greeting')
    requests={};replies={};commands=[];human={};last_time=0
    for row in rows:
        require(type(row['monotonic_ns']) is int and row['monotonic_ns']>=last_time,'QMP journal time went backwards')
        last_time=row['monotonic_ns'];value=row['value']
        if row['kind']=='greeting':continue
        if row['kind']=='request':
            number=value['id'];require(number not in requests and number==len(requests)+1,'QMP request sequence differs')
            execute=value['execute'];require(execute in ('qmp_capabilities','human-monitor-command','stop','cont','query-status','quit'),
                                             'QMP operation could change guest input state')
            requests[number]=value;commands.append(execute)
            if execute=='human-monitor-command':
                text=value['arguments']['command-line']
                require(text in ('info registers','info pic') or re.fullmatch(r'xp /[0-9]+gx 0x[0-9a-f]+',text) or
                        re.fullmatch(r'pmemsave 0x[0-9a-f]+ [0-9]+ "[^"\n]+"',text),'Unexpected HMP mutation')
                human[number]=text
        elif row['kind']=='response':
            if 'event' in value:continue
            number=value['id'];require(number in requests and number not in replies and 'return' in value and 'error' not in value,
                                       'Missing, duplicate or failed QMP reply')
            replies[number]=value['return']
        else:raise ValueError('Unexpected QMP journal record')
    require(set(requests)==set(replies) and commands[0]=='qmp_capabilities' and commands[-1]=='quit' and
            'stop' in commands and 'query-status' in commands,'Incomplete QMP stop/dump/quit journal')
    prediction,prediction_binding=prediction_dump_binding(directory,machine,symbols)
    command=lambda row:f'pmemsave 0x{row["address"]:x} {row["bytes"]} "{row["file"]["path"]}"'
    preceding=[command(row) for row in prediction]
    final={command(row):row for row in machine['dumps'].values()}
    require(len(final)==len(machine['dumps']) and not set(preceding)&set(final),'Duplicate physical dump binding')
    observed=[(number,text) for number,text in human.items() if text.startswith('pmemsave ')]
    require([text for _,text in observed[:len(preceding)]]==preceding,
            'Original prediction dump order differs')
    if preceding:
        numbers=[number for number,_ in observed[:len(preceding)]]
        require(numbers==list(range(numbers[0],numbers[0]+4)),'Original prediction requests are not consecutive')
    trailing=[text for _,text in observed[len(preceding):]]
    require(set(trailing)==set(final) and len(trailing)==len(final),'Actual physical dump inventory differs')
    bound={**dict(zip(preceding,prediction,strict=True)),**final}
    for number,text in observed:
        same(replies[number],bound[text]['monitor_response'],'Physical dump reply differs from its receipt')
    for text,key in (('info registers','cpu_registers_snapshot'),('info pic','pic_registers_snapshot')):
        selected=[number for number,value in human.items() if value==text];require(selected,'Missing actual CPU/PIC observation')
        same(replies[selected[-1]].encode(),image_owner.read_receipt(machine[key]),'Saved CPU/PIC bytes differ from QMP')
    stopped=[replies[number] for number,value in requests.items() if value['execute']=='query-status']
    require(stopped and stopped[-1]['running'] is False,'Guest was not actually stopped for observation')
    return dict(journal=identity(directory/'qmp.jsonl'),requests=len(requests),complete_replies=len(replies),
                memory_dump_requests=len(observed),prediction_memory_dump_requests=len(prediction),
                final_memory_dump_requests=len(final),prediction=prediction_binding,
                read_only_memory_commands=True,stop_resume_quit_only_control=True)


def artifact_manifest(output):
    return {str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path!=output/'report.json' and path!=output/'progress.json'}


def compare_saved_observation(case,observed,saved,source_directory,review_directory):
    """Bind the three original derived scratch outputs at their new paths.

    Original observers write these files into the supplied review directory.
    Their complete bytes and all other observation fields must remain equal;
    this does not rewrite either original reports or the replayed observation.
    """
    names={'test_disk_init_owned_iovec_runtime':'expected-iovec-scratch.bin',
           'test_disk_init_owned_piov_runtime':'expected-piov-scratch.bin',
           'test_disk_init_owned_piov2_runtime':'expected-piov2-scratch.bin'}
    comparable=dict(observed);bindings=[];filename=names.get(case.get('module'))
    if filename is not None:
        source_directory,review_directory=Path(source_directory),Path(review_directory)
        require(source_directory.resolve()==source_directory and review_directory.resolve()==review_directory and
                not source_directory.is_relative_to(review_directory) and
                not review_directory.is_relative_to(source_directory),'Derived output directories overlap or escape')
        key='expected_vector_scratch';original=saved.get(key);replayed=observed.get(key)
        require(type(original) is dict and type(replayed) is dict and
                set(original)==set(replayed)=={'path','bytes','sha256'},'Derived scratch receipt differs')
        require(original['path']==str(source_directory/filename) and
                replayed['path']==str(review_directory/filename),'Derived scratch path differs from the original observer')
        first=image_owner.read_receipt(original);second=image_owner.read_receipt(replayed)
        require(first==second,'Complete replayed vector scratch bytes differ')
        for document,receipt in ((saved,original),(observed,replayed)):
            size=document.get('complete_vector_scratch_bytes_compared')
            require(type(size) is int and type(receipt['bytes']) is int and
                    size==receipt['bytes']==len(first)>0,'Complete derived scratch byte count differs')
        comparable[key]=dict(original)
        bindings.append(dict(field=key,filename=filename,original=dict(original),replayed=dict(replayed),
                             complete_bytes_compared=len(first),original_artifact_unchanged=True))
    same(comparable,saved,'Saved full original guest observation differs: '+case['name'])
    return bindings


def run(args):
    output=args.output.resolve()
    observer=(getattr(args,'observer_repository',None) or
              output.with_name(output.name+'-observer-repository')).resolve()
    guest_sources.admit(args.image_report,output,observer)
    output.mkdir(parents=True,exist_ok=False);domains=None
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),results=[],commands=[],guest_cases_started=0,guest_boots_started=0,
        guest_boots_completed=0,actual_syscalls=0,completed_returns=0,actual_wait4_syscalls=0,
        actual_component_host_calls=0,hia_compiler_invocations=0,default_runtime_integrated=False,
        full_linux_acceptance='HOLD',fork_child_scheduler_qualified=False,child_reaping_executed=False,
        original_main_test_matrix_executed=False,retained_matrix='all original a/b workloads on PC-a and Q35-b plus all six process cases')
    save=lambda:support.write_json(output/'report.json',report)
    try:
        image_raw=args.image_report.read_bytes();image=json.loads(image_raw)
        verified=guest_sources.verify_image(args.image_report,output/'image-verifier')
        report['image_readback']=verified['readback'];report['image_readback_execution']=verified
        built=image_view(image,args.image_report)
        require(args.image_report.read_bytes()==image_raw,'New image report changed during readback')
        domains,prepared=guest_sources.prepare(args.image_report,output,observer)
        image_owner.write_json(output/'observer-source-receipt.json',prepared)
        report['observer_repository']=str(observer)
        report['observer_source_receipt']=identity(output/'observer-source-receipt.json')
        domains.install()
        modules=import_observers();report['image_view']=built;report['image_report']=identity(args.image_report)
        report['original_open_profile']=guest_sources.original_open_profile(domains)
        report['tool_binding']=tools_binding(args.tool_qualification,args.qemu,args.qemu_binary)
        selected_tools=qualified_guest_environment(image,report['tool_binding'])
        os.environ.update(selected_tools['environment']);host_tools=selected_tools['host_tools']
        active_guest_environment(image,report['tool_binding'],selected_tools)
        report.update(host_tools=host_tools,guest_tool_environment=selected_tools['environment'],
                      guest_executable_bindings=selected_tools['executables'])
        report['guest_observer_derivation']=guest_author.check()
        sources,derivations=source_binding(image,modules,domains);report.update(source_inputs=sources,retained_observers=derivations)
        for filename,row in sources.items():
            relative=guest_sources.capture_path(image,filename,observer)
            destination=output/'inputs'/relative;destination.parent.mkdir(parents=True,exist_ok=True)
            destination.write_bytes(image_owner.read_receipt(row))
        version=image_owner.run(output,'qemu-version',[host_tools['python3']['path'],'-I','-S','-B',args.qemu,'--version'],report['commands'])
        require(b'10.0.13' in version,'Qualified QEMU version differs')
        cases=case_inventory();report['cases']=cases;frozen=time.monotonic_ns()
        report['all_inputs_frozen_monotonic_ns']=frozen;save()
        counters=collections.Counter();numbers=collections.Counter();case_args=SimpleNamespace(qemu=args.qemu,readonly_media=False,root_paths=False)
        for case in cases:
            active_guest_environment(image,report['tool_binding'],selected_tools)
            directory=output/case['name'];report['guest_cases_started']+=1
            support.write_json(output/'progress.json',dict(active=case['name'],completed=report['guest_boots_completed'],
                total=len(cases),actual_wait4_syscalls=report['actual_wait4_syscalls'],actual_syscalls=report['actual_syscalls']))
            save()
            if case['kind']=='wait4':row=run_wait4_case(directory,case,case_args,built,frozen)
            elif case['kind']=='process':row=run_process_case(directory,case,case_args,built,frozen)
            else:
                original_case=dict(case,kind='positive') if case['module']=='test_disk_init_runtime' else case
                row=modules[case['module']].run_case(directory,original_case,case_args,built,frozen)
                # Preserve its complete original case report and add only the
                # selected campaign identity in this separately written row.
                row=dict(row,case=case)
            require(row['status']=='PASS','Original guest observer refused')
            binding=launch_binding(row,built,args.qemu);observed=row['observations']
            report['guest_boots_started']+=1
            wait4=row.get('wait4_observations',{}).get('actual_wait4_syscalls',0)
            plan=row['program']['plan'];goal=row['program']['actual_syscall_goal']
            for index in range(observed['actual_syscalls']):numbers[str(plan[index%len(plan)]['nr']&0xffffffff)]+=1
            if wait4:counters.update(row['wait4_observations']['linux_return_counts'])
            report['guest_boots_completed']+=1;report['actual_syscalls']+=observed['actual_syscalls']
            report['completed_returns']+=observed['completed_returns'];report['actual_wait4_syscalls']+=wait4
            report['results'].append(dict(case=case,report=identity(directory/'report.json'),launch_binding=binding,
                actual_syscalls=observed['actual_syscalls'],completed_returns=observed['completed_returns'],
                actual_wait4_syscalls=wait4,original_program_goal=goal))
            save()
        require(report['guest_boots_started']==report['guest_boots_completed']==len(cases)==41,'Guest campaign was filtered')
        require(report['actual_wait4_syscalls']==212 and numbers['61']==212,'Actual syscall61 count differs')
        for filename,row in sources.items():same(identity(filename),row,'Guest source changed during campaign')
        for row in host_tools.values():image_owner.read_receipt(row)
        same(tools_binding(args.tool_qualification,args.qemu,args.qemu_binary),report['tool_binding'],
             'Complete original tool set changed during guest campaign')
        active_guest_environment(image,report['tool_binding'],selected_tools)
        same(identity(args.image_report),report['image_report'],'Qualified image report changed during guest campaign')
        for key in ('linked','image'):image_owner.read_receipt(image[key])
        same(guest_sources.original_open_profile(domains),report['original_open_profile'],
             'Original open-profile bindings changed during guests')
        report['actual_observer_imports']=domains.verify()
        report.update(status='PASS',wait4_linux_return_counts=dict(counters),actual_syscall_numbers=dict(numbers),
            new_wait4_guest_boots=7,retained_regression_guest_boots=34,one_new_image_for_all_guests=True,
            complete_sources_and_tools_reread=True,all_observed_guests_bound_to_new_102_image=True)
        support.write_json(output/'progress.json',dict(active=None,completed=41,total=41,
            actual_wait4_syscalls=report['actual_wait4_syscalls'],actual_syscalls=report['actual_syscalls'],status='PASS'))
    except BaseException as error:
        report['error']=repr(error);raise
    finally:
        if domains is not None:domains.uninstall()
        # A case can fail after an actual completed QEMU stop/dump/quit. Keep
        # that execution count even when its functional observer rejects it.
        completed_machines=[]
        for machine_path in sorted(output.glob('*/machine.json')):
            machine=json.loads(machine_path.read_bytes())
            if machine.get('returncode')==0:
                completed_machines.append(identity(machine_path))
        report['actual_qemu_runs_completed']=len(completed_machines)
        report['completed_qemu_records']=completed_machines
        report['artifact_manifest']=artifact_manifest(output)
        image_owner.write_json(output/'report.json',report)
    return report


def verify_saved(path,review_output):
    """Replay every original observer from raw dumps without launching QEMU.

    Original observers write their derived JSON summaries. Their output is
    directed to a new review directory; all source evidence stays read-only.
    """
    path=Path(path).resolve();before=path.read_bytes();report=json.loads(before)
    require(report['schema']==SCHEMA and report['status']=='PASS','Expected a completed102 guest campaign')
    original_output=Path(report['output']);require(original_output==path.parent,'Saved guest output differs')
    review_output=Path(review_output).resolve();observer=Path(report['observer_repository'])
    guest_sources.sources.execution_output(review_output,{'original guest evidence':original_output})
    guest_sources.admit(report['image_report']['path'],review_output,observer)
    review_output.mkdir(parents=True,exist_ok=False);domains=None
    result=dict(schema='heptakernel.disk-init-wait4-nochild-guest-readback.v1',status='FAIL',
                report=identity(path),new_guest_boots=0,new_component_calls=0,new_hia_compiles=0,results=[])
    try:
        image=json.loads(image_owner.read_receipt(report['image_report']))
        verified=guest_sources.verify_image(report['image_report']['path'],review_output/'image-verifier')
        result['image_readback']=verified['readback'];result['image_readback_execution']=verified
        domains,prepared=guest_sources.prepare(report['image_report']['path'],review_output,observer,create=False)
        original_preparation=json.loads(image_owner.read_receipt(report['observer_source_receipt']))
        for key,value in prepared.items():
            if key!='created_files':same(value,original_preparation[key],'Saved guest observer source closure differs: '+key)
        domains.install();modules=import_observers()
        same(guest_sources.original_open_profile(domains),report['original_open_profile'],
             'Saved original open-profile bindings changed')
        built=report['image_view'];expected_view=image_view(image,report['image_report']['path'])
        for key,value in expected_view.items():
            if key!='image_frozen_monotonic_ns':same(built[key],value,'Saved new-image observer view differs: '+key)
        require(type(built['image_frozen_monotonic_ns']) is int and
                built['image_frozen_monotonic_ns']<report['all_inputs_frozen_monotonic_ns'],
                'Image/observer freeze order differs')
        sources,derivations=source_binding(image,modules,domains)
        same(sources,report['source_inputs'],'Complete original/new guest source closure differs')
        same(derivations,report['retained_observers'],'Original per-case observer source changed')
        same(guest_author.check(),report['guest_observer_derivation'],'Full original observer inverse changed')
        tools=report['tool_binding'];qemu=Path(tools['qemu_wrapper']['path'])
        same(tools_binding(tools['qualification']['path'],qemu,Path(tools['qemu_binary']['path'])),tools,
             'Complete qualified guest tool set differs')
        selected_tools=qualified_guest_environment(image,tools)
        same(selected_tools['host_tools'],report['host_tools'],'Saved qualified host tools differ')
        same(selected_tools['environment'],report['guest_tool_environment'],'Recorded guest tool environment differs')
        same(selected_tools['executables'],report['guest_executable_bindings'],
             'Saved guest executable selection differs')
        for filename,row in sources.items():
            relative=guest_sources.capture_path(image,filename,observer)
            same((original_output/'inputs'/relative).read_bytes(),image_owner.read_receipt(row),'Captured guest source differs')
        same(artifact_manifest(original_output),report['artifact_manifest'],'Whole saved guest artifact manifest differs')
        require(report['actual_component_host_calls']==report['hia_compiler_invocations']==0 and
                report['default_runtime_integrated'] is False and report['full_linux_acceptance']=='HOLD' and
                report['fork_child_scheduler_qualified'] is False and report['child_reaping_executed'] is False,
                'Guest report scope was promoted')
        cases=case_inventory();same(cases,report['cases'],'Saved actual campaign was filtered or changed')
        require(len(report['results'])==len(cases)==41,'Saved guest case count differs')
        numbers=collections.Counter();errors=collections.Counter();syscalls=returns=wait4_calls=0
        for case,saved in zip(cases,report['results'],strict=True):
            same(case,saved['case'],'Saved guest case order differs')
            require(saved['report']['path']==str(original_output/case['name']/'report.json'),'Saved case report escaped output')
            row=json.loads(image_owner.read_receipt(saved['report']));require(row['status']=='PASS','Original case did not pass')
            row=dict(row,case=case);directory=review_output/case['name'];directory.mkdir()
            source_directory=original_output/case['name']
            for filename in ('debug.log','hardware.log'):
                source=source_directory/filename
                if source.exists():(directory/filename).write_bytes(source.read_bytes())
            fixture,program,machine=row['fixture'],row['program'],row['machine']
            same(json.loads((source_directory/'machine.json').read_bytes()),machine,'Saved actual machine report changed')
            same(json.loads((source_directory/'program/program.json').read_bytes()),program,'Saved user program receipt differs')
            same(json.loads((source_directory/'disk/runtime-fixture.json').read_bytes()),fixture,'Saved actual disk fixture differs')
            same(fixture['program'],program,'Fixture did not contain the recorded ordinary disk input')
            image_owner.read_receipt({k:program[k] for k in ('path','bytes','sha256')})
            require(program['created_monotonic_ns']>report['all_inputs_frozen_monotonic_ns'] and
                    program['frozen_monotonic_ns']==report['all_inputs_frozen_monotonic_ns'],'Program predates frozen image/oracle')
            disk=Path(fixture['image']).read_bytes()
            require(sha(disk)==fixture['image_sha256']==row['disk_before_sha256']==row['disk_after_sha256'] and
                    row['disk_unchanged'] is True,'Backing disk changed')
            module=Path(row['module']['path']) if row.get('module') else None
            if module is not None:image_owner.read_receipt(row['module'])
            if case['kind']=='wait4':
                observed=wait4_oracle.observe(directory,built,fixture,machine,'positive')
                extra=wait4_oracle.extra_observations(directory,built,fixture,machine,observed)
                same(extra,row['wait4_observations'],'Saved actual syscall61 observations differ')
                count=extra['actual_wait4_syscalls'];errors.update(extra['linux_return_counts'])
            elif case['kind']=='process':
                observed=process_observer.observe(directory,built,fixture,machine);count=0
            elif case['module']=='test_disk_init_runtime':
                observed=support.observe(directory,built,fixture,machine,'positive',module);count=0
            elif case['module'] in ('test_disk_init_path_stat_runtime','test_disk_init_newfstatat_runtime'):
                observed=modules[case['module']].observe(directory,built,fixture,machine);count=0
            else:
                observed=modules[case['module']].observe(directory,built,fixture,machine,module);count=0
            canonical=json.loads(json.dumps(observed,sort_keys=True))
            derived_outputs=compare_saved_observation(case,canonical,row['observations'],
                                                      source_directory,directory)
            binding=launch_binding(row,built,qemu);same(binding,saved['launch_binding'],'Actual QEMU transport differs')
            require(saved['actual_syscalls']==observed['actual_syscalls'] and
                    saved['completed_returns']==observed['completed_returns'] and saved['actual_wait4_syscalls']==count,
                    'Saved per-case actual counters differ')
            for index in range(observed['actual_syscalls']):
                plan=program['plan'];numbers[str(plan[index%len(plan)]['nr']&0xffffffff)]+=1
            syscalls+=observed['actual_syscalls'];returns+=observed['completed_returns'];wait4_calls+=count
            result['results'].append(dict(case=case['name'],status='REPLAY_PASS',actual_syscalls=observed['actual_syscalls'],
                completed_returns=observed['completed_returns'],actual_wait4_syscalls=count,complete_original_observer_reexecuted=True))
            result['results'][-1]['derived_output_bindings']=derived_outputs
            image_owner.write_json(review_output/'report.json',result)
        for field,value in dict(guest_cases_started=41,guest_boots_started=41,guest_boots_completed=41,
                actual_qemu_runs_completed=41,new_wait4_guest_boots=7,retained_regression_guest_boots=34,
                actual_syscalls=syscalls,completed_returns=returns,actual_wait4_syscalls=212).items():
            require(type(report[field]) is int and report[field]==value,'Saved actual counter differs: '+field)
        require(wait4_calls==212 and numbers['61']==212,'Readback syscall61 count differs')
        same(dict(numbers),report['actual_syscall_numbers'],'Saved syscall number inventory differs')
        same(dict(errors),report['wait4_linux_return_counts'],'Saved Linux result counts differ')
        same(artifact_manifest(original_output),report['artifact_manifest'],'Source guest evidence changed during readback')
        same(domains.verify(),report['actual_observer_imports'],'Actual original observer imports changed')
        same(guest_sources.original_open_profile(domains),report['original_open_profile'],
             'Original open-profile bindings changed during readback')
        require(path.read_bytes()==before,'Saved guest report changed during readback')
        result.update(status='READBACK_PASS',observed_guest_boots=41,observed_actual_syscalls=syscalls,
            observed_completed_returns=returns,observed_actual_wait4_syscalls=wait4_calls,
            full_root_source_evidence_unchanged=True,original_observers_and_models_unchanged=True)
    except BaseException as error:result['error']=repr(error);raise
    finally:
        if domains is not None:domains.uninstall()
        image_owner.write_json(review_output/'report.json',result)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('image-report','qemu','qemu-binary','tool-qualification','output','observer-repository'):
        p.add_argument('--'+name,type=Path)
    p.add_argument('--verify-report',type=Path)
    args=p.parse_args()
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    if args.verify_report:
        require(args.output is not None and all(getattr(args,key) is None for key in
                ('image_report','qemu','qemu_binary','tool_qualification','observer_repository')),
                'Readback requires only saved report and new output')
        result=verify_saved(args.verify_report,args.output)
        print(json.dumps({key:result[key] for key in ('status','observed_guest_boots','observed_actual_syscalls',
            'observed_actual_wait4_syscalls','new_guest_boots')},sort_keys=True));return
    require(all(getattr(args,key) is not None for key in ('image_report','qemu','qemu_binary','tool_qualification','output')),
            'Image, original qualified tools and output are required')
    result=run(args)
    print(json.dumps({key:result[key] for key in ('status','guest_boots_completed','actual_syscalls',
        'completed_returns','actual_wait4_syscalls','wait4_linux_return_counts')},sort_keys=True))


if __name__=='__main__':main()
