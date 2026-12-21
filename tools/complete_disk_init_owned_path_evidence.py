#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete a separate qualification of interrupted, saved owned-path evidence.

Original campaign files stay unchanged. This command boots no guest and executes
no syscall. It replays the original complete memory observer, binds readonly QMP
records, and runs original verify_inputs before and after observation.
"""
from __future__ import annotations
import argparse,hashlib,importlib,importlib.util,json,re,shutil,struct,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Saved evidence completion requires assertions')
SCHEMA='heptakernel.disk-init-owned-path-saved-completion.v1'
OVERLAY='_heptakernel_saved_stat_overlay'
CONSUMER='_heptakernel_owned_stat_overlay_consumer'
MODEL='disk_init_owned_stat_runtime_support'
EXPECTED_CASES={(board,variant) for board in ('pc','q35') for variant in ('c','d')}
IMPORTS=('build_disk_init_runtime','disk_init_runtime_support','disk_init_pmm_observer',
    'disk_init_usercopy_runtime_support','test_x86_vfs_path_stat','test_x86_vfs_newfstatat',
    'test_disk_init_runtime','ext2_fixture_support','test_x86_virtio_blk_legacy')
FUNCTIONS=('verify','verify_runtime','verify_build','verify_component','verify_inputs','source_paths')
TOTAL_FIELDS=(
    'actual_syscalls','completed_returns','metadata_calls','owned_stat_calls','legacy_metadata_calls','successful_metadata_calls',
    'stat_calls','lstat_calls','newfstatat_calls','owned_pathname_calls','pathname_copied_bytes',
    'pathname_two_segment_transfers','pathname_noncontiguous_transfers','pathname_short_captures',
    'owned_pathname_successes','owned_pathname_legacy_outputs','native_copied_bytes',
    'actual_positive_transfers','partial_metadata_transfers','zero_prefix_refusals',
    'metadata_refusals','planner_refusals','two_segment_transfers','noncontiguous_two_segment_transfers',
    'errno_returns','complete_stat_record_bytes_compared','complete_return_register_bytes_compared',
    'exact_intermediate_snapshot_bytes','complete_initial_user_frame_bytes_compared',
    'complete_anonymous_physical_bytes_compared','complete_vfs_context_bytes_compared',
    'complete_private_request_bytes_compared','complete_plan_bytes_compared','whole_vm_publication_bytes_compared')


def identity(path):
    path=Path(path).resolve();digest=hashlib.sha256();count=0
    with path.open('rb') as stream:
        while block:=stream.read(1048576):digest.update(block);count+=len(block)
    return dict(path=str(path),bytes=count,sha256=digest.hexdigest())


def json_bytes(value):
    """Use the original JSON writer, retaining full integers and distinct booleans."""
    return (json.dumps(value,indent=2,sort_keys=True)+'\n').encode('utf-8')


def strict_equal(left,right):
    return json_bytes(left)==json_bytes(right)


def write(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')


def inventory(root):
    root=Path(root).resolve();result={}
    for path in sorted(root.rglob('*')):
        assert not path.is_symlink(),('saved evidence symlink',path)
        if path.is_dir():continue
        assert path.is_file(),('nonregular saved evidence',path)
        before=path.stat();row=identity(path);after=path.stat()
        assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)==(
            after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns),('evidence changed while reading',path)
        result[str(path.relative_to(root))]=row
    assert result
    return result


def load_file(name,path):
    spec=importlib.util.spec_from_file_location(name,path);assert spec is not None and spec.loader is not None
    module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module)
    return module

def validate_interruption(interruption,saved_path,binding_path):
    assert interruption['schema']=='heptakernel.owned-path-r2-external-interruption.v1'
    assert interruption['status']=='RECORDED' and interruption['whole_campaign_qualified'] is False
    state=interruption['process_status']
    assert state['state']=='cancelled' and state['cancelled'] is True and state['exit_code']==-15
    assert state['timed_out'] is False and state['output_complete'] is True
    assert state['job_id']==interruption['job']==interruption['cancel_request']['job_id']
    assert state['launch_nonce']==interruption['cancel_request']['launch_nonce']
    assert interruption['actor_not_identified_by_request'] is True
    for label,path in (('consumer',saved_path),('wrapper',binding_path)):
        row=interruption['reports'][label];actual=identity(path)
        assert row['path']==actual['path'] and row['sha256']==actual['sha256'],('interrupted receipt identity',label)
        assert row['status']=='FAIL' and row['error'] is None
    assert interruption['image_intact'] is True
    assert identity(interruption['image']['path'])==interruption['image']
    return dict(job=state['job_id'],cancelled=True,exit_code=-15,timed_out=False,
        actor_not_identified=True,original_campaign_qualified=False)


def validate_saved_report(saved,binding,native_root,observer_root):
    assert saved['schema']=='heptakernel.disk-init-owned-stat-runtime-qualification.v1'
    assert saved['status']=='FAIL' and not saved.get('error') and saved['runtime_qualified'] is False
    assert saved['owned_pathname_workloads'] is True and saved['development_filtered'] is False
    assert saved['native_source_root']==str(native_root) and saved['observer_source_root']==str(observer_root)
    assert saved['privileged_host_executions']==0 and saved['live_guest_memory_modified'] is False
    assert saved['one_runtime_image_for_all_cases'] is True and saved['external_readonly_qmp_observation'] is True
    assert saved['program_generation_after_input_freeze'] is True
    assert binding['schema']=='heptakernel.disk-init-owned-stat-observer-overlay.v1'
    assert binding['status']=='FAIL' and not binding.get('error')
    assert binding['native_source_root']==str(native_root) and binding['observer_source_root']==str(observer_root)
    assert binding['observer_selection_only'] is True and binding['owned_pathname_workloads'] is True
    assert binding['native_verifier_replaced'] is False and binding['native_source_paths_rewritten'] is False
    assert binding['native_receipt_modified'] is False and binding['inputs_frozen_before_guest'] is True
    assert binding['original_native_preflight_before_observer_selection'] is True
    assert saved['runtime_report']==binding['runtime_report'] and saved['runtime_image']==binding['image']
    assert identity(saved['runtime_report']['path'])==saved['runtime_report']
    assert identity(saved['runtime_image']['path'])==saved['runtime_image']
    results=saved['results']
    assert len(results)==4 and {(r['case']['board'],r['case']['variant']) for r in results}==EXPECTED_CASES
    assert len({r['case']['name'] for r in results})==4
    for row in results:
        case=row['case'];variant=case['variant']
        expected=dict(name=case['board']+'-'+variant,board=case['board'],variant=variant,kind='positive',
            ram_mib=64 if variant=='c' else 32,block_size=1024 if variant=='c' else 4096,
            module_bytes=0 if variant=='c' else 1024)
        assert case==expected
        assert row['status']=='PASS' and not row.get('error') and row['runtime_image']==saved['runtime_image']
        assert row['disk_unchanged'] is True and row['external_qmp_quit'] is True
        assert row['guest_memory_or_register_mutation'] is False
        assert row['program_created_after_runtime_and_observer_freeze'] is True
        assert row['machine']['returncode']==0 and not row['machine'].get('error')
        assert row['machine']['stopped_reason']=='user-owned-pause-loop'
    return results

def parse_qmp(path):
    records=[json.loads(line) for line in Path(path).read_bytes().splitlines()]
    assert records and records[0]['kind']=='greeting'
    assert records[0]['value']['QMP']['version']['qemu']==dict(major=10,minor=0,micro=13)
    pending=None;commands=[];events=[];previous=0
    for index,row in enumerate(records):
        assert set(row)=={'kind','monotonic_ns','value'}
        assert type(row['monotonic_ns']) is int and row['monotonic_ns']>=previous
        previous=row['monotonic_ns'];kind,value=row['kind'],row['value']
        if index==0:continue
        if kind=='request':
            assert pending is None and type(value.get('id')) is int and value['id']==len(commands)+1
            assert set(value) in ({'execute','id'},{'execute','id','arguments'})
            name=value['execute']
            assert name in ('qmp_capabilities','human-monitor-command','stop','cont','query-status','quit'),('non-readonly QMP command',name)
            if name=='human-monitor-command':
                assert set(value.get('arguments',{}))=={'command-line'}
                text=value['arguments']['command-line']
                assert text in ('info registers','info pic') or re.fullmatch(r'xp /[1-9][0-9]*gx 0x[0-9a-f]+',text) or re.fullmatch(
                    r'pmemsave 0x[0-9a-f]+ [1-9][0-9]* "[^"\n]+"',text),('non-readonly HMP command',text)
            else:assert 'arguments' not in value
            pending=dict(request=value,request_index=index,requested_monotonic_ns=row['monotonic_ns'])
        else:
            assert kind=='response' and isinstance(value,dict)
            if 'event' in value:
                assert 'id' not in value and 'return' not in value and 'error' not in value
                events.append(dict(index=index,value=value));continue
            assert pending is not None and type(value.get('id')) is int and value['id']==pending['request']['id']
            assert set(value)=={'id','return'},('failed or malformed QMP response',value)
            pending.update(response=value,response_index=index,responded_monotonic_ns=row['monotonic_ns'])
            commands.append(pending);pending=None
    assert pending is None and commands
    assert commands[0]['request']==dict(execute='qmp_capabilities',id=1)
    assert commands[0]['response']['return']=={}
    assert commands[-1]['request']['execute']=='quit' and commands[-1]['response']['return']=={}
    assert sum(c['request']['execute']=='quit' for c in commands)==1
    return records,commands,events


def physical_rows(commands):
    rows=[]
    for command in commands:
        request=command['request']
        if request['execute']!='human-monitor-command':continue
        match=re.fullmatch(r'xp /([1-9][0-9]*)gx 0x([0-9a-f]+)',request['arguments']['command-line'])
        if match is None:continue
        count,address=int(match[1]),int(match[2],16);text=command['response']['return']
        assert isinstance(text,str)
        values=[int(value,16) for line in text.splitlines()
            for value in re.findall(r'0x([0-9a-f]+)',line.split(':',1)[-1],re.I)]
        assert len(values)==count
        rows.append(dict(address=address,values=values,request_index=command['request_index']))
    return rows

def verify_qmp(case_dir,row,support,symbols,pages):
    case_dir=Path(case_dir);machine=row['machine'];program=row['program']
    assert json.loads((case_dir/'machine.json').read_bytes())==machine
    records,commands,events=parse_qmp(case_dir/'qmp.jsonl')
    assert machine['started_monotonic_ns']<=records[0]['monotonic_ns']
    assert records[-1]['monotonic_ns']<=machine['finished_monotonic_ns']
    stops=[i for i,c in enumerate(commands) if c['request']['execute']=='stop']
    assert stops
    for index in stops:
        assert commands[index]['response']['return']=={}
        following=commands[index+1]
        assert following['request']['execute']=='human-monitor-command'
        assert following['request']['arguments']=={'command-line':'info registers'}
        if index!=stops[-1]:assert commands[index+2]['request']['execute']=='cont'
    tail=commands[stops[-1]:];assert len(tail)>=6
    registers,query,pic=tail[1:4]
    assert query['request']['execute']=='query-status' and query['response']['return']['running'] is False
    assert pic['request']['execute']=='human-monitor-command'
    assert pic['request']['arguments']=={'command-line':'info pic'}
    for label,command in (('cpu_registers_snapshot',registers),('pic_registers_snapshot',pic)):
        snapshot=machine[label];assert identity(snapshot['path'])==snapshot
        assert Path(snapshot['path']).resolve().parent==case_dir
        assert Path(snapshot['path']).read_bytes()==command['response']['return'].encode('utf-8')
    assert support.cpu_registers(registers['response']['return'])==machine['cpu']
    assert machine['live_user_observed_at_cpl3'] is True and machine['cpu']['cpl']==3
    assert 0<=machine['live_user_stop_retries']<=len(stops)-1
    assert pic['responded_monotonic_ns']<=machine['stopped_monotonic_ns']<=tail[4]['requested_monotonic_ns']
    expected={}
    for name,dump in machine['dumps'].items():
        path=Path(dump['file']['path']).resolve()
        assert path.parent==case_dir and path.name==name+'.bin'
        assert identity(path)==dump['file'] and dump['bytes']==dump['file']['bytes']
        text=f'pmemsave 0x{dump["address"]:x} {dump["bytes"]} "{path}"'
        assert text not in expected;expected[text]=dump
    actual={}
    for command in tail[4:-1]:
        request=command['request']
        assert request['execute']=='human-monitor-command'
        text=request['arguments']['command-line']
        assert text in expected and text not in actual,('unbound final dump',text)
        assert command['response']['return']==expected[text]['monitor_response']==''
        actual[text]=command
    assert set(actual)==set(expected) and tail[-1]['request']['execute']=='quit'
    prediction=json.loads((case_dir/'user-memory-prediction/prediction.json').read_bytes())
    assert prediction['physical_pages']==pages
    assert prediction['from_actual_loader_records_and_independent_allocator'] is True
    assert prediction['from_native_claim_receipt'] is False and prediction['physical_frame_contents_used_for_prediction'] is False
    roots=prediction['inputs'];assert set(roots)=={'low-memory','extra-metadata','boot-request','boot-work'}
    early={}
    for name,dump in roots.items():
        path=Path(dump['file']['path']).resolve()
        assert path==case_dir/'user-memory-prediction'/(name+'.bin')
        assert identity(path)==dump['file'] and dump['bytes']==dump['file']['bytes']
        text=f'pmemsave 0x{dump["address"]:x} {dump["bytes"]} "{path}"'
        early[text]=dump
    seen=set()
    for command in commands[:stops[-1]]:
        text=command['request'].get('arguments',{}).get('command-line','')
        if text.startswith('pmemsave '):
            assert text in early and text not in seen
            assert command['response']['return']==early[text]['monitor_response']==''
            seen.add(text)
    assert seen==set(early)
    read=lambda name:Path(roots[name]['file']['path']).read_bytes()
    assert support.pmm_observer.predict_user_pages(read('low-memory'),read('extra-metadata'),
        read('boot-request'),read('boot-work'),symbols)==pages
    shutdown=[r for r in events if r['value']['event']=='SHUTDOWN']
    assert len(shutdown)==1 and shutdown[0]['value']['data']==dict(guest=False,reason='host-qmp-quit')
    assert tail[-1]['request_index']<shutdown[0]['index']<tail[-1]['response_index']
    physical=physical_rows(commands[:stops[-1]])
    def last(address,count):
        found=[r for r in physical if r['address']==address and len(r['values'])==count]
        assert found,('missing original liveness observation',address,count)
        return found[-1]
    state=last(symbols['runtime_state'],32)
    done=last(support.data_word_address(pages,support.DONE_OFFSET),1)
    counter=last(support.data_word_address(pages,support.COUNTER_OFFSET),1)
    assert not state['values'][15] and state['values'][2]!=16 and state['values'][13]
    assert done['values']==[program['token']] and counter['values']==[program['actual_syscall_goal']]
    assert state['request_index']<done['request_index']<counter['request_index']<tail[0]['request_index']
    return dict(status='PASS',transcript=identity(case_dir/'qmp.jsonl'),records=len(records),
        commands=len(commands),events=len(events),final_dump_commands=len(actual),
        cpu_snapshot_reparsed=True,complete_readonly_command_sequence_bound=True,
        original_live_user_stop_and_exit_bound=True,new_qmp_commands=0)

def verify_launch(case_dir,row,saved):
    case=row['case'];machine=row['machine'];fixture=row['fixture'];case_dir=Path(case_dir)
    launch=json.loads((case_dir/'launch.json').read_bytes())
    assert launch['dumps']=={}
    for key,value in launch.items():
        if key!='dumps':assert machine[key]==value,('launch record changed',key)
    assert machine['readonly_media'] is False and machine['image']==saved['runtime_image']
    assert machine['termination_method']=='external QMP stop, memory observation, then QMP quit'
    assert machine['timeout_seconds']==300
    argv=machine['command'];sockets=[v for v in argv if re.fullmatch(r'socket,id=qmp,fd=[0-9]+',v)]
    assert len(sockets)==1
    bus='pci.0' if case['board']=='pc' else 'pcie.0'
    expected=[saved['tools']['qemu']['path'],'-machine',case['board'],'-accel','tcg','-cpu','qemu64',
        '-smp','1','-m',str(case['ram_mib'])+'M','-nodefaults','-no-user-config','-display','none',
        '-serial','none','-no-reboot','-kernel',saved['runtime_image']['path'],
        '-blockdev',json.dumps(dict(driver='file',filename=fixture['image'],**{'node-name':'ext2-file','read-only':False,'auto-read-only':False})),
        '-blockdev',json.dumps(dict(driver='raw',file='ext2-file',**{'node-name':'ext2','read-only':False,'auto-read-only':False})),
        '-device','virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus='+bus+',addr=4',
        '-chardev','file,id=debug,path='+str(case_dir/'debug.log'),'-device','isa-debugcon,iobase=0xe9,chardev=debug',
        '-chardev',sockets[0],'-mon','chardev=qmp,mode=control','-d','int','-D',str(case_dir/'hardware.log')]
    if row['module'] is not None:expected+=['-initrd',row['module']['path']]
    assert argv==expected,('saved launch does not match the original observer',case['name'])
    assert machine['started_monotonic_ns']>row['program']['created_monotonic_ns']
    return dict(status='PASS',launch=identity(case_dir/'launch.json'),machine=identity(case_dir/'machine.json'),
        exact_original_argv=True,unobserved_device_or_boot_options=False)


def verify_program(case_dir,row,saved,consumer):
    oracle,support=consumer.oracle,consumer.support
    program,fixture=row['program'],row['fixture'];case_dir=Path(case_dir)
    assert json.loads((case_dir/'program/program.json').read_bytes())==program
    assert fixture['program']==program
    assert program['variant']==row['case']['variant'] and fixture['block_size']==row['case']['block_size']
    assert program['frozen_monotonic_ns']==saved['all_inputs_frozen_monotonic_ns']
    assert program['created_monotonic_ns']>program['frozen_monotonic_ns']
    expected=[dict(r) for r in oracle.plan(program['variant'])];names=[]
    for call in expected:
        value=bytes.fromhex(call.get('path_hex',''))
        if value:
            assert len(value)<=oracle.PATH_BYTES
            if value not in names:names.append(value)
            call['action']|=(len(value)<<40)|(names.index(value)<<48)
    assert program['plan']==expected and program['actual_syscall_goal']==len(expected)
    fields=('nr','rdi','rsi','rdx','r10','r8','r9','action')
    assert Path(program['syscall_plan']['path']).read_bytes()==b''.join(support.words(*(r[k] for k in fields)) for r in expected)
    assert Path(program['pathname_inputs']['path']).read_bytes()==b''.join(name.ljust(oracle.PATH_BYTES,b'\0') for name in names)
    for key in ('source','object','linked','syscall_plan','pathname_inputs'):
        assert identity(program[key]['path'])==program[key]
        assert Path(program[key]['path']).resolve().parent==case_dir/'program'
    image=Path(program['path']).read_bytes()
    assert Path(program['path']).resolve()==case_dir/'program/init.elf'
    assert len(image)==program['bytes'] and support.sha(image)==program['sha256']
    parsed=support.elf(Path(program['linked']['path']).read_bytes());code=parsed['sections']['.text']['data']
    assert len(code)==program['code_bytes'] and support.sha(code)==program['code_sha256']
    assert program['entry']==support.CODE+program['entry_offset']
    assert image[program['entry_offset']:program['code_file_bytes']]==code
    assert program['code_file_bytes']==program['entry_offset']+len(code)
    assert support.sha(image[4096:])==program['data_sha256']
    for name,value in program['symbols'].items():assert parsed['symbols'][name]['value']==value
    assert support.disk.elf_oracle.reference(image)==0
    disk=identity(fixture['image'])
    assert Path(fixture['image']).resolve()==case_dir/'disk/ext2.img'
    assert disk['bytes']==row['backing_disk_bytes_compared']
    assert disk['sha256']==row['disk_before_sha256']==row['disk_after_sha256']
    for data in fixture['files'].values():
        actual=identity(data['payload_path'])
        assert actual['bytes']==data['size'] and actual['sha256']==data['sha256']
        assert Path(actual['path']).is_relative_to(case_dir)
    if row['module'] is None:assert row['case']['module_bytes']==0
    else:
        assert identity(row['module']['path'])==row['module']
        assert Path(row['module']['path']).resolve()==case_dir/'module.bin'
        assert row['module']['bytes']==row['case']['module_bytes']
    return dict(status='PASS',program=identity(program['path']),disk=disk,
        independent_plan_equal=True,all_program_inputs_reread=True,original_module_reread=True)

def freeze_functions(native_root):
    result={}
    for name,module in tuple(sys.modules.items()):
        filename=getattr(module,'__file__',None)
        if not filename or not Path(filename).resolve().is_relative_to(native_root):continue
        for attribute in FUNCTIONS:
            value=getattr(module,attribute,None)
            if callable(value):result[(name,attribute)]=value
    assert ('build_disk_init_runtime','verify_runtime') in result
    return result


def binding_origins(overlay,native_root,binding):
    current=overlay.module_origins(native_root);wanted=dict(binding['module_origins'])
    assert '__main__' in wanted and OVERLAY in current
    assert wanted['__main__']['file']==binding['runner']
    assert current.pop(OVERLAY)==wanted.pop('__main__')
    assert current==wanted, 'saved observer source/module domains changed'
    return overlay.module_origins(native_root)


def replay_case(output,old_output,row,saved,built,consumer):
    case_dir=old_output/row['case']['name'];output.mkdir()
    assert strict_equal(json.loads((case_dir/'report.json').read_bytes()),row)
    launch=verify_launch(case_dir,row,saved)
    program=verify_program(case_dir,row,saved,consumer)
    symbols=built['physical_binding']['symbols'];machine=row['machine']
    loader,initial,claimed,predicted=consumer.predictions(machine,symbols,row['fixture'])
    pages=claimed['physical_pages']
    assert strict_equal(machine['user_memory_dump_prediction'],dict(physical_pages=pages,bytes=24576,
        from_actual_loader_records_and_independent_allocator=True,from_native_claim_receipt=False))
    assert strict_equal(machine['owned_stat_page_prediction'],dict(initial_frames=pages,anonymous_frames=sorted(predicted['vm'].contents),
        actual_loader_rows=loader['rows'],actual_loader_modules=loader['modules'],
        original_metadata_sha256=consumer.sha(initial['metadata']),
        from_requests_and_independent_allocator=True,from_native_reply_or_page_tables=False,
        includes_freed_pages_with_retained_contents=True))
    qmp=verify_qmp(case_dir,row,consumer.support,symbols,pages)
    del predicted,loader,initial,claimed
    for name in ('debug.log','hardware.log'):
        shutil.copyfile(case_dir/name,output/name)
        assert (case_dir/name).read_bytes()==(output/name).read_bytes()
    module=None if row['module'] is None else Path(row['module']['path'])
    actual=consumer.observe(output,built,row['fixture'],machine,module)
    assert strict_equal(actual,row['observations']) and actual['status']=='PASS'
    outputs={}
    for name in ('expected-calls.json','expected-memory.json','observations.json'):
        assert (output/name).read_bytes()==(case_dir/name).read_bytes(),('original complete observer replay differs',name)
        outputs[name]=dict(original=identity(case_dir/name),replayed=identity(output/name))
    return dict(case=row['case'],status='PASS',saved_case_report=identity(case_dir/'report.json'),
        launch=launch,program=program,qmp=qmp,observations=actual,replayed_outputs=outputs,
        new_guest_boots=0,new_syscall_executions=0,original_case_files_modified=False)


def aggregate(results,consumer):
    assert len(results)==4 and {(r['case']['board'],r['case']['variant']) for r in results}==EXPECTED_CASES
    observations=[r['observations'] for r in results]
    totals={name:sum(row[name] for row in observations) for name in TOTAL_FIELDS}
    assert totals['actual_syscalls']==totals['completed_returns']==2*sum(len(consumer.oracle.plan(v)) for v in ('c','d'))
    assert all(totals[name]>0 for name in ('stat_calls','lstat_calls','newfstatat_calls',
        'partial_metadata_transfers','zero_prefix_refusals','metadata_refusals','planner_refusals',
        'noncontiguous_two_segment_transfers','owned_pathname_calls','pathname_copied_bytes',
        'pathname_two_segment_transfers','pathname_noncontiguous_transfers','pathname_short_captures',
        'owned_pathname_successes','owned_pathname_legacy_outputs'))
    return totals

def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ('runtime-source-root','observer-source-root','saved-report','observer-binding','interruption-report','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--interruption-sha256',required=True,help='Expected SHA-256 of the separately preserved interruption receipt')
    args=parser.parse_args()
    assert re.fullmatch('[0-9a-f]{64}',args.interruption_sha256)
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    native_root,observer_root=args.runtime_source_root,args.observer_source_root
    old_output=args.saved_report.parent
    assert native_root!=observer_root and not args.output.exists()
    for root in (native_root,observer_root,old_output):
        assert not args.output.is_relative_to(root) and not root.is_relative_to(args.output)
    assert args.saved_report.name=='report.json'
    assert identity(args.interruption_report)['sha256']==args.interruption_sha256
    saved_raw=args.saved_report.read_bytes();binding_raw=args.observer_binding.read_bytes()
    saved,binding=json.loads(saved_raw),json.loads(binding_raw)
    interruption=json.loads(args.interruption_report.read_bytes())
    original_state=validate_interruption(interruption,args.saved_report,args.observer_binding)
    assert saved['output']==str(old_output) and binding['consumer_report']==str(args.saved_report)
    results=validate_saved_report(saved,binding,native_root,observer_root)
    source_evidence=inventory(old_output)
    args.output.mkdir(parents=True)
    report=dict(schema=SCHEMA,status='RUNNING',saved_evidence_qualified=False,original_campaign_qualified=False,
        original_make_target_exit_zero=False,new_guest_boots=0,new_syscall_executions=0,new_qmp_commands=0,
        historical_guest_boots=4,historical_job=original_state,historical_case_reports=[r['case']['name'] for r in results],
        original_report=identity(args.saved_report),original_binding=identity(args.observer_binding),
        interruption=identity(args.interruption_report),runtime_report=saved['runtime_report'],runtime_image=saved['runtime_image'],
        native_source_root=str(native_root),observer_source_root=str(observer_root),
        replay_driver=identity(__file__),python=identity(Path(sys.executable).resolve()),
        full_linux_acceptance='HOLD',native_verifier_replaced=False,native_source_paths_rewritten=False,
        original_receipts_modified=False,stages=[],results=[],original_verify_inputs_calls=0,
        command=[str(Path(__file__).resolve()),*sys.argv[1:]])
    write(args.output/'original-evidence-inventory.json',source_evidence)
    def phase(name):
        report['stages'].append(dict(name=name,monotonic_ns=time.monotonic_ns()))
        write(args.output/'report.json',report)
    saved_path=list(sys.path);saved_modules={name:sys.modules.get(name) for name in (OVERLAY,MODEL,CONSUMER)}
    started=time.monotonic()
    try:
        phase('load-retained-source-domains')
        assert report['python']==saved['tools']['python']
        sys.path[:0]=[str(native_root/'tests'),str(native_root/'tools')]
        for name in IMPORTS:
            module=importlib.import_module(name)
            assert Path(module.__file__).resolve().is_relative_to(native_root),(name,module.__file__)
        runtime=sys.modules['build_disk_init_runtime'];ordinary=sys.modules['test_disk_init_runtime']
        assert runtime.ROOT==ordinary.ROOT==native_root
        assert identity(runtime.__file__)==saved['native_verifier']==binding['native_verifier']
        overlay_path=observer_root/'tools/run_disk_init_owned_stat_observer.py'
        assert identity(overlay_path)==binding['runner']==saved['observer_inputs']['tools/run_disk_init_owned_stat_observer.py']
        overlay=load_file(OVERLAY,overlay_path)
        assert overlay.ROOT==observer_root
        runtime_bytes=Path(saved['runtime_report']['path']).read_bytes();built=json.loads(runtime_bytes)
        assert built['status']=='BUILT' and built['runtime_qualified'] is False
        assert built['native_linked_object_count']==built['native']['linked_object_count']==101
        assert built['native']['preserved_vm_runtime_native']['linked_object_count']==64
        assert saved['all_inputs_frozen_monotonic_ns']>built['image_frozen_monotonic_ns']
        assert built['executable']['image']==saved['runtime_image']
        inputs={key:built[key] for key in ('source_inputs','native_linked_object_count')}
        copies=overlay.check_inputs(native_root,inputs)
        assert copies==binding['native_build_inputs'] and len(copies)==553
        built={key:built[key] for key in ('physical_binding','executable')}
        native_verifier=runtime.verify_runtime
        phase('original-verify-inputs-before-replay')
        ordinary.verify_inputs(saved);report['original_verify_inputs_calls']+=1
        assert runtime.verify_runtime is native_verifier
        assert Path(saved['runtime_report']['path']).read_bytes()==runtime_bytes
        model=overlay.load_file(MODEL,observer_root/'tests/disk_init_owned_stat_runtime_support.py')
        consumer=overlay.load_file(CONSUMER,observer_root/'tests/test_disk_init_owned_stat_runtime.py')
        assert consumer.ROOT==native_root and consumer.support.runtime is runtime and consumer.oracle is model
        assert identity(model.__file__)==binding['selected_observer']
        assert identity(consumer.__file__)==binding['selected_consumer']
        consumer.verify_observer_inputs(saved)
        origins=binding_origins(overlay,native_root,binding);functions=freeze_functions(native_root)
        assert len(functions)==binding['preserved_verifier_functions']
        assert set(saved['source_inputs'])=={str(p.relative_to(native_root)) for p in ordinary.source_paths()}
        report.update(native_build_inputs=copies,module_origins=origins,
            original_main_module_alias=dict(original='__main__',replayed=OVERLAY,source=binding['runner']),
            verifier_functions=[dict(module=name,attribute=attribute,source=identity(sys.modules[name].__file__))
                for name,attribute in sorted(functions)],original_complete_observer=identity(consumer.__file__))
        phase('retained-source-domains-frozen')
        for row in results:
            phase('replay-'+row['case']['name'])
            report['results'].append(replay_case(args.output/row['case']['name'],old_output,row,saved,built,consumer))
        report['replayed_totals']=aggregate(report['results'],consumer)
        phase('original-verify-inputs-after-replay')
        ordinary.verify_inputs(saved);report['original_verify_inputs_calls']+=1
        consumer.verify_observer_inputs(saved)
        assert report['original_verify_inputs_calls']==2
        assert overlay.module_origins(native_root)==origins
        assert overlay.check_inputs(native_root,inputs)==copies
        for (name,attribute),function in functions.items():
            assert getattr(sys.modules[name],attribute) is function,(name,attribute,'verifier changed')
        assert Path(saved['runtime_report']['path']).read_bytes()==runtime_bytes
        assert args.saved_report.read_bytes()==saved_raw and args.observer_binding.read_bytes()==binding_raw
        assert identity(args.interruption_report)==report['interruption']
        assert inventory(old_output)==source_evidence,'original saved evidence changed'
        assert identity(__file__)==report['replay_driver']
        assert identity(Path(sys.executable).resolve())==report['python']
        shutil.copyfile(__file__,args.output/'completion-source.py')
        report.update(status='PASS',saved_evidence_qualified=True,
            historical_completed_returns=report['replayed_totals']['completed_returns'],
            complete_memory_oracle_replayed=True,complete_qmp_records_rebound=True,
            two_original_verify_inputs_completed=True,all_saved_evidence_reread=True,
            all_modules_and_native_source_copies_reread=True,
            original_failed_campaign_and_cancelled_job_unchanged=True,
            original_native_preflight_and_final_constraints_retained=True,
            full_native_artifact_closure_required_externally=True,
            artifact_manifest=consumer.artifact_manifest(args.output),elapsed=time.monotonic()-started)
        phase('saved-evidence-qualification-complete')
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc(),elapsed=time.monotonic()-started)
        raise
    finally:
        sys.path[:]=saved_path
        for name,previous in saved_modules.items():
            if previous is None:sys.modules.pop(name,None)
            else:sys.modules[name]=previous
        report['source_module_selection_restored']=True
        write(args.output/'report.json',report)
    print(json.dumps(dict(status=report['status'],qualification='saved-evidence-completion',
        original_campaign_qualified=False,new_guest_boots=0,new_syscall_executions=0,
        historical_completed_returns=report['historical_completed_returns'],report=str(args.output/'report.json'))))


if __name__=='__main__':main()
