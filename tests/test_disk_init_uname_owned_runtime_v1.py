#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run and replay the exact owned-usercopy uname candidate through real CPL3."""
from __future__ import annotations
import argparse
import collections
from contextlib import ExitStack
import copy
import json
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from unittest import mock

if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned uname qualification requires Python assertions')
_preparser=argparse.ArgumentParser(add_help=False)
_preparser.add_argument('--source-root',type=Path)
_preargs,_=_preparser.parse_known_args()
ROOT=(_preargs.source_root or Path(__file__).resolve().parents[1]).resolve()
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools'),str(Path(__file__).resolve().parent)]
import disk_init_runtime_support as support
import disk_init_pmm_observer as pmm_observer
import disk_init_uname_owned_runtime_support_v1 as oracle
import test_disk_init_runtime as ordinary
import ext2_fixture_support as fixture_tools
import build_disk_init_uname_owned_v1_runtime as composition
from test_x86_virtio_blk_legacy import QEMU_SHA256,artifact_manifest,command,executable
sha,words=support.sha,support.words
SCHEMA='heptakernel.disk-init-uname-owned-runtime-execution.v1'
QEMU_READER=ROOT/'tools/restore_hia_qualified_qemu_v1.py'

def canonical_json(value):
    """Compare the complete JSON representation, including integer address keys."""
    def unique_pairs(rows):
        result={}
        for key,item in rows:
            assert key not in result,('duplicate serialized JSON key',key)
            result[key]=item
        return result
    normalized=json.loads(json.dumps(value,allow_nan=False),object_pairs_hook=unique_pairs)
    return json.dumps(normalized,sort_keys=True,separators=(',',':'),allow_nan=False)


def memory_reader(machine,symbols):
    row=machine['dumps']['kernel-memory'];data=Path(row['file']['path']).read_bytes()
    assert row['address']==symbols['__kernel_start'] and len(data)==row['bytes'] and sha(data)==row['file']['sha256']
    def at(address,size):
        offset=address-row['address'];assert 0<=offset and offset+size<=len(data)
        return data[offset:offset+size]
    def get(name,size):return at(symbols[name],size)
    return at,get


def predictions(machine,symbols,fixture):
    _,get=memory_reader(machine,symbols)
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    loader=pmm_observer.parse_handoff(low,extra,get('boot_request',32),get('boot_work',16384),True)
    initial,claimed=pmm_observer.expected_user_memory(loader,symbols)
    return loader,initial,claimed,oracle.expected(fixture,initial,claimed)


def frame_dumper(fixture):
    def dump(monitor,machine,symbols,output):
        loader,initial,claimed,expected=predictions(machine,symbols,fixture)
        # Capture before asserting final allocator state, preserving failure evidence.
        for name,physical in zip(support.USER_FRAME_NAMES,claimed['physical_pages'],strict=True):
            label='allocated-user-'+name
            machine['dumps'][label]=monitor.dump(physical,4096,Path(output)/(label+'.bin'))
        machine['user_memory_dump_prediction']=dict(physical_pages=claimed['physical_pages'],bytes=24576,
            from_actual_loader_records_and_independent_allocator=True,from_native_claim_receipt=False)
        pages=sorted(expected['vm'].contents)
        for physical in pages:
            label=f'owned-uname-anonymous-{physical:08x}'
            machine['dumps'][label]=monitor.dump(physical,4096,Path(output)/(label+'.bin'))
        machine['owned_uname_page_prediction']=dict(initial_frames=claimed['physical_pages'],anonymous_frames=pages,
            actual_loader_rows=loader['rows'],actual_loader_modules=loader['modules'],original_metadata_sha256=sha(initial['metadata']),
            from_requests_and_independent_allocator=True,from_native_reply_or_page_tables=False,includes_freed_pages_with_retained_contents=True)
    return dump


def observe(output,built,fixture,machine,module=None):
    output=Path(output);symbols=built['physical_binding']['symbols'];at,get=memory_reader(machine,symbols)
    for row in machine['dumps'].values():
        raw=Path(row['file']['path']).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['file']['sha256']
    loader,initial,claimed,expected=predictions(machine,symbols,fixture)
    memory,vm,rows=expected['memory'],expected['vm'],expected['rows'];last=rows[-1]
    compare=support.compare;program=fixture['program']
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    pmm=pmm_observer.observe_pmm(get,symbols,low,extra,True);assert pmm['physical_pages']==claimed['physical_pages']
    mapping,paging=support.observe_paging(get,symbols,built['physical_binding'],True,machine['cpu'],
        physical_pages=claimed['physical_pages'],claim_receipt=claimed['receipt'],loader_alias_retired=True,
        anonymous_initialized=True,anonymous_expected=expected['anonymous'])
    assert paging['anonymous_memory']['live_pages']==0
    support.compare(get('system_context',122880)[81920:],bytes(122880-81920),'complete unused outer context')
    allocated=support.observe_allocated_user_memory(machine,pmm,expected_stack=bytes(memory.initial[support.STACK]),
        expected_code=bytes(memory.initial[support.CODE]),expected_data=memory.data())
    anonymous_records=[]
    for physical,wanted in sorted(vm.contents.items()):
        row=machine['dumps'][f'owned-uname-anonymous-{physical:08x}'];assert row['address']==physical and row['bytes']==4096
        actual=Path(row['file']['path']).read_bytes();compare(actual,wanted,f'whole independently predicted anonymous page {physical:#x}')
        anonymous_records.append(dict(physical=physical,bytes=4096,sha256=sha(actual),final_owner_released=True,complete_contents_compared=True))
    compare(get('frame_bridge_context',13712),expected['context'],'complete original VFS frame context and staging')
    compare(get('state',9024),expected['state'],'complete canonical descriptor/OFD/inode state')
    compare(get('user_first',4096),bytes(memory.legacy[:4096]),'complete legacy copy window')
    compare(get('user_second',4096),bytes(4096),'legacy neighbour untouched')
    context=get('system_context',81920)
    compare(context[oracle.PRIVATE_REQUEST:oracle.PRIVATE_REQUEST+136],expected['private_request'],'complete original private request and retained zero suffix')
    compare(context[oracle.PLANNER_REQUEST:oracle.PLANNER_REQUEST+64],expected['planner_request'],'last complete ordinary planner request')
    compare(context[oracle.PLAN:oracle.PLAN+192],expected['plan'],'last complete owner-derived copy plan')
    compare(context[oracle.PLAN+192:],bytes(81920-oracle.PLAN-192),'unused composite-context tail retained')
    compare(get('saved',128),last['saved'],'full original saved syscall registers')
    compare(get('adapter_request',16),words(1,last['result']),'full-width return request')
    compare(get('process_state',32),bytes(32),'original live process ownership')
    compare(get('captured_frame',8),words(symbols['syscall_top']-160),'captured frame owner')
    compare(at(symbols['syscall_top']-160,160),last['frame'],'complete raw return frame')
    diagnostic=[0]*32;diagnostic[0]=int.from_bytes(b'HDKINIT1','little');diagnostic[1]=1;diagnostic[2]=11
    diagnostic[4]=diagnostic[5]=len(rows);diagnostic[6]=diagnostic[7]=1;diagnostic[8]=2;diagnostic[9]=1
    diagnostic[10]=diagnostic[11]=5;diagnostic[12]=diagnostic[13]=1;diagnostic[14]=last['result'];diagnostic[16]=diagnostic[18]=1
    diagnostic[20]=program['bytes'];diagnostic[21]=program['entry'];diagnostic[22]=support.USER_RSP
    diagnostic[23]=symbols['syscall_top']-224;diagnostic[24]=diagnostic[25]=symbols['syscall_top']-160
    diagnostic[26]=5;diagnostic[29]=symbols['boot_top'];diagnostic[30]=1
    compare(get('runtime_state',256),words(*diagnostic),'complete runtime diagnostics')
    retirement=support.observe_loader_alias_retire(get,symbols,machine['cpu'],calls=1,retired=True)
    timer=support.observe_timer(get,symbols,True,cpu=machine['cpu']);support.observe_stop_report(get,False)
    user_context=support.observe_user_context(get,symbols,program,True)
    descriptors=support.observe_descriptors(get,symbols,True);activation=support.observe_activation(get,symbols,machine['cpu'])
    boot=Path(built['executable']['image']['path']).read_bytes();immutable=0
    for segment in support.elf(boot)['segments']:
        if segment['type']==1 and segment['flags']==5:
            compare(at(segment['physical'],segment['file_bytes']),boot[segment['offset']:segment['offset']+segment['file_bytes']],
                'complete immutable runtime text and readonly data');immutable+=segment['file_bytes']
    disk=Path(fixture['image']).read_bytes();snapshot_row=machine['dumps']['snapshot-reservation']
    snapshot=Path(snapshot_row['file']['path']).read_bytes();disk_at=support.IMAGE-snapshot_row['address']
    compare(snapshot[disk_at:disk_at+len(disk)],disk,'complete unchanged disk snapshot')
    if module is not None:
        assert len(loader['modules'])==1
        compare(Path(machine['dumps']['module-0']['file']['path']).read_bytes(),Path(module).read_bytes(),'complete loader module retained')
    else:assert not loader['modules']
    cpu=machine['cpu'];assert machine['stopped_reason']=='user-owned-pause-loop'
    assert (cpu['cpl'],cpu['cs'],cpu['ss'],cpu['gs'],cpu['rsp'],cpu['hlt'],cpu['efer'])==(3,0x43,0x3b,0x3b,support.USER_RSP,0,0xd01)
    assert cpu['cr3']==symbols['pml4'] and cpu['cr2']==0 and not cpu['smm']
    assert cpu['cr0']&0x80010001==0x80010001 and cpu['cr4']&0x20 and not cpu['cr4']&0x211000
    assert cpu['rfl']&0x200 and not cpu['rfl']&0x400
    assert program['symbols']['user_pause']<=cpu['rip']<program['symbols']['user_pause_end']
    assert cpu['rax']==program['token'] and (output/'debug.log').read_bytes()==b''
    hardware=(output/'hardware.log').read_text()
    assert not re.findall(r'^\s*\d+: v=0e e=[0-9a-f]+ i=\d+ cpl=\d+ ',hardware,re.I|re.M),'bounded copies must not enter a page-fault handler'
    summaries=[dict(index=r['index'],label=r['label'],number=r['number'],full_number=r['full_number'],result=r['signed_result'],
        owned_uname=r['owned_uname'],metadata_result=r['metadata_result'],planner_result=r['planner_result'],
        admitted=r['admitted'],copied=r['copied'],segments=r['segments'],registers_hex=r['registers'].hex(),
        snapshot_hex=r['snapshot'].hex(),snapshot_slot=r['snapshot_slot'],snapshot_address=r['snapshot_address'],
        uts_record_hex=None if r['uts_record'] is None else r['uts_record'].hex(),copy_window_hash=r['copy_hash'],
        state_before_sha256=sha(r['state_before']),state_after_sha256=sha(r['state_after']),
        stage_before_sha256=sha(r['stage_before']),stage_after_sha256=sha(r['stage_after']),
        private_request_hex=r['private_request'].hex(),plan_before_hex=r['plan_before'].hex(),plan_after_hex=r['plan_after'].hex()) for r in rows]
    support.write_json(output/'expected-calls.json',summaries)
    support.write_json(output/'expected-memory.json',dict(actual_loader_rows=loader['rows'],actual_loader_modules=loader['modules'],
        initial_physical_frames=claimed['physical_pages'],anonymous_frames=anonymous_records,transactions=vm.history,
        final_state=expected['anonymous']['state'],final_book=expected['anonymous']['book'],final_tables=expected['anonymous']['tables']))
    uname_rows=[r for r in rows if r['uname']];owned=[r for r in uname_rows if r['owned_uname']]
    copied_rows=[r for r in owned if r['copied'] is not None and r['copied']>0]
    successful=[r for r in uname_rows if r['result']==0]
    result=dict(status='PASS',actual_syscalls=len(rows),completed_returns=len(rows),
        uname_calls=len(uname_rows),owned_uname_calls=len(owned),legacy_uname_calls=len(uname_rows)-len(owned),
        successful_uname_calls=len(successful),native_copied_bytes=sum(r['copied'] for r in copied_rows),
        actual_positive_transfers=len(copied_rows),partial_uname_transfers=sum(r['copied']<oracle.UTS_BYTES for r in copied_rows),
        zero_prefix_refusals=sum(r['copied']==0 for r in owned),metadata_refusals=sum(r['metadata_result']<0 for r in owned),
        planner_refusals=sum(r['planner_result'] is not None and r['planner_result']<0 for r in owned),
        two_segment_transfers=sum(len(r['segments'])==2 and bool(r['copied']) for r in owned),
        noncontiguous_two_segment_transfers=sum(len(r['segments'])==2 and r['segments'][1][1]!=r['segments'][0][1]+4096 for r in owned),
        errno_returns=sum(r['signed_result']<0 for r in rows),
        errno_counts=dict(collections.Counter(str(r['signed_result']) for r in rows if r['signed_result']<0)),
        complete_uts_record_bytes_compared=oracle.UTS_BYTES*len(successful),
        complete_return_register_bytes_compared=160*len(rows),exact_intermediate_snapshot_bytes=sum(len(r['snapshot']) for r in rows),
        complete_initial_user_frame_bytes_compared=24576,complete_anonymous_physical_bytes_compared=4096*len(vm.contents),
        complete_vfs_context_bytes_compared=13712,complete_private_request_bytes_compared=136,complete_plan_bytes_compared=192,
        whole_vm_publication_bytes_compared=128+544+8192+4096,immutable_runtime_bytes_compared=immutable,whole_disk_snapshot_bytes_compared=len(disk),
        original_integer_registers_preserved=True,legacy_copy_window_retained=True,expected_physical_addresses_from_loader_and_requests=True,
        native_allocation_results_or_pte_bytes_used_as_expected=False,all_anonymous_pages_released=True,initial_six_frames_retained=True,
        all_transferred_physical_pages_observed_in_full=True,actual_supervisor_page_faults=0,permission_failures_checked_before_data_access=True,
        uts_abi_from_independent_specification=True,canonical_state_compared_at_final_observation=True,
        file_cursor_checked_via_seek_returns=False,complete_per_call_kernel_state_observed=False,
        full_uts_required_for_zero_return=True,partial_prefix_retained_with_efault=True,
        fault_recovery_qualified=False,path_metadata_usercopy_qualified=False,general_usercopy_or_linux_compatibility_qualified=False,
        native_pmm=pmm,native_user_paging=paging,physical_mapping=mapping,allocated_user_memory=allocated,native_loader_alias_retire=retirement,
        native_user_context=user_context,descriptor_tables=descriptors,native_descriptor_activation=activation,native_timer=timer,full_linux_acceptance='HOLD')
    support.write_json(output/'observations.json',result);return result


def execution_view(bound):
    """Pass actual image and physical symbols to the unchanged read-only observer."""
    assert bound['schema']==composition.SCHEMA and bound['status']=='LINKED'
    assert bound['linked_object_count']==103 and bound['guest_executions']==0
    return dict(executable={key:bound[key] for key in ('linked','image')},
        physical_binding=bound['static_proofs']['physical_binding'])


def source_inputs():
    paths=set(ordinary.source_paths())|set(composition.runtime.source_paths())|{QEMU_READER}
    for module in tuple(sys.modules.values()):
        name=getattr(module,'__file__',None)
        if name:
            path=Path(name).resolve()
            if path.is_file() and path.is_relative_to(ROOT): paths.add(path)
    campaign_root=Path(__file__).resolve().parents[1]
    paths.update((Path(__file__).resolve(),Path(oracle.__file__).resolve(),
        campaign_root/'tools/disk_init_uname_owned_runtime_v1.mk'))
    result={}
    for path in sorted(paths):
        label=('source/'+str(path.relative_to(ROOT)) if path.is_relative_to(ROOT)
               else 'campaign/'+str(path.relative_to(campaign_root)))
        assert label not in result
        result[label]=support.identity(path)
    return result


def verify_sources(report):
    assert report['source_root']==str(ROOT)
    assert source_inputs()==report['source_inputs']
    for label,row in report['source_inputs'].items():
        assert support.identity(row['path'])==row
        frozen=Path(report['output'])/'inputs'/label
        assert frozen.read_bytes()==Path(row['path']).read_bytes(),label
    for row in report['tools'].values(): assert support.identity(row['path'])==row
    for row in report['input_reports'].values(): assert support.identity(row['path'])==row


def qemu_readback(restoration,output,label,commands):
    argv=[str(Path(sys.executable).resolve()),'-I','-S','-B',str(QEMU_READER),
          '--verify-only',str(restoration)]
    raw=command(output,label,argv,commands)
    result=json.loads(raw)
    assert result['schema']=='heptakernel.hia-qualified-qemu-restoration.v1'
    assert result['status']=='QUALIFIED_RUNTIME_READBACK_PASS'
    assert result['selected_files']==171 and result['selected_bytes']==86022181
    assert result['archive_members_verified']==1504
    assert result['new_qemu_invocations']==result['new_guest_executions']==result['new_hia_compiler_invocations']==0
    return result


def prepare(output):
    output.mkdir(parents=True,exist_ok=False)
    initial=pmm_observer.reference.reference([(0,64*1024*1024,1,1)],[],
        kernel_start=0x100000,kernel_end=0x300000)
    claimed=pmm_observer.claim_reference.reference(initial)
    frozen=time.monotonic_ns(); rows=[]
    for variant in ('a','b'):
        target=output/variant;target.mkdir()
        program=oracle.user_program(target/'program',frozen,variant)
        files={}
        for name,size,stride in (('alpha',2399,37),('beta',3073,43)):
            path=target/(name+'.bin');raw=bytes((i*stride+17)&255 for i in range(size))
            path.write_bytes(raw)
            files['/vfs/'+name+'.bin']=dict(payload_path=str(path),size=size,sha256=sha(raw))
        fixture=dict(program=program,files=files)
        wanted=oracle.expected(fixture,initial,claimed)
        observations=wanted['rows']
        rows.append(dict(variant=variant,program=program,syscalls=len(observations),
            uname_calls=sum(row['uname'] for row in observations),
            owned_uname_calls=sum(row['owned_uname'] for row in observations),
            successful_uname_calls=sum(row['uname'] and row['result']==0 for row in observations),
            partial_prefixes=[row['copied'] for row in observations
                if row['copied'] is not None and 0<row['copied']<oracle.UTS_BYTES],
            snapshot_bytes=sum(len(row['snapshot']) for row in observations),
            code_bytes=program['code_bytes']))
    report=dict(schema='heptakernel.disk-init-uname-owned-preparation.v1',status='PASS',
        synthetic_loader=True,new_hia_compilers=0,new_native_calls=0,new_guest_executions=0,
        runtime_qualified=False,results=rows)
    support.write_json(output/'report.json',report)
    return report


def old_bridge_observation(built,fixture,machine):
    """Require completed user calls and the original bridge's exact ENOSYS results."""
    symbols=built['physical_binding']['symbols']
    loader,initial,claimed,_=predictions(machine,symbols,fixture)
    pages=support.read_user_frames(machine,dict(physical_pages=claimed['physical_pages']))
    data=b''.join(pages['data'+str(i)] for i in range(4))
    program=fixture['program'];rows=[]
    for index,call in enumerate(program['plan']):
        if call['nr']&0xffffffff!=63: continue
        returned=data[support.RESULT_OFFSET+index*160:support.RESULT_OFFSET+(index+1)*160]
        registers=dict(support.raw.SEEDS,**{key:call[key] for key in ('rdi','rsi','rdx','r10','r8','r9')},
            rax=(-38)&oracle.MASK,rcx=program['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
        wanted=words(*(registers[name] for name in support.raw.RAW_ORDER),
            support.USER_RSP,0x202,0x43,0x3b,0x3b)
        assert returned==wanted,call['label']
        rows.append(dict(index=index,label=call['label'],result=-38,registers_hex=returned.hex()))
    assert len(rows)==11
    assert data[support.COUNTER_OFFSET:support.COUNTER_OFFSET+8]==words(22)
    assert data[support.DONE_OFFSET:support.DONE_OFFSET+8]==words(program['token'])
    assert machine['stopped_reason']=='user-owned-pause-loop' and machine['cpu']['cpl']==3
    return dict(status='DETECTED',actual_syscalls=22,completed_returns=22,
        uname_calls=len(rows),all_uname_results=-38,original_runtime_image=built['executable']['image'],
        original_runtime_unmodified=True,complete_uname_return_registers=rows,
        user_completion_observed=True,positive_qualification_credit=False)


def run_owned_case(output,case,args,built,frozen,*,old_control=False):
    output.mkdir();row=dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
    def save(): support.write_json(output/'report.json',row)
    try:
        program=oracle.user_program(output/'program',frozen,case['variant'])
        fixture=support.make_disk(output/'disk',program,case['block_size'],frozen)
        before=Path(fixture['image']).read_bytes();module=None
        if case.get('module_bytes'):
            module=output/'module.bin';module.write_bytes(secrets.token_bytes(case['module_bytes']))
        row.update(program=program,fixture=fixture,module=support.identity(module) if module else None,
            disk_before_sha256=sha(before),program_created_after_input_freeze=True)
        save()
        machine=support.run_machine(output,case['board'],case['ram_mib'],args.qemu,built,fixture,
            module=module,timeout=300,readonly=True,frame_dumper=frame_dumper(fixture))
        row['machine']=machine;save()
        observed=(old_bridge_observation(built,fixture,machine) if old_control
                  else observe(output,built,fixture,machine,module))
        assert Path(fixture['image']).read_bytes()==before
        assert support.identity(program['path'])==dict(path=program['path'],bytes=program['bytes'],sha256=program['sha256'])
        for key in ('source','object','linked','syscall_plan'):
            assert support.identity(program[key]['path'])==program[key]
        row.update(status='DETECTED' if old_control else 'PASS',observations=observed,
            disk_unchanged=True,disk_after_sha256=sha(before),backing_disk_bytes_compared=len(before),
            live_guest_memory_modified=False,external_readonly_qmp_observation=True)
    except BaseException as error:
        row['error']=repr(error);raise
    finally:save()
    return row


def cases():
    return [dict(name=board+'-'+variant,board=board,variant=variant,kind='positive',
        ram_mib=64 if variant=='a' else 32,block_size=1024 if variant=='a' else 4096,
        module_bytes=0 if variant=='a' else 1024)
        for board in ('pc','q35') for variant in ('a','b')]


def ordinary_cases():
    result=[]
    for board in ('pc','q35'):
        for variant,size in (('a',1024),('b',4096)):
            result.append(dict(name=board+'-'+variant,board=board,variant=variant,
                block_size=size,kind='positive',ram_mib=64,module_bytes=1024 if variant=='b' else 0))
        for kind in ('missing-second','bad-elf','bad-layout'):
            result.append(dict(name=board+'-'+kind,board=board,variant='a',block_size=1024,kind=kind,ram_mib=64))
    result.extend((dict(name='pc-low-ram',board='pc',variant='a',block_size=1024,kind='low-ram',ram_mib=8),
        dict(name='q35-module-overlap',board='q35',variant='a',block_size=1024,kind='module-overlap',ram_mib=64,module_bytes=2*1024*1024)))
    return result


def verify_summary(report):
    assert report['schema']==SCHEMA and report['status']=='PASS'
    assert report['default_runtime_adopted'] is False and report['full_linux_acceptance']=='HOLD'
    assert report['guest_memory_or_register_mutation'] is False
    assert type(report['native_objects']) is int and report['native_objects']==103
    expected=cases()[:1] if report['development_filtered'] else cases()
    assert [row['case'] for row in report['results']]==expected
    assert all(row['status']=='PASS' for row in report['results'])
    if not report['development_filtered']:
        assert [row['case'] for row in report['ordinary_results']]==ordinary_cases()
        assert len(report['controls'])==2
        assert {row['case']['board'] for row in report['controls']}=={'pc','q35'}
        assert all(row['status']=='DETECTED' and row['observations']['positive_qualification_credit'] is False
                   for row in report['controls'])
    else:
        assert not report['ordinary_results'] and not report['controls']
    observed=[row['observations'] for row in report['results']]
    assert report['owned_campaign_syscalls']==sum(row['actual_syscalls'] for row in observed)
    assert report['uname_calls']==sum(row['uname_calls'] for row in observed)
    assert report['owned_uname_calls']==sum(row['owned_uname_calls'] for row in observed)
    assert report['successful_uname_calls']==sum(row['successful_uname_calls'] for row in observed)
    assert report['ordinary_syscalls']==sum(row['observations']['actual_syscalls'] for row in report['ordinary_results'])
    assert report['positive_and_retained_boots']==len(report['results'])+len(report['ordinary_results'])
    assert report['separate_original_bridge_controls']==len(report['controls'])
    assert report['bounded_owned_uname_qualified'] is (not report['development_filtered'])
    assert len({row['runtime_image']['sha256'] for row in report['results']+report['ordinary_results']})==1
    assert all(row['runtime_image']==report['runtime_image'] for row in report['results']+report['ordinary_results'])


def replay(report_path,output):
    report=json.loads(report_path.read_bytes());verify_summary(report)
    output.mkdir(parents=True,exist_ok=False)
    readers={str(Path(report['tools'][name]['path']).resolve()) for name in ('nm','objdump')}
    restoration=Path(report['input_reports']['qemu_restoration']['path']).parent
    qemu_argv=[report['tools']['python']['path'],'-I','-S','-B',str(QEMU_READER),
               '--verify-only',str(restoration)]
    original_popen=subprocess.Popen;processes=collections.Counter()
    def denied(*args,**kwargs): raise AssertionError('Saved replay cannot execute target code or guests')
    def guarded(arguments,*args,**kwargs):
        assert isinstance(arguments,(list,tuple)) and arguments and not kwargs.get('shell')
        first=arguments[0];resolved=str(Path(first if Path(first).is_absolute() else shutil.which(first)).resolve())
        assert resolved in readers or list(arguments)==qemu_argv,('nonreader process',resolved)
        assert kwargs.get('executable') in (None,arguments[0],resolved)
        processes[resolved]+=1
        return original_popen(arguments,*args,**kwargs)
    with ExitStack() as scope:
        scope.enter_context(mock.patch.object(subprocess,'Popen',guarded))
        scope.enter_context(mock.patch.object(support,'run_machine',denied))
        scope.enter_context(mock.patch.object(composition,'build',denied))
        bound=composition.verify(report['input_reports']['composition']['path'])
        built=execution_view(bound)
        baseline=json.loads(Path(report['input_reports']['baseline']['path']).read_bytes())
        qemu_commands=[]
        qualified=qemu_readback(restoration,output,'qualified-qemu-readback',qemu_commands)
        assert qualified==report['qemu_closure_before']==report['qemu_closure_after']
        verify_sources(report)
        for index,row in enumerate(report['results']):
            target=output/('owned-'+str(index));target.mkdir()
            original=Path(report['output'])/row['case']['name']
            for name in ('debug.log','hardware.log'):
                shutil.copyfile(original/name,target/name)
            actual=observe(target,built,row['fixture'],row['machine'],
                Path(row['module']['path']) if row['module'] else None)
            assert canonical_json(actual)==canonical_json(row['observations']),row['case']['name']
        for index,row in enumerate(report['ordinary_results']):
            target=output/('ordinary-'+str(index));target.mkdir()
            original=Path(report['output'])/('ordinary-'+row['case']['name'])
            for name in ('debug.log','hardware.log'):
                shutil.copyfile(original/name,target/name)
            actual=support.observe(target,built,row['fixture'],row['machine'],row['case']['kind'],
                Path(row['module']['path']) if row['module'] else None)
            assert canonical_json(actual)==canonical_json(row['observations']),row['case']['name']
        for row in report['controls']:
            actual=old_bridge_observation(baseline,row['fixture'],row['machine'])
            assert canonical_json(actual)==canonical_json(row['observations'])
        for path,row in report['files'].items():
            assert support.identity(path)==row
        verify_sources(report)
    controls=[]
    for name,change in (
        ('invented-default-adoption',lambda row:row.update(default_runtime_adopted=True)),
        ('invented-syscall-count',lambda row:row.update(owned_campaign_syscalls=row['owned_campaign_syscalls']+1)),
        ('invented-ordinary-syscall-count',lambda row:row.update(ordinary_syscalls=row['ordinary_syscalls']+1)),
        ('invented-positive-boot-count',lambda row:row.update(positive_and_retained_boots=row['positive_and_retained_boots']+1)),
        ('invented-control-boot-count',lambda row:row.update(separate_original_bridge_controls=row['separate_original_bridge_controls']+1)),
        ('invented-uname-success',lambda row:row.update(successful_uname_calls=row['successful_uname_calls']+1)),
        ('missing-positive-guest',lambda row:row['results'].pop())):
        changed=copy.deepcopy(report);change(changed)
        try: verify_summary(changed)
        except AssertionError: controls.append(name)
        else: raise AssertionError(('altered claim accepted',name))
    result=dict(schema='heptakernel.disk-init-uname-owned-runtime-replay.v1',status='PASS',
        execution=support.identity(report_path),owned_cases=len(report['results']),
        ordinary_cases=len(report['ordinary_results']),controls=len(report['controls']),
        rejected_claim_controls=controls,allowed_reader_processes=dict(processes),
        qualified_qemu_readback_commands=qemu_commands,
        new_hia_compilers=0,new_native_calls=0,new_guest_executions=0,
        complete_json_observations_compared=True,integer_address_keys_normalized=True,
        independent_complete_memory_predictions_recomputed=True,default_runtime_adopted=False,
        full_linux_acceptance='HOLD')
    support.write_json(output/'report.json',result);return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root',type=Path)
    for name in ('runtime-report','qemu','qemu-binary','qemu-restoration','output','replay'):
        parser.add_argument('--'+name,type=Path)
    parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--smoke',action='store_true',help='One development case without qualification')
    args=parser.parse_args()
    for key,value in vars(args).items():
        if isinstance(value,Path):setattr(args,key,value.resolve())
    if not args.output:parser.error('--output is required')
    if args.prepare_only:
        if any((args.runtime_report,args.qemu,args.qemu_binary,args.qemu_restoration,args.replay,args.smoke)):
            parser.error('preparation takes only output and source root')
        print(json.dumps(prepare(args.output),sort_keys=True));return
    if args.replay:
        if any((args.runtime_report,args.qemu,args.qemu_binary,args.qemu_restoration,args.smoke)):
            parser.error('saved replay takes only report, output and source root')
        print(json.dumps(replay(args.replay,args.output),sort_keys=True));return
    if not all((args.runtime_report,args.qemu,args.qemu_binary)):
        parser.error('execution requires runtime report and qualified QEMU wrapper and binary')
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),source_root=str(ROOT),
        development_filtered=args.smoke,results=[],ordinary_results=[],controls=[],
        bounded_owned_uname_qualified=False,default_runtime_adopted=False,full_linux_acceptance='HOLD',
        guest_memory_or_register_mutation=False,source_inputs={},tools={},input_reports={})
    def save():support.write_json(output/'report.json',report)
    try:
        bound=composition.verify(args.runtime_report);built=execution_view(bound)
        baseline_path=Path(bound['inputs']['original']['path'])
        baseline=json.loads(baseline_path.read_bytes())
        report['input_reports']=dict(composition=support.identity(args.runtime_report),baseline=support.identity(baseline_path))
        report['runtime_image']=bound['image'];report['native_objects']=103
        report['source_inputs']=source_inputs()
        for label,row in report['source_inputs'].items():
            target=output/'inputs'/label;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(Path(row['path']).read_bytes())
        report['tools']={name:support.identity(executable(name)) for name in ('as','ld','nm','objdump')}
        report['tools'].update(python=support.identity(Path(sys.executable).resolve()),
            qemu=support.identity(args.qemu),qemu_binary=support.identity(args.qemu_binary))
        for name in ('mke2fs','debugfs','e2fsck'):report['tools'][name]=support.identity(fixture_tools.executable(name))
        assert report['tools']['qemu_binary']['sha256']==QEMU_SHA256
        restoration=args.qemu_restoration or args.qemu.parent.parent
        report['commands']=[]
        qualified=qemu_readback(restoration,output,'qualified-qemu-before',report['commands'])
        assert qualified['qemu']['path']==str(args.qemu)
        assert qualified['qemu_binary']['path']==str(args.qemu_binary)
        assert qualified['qemu']['sha256']==report['tools']['qemu']['sha256']
        assert qualified['qemu_binary']['sha256']==report['tools']['qemu_binary']['sha256']
        report['qemu_closure_before']=qualified
        report['input_reports']['qemu_restoration']=support.identity(restoration/'report.json')
        assert '10.0.13' in command(output,'qemu-version',[args.qemu,'--version'],report['commands']).decode()
        frozen=time.monotonic_ns();report['frozen_monotonic_ns']=frozen;save()
        selected=cases()[:1] if args.smoke else cases()
        for case in selected:
            report['results'].append(run_owned_case(output/case['name'],case,args,built,frozen));save()
            print('OWNED '+case['name']+': PASS',flush=True)
        if not args.smoke:
            args.readonly_media=True
            for case in ordinary_cases():
                report['ordinary_results'].append(ordinary.run_case(output/('ordinary-'+case['name']),case,args,built,frozen));save()
                print('RETAINED '+case['name']+': PASS',flush=True)
            for board in ('pc','q35'):
                case=dict(name=board+'-unconnected-original',board=board,variant='a',kind='unconnected-original',
                    ram_mib=64,block_size=1024,module_bytes=0)
                report['controls'].append(run_owned_case(output/case['name'],case,args,baseline,frozen,old_control=True));save()
                print('CONTROL '+case['name']+': DETECTED',flush=True)
        verify_sources(report)
        composition.verify(args.runtime_report)
        report['qemu_closure_after']=qemu_readback(restoration,output,'qualified-qemu-after',report['commands'])
        assert report['qemu_closure_after']==report['qemu_closure_before']
        observed=[row['observations'] for row in report['results']]
        report.update(status='PASS',bounded_owned_uname_qualified=not args.smoke,
            owned_campaign_syscalls=sum(row['actual_syscalls'] for row in observed),
            uname_calls=sum(row['uname_calls'] for row in observed),
            owned_uname_calls=sum(row['owned_uname_calls'] for row in observed),
            successful_uname_calls=sum(row['successful_uname_calls'] for row in observed),
            ordinary_syscalls=sum(row['observations']['actual_syscalls'] for row in report['ordinary_results']),
            positive_and_retained_boots=len(report['results'])+len(report['ordinary_results']),
            separate_original_bridge_controls=len(report['controls']),
            files={str(path):support.identity(path) for path in sorted(output.rglob('*'))
                   if path.is_file() and path!=output/'report.json'})
        verify_summary(report)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:save()
    print(json.dumps({key:report[key] for key in ('status','bounded_owned_uname_qualified',
        'owned_campaign_syscalls','uname_calls','owned_uname_calls','ordinary_syscalls',
        'positive_and_retained_boots','separate_original_bridge_controls')},sort_keys=True))


if __name__=='__main__': main()


