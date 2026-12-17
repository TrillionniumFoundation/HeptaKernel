#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify explicit106 FIONBIO histories against fresh Linux PC/Q35 observations."""
from __future__ import annotations
import argparse,json,re,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('FIONBIO guest qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_fionbio_runtime as runtime
import disk_init_runtime_support as support
import disk_init_fionbio_runtime_support as history
import linux_fionbio_runtime_reference as linux_reference
import linux_fionbio_pinned_reference as pinned_reference
import ext2_fixture_support as fixtures
from test_x86_virtio_blk_legacy import QEMU_SHA256,artifact_manifest,command,executable
SCHEMA='heptakernel.disk-init-fionbio-runtime-qualification.v1'
sha,identity,words=support.sha,support.identity,support.words


def require_candidate(built):
    assert built['schema']=='heptakernel.disk-init-fionbio-runtime-build.v1'
    assert built['status']=='BUILT' and built['runtime_qualified'] is False
    assert built['native_linked_object_count']==built['native']['linked_object_count']==106
    assert built['fionbio_guest_qualified'] is False
    binding=built['native_fionbio_callback_binding']
    assert binding['kind']=='hia-fionbio-nonblock-frame-v2'
    assert binding['provider_roots']==[160,8192,122880]
    assert binding['original_provider_roots']==[160,4096,122880]
    assert binding['begin_root_bytes']==[160,122880]
    assert (binding['begin_machine_words'],binding['end_machine_words'])==(4,5)
    assert (binding['begin_status_bits'],binding['provider_status_bits'],binding['end_status_bits'])==(64,32,64)
    assert binding['bytes']==172 and binding['private_decline_u32']==0xffffffa1
    assert binding['all_provider_returns_reconciled_before_selection'] is True
    assert binding['original_provider_only_after_private_decline'] is True
    assert binding['request_decisions_in_hia'] is True and binding['added_stack_saves']==0
    physical=built['physical_binding']['native_nonblock_containment']
    assert (physical['sidecar_offset'],physical['sidecar_bytes'])==(119040,160)
    assert (physical['persistent_bytes'],physical['transaction_bytes'])==(64,96)
    copyin=built['physical_binding']['native_fionbio_containment']
    assert copyin['legacy_user_range']==[0x600000,0x602000]
    assert copyin['copied_argument_bytes']==4 and copyin['last_complete_legacy_int']==0x601ffc
    assert copyin['legacy_physical_backing_explicit'] and copyin['root_views_disjoint']
    assert copyin['pointer_to_view_conversion'] is False
    proof=built['syscall_exit_stack_proof']
    assert proof['schema']=='heptakernel.disk-init-fionbio-syscall-exit-stack-proof.v1'
    assert proof['status']=='PASS' and proof['complete106_authenticated'] is True
    assert proof['original105_prefix_reused_without_count_relaxation'] is True
    assert proof['complete105_authenticated'] and proof['original104_prefix_reused_without_count_relaxation']
    assert proof['required_stack_bytes']==3*proof['maximum_stack_bytes']+4096<=262144
    assert proof['callback']['every_provider_return_reconciled_before_selection'] is True
    assert proof['fionbio_shared_provider_deduplication'] is True
    assert proof['new_privileged_instruction_allowlist'] is False
    closure=built['native']['fionbio_usercopy_closure']
    assert closure['schema']=='heptakernel.disk-init-fionbio-usercopy-closure.v1'
    assert closure['status']=='BOUND'


def observe(output,built,fixture,machine,linux,*,persist=True):
    """Compare real observations against Linux and independent existing models."""
    output=Path(output);program=fixture['program'];rows=program['plan'];symbols=built['physical_binding']['symbols']
    assert rows==history.plan(program['variant'])
    linux_reference.verify_saved(linux)
    witness=history.semantic_witnesses(program,linux)
    for row in machine['dumps'].values():
        assert identity(row['file']['path'])==row['file']
        assert row['file']['bytes']==row['bytes']
    at,get=history.memory_reader(machine,symbols)
    loader,initial,claimed,vm=history.resources(machine,symbols,fixture)
    for name,address in zip(support.USER_FRAME_NAMES,claimed['physical_pages'],strict=True):
        item=machine['dumps']['allocated-user-'+name]
        assert (item['address'],item['bytes'])==(address,4096),('initial-frame physical identity',name)
    assert machine['nonblock_memory_prediction']['initial_frames']==claimed['physical_pages']
    assert machine['nonblock_memory_prediction']['snapshot_frames']==vm.frames[:len(rows)-1]
    assert machine['nonblock_memory_prediction']['native_receipts_or_guest_PTEs_used_for_prediction'] is False
    wanted=history.expected_user_pages(program,linux)
    compare=support.compare
    for name,expected in (('stack',wanted['stack']),('code',wanted['code'])):
        row=machine['dumps']['allocated-user-'+name]
        compare(Path(row['file']['path']).read_bytes(),expected,'complete user '+name+' page')
    actual_data=b''.join(Path(machine['dumps']['allocated-user-data'+str(index)]['file']['path']).read_bytes()
        for index in range(4))
    compare(actual_data,wanted['data'],'all16384 user data bytes, every160-byte return and hash')
    snapshot_rows=[]
    for index,expected in enumerate(wanted['snapshots']):
        item=machine['dumps']['nonblock-buffer-'+str(index)]
        assert item['address']==vm.frames[index] and item['bytes']==4096
        actual=Path(item['file']['path']).read_bytes()
        compare(actual,expected,'entire intermediate Linux-matched buffer '+str(index))
        snapshot_rows.append(dict(index=index,label=rows[index]['label'],physical=item['address'],
            bytes=4096,sha256=sha(actual),linux_memory_offset=linux['observed']['rows'][index]['memory_offset'],
            linux_memory_sha256=linux['observed']['rows'][index]['memory_sha256']))
    assert len(snapshot_rows)==program['completed_return_goal']==len(rows)-1
    expected_state=history.canonical_after_exit(fixture,linux)
    compare(get('state',9024),expected_state,'complete canonical file/descriptor/OFD state after real exit cleanup')
    for index,item in enumerate(linux['files']):
        size=struct.unpack_from('<Q',expected_state,768+4112*index+8)[0]
        content=expected_state[768+4112*index+16:768+4112*index+16+size]
        compare(content,bytes.fromhex(item['final_hex']),'entire logical Linux file '+item['name'])

    # Exit closes the deliberately live alias. Both persistent bits and the
    # active transaction must be gone before the original terminal publisher.
    context=get('system_context',122880)
    compare(context[119040:119200],bytes(160),'complete NONBLOCK sidecar after terminal reconciliation')
    compare(context[119200:],bytes(3680),'unused context suffix preserved')
    assert all(struct.unpack_from('<Q',expected_state,32*fd+8)[0]==0 for fd in range(8))
    compare(get('process_state',32),words(1,rows[-1]['rdi'],60,0),'real exit status, syscall and successful descriptor cleanup')
    compare(get('captured_frame',8),words(symbols['syscall_top']-160),'original captured frame root')
    final=rows[-1]
    registers=dict(support.raw.SEEDS,rax=60,rdi=final['rdi'],rsi=0,rdx=0,r10=0,r8=0,r9=0,
        rcx=program['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
    raw=words(*(registers[name] for name in support.raw.RAW_ORDER),
        program['symbols']['user_return'],0x43,0x202,support.USER_RSP,0x3b)
    compare(at(symbols['syscall_top']-160,160),raw,'complete terminal frame; no fabricated user return')
    raw_linux=Path(linux['observation']['path']).read_bytes()
    offset=linux['observed']['terminal_memory_offset']
    compare(get('user_first',4096),raw_linux[offset:offset+4096],'complete final terminal copy window')
    compare(get('user_second',4096),bytes(4096),'untouched legacy neighbour')
    compare(raw_linux[offset+4096:offset+8192],get('user_second',4096),'Linux complete readonly second page')
    compare(raw_linux[offset+8192:offset+12288],wanted['code'],'Linux complete readonly code page')
    compare(raw_linux[offset+12288:offset+12292],wanted['terminal_owned_int'],'Linux terminal owned input int')

    # The allocation oracle consumes only loader bytes and the authored mmap.
    compare(get('pmm_work',12288),initial['work'],'complete preserved original PMM work')
    compare(get('user_memory_work',12288),claimed['work'],'complete original six-page claim work')
    compare(get('pmm_metadata',4096),vm.metadata(),'all allocator metadata after independently predicted snapshot pages')
    compare(get('pmm_init_state',16),words(1,0),'PMM invocation')
    compare(get('user_memory_claim_state',16),words(1,0),'initial user claim invocation')
    mapping,paging=support.observe_paging(get,symbols,built['physical_binding'],True,machine['cpu'],
        physical_pages=claimed['physical_pages'],claim_receipt=claimed['receipt'],
        loader_alias_retired=True,anonymous_initialized=True,anonymous_expected=vm.official())
    assert paging['anonymous_memory']['live_pages']==len(rows)-1
    retirement=support.observe_loader_alias_retire(get,symbols,machine['cpu'],calls=1,retired=True)
    timer=support.observe_timer(get,symbols,True,cpu=machine['cpu'])
    support.observe_stop_report(get,False)
    descriptors=support.observe_descriptors(get,symbols,True)
    activation=support.observe_activation(get,symbols,machine['cpu'])
    user_context=support.observe_user_context(get,symbols,program,True)

    diagnostic=[0]*32;diagnostic[0]=int.from_bytes(b'HDKINIT1','little');diagnostic[1]=1;diagnostic[2]=16
    diagnostic[4]=len(rows);diagnostic[5]=len(rows)-1;diagnostic[6]=diagnostic[7]=1
    diagnostic[8]=2;diagnostic[9]=1;diagnostic[10]=diagnostic[11]=5;diagnostic[12]=diagnostic[13]=1
    diagnostic[14]=linux['observed']['rows'][-1]['result'];diagnostic[16]=diagnostic[18]=1
    diagnostic[20]=program['bytes'];diagnostic[21]=program['entry'];diagnostic[22]=support.USER_RSP
    diagnostic[23]=symbols['syscall_top']-224;diagnostic[24]=diagnostic[25]=symbols['syscall_top']-160
    diagnostic[26]=5;diagnostic[27]=rows[-1]['rdi'];diagnostic[28]=60
    diagnostic[29]=symbols['boot_top'];diagnostic[30]=1
    compare(get('runtime_state',256),words(*diagnostic),'complete runtime counters and terminal publication')

    image=Path(built['executable']['image']['path']).read_bytes();immutable=0
    for segment in support.elf(image)['segments']:
        if segment['type']==1 and segment['flags']==5:
            compare(at(segment['physical'],segment['file_bytes']),
                image[segment['offset']:segment['offset']+segment['file_bytes']],
                'complete immutable original and106 native text')
            immutable+=segment['file_bytes']
    disk=Path(fixture['image']).read_bytes()
    item=machine['dumps']['snapshot-reservation'];snapshot=Path(item['file']['path']).read_bytes()
    disk_at=support.IMAGE-item['address'];compare(snapshot[disk_at:disk_at+len(disk)],disk,'complete imported disk snapshot')
    assert not loader['modules']
    cpu=machine['cpu']
    assert machine['stopped_reason']=='process-exited' and cpu['cpl']==0 and cpu['hlt']==1
    assert cpu['rip']==symbols['process_halt']+1 and not cpu['rfl']&0x200 and not cpu['smm']
    assert cpu['cr3']==symbols['pml4'] and cpu['cr2']==0 and cpu['efer']==0xd01
    assert (output/'debug.log').read_bytes()==b''
    hardware=(output/'hardware.log').read_text()
    assert not re.findall(r'^\s*\d+: v=0e e=[0-9a-f]+ i=\d+ cpl=\d+ ',hardware,re.I|re.M)
    if persist:
        support.write_json(output/'full-buffer-comparisons.json',snapshot_rows)
        support.write_json(output/'semantic-witnesses.json',witness)
    result=dict(status='PASS',actual_syscalls=len(rows),completed_returns=len(rows)-1,
        syscall_returns_compared_to_actual_Linux=len(rows)-2,
        mmap_return_compared_to_independent_bounded_VM=True,
        exact_return_register_bytes=160*(len(rows)-1),exact_intermediate_buffer_bytes=4096*(len(rows)-1),
        complete_initial_user_frame_bytes=24576,canonical_state_bytes_compared=9024,
        complete_logical_files_compared=2,logical_file_bytes_compared=sum(item['final']['bytes'] for item in linux['files']),
        actual_exit_status=rows[-1]['rdi'],terminal_sidecar_bytes_compared=160,
        persistent_nonblock_bits_and_transaction_cleared_after_real_descriptor_cleanup=True,
        live_nonblock_description_at_terminal_entry=True,semantic_witnesses=witness,
        actual_fionbio_calls=witness['ioctl_calls'],fionbio_readonly_and_fault_inputs_executed=True,
        complete_terminal_code_page_and_owned_int_compared=True,
        allocator_and_snapshot_addresses_derived_from_loader_and_input_only=True,
        native_receipts_or_guest_page_tables_used_as_expectations=False,
        anonymous_snapshot_pages_retained_at_terminal=len(rows)-1,
        general_VM_exit_reclamation_qualified=False,linux_exit_qualified=False,
        resident_RAM_file_effects_match_actual_Linux=True,per_read_ext2_backend=False,
        original_integer_registers_preserved=True,original_raw_frame_and_provider_objects_preserved=True,
        immutable_image_bytes_compared=immutable,whole_disk_snapshot_bytes_compared=len(disk),
        native_user_paging=paging,physical_mapping=mapping,native_loader_alias_retire=retirement,
        descriptor_tables=descriptors,native_descriptor_activation=activation,
        native_user_context=user_context,native_timer=timer,
        full_linux_acceptance='HOLD',general_linux_compatibility_qualified=False)
    if persist:support.write_json(output/'observations.json',result)
    return result


def source_inventory(reference,built):
    """Use the verified frozen runtime inputs and a fixed new-test source graph."""
    roots=history.source_roots()
    runtime_root,test_root=roots['runtime'],roots['additional_tests']
    assert test_root==Path(__file__).resolve().parents[1]
    assert Path(history.__file__).resolve()==test_root/'tests/disk_init_fionbio_runtime_support.py'
    assert Path(runtime.__file__).resolve()==runtime_root/'tools/build_disk_init_fionbio_runtime.py'
    assert Path(support.__file__).resolve()==runtime_root/'tests/disk_init_runtime_support.py'
    assert Path(linux_reference.__file__).resolve()==test_root/'tests/linux_fionbio_runtime_reference.py'
    assert Path(linux_reference.SOURCE).resolve()==test_root/'tests/linux_reference/fionbio_runtime_init.c'
    assert Path(pinned_reference.__file__).resolve()==test_root/'tests/linux_fionbio_pinned_reference.py'
    assert Path(pinned_reference.prior.__file__).resolve()==runtime_root/'tests/linux_nonblock_pinned_history_reference.py'
    assert Path(pinned_reference.SOURCE).resolve()==runtime_root/'tests/linux_reference/nonblock_history_supervisor.c'
    runtime_paths={runtime_root/name for name in built['source_inputs']}
    assert all(path.is_relative_to(runtime_root) and path==path.resolve() for path in runtime_paths)
    assert {Path(path).resolve() for path in runtime.runtime_source_paths()}<=runtime_paths
    for name,item in built['source_inputs'].items():assert identity(runtime_root/name)==item
    baseline={Path(path).resolve() for path in reference['source_inputs']}
    paths=sorted(runtime_paths|set(history.source_paths())|baseline)
    assert all(path.is_absolute() and path==path.resolve() and path.is_file() for path in paths)
    return {name:str(path) for name,path in roots.items()},paths


def freeze_sources(output,reference,built):
    roots,paths=source_inventory(reference,built);sources={};snapshots={}
    for index,path in enumerate(paths):
        name=str(path);row=identity(path);raw=path.read_bytes()
        assert row['path']==name and row['bytes']==len(raw) and row['sha256']==sha(raw)
        target=Path(output)/'inputs'/('source-'+str(index).zfill(4))/path.name
        target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
        sources[name]=row;snapshots[name]=identity(target)
    return dict(source_roots=roots,source_inputs=sources,source_snapshots=snapshots)


def verify_source_inputs(report,reference,built):
    roots,paths=source_inventory(reference,built)
    assert report['source_roots']==roots
    assert set(report['source_inputs'])==set(report['source_snapshots'])=={str(path) for path in paths}
    for index,path in enumerate(paths):
        name=str(path);row=report['source_inputs'][name]
        assert identity(path)==row and row['path']==name
        target=Path(report['output'])/'inputs'/('source-'+str(index).zfill(4))/path.name
        snapshot=report['source_snapshots'][name]
        assert snapshot['path']==str(target) and identity(target)==snapshot
        assert snapshot['bytes']==row['bytes'] and snapshot['sha256']==row['sha256']
        assert target.read_bytes()==path.read_bytes()
    return dict(source_count=len(paths),source_roots=roots,
        absolute_source_paths=True,each_snapshot_bound_to_original_source=True,
        frozen_runtime_sources_rebased=False,
        runtime_source_names_from_verified_build_report=True,later_sys_modules_not_used_as_saved_contract=True)


def verify_program_plan(program,linux=None):
    """Bind authored requests to the actual linked and booted guest bytes."""
    rows=program['plan'];assert rows==history.plan(program['variant'])
    linux_reference.validate_rows(rows)
    expected=b''.join(linux_reference.encoded_row(row) for row in rows)
    assert len(expected)==64*len(rows)
    for key in ('syscall_plan','linked'):
        assert identity(program[key]['path'])==program[key]
    assert identity(program['path'])=={key:program[key] for key in ('path','bytes','sha256')}
    plan_bytes=Path(program['syscall_plan']['path']).read_bytes()
    assert plan_bytes==expected
    linked=support.elf(Path(program['linked']['path']).read_bytes())
    section=linked['sections']['.text'];code=section['data'];base=section['address']
    assert base==linked['entry']==linked['symbols']['_start']['value']==program['entry']
    start=linked['symbols']['user_plan']['value'];end=linked['symbols']['user_plan_end']['value']
    assert base<=start<end<=base+len(code) and end-start==len(expected)
    assert code[start-base:end-base]==expected
    assert len(code)==program['code_bytes'] and sha(code)==program['code_sha256']
    image=Path(program['path']).read_bytes()
    assert image[program['entry_offset']:program['entry_offset']+len(code)]==code
    at=program['entry_offset']+start-base
    assert image[at:at+len(expected)]==expected
    binding=dict(status='VERIFIED',input_only_rows=len(rows),row_bytes=64,plan_bytes=len(expected),
        plan_sha256=sha(expected),syscall_plan=program['syscall_plan'],linked=program['linked'],
        linked_text_address=base,linked_user_plan=start,linked_user_plan_end=end,
        guest_image_offset=at,linked_and_booted_requests_equal_authored_rows=True)
    if linux is not None:
        assert identity(linux['inputs']['path'])==linux['inputs']
        assert identity(linux['plan']['path'])==linux['plan']
        assert json.loads(Path(linux['plan']['path']).read_bytes())==rows
        raw=Path(linux['inputs']['path']).read_bytes()
        header=struct.unpack_from('<8s7Q',raw)
        assert header[0:4]==(b'FIOREQ01',1,len(rows),64) and header[6:]==(4096,4096)
        assert len(raw)==64+len(expected)+header[4]+header[5]+4096
        assert raw[64:64+len(expected)]==expected
        assert raw[-4096:]==image[:4096]
        assert Path(linux['code_page']['path']).read_bytes()==image[:4096]
        binding.update(host_linux_inputs=linux['inputs'],host_linux_plan=linux['plan'],
            exact_guest_and_host_request_bytes=True)
    return binding


def verify_inputs(report):
    built=runtime.verify_runtime(report['runtime_report']['path']);require_candidate(built)
    assert identity(report['runtime_report']['path'])==report['runtime_report']
    assert built['executable']['image']==report['runtime_image']
    for row in report['tools'].values():assert identity(row['path'])==row
    assert identity(report['linux_reference']['path'])==report['linux_reference']
    reference=json.loads(Path(report['linux_reference']['path']).read_bytes())
    assert linux_reference.verify_selected_reference(report['linux_reference']['path'])==report['selected_reference_reverification']
    assert reference['status']=='PASS' and not reference['development_host_only']
    assert verify_source_inputs(report,reference,built)==report['source_binding']
    for case in report['results']:
        assert case['runtime_image']==report['runtime_image']
        linux_reference.verify_saved(case['linux'])
        program=case['program'];assert identity(program['path'])=={key:program[key] for key in ('path','bytes','sha256')}
        for key in ('source','object','linked','syscall_plan','pathname_inputs','template_program','template_source'):
            assert identity(program[key]['path'])==program[key]
        assert verify_program_plan(program,case['linux'])==case['program_plan_binding']
        assert case['fixture']['program']==program
        for name,key in (('alpha','/vfs/alpha.bin'),('beta','/vfs/beta.bin')):
            fixture_file=case['fixture']['files'][key]
            payload=Path(fixture_file['payload_path']).read_bytes()
            assert len(payload)==fixture_file['size'] and sha(payload)==fixture_file['sha256']
            host_file=next(row for row in case['linux']['files'] if row['name']==name)
            assert payload==Path(host_file['initial']['path']).read_bytes()
        assert Path(case['fixture']['image']).read_bytes()==Path(case['disk_before']['path']).read_bytes()
        case_output=Path(report['output'])/case['case']['name']
        assert json.loads((case_output/'report.json').read_bytes())==case
        assert json.loads((case_output/'program/program.json').read_bytes())==program
        host_report=case_output/'linux/report.json'
        assert json.loads(host_report.read_bytes())==case['linux']
        pinned=case['pinned']
        assert pinned['host_history_report']==identity(host_report)
        assert pinned['observer']==case['linux']['init'] and pinned['inputs']==case['linux']['inputs']
        assert pinned['code_page']==case['linux']['code_page']
        assert pinned['comparison']['status']=='MATCH'
        assert pinned['comparison']['all_other_raw_results_equal'] is True
        assert pinned['comparison']['normalized_return_indices']==[0]
        assert pinned['board']==case['case']['board'] and pinned['pinned_linux_boots']==1
        assert identity(case['pinned_report']['path'])==case['pinned_report']
        assert json.loads(Path(case['pinned_report']['path']).read_bytes())==pinned
        assert pinned_reference.verify_saved(pinned)==case['pinned_reverification']
        assert observe(case_output,built,case['fixture'],case['machine'],case['linux'],persist=False)==case['observations']
    return built


def run_case(output,case,args,built,frozen):
    output.mkdir();result=dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
    def save():support.write_json(output/'report.json',result)
    try:
        program=history.user_program(output/'program',frozen,case['variant'])
        result['program_plan_binding']=verify_program_plan(program)
        fixture=support.make_disk(output/'disk',program,case['block_size'],frozen)
        initial=Path(fixture['image']).read_bytes()
        disk_before=output/'disk-before.bin';disk_before.write_bytes(initial)
        payloads=[]
        for name in ('/vfs/alpha.bin','/vfs/beta.bin'):
            item=fixture['files'][name];raw=Path(item['payload_path']).read_bytes()
            assert len(raw)==item['size'] and sha(raw)==item['sha256'];payloads.append(raw)
        result.update(program=program,fixture=fixture,disk_before=identity(disk_before),
            inputs_authored_after_frozen_image=program['created_monotonic_ns']>frozen)
        assert result['inputs_authored_after_frozen_image'];save()
        code_page=Path(program['path']).read_bytes()[:4096]
        assert len(code_page)==4096
        linux=linux_reference.run(output/'linux',program['plan'],payloads,code_page,args.linux_reference)
        result['linux']=linux;result['host_history_report']=identity(output/'linux/report.json')
        result['program_plan_binding']=verify_program_plan(program,linux);save()
        pinned=pinned_reference.run(output/'pinned-linux',output/'linux/report.json',
            args.qemu,args.qemu_binary,case['board'])
        result['pinned']=pinned;result['pinned_reverification']=pinned_reference.verify_saved(pinned)
        result['pinned_report']=identity(output/'pinned-linux/report.json');save()
        assert pinned['comparison']['status']=='MATCH'
        assert pinned['comparison']['all_other_raw_results_equal'] is True
        assert pinned['comparison']['normalized_return_indices']==[0]
        # Verify the independent observer and original canonical model before
        # boot; neither receives a native HIA result or guest memory.
        history.semantic_witnesses(program,linux)
        history.canonical_after_exit(fixture,linux)
        history.expected_user_pages(program,linux)
        machine=support.run_machine(output,case['board'],64,args.qemu,built,fixture,
            timeout=300,frame_dumper=history.frame_dumper(fixture))
        result['machine']=machine;save()
        observed=observe(output,built,fixture,machine,linux)
        after=Path(fixture['image']).read_bytes();assert after==initial
        result.update(status='PASS',observations=observed,disk_unchanged=True,
            disk_after_sha256=sha(after),backing_disk_bytes_compared=len(after),
            guest_memory_or_register_injection=False,external_qmp_quit=True,
            real_terminal_syscall=True,expected_responses_in_guest_inputs=False)
    except BaseException as error:
        result['error']=repr(error);raise
    finally:save()
    return result


def verify_artifacts(report):
    output=Path(report['output']).resolve();manifest=report['artifact_manifest']
    assert set(manifest)=={'path','sha256','files','all_artifacts_reread'}
    assert manifest['path']==str(output/'artifact-manifest.json')
    assert manifest['all_artifacts_reread'] is True
    raw=Path(manifest['path']).read_bytes();assert sha(raw)==manifest['sha256']
    saved=json.loads(raw);current={}
    for path in sorted(output.rglob('*')):
        assert not path.is_symlink()
        if not path.is_file() or path.name in ('report.json','artifact-manifest.json'):continue
        data=path.read_bytes()
        current[path.relative_to(output).as_posix()]=dict(bytes=len(data),sha256=sha(data))
    assert saved==current and len(current)==manifest['files']
    return dict(files=len(current),bytes=sum(row['bytes'] for row in current.values()),
        exact_artifact_set_and_full_bytes_reread=True)


def verify_saved(report):
    if isinstance(report,(str,Path)):report=json.loads(Path(report).read_bytes())
    assert report['schema']==SCHEMA and report['status']=='PASS'
    assert report['runtime_qualified'] is False and report['full_linux_acceptance']=='HOLD'
    assert report['fionbio_guest_qualified'] is True and report['default_kernel_replacement'] is False
    output=Path(report['output']);assert output.is_absolute() and output.resolve()==output
    assert json.loads((output/'report.json').read_bytes())==report
    assert report['expected_responses_in_guest_inputs'] is report['guest_memory_or_register_injection'] is False
    expected=[dict(name=board+'-'+variant,board=board,variant=variant,block_size=block_size)
        for board in ('pc','q35') for variant,block_size in
        zip(history.VARIANTS,(1024,4096,1024,4096),strict=True)]
    assert [row['case'] for row in report['results']]==expected
    assert len(report['results'])==8 and all(row['status']=='PASS' for row in report['results'])
    verify_inputs(report)
    for case in report['results']:
        assert case['guest_memory_or_register_injection'] is case['expected_responses_in_guest_inputs'] is False
        assert case['real_terminal_syscall'] is case['disk_unchanged'] is case['external_qmp_quit'] is True
        assert case['pinned']['status']=='PASS' and case['pinned']['terminal_syscall_number']==60
        assert case['inputs_authored_after_frozen_image'] is True
        assert case['program']['created_monotonic_ns']>report['all_inputs_frozen_monotonic_ns']
    calls=2*sum(len(history.plan(variant)) for variant in history.VARIANTS);returns=calls-8
    ioctl_calls=2*sum(sum(row['nr']==16 for row in history.plan(variant)) for variant in history.VARIANTS)
    fields=dict(guest_boots=8,actual_syscalls=calls,completed_returns=returns,
        actual_Linux_host_history_syscalls=calls,actual_pinned_Linux_history_syscalls=calls,
        actual_fionbio_calls=ioctl_calls,real_terminal_syscalls=8,
        full_intermediate_buffer_bytes=4096*returns,exact_return_register_bytes=160*returns,
        terminal_sidecar_bytes=8*160,selected_pinned_cases_reverified=604,
        new_pinned_reference_boots=8,terminal_owned_input_bytes=8*4,native_linked_object_count=106)
    for key,value in fields.items():assert report[key]==value,(key,report[key],value)
    assert sum(row['observations']['actual_syscalls'] for row in report['results'])==calls
    assert sum(row['observations']['completed_returns'] for row in report['results'])==returns
    assert sum(row['observations']['actual_fionbio_calls'] for row in report['results'])==ioctl_calls
    assert sum(row['pinned']['target_history_syscalls'] for row in report['results'])==calls
    assert sum(row['linux']['target_history_syscalls'] for row in report['results'])==calls
    assert report['same_input_pinned_linux_and_guest_boards'] is True
    assert report['full_user_pointer_words_compared'] is True
    assert report['one_frozen_runtime_image_for_all_eight_boots'] is True
    assert report['all_sources_tools_runtime_disks_and_Linux_observations_reread'] is True
    artifacts=verify_artifacts(report)
    return dict(status='VERIFIED',guest_boots=8,new_guest_executions=0,
        original_HIA_syscalls_rechecked=calls,complete_return_frames_rechecked=returns,
        actual_fionbio_calls_rechecked=ioctl_calls,raw_full_intermediate_buffer_bytes=4096*returns,
        pinned_same_history_boots_rechecked=8,pinned_same_history_syscalls=calls,
        terminal_syscall_number=60,terminal_sidecar_bytes=8*160,terminal_owned_input_bytes=8*4,
        same_plan_linked_guest_host_and_pinned_inputs_bound=True,
        complete_user_code_stack_data_and_all_copy_pages_rechecked=True,
        complete_initial_payloads_and_final_files_equal=True,
        source_inputs=report['source_binding'],artifacts=artifacts,
        runtime_qualified=False,full_linux_acceptance='HOLD')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','qemu','linux-reference','output'):
        parser.add_argument('--'+name,type=Path)
    parser.add_argument('--qemu-binary',type=Path)
    parser.add_argument('--verify-only',type=Path)
    args=parser.parse_args()
    if args.verify_only:
        print(json.dumps(verify_saved(args.verify_only.resolve()),sort_keys=True));return
    if any(getattr(args,name.replace('-','_')) is None for name in ('runtime-report','qemu','linux-reference','output')):
        parser.error('running requires --runtime-report --qemu --linux-reference --output')
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    if args.qemu_binary is None:args.qemu_binary=args.qemu
    built=runtime.verify_runtime(args.runtime_report);require_candidate(built)
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        fionbio_guest_qualified=False,full_linux_acceptance='HOLD',results=[],
        runtime_report=identity(args.runtime_report),runtime_image=built['executable']['image'],
        linux_reference=identity(args.linux_reference),native_linked_object_count=106,
        original105_prefix_retained=True,default_kernel_replacement=False,
        one_frozen_runtime_image_for_all_eight_boots=True,expected_responses_in_guest_inputs=False,
        guest_memory_or_register_injection=False,new_pinned_reference_boots=0)
    def save():support.write_json(output/'report.json',report)
    try:
        reference=json.loads(args.linux_reference.read_bytes())
        report['selected_reference_reverification']=linux_reference.verify_selected_reference(args.linux_reference)
        assert reference['status']=='PASS' and not reference['development_host_only']
        assert reference['host_effects_match_pinned'] is True
        report.update(freeze_sources(output,reference,built))
        report['source_binding']=verify_source_inputs(report,reference,built)
        tools={name:identity(executable(name)) for name in ('as','ld','objdump','gcc')}
        tools.update(python=identity(Path(sys.executable).resolve()),qemu=identity(args.qemu),
            qemu_binary=identity(args.qemu_binary))
        for name in ('mke2fs','debugfs','e2fsck'):tools[name]=identity(fixtures.executable(name))
        assert tools['qemu_binary']['sha256']==QEMU_SHA256
        commands=[];version=command(output,'qemu-version',[args.qemu,'--version'],commands).decode()
        assert '10.0.13' in version
        frozen=time.monotonic_ns();assert frozen>built['image_frozen_monotonic_ns']
        report.update(tools=tools,commands=commands,all_inputs_frozen_monotonic_ns=frozen)
        save()
        for board in ('pc','q35'):
            for variant,block_size in zip(history.VARIANTS,(1024,4096,1024,4096),strict=True):
                case=dict(name=board+'-'+variant,board=board,variant=variant,block_size=block_size)
                report['results'].append(run_case(output/case['name'],case,args,built,frozen));save()
        verify_inputs(report)
        assert len(report['results'])==8 and all(row['status']=='PASS' for row in report['results'])
        calls=sum(row['observations']['actual_syscalls'] for row in report['results'])
        returns=sum(row['observations']['completed_returns'] for row in report['results'])
        wanted_calls=2*sum(len(history.plan(variant)) for variant in history.VARIANTS)
        assert (calls,returns)==(wanted_calls,wanted_calls-8)
        ioctl_calls=sum(row['observations']['actual_fionbio_calls'] for row in report['results'])
        report.update(status='PASS',fionbio_guest_qualified=True,guest_boots=8,
            actual_syscalls=calls,completed_returns=returns,actual_Linux_host_history_syscalls=calls,actual_pinned_Linux_history_syscalls=calls,
            actual_fionbio_calls=ioctl_calls,full_user_pointer_words_compared=True,
            real_terminal_syscalls=8,full_intermediate_buffer_bytes=4096*returns,
            exact_return_register_bytes=160*returns,terminal_sidecar_bytes=8*160,
            selected_pinned_cases_reverified=604,new_pinned_reference_boots=8,
            same_input_pinned_linux_and_guest_boards=True,terminal_owned_input_bytes=8*4,
            current_candidate_only=True,all_sources_tools_runtime_disks_and_Linux_observations_reread=True,
            artifact_manifest=artifact_manifest(output))
        save()
        report['complete_saved_readback']=verify_saved(report)
    except BaseException as error:
        report.update(status='FAIL',fionbio_guest_qualified=False,error=repr(error));raise
    finally:save()
    print(json.dumps(dict(status=report['status'],fionbio_guest_qualified=report['fionbio_guest_qualified'],
        guest_boots=report.get('guest_boots',0),actual_syscalls=report.get('actual_syscalls',0),
        report=str(output/'report.json'))))


if __name__=='__main__':main()
