#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the retained 101-object runtime plus one owned-getcwd caller.

The pinned historical workload, allocator model and full observations remain.
Only descriptor observation follows the current runtime's relocated owner.
This independent candidate does not change the default runtime or mixed gate.
"""
from __future__ import annotations
import argparse
import ast
import collections
import inspect
import json
from pathlib import Path
import re
import secrets
import sys
import time
from types import ModuleType
if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned current guest qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_getcwd_owned_current_support as current
import disk_init_getcwd_owned_guest_support as historical
support, link, author = historical.support, historical.link, current.author
pmm_observer, rw, fixture_tools = historical.pmm_observer, historical.rw, historical.fixture_tools
PAGE, CONTEXT_BYTES = historical.PAGE, historical.CONTEXT_BYTES
PRIVATE_REQUEST, PLANNER_REQUEST, PLAN = historical.PRIVATE_REQUEST, historical.PLANNER_REQUEST, historical.PLAN
words, sha, compare = historical.words, historical.sha, historical.compare
plan, user_program = historical.plan, historical.user_program
memory_reader, predictions, frame_dumper = historical.memory_reader, historical.predictions, historical.frame_dumper
qemu_binding, launch_binding, observe_journal = historical.qemu_binding, historical.launch_binding, historical.observe_journal
artifact_manifest, command, executable = historical.artifact_manifest, historical.command, historical.executable
QEMU_SHA256 = historical.QEMU_SHA256
SCHEMA = 'heptakernel.disk-init-getcwd-owned-current-guest.v1'
ORACLE_SHA256 = 'a59853c5791c8089d43fcda4c894d25e5e4f6d16868b015cb77b7b380585a037'
RUNTIME_OBSERVER_SHA256 = '3938d093adcbfe1ebda877bfd35b3ede0cf8c77bd83f99bdc5df43c6ee485328'
# Each replacement is unique in its complete original function body.
DERIVATIONS = {
    'observe': [('descriptors=observe_descriptors(get,symbols,True)',
                 'descriptors=support.observe_descriptors(get,symbols,True)')],
    'run_case': [],
    'run': [
        ('link.verify(linked);boot_author.check()', 'author.check();report["oracle_derivation"]=oracle_derivation()'),
        ('observer,boot_author.SOURCE]', 'observer,author.BOOT]'),
        ('runtime_qualified=False,bounded_owned_getcwd_qualified=False,default_runtime_integrated=False,',
         'runtime_qualified=False,bounded_owned_getcwd_qualified=False,default_runtime_integrated=False,\n        native_object_count=102,original_101_retained=True,'),
        ('assert len({r[\'runtime_image\'][\'sha256\'] for r in report[\'results\']})==1',
         'qualify_totals(totals, args.smoke)\n        assert len({r[\'runtime_image\'][\'sha256\'] for r in report[\'results\']})==1'),
    ],
    'verify_saved': [
        ("assert report['schema']==SCHEMA and report['status']=='PASS'",
         "assert report['schema']==SCHEMA and report['status']=='PASS'\n    assert type(report['native_object_count']) is int and report['native_object_count']==102\n    assert report['original_101_retained'] is True"),
        ('assert path.read_bytes()==before', "qualify_totals(report, report['development_filtered'])\n    assert path.read_bytes()==before"),
        ('report=support.identity(path)', 'report=link._receipt(path,before)'),
    ],
    'main': [],
}


def function_text(raw, name):
    text = raw.decode()
    found = [node for node in ast.parse(text).body if isinstance(node, ast.FunctionDef) and node.name == name]
    current.require(len(found) == 1, 'Oracle function inventory differs: ' + name)
    return ast.get_source_segment(text, found[0])


def derived_function(raw, name):
    text = function_text(raw, name)
    for old, new in DERIVATIONS[name]:
        current.require(text.count(old) == 1, 'Oracle edit is not unique: ' + name)
        text = text.replace(old, new)
    inverse = text
    for old, new in reversed(DERIVATIONS[name]):
        current.require(inverse.count(new) == 1, 'Oracle inverse edit is not unique: ' + name)
        inverse = inverse.replace(new, old)
    current.require(inverse == function_text(raw, name), 'Complete oracle inverse differs')
    return text


def oracle_derivation():
    path = Path(historical.__file__).resolve(); original = path.read_bytes()
    current.require(sha(original) == ORACLE_SHA256, 'Pinned historical oracle changed')
    runtime_path = Path(support.__file__).resolve(); runtime_raw = runtime_path.read_bytes()
    current.require(sha(runtime_raw) == RUNTIME_OBSERVER_SHA256, 'Current runtime observer changed')
    actual = Path(__file__).resolve().read_bytes(); rows = {}
    for name in DERIVATIONS:
        wanted = derived_function(original, name)
        current.require(function_text(actual, name) == wanted, 'Complete derived function differs: ' + name)
        rows[name] = dict(sha256=sha(wanted.encode()), replacements=len(DERIVATIONS[name]), full_inverse_equal=True)
    current.require(inspect.getsource(user_program) == inspect.getsource(rw.user_program),
                    'Original CPL3 register capture differs')
    return dict(original=link._receipt(path, original), current_runtime_observer=link._receipt(runtime_path, runtime_raw),
                functions=rows, unchanged_allocator_model=True, unchanged_full_register_capture=True,
                current_descriptor_observer='disk_init_runtime_support.observe_descriptors', guest_executions=0)


def descriptor_geometry(symbols):
    current.require(symbols['descriptor_state'] == symbols['idt'] + 4200,
                    'Current descriptor observation is not after the TSS')
    current.require(symbols['descriptor_state_reserved'] == symbols['user_context'] + 1200,
                    'Current descriptor reserved slot differs')
    current.require(symbols['descriptor_state'] + 16 <= symbols['startup'],
                    'Current descriptor observation overlaps the late aggregate')


def candidate_layout(report):
    current.verify(report); author.check()
    proof = report['static_proofs']; images = [current.current.image_elf(link._read_receipt(report[k]))
                                             for k in ('linked', 'image')]
    symbols = historical.image_symbols(images)
    current.same(proof['physical_binding']['symbols'], symbols, 'Current guest physical symbols differ')
    descriptor_geometry(symbols)
    current.require(report['linked_object_count'] == 102 and report['preserved_object_count'] == 101,
                    'Current guest requires all original 101 objects and its appended caller')
    current.require(proof['static_only'] is True and proof['native_guest_executions'] == 0,
                    'Static evidence was promoted to guest evidence')
    current.require(symbols['system_context_end'] - symbols['system_context'] == CONTEXT_BYTES and
                    symbols['frame_bridge_context'] - symbols['system_context'] == 65600 and
                    symbols['frame_bridge_context_end'] - symbols['frame_bridge_context'] == 13712,
                    'Owned current context layout differs')
    current.require(symbols['user_second'] == symbols['user_first'] + PAGE and
                    symbols['initial_frame'] == symbols['user_context'] + 32, 'Current input memory layout differs')
    return dict(physical_binding=proof['physical_binding'],
        executable={key: report[key] for key in ('linked', 'image', 'executable_binding')},
        observer_complete_binding=proof['observer_binding'],
        proven_stacks={key: proof[key] for key in ('boot_stack', 'syscall_stack')},
        normal_return_binding=proof['normal_return_binding'], native_object_count=102,
        original_101_retained=True, default_runtime_integrated=False)


def stack_binding(built):
    # candidate_layout has just re-executed the complete current static verifier.
    proof = built['proven_stacks']; boot, syscall = proof['boot_stack'], proof['syscall_stack']
    current.require(boot['required_stack_bytes'] <= 65536 and syscall['required_stack_bytes'] <= 262144,
                    'Current stack bound exceeds its actual reserved owner')
    current.require(built['native_object_count'] == 102 and built['original_101_retained'] is True,
                    'Current stack proof lost its retained native inventory')
    return dict(status='PASS', boot=boot, syscall=syscall, native_object_count=102,
        derived_checker=author.identity(author.STACK), irq_or_fault_stack_requalified=False,
        full_linux_acceptance='HOLD')


def source_paths():
    paths = {Path(__file__).resolve(), author.BOOT, author.LINKER, author.STACK,
             historical.boot_author.SOURCE, historical.boot_author.LINKER, historical.stack_proof.POLICY}
    modules, seen = [current, historical, author], set()
    while modules:
        module = modules.pop()
        if id(module) in seen:
            continue
        seen.add(id(module)); name = getattr(module, '__file__', None)
        if name is None:
            continue
        path = Path(name).resolve()
        if not path.is_relative_to(ROOT) or not path.is_file():
            continue
        paths.add(path)
        modules.extend(value for value in vars(module).values() if isinstance(value, ModuleType))
    return sorted(paths)


def command_binding(report):
    output = Path(report['output']); commands = report['commands']
    current.same(json.loads((output / 'commands.json').read_bytes(), object_pairs_hook=link.selection_owner._pairs,
                           parse_constant=link.selection_owner._invalid_constant), commands, 'Guest preparation command journal differs')
    expected = [('reassemble-observer', [report['tools']['as']['path'], '--64', '-o',
                str(output / 'observer-reassembled.o'), str(author.BOOT)]),
                ('qemu-version', [report['tools']['qemu']['path'], '--version'])]
    current.require(len(commands) == len(expected), 'Guest preparation command inventory differs')
    for row, (name, argv) in zip(commands, expected, strict=True):
        current.same(row['argv'], argv, 'Guest preparation argv differs: ' + name)
        current.require(row['cwd'] == str(ROOT) and row['environment'] is None and row['input_sha256'] is None,
                        'Guest preparation environment differs')
        link.selection_owner._integer(row['exit'], 0, 'guest preparation exit')
        for stream in ('stdout', 'stderr'):
            path = output / (name + '.' + stream)
            current.require(row[stream] == str(path) and sha(path.read_bytes()) == row[stream + '_sha256'],
                            'Guest preparation stream differs')
    current.require(b'10.0.13' in (output / 'qemu-version.stdout').read_bytes(), 'Qualified QEMU version differs')


def verify_inputs(report):
    raw = link._read_receipt(report['link_report']); linked = link.selection_owner._read_json(raw)
    current.verify(linked)
    current.same(report['oracle_derivation'], oracle_derivation(), 'Current guest oracle derivation differs')
    sources = {str(path.relative_to(ROOT)): support.identity(path) for path in source_paths()}
    current.same(report['source_inputs'], sources, 'Complete current guest source inventory differs')
    snapshot = Path(report['output']) / 'inputs'
    current.require({str(p.relative_to(snapshot)) for p in snapshot.rglob('*') if p.is_file()} == set(sources),
                    'Complete current guest source snapshot inventory differs')
    for name, receipt in sources.items():
        path = snapshot / name
        current.require(not path.is_symlink() and path.read_bytes() == link._read_receipt(receipt),
                        'Complete current guest source snapshot differs')
    current.require(set(report['tools']) == {'as', 'ld', 'objdump', 'python', 'qemu', 'qemu_binary',
                                            'mke2fs', 'debugfs', 'e2fsck'}, 'Guest tool inventory differs')
    for receipt in report['tools'].values():
        link._read_receipt(receipt)
    current.require(report['tools']['qemu_binary']['sha256'] == QEMU_SHA256, 'Qualified QEMU binary differs')
    current.same(qemu_binding(report['tools']['qemu']['path'], report['tools']['qemu_binary']['path']),
                 report['qemu_binding'], 'Qualified QEMU wrapper/runtime changed')
    current.require(link._read_receipt(report['reassembled_observer']) == link._read_receipt(linked['observer']),
                    'Current observer reassembly differs')
    command_binding(report)
    current.require(link._read_receipt(report['link_report']) == raw, 'Current link report changed during readback')
    return linked


def qualify_totals(totals, filtered):
    current.require(type(filtered) is bool, 'Development filter is not boolean')
    if filtered:
        return
    expected = dict(actual_syscalls=102, completed_returns=102, getcwd_syscalls=58,
        owned_positive_transfers=22, native_owned_bytes=44, incomplete_plan_refusals=8,
        two_segment_transfers=4, noncontiguous_two_segment_transfers=2, errno_returns=34,
        complete_return_register_bytes_compared=16320)
    for name, value in expected.items():
        link.selection_owner._integer(totals[name], value, 'four current guests ' + name)


# The following bodies are complete deterministic derivations of the pinned
# oracle. oracle_derivation compares each full body and its exact inverse.


def observe(output,built,fixture,machine,module=None,*,write_outputs=True):
    output=Path(output);symbols=built['physical_binding']['symbols'];at,get=memory_reader(machine,symbols)
    def emit(name,value):
        path=output/name
        if write_outputs:support.write_json(path,value)
        else:link._same(json.loads(path.read_bytes()),value,'saved observation differs: '+name)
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
    allocated=support.observe_allocated_user_memory(machine,pmm,expected_stack=bytes(memory.initial[support.STACK]),
        expected_code=bytes(memory.initial[support.CODE]),expected_data=memory.data())
    anonymous_records=[]
    for physical,wanted in sorted(vm.contents.items()):
        row=machine['dumps'][f'getcwd-anonymous-{physical:08x}'];assert row['address']==physical and row['bytes']==4096
        actual=Path(row['file']['path']).read_bytes();compare(actual,wanted,f'whole independently predicted anonymous page {physical:#x}')
        anonymous_records.append(dict(physical=physical,bytes=4096,sha256=sha(actual),final_owner_released=True,complete_contents_compared=True))
    compare(get('frame_bridge_context',13712),expected['context'],'complete original VFS frame context and staging')
    compare(get('state',9024),expected['state'],'complete canonical descriptor/OFD/inode state')
    compare(get('user_first',4096),bytes(memory.legacy[:4096]),'complete legacy copy window')
    compare(get('user_second',4096),bytes(4096),'legacy neighbour untouched')
    context=get('system_context',CONTEXT_BYTES)
    compare(context[PRIVATE_REQUEST:PRIVATE_REQUEST+136],expected['private_request'],'immutable private request and copied-prefix result')
    compare(context[PLANNER_REQUEST:PLANNER_REQUEST+64],expected['planner_request'],'last complete ordinary planner request')
    compare(context[PLAN:PLAN+192],expected['plan'],'last complete owner-derived copy plan')
    compare(context[PLAN+192:],bytes(CONTEXT_BYTES-PLAN-192),'unused composite-context tail retained')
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
    summaries=[dict(index=r['index'],label=r['label'],number=r['number'],result=r['signed_result'],route=r['route'],
        planned=r['planned'],copied=r['copied'],segments=r['segments'],registers_hex=r['registers'].hex(),
        copy_window_hash=r['copy_hash'],state_before_sha256=sha(r['state_before']),state_after_sha256=sha(r['state_after'])) for r in rows]
    emit('expected-calls.json',summaries)
    emit('expected-memory.json',dict(actual_loader_rows=loader['rows'],actual_loader_modules=loader['modules'],
        initial_physical_frames=claimed['physical_pages'],anonymous_frames=anonymous_records,transactions=vm.history,
        final_state=expected['anonymous']['state'],final_book=expected['anonymous']['book'],final_tables=expected['anonymous']['tables']))
    result=dict(status='PASS',actual_syscalls=len(rows),completed_returns=len(rows),
        getcwd_syscalls=sum(r['number']==79 for r in rows),owned_positive_transfers=sum(r['route']=='owned' and r['copied']==2 for r in rows),
        native_owned_bytes=sum(r['copied'] for r in rows if r['route']=='owned'),
        incomplete_plan_refusals=sum(r['planned']==1 and r['copied']==0 for r in rows),
        two_segment_transfers=sum(len(r['segments'])==2 and r['copied']==2 for r in rows),
        noncontiguous_two_segment_transfers=sum(len(r['segments'])==2 and r['copied']==2 and r['segments'][1][1]!=r['segments'][0][1]+PAGE for r in rows),
        errno_returns=sum(r['signed_result']<0 for r in rows),
        errno_counts=dict(collections.Counter(str(r['signed_result']) for r in rows if r['signed_result']<0)),
        complete_return_register_bytes_compared=160*len(rows),per_call_kernel_state_observed=False,
        complete_initial_user_frame_bytes_compared=24576,complete_anonymous_physical_bytes_compared=PAGE*len(vm.contents),
        complete_vfs_context_bytes_compared=13712,complete_private_request_bytes_compared=136,complete_plan_bytes_compared=192,
        whole_vm_publication_bytes_compared=128+544+8192+4096,immutable_runtime_bytes_compared=immutable,whole_disk_snapshot_bytes_compared=len(disk),
        original_integer_registers_preserved=True,legacy_copy_window_retained=True,expected_physical_addresses_from_loader_and_requests=True,
        native_allocation_results_or_pte_bytes_used_as_expected=False,all_anonymous_pages_released=True,initial_six_frames_retained=True,
        all_transferred_physical_pages_observed_in_full=True,actual_supervisor_page_faults=0,permission_failures_checked_before_data_access=True,
        fault_recovery_qualified=False,general_usercopy_or_linux_compatibility_qualified=False,default_runtime_integrated=False,
        native_pmm=pmm,native_user_paging=paging,physical_mapping=mapping,allocated_user_memory=allocated,native_loader_alias_retire=retirement,
        native_user_context=user_context,descriptor_tables=descriptors,native_descriptor_activation=activation,native_timer=timer,full_linux_acceptance='HOLD')
    emit('observations.json',result);return result


def run_case(output,case,args,built,frozen):
    output=Path(output);output.mkdir();result=dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
    def save():support.write_json(output/'report.json',result)
    try:
        program=user_program(output/'program',frozen,case['variant'])
        fixture=support.make_disk(output/'disk',program,case['block_size'],frozen)
        before=Path(fixture['image']).read_bytes();module=None
        if case['module_bytes']:
            module=output/'module.bin';module.write_bytes(secrets.token_bytes(case['module_bytes']))
        result.update(program=program,fixture=fixture,module=support.identity(module) if module else None,
            disk_before_sha256=sha(before),program_created_after_input_freeze=program['created_monotonic_ns']>frozen)
        save()
        result['guest_launch_attempted']=True;save()
        machine=support.run_machine(output,case['board'],case['ram_mib'],args.qemu,built,
            fixture,module=module,timeout=300,frame_dumper=frame_dumper(fixture))
        result['machine']=machine;save()
        launch=launch_binding(output,case,machine,args.qemu,built['executable']['image'],fixture,module)
        journal=observe_journal(output,machine)
        observations=observe(output,built,fixture,machine,module)
        assert Path(fixture['image']).read_bytes()==before
        assert support.identity(program['path'])=={k:program[k] for k in ('path','bytes','sha256')}
        for name in ('source','object','linked','syscall_plan'):assert support.identity(program[name]['path'])==program[name]
        if module is not None:assert support.identity(module)==result['module']
        result.update(status='PASS',observations=observations,journal=journal,launch_binding=launch,disk_unchanged=True,
            backing_disk_bytes_compared=len(before),disk_after_sha256=sha(before),external_qmp_quit=True,
            guest_memory_or_register_mutation=False)
    except BaseException as error:
        if (output/'machine.json').is_file():result['machine_receipt']=support.identity(output/'machine.json')
        result['error']=repr(error);raise
    finally:save()
    return result


def run(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),link_report=support.identity(args.link_report),
        runtime_qualified=False,bounded_owned_getcwd_qualified=False,default_runtime_integrated=False,
        native_object_count=102,original_101_retained=True,
        unified_mixed_profile_gate_claimed=False,full_linux_acceptance='HOLD',guest_executions=0,guest_launch_attempts=0,
        privileged_host_executions=0,development_filtered=args.smoke,results=[],commands=[],source_inputs={},tools={},
        user_program_is_normal_disk_input=True,external_readonly_qmp_observation=True)
    def save():support.write_json(output/'report.json',report)
    try:
        linked=link.selection_owner._read_json(link._read_receipt(report['link_report']))
        author.check();report["oracle_derivation"]=oracle_derivation()
        tools={name:support.identity(executable(name)) for name in ('as','ld','objdump')}
        tools.update(python=support.identity(Path(sys.executable).resolve()),qemu=support.identity(args.qemu),qemu_binary=support.identity(args.qemu_binary))
        for name in ('mke2fs','debugfs','e2fsck'):tools[name]=support.identity(fixture_tools.executable(name))
        assert tools['qemu_binary']['sha256']==QEMU_SHA256
        report['tools']=tools
        report['qemu_binding']=qemu_binding(args.qemu,args.qemu_binary)
        sources={str(path.relative_to(ROOT)):support.identity(path) for path in source_paths()}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        report['source_inputs']=sources;save()
        observer=output/'observer-reassembled.o'
        command(output,'reassemble-observer',[tools['as']['path'],'--64','-o',observer,author.BOOT],report['commands'])
        assert observer.read_bytes()==link._read_receipt(linked['observer'])
        report['reassembled_observer']=support.identity(observer)
        built=candidate_layout(linked);report['candidate_layout']=built
        report['stack_binding']=stack_binding(built)
        version=command(output,'qemu-version',[args.qemu,'--version'],report['commands']).decode()
        assert '10.0.13' in version
        frozen=time.monotonic_ns();report['all_inputs_frozen_monotonic_ns']=frozen
        verify_inputs(report);save()
        cases=[dict(name=board+'-'+variant,board=board,variant=variant,
            ram_mib=64 if variant=='a' else 32,block_size=1024 if variant=='a' else 4096,
            module_bytes=0 if variant=='a' else 1024)
            for board in ('pc','q35') for variant in ('a','b')]
        if args.smoke:cases=cases[:1]
        for case in cases:
            report['guest_launch_attempts']+=1;save()
            try:result=run_case(output/case['name'],case,args,built,frozen)
            except BaseException:
                report['failed_case']=support.identity(output/case['name']/'report.json');raise
            report['results'].append(result);report['guest_executions']=len(report['results']);save()
        verify_inputs(report)
        observed=[r['observations'] for r in report['results']]
        totals={name:sum(r[name] for r in observed) for name in ('actual_syscalls','completed_returns','getcwd_syscalls',
            'owned_positive_transfers','native_owned_bytes','incomplete_plan_refusals','two_segment_transfers',
            'noncontiguous_two_segment_transfers','errno_returns','complete_return_register_bytes_compared')}
        if not args.smoke:
            assert len(observed)==4 and totals['actual_syscalls']==102 and totals['completed_returns']==102
            assert totals['noncontiguous_two_segment_transfers']==2 and totals['incomplete_plan_refusals']==8
            assert totals['owned_positive_transfers']==22 and totals['native_owned_bytes']==44
        qualify_totals(totals, args.smoke)
        assert len({r['runtime_image']['sha256'] for r in report['results']})==1
        report.update(status='PASS',bounded_owned_getcwd_qualified=not args.smoke,boots=len(observed),
            **totals,all_inputs_reread=True,artifact_manifest=artifact_manifest(output))
        verify_inputs(report)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:save()
    return report


def verify_saved(path):
    """Recompute all observations from retained files; start no guest or compiler.

    The existing objdump-based stack proof is rerun as a host read-only decoder.
    No report, observation, disk, source, tool or manifest is rewritten.
    """
    path=Path(path).resolve();before=path.read_bytes();report=link.selection_owner._read_json(before)
    assert report['schema']==SCHEMA and report['status']=='PASS'
    assert type(report['native_object_count']) is int and report['native_object_count']==102
    assert report['original_101_retained'] is True
    output=Path(report['output']);assert path==output/'report.json'
    assert report['runtime_qualified'] is False and report['default_runtime_integrated'] is False
    assert report['unified_mixed_profile_gate_claimed'] is False and report['full_linux_acceptance']=='HOLD'
    assert report['privileged_host_executions']==0 and type(report['privileged_host_executions']) is int
    assert type(report['development_filtered']) is bool
    assert report['bounded_owned_getcwd_qualified'] is (not report['development_filtered'])
    linked=verify_inputs(report);built=candidate_layout(linked)
    link._same(built,report['candidate_layout'],'saved complete physical/observer binding differs')
    link._same(stack_binding(built),report['stack_binding'],'saved stack bound differs')
    manifest=report['artifact_manifest'];manifest_path=Path(manifest['path'])
    assert manifest_path==output/'artifact-manifest.json' and sha(manifest_path.read_bytes())==manifest['sha256']
    contents=link.selection_owner._read_json(manifest_path.read_bytes());actual={}
    for file in sorted(output.rglob('*')):
        assert not file.is_symlink()
        if file.is_file() and file.name not in ('report.json','artifact-manifest.json'):
            raw=file.read_bytes();actual[str(file.relative_to(output))]=dict(bytes=len(raw),sha256=sha(raw))
    link._same(contents,actual,'saved artifact inventory/bytes differ')
    assert type(manifest['files']) is int and manifest['files']==len(actual) and manifest['all_artifacts_reread'] is True
    cases=[dict(name=board+'-'+variant,board=board,variant=variant,
        ram_mib=64 if variant=='a' else 32,block_size=1024 if variant=='a' else 4096,
        module_bytes=0 if variant=='a' else 1024)
        for board in ('pc','q35') for variant in ('a','b')]
    if report['development_filtered']:cases=cases[:1]
    assert len(report['results'])==len(cases)
    observed=[]
    for result,case in zip(report['results'],cases,strict=True):
        directory=output/case['name']
        link._same(result['case'],case,'saved case differs')
        link._same(link.selection_owner._read_json((directory/'report.json').read_bytes()),result,'saved case report differs')
        assert result['status']=='PASS' and result['guest_memory_or_register_mutation'] is False
        assert result['guest_launch_attempted'] is True and result['external_qmp_quit'] is True
        assert result['runtime_image']==built['executable']['image']
        fixture=result['fixture'];program=result['program'];machine=result['machine']
        link._same(link.selection_owner._read_json((directory/'program/program.json').read_bytes()),program,'saved user program differs')
        link._same(link.selection_owner._read_json((directory/'disk/runtime-fixture.json').read_bytes()),fixture,'saved disk fixture differs')
        link._same(fixture['program'],program,'fixture program differs')
        link._same(link.selection_owner._read_json((directory/'machine.json').read_bytes()),machine,'saved machine differs')
        assert program['frozen_monotonic_ns']==report['all_inputs_frozen_monotonic_ns']<program['created_monotonic_ns']
        link._same(program['plan'],plan(case['variant']),'saved syscall plan differs')
        assert type(program['actual_syscall_goal']) is int and program['actual_syscall_goal']==len(program['plan'])
        assert support.identity(program['path'])=={k:program[k] for k in ('path','bytes','sha256')}
        for name in ('source','object','linked','syscall_plan'):link._read_receipt(program[name])
        fields=('nr','rdi','rsi','rdx','r10','r8','r9','action')
        assert link._read_receipt(program['syscall_plan'])==b''.join(words(*(row[n] for n in fields)) for row in plan(case['variant']))
        for row in fixture['files'].values():
            raw=Path(row['payload_path']).read_bytes();assert len(raw)==row['size'] and sha(raw)==row['sha256']
        disk=Path(fixture['image']).read_bytes()
        assert sha(disk)==fixture['image_sha256']==result['disk_before_sha256']==result['disk_after_sha256']
        assert len(disk)==result['backing_disk_bytes_compared'] and result['disk_unchanged'] is True
        module=None
        if result['module'] is not None:
            module=Path(result['module']['path']);assert len(link._read_receipt(result['module']))==case['module_bytes']
        else:assert case['module_bytes']==0
        link._same(launch_binding(directory,case,machine,report['tools']['qemu']['path'],built['executable']['image'],fixture,module),
            result['launch_binding'],'saved actual launch binding differs')
        link._same(observe_journal(directory,machine),result['journal'],'saved QMP journal differs')
        observation=observe(directory,built,fixture,machine,module,write_outputs=False)
        link._same(observation,result['observations'],'saved guest observation differs');observed.append(observation)
    for name in ('actual_syscalls','completed_returns','getcwd_syscalls','owned_positive_transfers','native_owned_bytes',
                 'incomplete_plan_refusals','two_segment_transfers','noncontiguous_two_segment_transfers',
                 'errno_returns','complete_return_register_bytes_compared'):
        assert type(report[name]) is int and report[name]==sum(r[name] for r in observed),name
    for name in ('guest_executions','guest_launch_attempts','boots'):
        assert type(report[name]) is int and report[name]==len(cases),name
    qualify_totals(report, report['development_filtered'])
    assert path.read_bytes()==before
    return dict(status='PASS',schema=SCHEMA,report=link._receipt(path,before),saved_guest_executions=len(cases),
        fresh_guest_executions=0,fresh_compiler_invocations=0,observations_recomputed=True,artifacts_rewritten=False,
        bounded_owned_getcwd_qualified=report['bounded_owned_getcwd_qualified'],full_linux_acceptance='HOLD')


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('link-report','qemu','qemu-binary','output'):parser.add_argument('--'+name,type=Path)
    parser.add_argument('--verify-report',type=Path,help='Read retained observations; start no guest or compiler')
    parser.add_argument('--smoke',action='store_true',help='Development-only first PC workload; no qualification claim')
    args=parser.parse_args(argv)
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    if args.verify_report is not None:
        if args.smoke or any(getattr(args,name) is not None for name in ('link_report','qemu','qemu_binary','output')):
            parser.error('--verify-report cannot be combined with run options')
        print(json.dumps(verify_saved(args.verify_report),sort_keys=True));return
    if any(getattr(args,name) is None for name in ('link_report','qemu','qemu_binary','output')):
        parser.error('link-report, qemu, qemu-binary and output are required for a guest run')
    report=run(args)
    print(json.dumps({name:report[name] for name in ('status','bounded_owned_getcwd_qualified','guest_executions','actual_syscalls','full_linux_acceptance')}))


if __name__ == "__main__":
    main()
