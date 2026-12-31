#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only guest observations for the genuine runtime109 umask route."""
from __future__ import annotations
import json
from pathlib import Path
import re
import secrets
import struct
import sys
if sys.flags.optimize or not __debug__: raise SystemExit('Guest observations require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools')]
import disk_init_runtime_support as support
import disk_init_pmm_observer as pmm_observer
import disk_init_umask_runtime109_guest_support_v1 as oracle
from test_x86_virtio_blk_legacy import command

SCHEMA = 'heptakernel.disk-init-umask-runtime109-guest-observation.v1'
QEMU_READER = ROOT/'tools/restore_hia_qualified_qemu_v1.py'
sha, words, identity = support.sha, support.words, support.identity


def cases():
    complete = [dict(name=board+'-'+variant, board=board, variant=variant, kind='positive',
        ram_mib=64 if variant=='a' else 32, block_size=1024 if variant=='a' else 4096,
        module_bytes=0 if variant=='a' else 1024, prefix=16, prefix_observation=False)
        for board in ('pc','q35') for variant in ('a','b')]
    prefixes = [dict(name=f'pc-a-prefix-{count:02d}', board='pc', variant='a', kind='positive',
        ram_mib=64, block_size=1024, module_bytes=0, prefix=count, prefix_observation=True)
        for count in range(1,16)]
    return complete + prefixes


def unconnected_cases():
    return [dict(name=board+'-unconnected-original', board=board, variant='a',
        kind='unconnected-original', ram_mib=64, block_size=1024, module_bytes=0,
        prefix=16, prefix_observation=False) for board in ('pc','q35')]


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


def memory_reader(machine, symbols):
    row = machine['dumps']['kernel-memory']
    path = Path(row['file']['path']); raw = path.read_bytes()
    assert identity(path) == row['file']
    assert row['address'] == symbols['__kernel_start']
    assert len(raw) == row['bytes'] == symbols['__kernel_end'] - symbols['__kernel_start']
    def at(address, size):
        offset = address - row['address']
        assert type(address) is int and type(size) is int and size >= 0
        assert 0 <= offset and offset + size <= len(raw)
        return raw[offset:offset+size]
    def get(name, size): return at(symbols[name], size)
    return at, get


def fs_observation(machine, symbols, wanted, *, initialized, connected=True):
    assert len(wanted) == 176
    at, get = memory_reader(machine, symbols)
    address = symbols['system_context'] + oracle.OWNER_OFFSET
    assert address % 16 == 0
    assert symbols['system_context_end'] - symbols['system_context'] == 122880
    actual = at(address, 176)
    support.compare(actual, wanted, 'complete protected boot fs owner and frame adapter')
    # Existing declarations end at 119032; both padding ranges stay unused.
    support.compare(at(address-8,8), bytes(8), 'fs owner left allocation guard')
    support.compare(at(address+176,122880-oracle.END_OFFSET), bytes(122880-oracle.END_OFFSET),
                    'fs adapter right allocation guard')
    for name in ('boot','fault','syscall','irq'):
        assert address+176 <= symbols[name+'_stack'] or symbols[name+'_top'] <= address
    owner, adapter = actual[:64], actual[64:]
    values = struct.unpack('<8Q', owner)
    return dict(status='PASS', actual_kernel_dump=machine['dumps']['kernel-memory']['file'],
        owner_address=address, owner_bytes=64, adapter_address=address+64, adapter_bytes=112,
        full_private_bytes_compared=176, complete_private_bytes_hex=actual.hex(),
        owner_sha256=sha(owner), adapter_sha256=sha(adapter),
        observed_mask=values[5], observed_revision=values[4],
        observed_adapter_revision=struct.unpack_from('<Q',adapter,24)[0],
        initialized=initialized, connected_runtime=connected,
        explicit_single_boot_fs_identity=1 if initialized and connected else None,
        mask_revision_predicted_from_stimulus=True, live_guest_memory_modified=False,
        internal_initializer_call_directly_traced=False,
        initialization_inferred_from_bound_call_and_actual_protected_state=initialized and connected,
        all_four_stacks_excluded=True, guest_executions_started_by_observer=0)


def retained_fs_observation(case, result, view):
    assert result['case'] == case and result['status'] == 'PASS'
    assert view['schema'] == 'heptakernel.disk-init-umask-runtime109-provider.v1'
    assert view['native_linked_object_count'] == 109
    positive = case['kind'] == 'positive'
    expected = oracle.initial_fs() if positive else bytes(176)
    binding = view['user_entry_binding']
    assert binding['fs_boot_precedes_first_user_entry'] is True
    assert binding['fs_initial_all_zero'] is True
    assert binding['fs_initialization_full64_guarded'] is True
    return fs_observation(result['machine'],view['physical_binding']['symbols'],expected,
        initialized=positive)


def observe(output, built, fixture, machine, module=None, *, control=False):
    output = Path(output); symbols = built['physical_binding']['symbols']
    assert built['native_linked_object_count'] == (105 if control else 109)
    at, get = memory_reader(machine, symbols)
    for row in machine['dumps'].values():
        assert identity(row['file']['path']) == row['file']
        assert row['bytes'] == row['file']['bytes']
    expected = oracle.expected(fixture, connected=not control)
    rows, last = expected['rows'], expected['rows'][-1]
    program = fixture['program']; compare = support.compare
    low = Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra = Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    pmm = pmm_observer.observe_pmm(get, symbols, low, extra, True)
    mapping, paging = support.observe_paging(get, symbols, built['physical_binding'], True, machine['cpu'],
        physical_pages=pmm['physical_pages'], claim_receipt=bytes.fromhex(pmm['claim_receipt_hex']),
        loader_alias_retired=True, anonymous_initialized=True)
    allocated = support.observe_allocated_user_memory(machine, pmm,
        expected_stack=expected['stack'], expected_code=expected['code'], expected_data=expected['data'])
    private = fs_observation(machine, symbols, expected['fs'], initialized=not control, connected=not control)
    for physical in pmm['physical_pages']:
        assert physical + 4096 <= private['owner_address'] or private['adapter_address'] + 112 <= physical
    compare(get('frame_bridge_context',13712),expected['context'],'complete retained VFS context and saved frame')
    compare(get('state',9024),expected['state'],'complete canonical VFS owner state')
    compare(get('user_first',4096),last['user'],'complete final user copy page')
    compare(get('user_second',4096),bytes(4096),'unchanged adjacent user page')
    compare(at(symbols['system_context']+oracle.PRIVATE_REQUEST,136),expected['private_request'],
            'retained private snapshot from the final umask call')
    tail_start = oracle.PRIVATE_REQUEST + 136
    compare(at(symbols['system_context']+tail_start,oracle.OWNER_OFFSET-tail_start),
            bytes(oracle.OWNER_OFFSET-tail_start),'unused context between saved request and fs owner')
    compare(get('saved',128),last['saved'],'last full-width saved syscall packet')
    compare(get('adapter_request',16),last['adapter_request'],'last retained frame-adapter request')
    compare(get('process_state',32),bytes(32),'sole init task remains active')
    compare(get('captured_frame',8),words(symbols['syscall_top']-160),'captured frame identity')
    compare(at(symbols['syscall_top']-160,160),last['raw_after'],'complete final raw frame')
    diagnostic = [0] * 32
    diagnostic[0] = int.from_bytes(b'HDKINIT1','little'); diagnostic[1] = 1; diagnostic[2] = 11
    diagnostic[4] = diagnostic[5] = len(rows)
    diagnostic[6] = diagnostic[7] = 1; diagnostic[8] = 2; diagnostic[9] = 1
    diagnostic[10] = diagnostic[11] = 5; diagnostic[12] = diagnostic[13] = 1
    diagnostic[14] = last['result']; diagnostic[16] = diagnostic[18] = 1
    diagnostic[20] = program['bytes']; diagnostic[21] = program['entry']; diagnostic[22] = support.USER_RSP
    diagnostic[23] = symbols['syscall_top']-224; diagnostic[24] = diagnostic[25] = symbols['syscall_top']-160
    diagnostic[26] = 5; diagnostic[29] = symbols['boot_top']; diagnostic[30] = 1
    compare(get('runtime_state',256),words(*diagnostic),'complete retained runtime diagnostic state')
    retirement = support.observe_loader_alias_retire(get,symbols,machine['cpu'],calls=1,retired=True)
    timer = support.observe_timer(get,symbols,True,cpu=machine['cpu'])
    support.observe_stop_report(get,False)
    user_context = support.observe_user_context(get,symbols,program,True)
    descriptors = support.observe_descriptors(get,symbols,True)
    activation = support.observe_activation(get,symbols,machine['cpu'])
    exec_fetch = support.observe_exec_fetch(get,fixture,'positive',True)
    elf_pages = support.observe_elf_pages(get,program,True)
    boot = Path(built['executable']['image']['path']).read_bytes(); immutable = 0
    for segment in support.elf(boot)['segments']:
        if segment['type'] == 1 and segment['flags'] == 5:
            compare(at(segment['physical'],segment['file_bytes']),
                boot[segment['offset']:segment['offset']+segment['file_bytes']],
                'complete immutable actual image PT_LOAD')
            immutable += segment['file_bytes']
    disk = Path(fixture['image']).read_bytes()
    snapshot_row = machine['dumps']['snapshot-reservation']
    snapshot = Path(snapshot_row['file']['path']).read_bytes(); offset = support.IMAGE - snapshot_row['address']
    compare(snapshot[offset:offset+len(disk)],disk,'complete unchanged disk snapshot')
    if module is not None:
        assert 'module-0' in machine['dumps'] and 'module-1' not in machine['dumps']
        compare(Path(machine['dumps']['module-0']['file']['path']).read_bytes(),Path(module).read_bytes(),
                'complete original bootloader module')
    else:
        assert not any(name.startswith('module-') for name in machine['dumps'])
    cpu = machine['cpu']
    assert machine['stopped_reason'] == 'user-owned-pause-loop'
    assert (cpu['cpl'],cpu['cs'],cpu['ss'],cpu['gs'],cpu['rsp'],cpu['hlt'],cpu['efer']) == \
        (3,0x43,0x3b,0x3b,support.USER_RSP,0,0xd01)
    assert cpu['cr3'] == symbols['pml4'] and cpu['cr2'] == 0 and not cpu['smm']
    assert cpu['cr0'] & 0x80010001 == 0x80010001 and cpu['cr4'] & 0x20 and not cpu['cr4'] & 0x211000
    assert cpu['rfl'] & 0x200 and not cpu['rfl'] & 0x400
    assert program['symbols']['user_pause'] <= cpu['rip'] < program['symbols']['user_pause_end']
    assert cpu['rax'] == program['token'] and (output/'debug.log').read_bytes() == b''
    assert not re.findall(r'^\s*\d+: v=0e e=[0-9a-f]+ i=\d+ cpl=\d+ ',
                          (output/'hardware.log').read_text(),re.I|re.M)
    summaries = [dict(index=row['index'],label=row['label'],number=row['number'],
        full_number=row['full_number'],result=row['signed_result'],registers_hex=row['user_registers'].hex(),
        raw_frame_hex=row['raw_after'].hex(),fs_before_hex=row['fs']['before'].hex(),
        fs_after_hex=row['fs']['after'].hex(),private_request_hex=row['private_request'].hex(),
        mask_before=row['fs']['mask_before'],mask_after=row['fs']['mask_after'],
        revision_before=row['fs']['revision_before'],revision_after=row['fs']['revision_after']) for row in rows]
    support.write_json(output/'expected-calls.json',summaries)
    selected = [row for row in rows if row['fs']['selected']]
    if control: assert all(row['signed_result'] == -38 for row in selected)
    result = dict(schema=SCHEMA,status='DETECTED' if control else 'PASS',
        actual_syscalls=len(rows),completed_returns=len(rows),umask_calls=len(selected),
        successful_umask_calls=0 if control else len(selected),
        mask_changes=0 if control else sum(row['fs']['mask_before'] != row['fs']['mask_after'] for row in selected),
        repeated_masks=0 if control else sum(row['fs']['mask_before'] == row['fs']['mask_after'] for row in selected),
        interleaved_legacy_calls=len(rows)-len(selected),
        all_umask_results=-38 if control else None,positive_qualification_credit=not control,
        complete_return_register_bytes_compared=160*len(rows),complete_final_user_bytes_compared=24576,
        complete_private_state=private,complete_vfs_context_bytes_compared=13712,
        complete_unused_context_bytes_compared=oracle.OWNER_OFFSET-tail_start,
        complete_immutable_runtime_bytes_compared=immutable,
        full_final_raw_frame_compared=True,full_original_process_state_compared=True,
        initial_default_mask_observed_from_first_return=(not control and selected[0]['result']==0o022),
        final_revision=private['observed_revision'],final_mask=private['observed_mask'],
        every_intermediate_private_state_directly_observed=False,
        separate_fresh_prefix_boots_required_for_transition_observation=True,
        user_completion_observed=True,actual_native_entry_from_disk=True,
        actual_runtime_image=built['executable']['image'],original_runtime_unmodified=control,
        physical_mapping=mapping,native_user_paging=paging,allocated_user_memory=allocated,
        native_pmm=pmm,native_loader_alias_retire=retirement,native_timer=timer,
        native_user_context=user_context,descriptor_tables=descriptors,native_descriptor_activation=activation,
        native_exec_fetch=exec_fetch,native_elf_pages=elf_pages,
        live_guest_memory_modified=False,guest_registers_modified=False,
        fork_clone_exec_lifetime_qualified=False,full_linux_acceptance='HOLD')
    support.write_json(output/'observations.json',result)
    return result


def run_case(output, case, args, built, frozen, *, control=False):
    output = Path(output); output.mkdir(parents=True,exist_ok=False)
    assert case in (unconnected_cases() if control else cases())
    report = dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
    def save(): support.write_json(output/'report.json',report)
    try:
        program = oracle.user_program(output/'program',frozen,case['variant'],case['prefix'])
        fixture = support.make_disk(output/'disk',program,case['block_size'],frozen)
        before = Path(fixture['image']).read_bytes(); module = None
        if case['module_bytes']:
            module = output/'module.bin'; module.write_bytes(secrets.token_bytes(case['module_bytes']))
        report.update(program=program,fixture=fixture,module=identity(module) if module else None,
                      disk_before_sha256=sha(before),program_created_after_input_freeze=True)
        save()
        machine = support.run_machine(output,case['board'],case['ram_mib'],args.qemu,built,fixture,
                                      module=module,timeout=300,readonly=True)
        report['machine'] = machine; save()
        observations = observe(output,built,fixture,machine,module,control=control)
        assert Path(fixture['image']).read_bytes() == before
        assert identity(program['path']) == dict(path=program['path'],bytes=program['bytes'],sha256=program['sha256'])
        for name in ('source','object','linked'):
            assert identity(program[name]['path']) == program[name]
        assert (output/'program'/'syscall-plan.bin').read_bytes() == support.syscall_plan_bytes(program['plan'])
        report.update(status='DETECTED' if control else 'PASS',observations=observations,
            disk_unchanged=True,disk_after_sha256=sha(before),backing_disk_bytes_compared=len(before),
            live_guest_memory_modified=False,external_readonly_qmp_observation=True)
    except BaseException as error:
        report['error'] = repr(error); raise
    finally: save()
    return report
