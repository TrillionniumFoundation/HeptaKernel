#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete inverse-derived original umask observer with prepared-owner checks."""
from __future__ import annotations
import re,struct,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
if sys.flags.optimize or not __debug__:raise SystemExit("Prepared umask observations require assertions")
import disk_init_runtime_support as support
import disk_init_umask_runtime109_guest_support_v1 as oracle
import disk_init_prepared_runtime120_default_observer_v1 as prepared_observer
import disk_init_prepared_runtime120_umask_observer_helpers_v1 as helpers
from test_disk_init_umask_runtime109_v1 import memory_reader,fs_observation
sha,words,identity=support.sha,support.words,support.identity
SCHEMA="heptakernel.prepared-runtime120-umask-observation.v1"

def observe_umask(output, built, fixture, machine, module=None, *, control=False):
    output = Path(output); symbols = built['physical_binding']['symbols']
    assert control is False and built['native_linked_object_count'] == 120
    at, get = memory_reader(machine, symbols)
    for row in machine['dumps'].values():
        assert identity(row['file']['path']) == row['file']
        assert row['bytes'] == row['file']['bytes']
    program = fixture['program']; compare = support.compare
    low = Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra = Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    prepared = helpers.expectation(symbols,fixture,get,low,extra)
    expected = prepared
    rows, last = expected['rows'], expected['rows'][-1]
    pmm = prepared_observer.observe_pmm(get,symbols,low,extra,True,prepared)
    mapping, paging = prepared_observer.observe_paging(get,symbols,built['physical_binding'],True,machine['cpu'],
        physical_pages=pmm['physical_pages'],claim_receipt=bytes.fromhex(pmm['claim_receipt_hex']),
        loader_alias_retired=True,prepared=prepared)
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
    prepared_state=helpers.extended_observation(at,get,symbols,prepared,True,True,pmm)
    prepared_state['owner']=helpers.owner_observation(get,symbols,prepared)
    prepared_state['dynamic_frames']=helpers.observe_dynamic_frames(machine,prepared)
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
        complete_unused_context_bytes_compared=prepared_state['unused_context_bytes_compared'],
        complete_prepared_state=prepared_state,complete_prepared_owner_bytes_compared=65600,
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
