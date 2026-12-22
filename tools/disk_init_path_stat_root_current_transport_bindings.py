#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generated exact transport functions; see the independent source author."""
from pathlib import Path
import struct
import build_disk_init_runtime as original

native, elf, sha, identity = original.native, original.elf, original.sha, original.identity
anon_start_binding = original.anon_start_binding
OWNED_EXPORT = 'native_disk_init_path_stat_root_owned_frame'
CALLS = dict(original.CALLS)
CALLS['bridge'] = OWNED_EXPORT
BINDING_PLAN = (('native_call_binding', 'call_binding'), ('native_fault_publish_binding', 'fault_publish_binding'), ('native_exit_publish_binding', 'exit_publish_binding'), ('native_callback_observe_binding', 'callback_observe_binding'), ('native_callback_dispatch_binding', 'callback_dispatch_binding'), ('native_exec_start_binding', 'exec_start_binding'), ('native_paging_binding', 'paging_binding'), ('native_paging_start_binding', 'paging_start_binding'), ('native_pic_mask_binding', 'pic_binding'), ('native_stop_report_binding', 'stop_report_binding'), ('native_activation_start_binding', 'activation_start_binding'), ('native_paging_activate_binding', 'paging_activate_binding'), ('native_descriptor_start_binding', 'descriptor_start_binding'), ('native_device_prepare_binding', 'device_prepare_binding'), ('native_import_prepare_binding', 'import_prepare_binding'), ('native_syscall_start_binding', 'syscall_start_binding'), ('native_boot_policy_binding', 'boot_policy_binding'), ('native_stack_binding', 'stack_binding'), ('native_context_start_binding', 'context_start_binding'), ('native_pages_start_binding', 'pages_start_binding'), ('native_pages_start_alias_binding', 'pages_start_alias_binding'), ('native_timer_binding', 'timer_binding'), ('native_memory_admit_binding', 'memory_admit_binding'), ('native_memory_start_binding', 'memory_start_binding'), ('native_pmm_binding', 'pmm_binding'), ('native_user_memory_claim_binding', 'user_memory_claim_binding'), ('native_loader_alias_retire_binding', 'loader_alias_retire_binding'), ('native_anonymous_binding', 'anonymous_binding'), ('native_anon_start_binding', 'anon_start_binding'))


def call_binding(linked,boot,symbols):
    rows={}
    parsed_images=[None,None]
    for name,target in CALLS.items():
        site,end=symbols[name+'_call_site'],symbols[name+'_call_return'];assert end==site+5
        actual=[]
        for image_index,path in enumerate((linked,boot)):
            # Keep every read; only identical complete bytes reuse a parse.
            raw=Path(path).read_bytes()
            cached=parsed_images[image_index]
            if cached is None or raw!=cached[0]:
                cached=(raw,elf(raw))
                parsed_images[image_index]=cached
            parsed=cached[1];section=parsed['sections']['.text']
            at=site-section['address'];code=section['data'][at:at+5]
            assert len(code)==5 and code[0]==0xe8 and end+struct.unpack_from('<i',code,1)[0]==symbols[target]
            actual.append(code)
        assert actual[0]==actual[1]
        rows[name]=dict(call_site=site,return_site=end,target=symbols[target],target_symbol=target,bytes_hex=actual[0].hex(),sha256=sha(actual[0]))
    return rows


def callback_observe_binding(linked,boot,symbols):
    """Bind the actual saved-register prefix, full scalars and success guard."""
    start=symbols['syscall_callback'];site=symbols['callback_observe_arguments_site']
    prefix=bytes.fromhex('53 55 41 54 41 55 41 56 41 57 48 83 ec 08 fc')
    assert start+len(prefix)==site and start==symbols['boot_flow_end']
    arguments=bytearray(bytes.fromhex('49 89 f8 49 89 e1'))
    for opcode,target,immediate in (
        (bytes.fromhex('48 8d 3d'),'exec_fetch_context',b'\xbe'+struct.pack('<I',512)),
        (bytes.fromhex('48 8d 15'),'captured_frame',b'\xb9'+struct.pack('<I',8))):
        arguments.extend(opcode+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
        arguments.extend(immediate)
    called,returned=symbols['callback_observe_call_site'],symbols['callback_observe_call_return']
    assert len(arguments)==30 and site+len(arguments)==called and returned==called+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['callback_observe']]-returned)
    guard=bytes.fromhex('48 85 c0 0f 85')+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['callback_observe_guard_return']==symbols['bridge_arguments_site']
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for address,wanted in ((start,prefix),(site,arguments),(called,call),(returned,guard)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted
    return dict(native_export=native.EXPORTS['callback_observe'],root_bytes=[512,8],
        saved_prefix_bytes_hex=prefix.hex(),argument_bytes_hex=arguments.hex(),
        call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),status_bits=64,
        actual_incoming_frame_and_callback_rsp_preserved=True,machine_argument_words=6,
        runtime_fields=dict(phase=16,callback_count=32,callback_rsp=184,frame=192),
        assembly_callback_observation_publications=False,
        next_native_export=OWNED_EXPORT,syscall_stack_proof_required=True)


def anonymous_binding(linked,boot,symbols):
    """Bind initial resident bytes, post-retirement init and frame-view transport."""
    header=[int.from_bytes(b'HKVMC001','little'),1,symbols['__kernel_start'],symbols['__kernel_end'],
        symbols['pml4'],symbols['pdpt'],symbols['kernel_pd'],symbols['user_pd'],
        symbols['anon_context'],40960,symbols['anon_pt_a'],symbols['anon_pt_b'],
        0x40200000,64,0xc01000,0x4000000,symbols['pmm_work'],12288,
        symbols['user_memory_work'],12288,4096,544,4096]+[0]*9
    assert len(header)==32
    expected=bytearray(122880);expected[:256]=struct.pack('<32Q',*header)
    expected[53248:53312]=struct.pack('<8Q',3,symbols['__kernel_start'],symbols['__kernel_end'],
        symbols['pml4'],0,0,0,symbols['user_first'])
    namespace=struct.pack('<2Q',1,5)+b'alpha'+bytes(27)+struct.pack('<2Q',2,4)+b'beta'+bytes(28)
    assert len(namespace)==96;expected[65600:65696]=namespace
    coordinator=anon_start_binding(linked,boot,symbols)
    assert symbols['anon_init_arguments_site']==symbols['loader_alias_retire_guard_return']
    bridge_site=symbols['bridge_arguments_site']
    bridge=(b'\x48\x8b\x3d'+struct.pack('<i',symbols['captured_frame']-(bridge_site+7))+
        b'\xbe'+struct.pack('<I',160)+b'\xba'+struct.pack('<I',0x600000)+b'\xb9'+struct.pack('<I',4096))
    bridge+=b'\x4c\x8d\x05'+struct.pack('<i',symbols['system_context']-(bridge_site+len(bridge)+7))
    bridge+=b'\x41\xb9'+struct.pack('<I',122880)
    assert bridge_site+len(bridge)==symbols['bridge_call_site']
    checked=[]
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        assert native.disk.block.section_bytes_at(parsed,symbols['system_context'],122880)==expected
        for address,wanted in ((bridge_site,bridge),):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted
        checked.append(identity(path))
    return dict(initial_header_words=header,initial_complete_context_sha256=sha(expected),
        initial_complete_context_bytes=122880,initial_mutable_state_zero=True,
        initializer_export=native.EXPORTS['anon_init'],frame_export=OWNED_EXPORT,
        coordinator_export=native.EXPORTS['anon_start'],coordinator_root_bytes=[65600,16],
        count_status_owned_by_hia=True,native_coordinator_binding=coordinator,
        after_native_loader_alias_retirement=True,before_stack_and_user_entry=True,
        initializer_failure_is_terminal=True,assembly_vm_policy_operations=0,
        frame_root_bytes=[160,4096,122880],initializer_root_bytes=[12288,12288,40960],
        all_call_arguments_and_initial_bytes_bound=True,images=checked,
        exclusive_bsp_required=True,other_pde1_writers_excluded=True,
        ordinary_vfs_provider_retained=True,full_linux_acceptance='HOLD')
