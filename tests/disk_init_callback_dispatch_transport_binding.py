#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the complete production dispatcher transport in either ELF encoding."""
from __future__ import annotations
import struct
from pathlib import Path
import disk_init_import_prepare_runtime_build_support as images

EXPORT='native_disk_init_callback_dispatch'
KIND='hia-callback-dispatch-v1'
SAVED=('rbx','rbp','r12','r13','r14','r15')
ALIASES=('arguments_site','call_site','call_return','guard_return',
         'restore_frame_site','restore_return','return_end')
LABELS={'bridge_call_return','callback_dispatch_transport_site','callback_dispatch_status_site',
        'process_exit','fatal_status','captured_frame','runtime_state','exec_fetch_context',
        'exec_fetch_context_end',EXPORT}
LABELS.update('callback_'+kind+'_'+tail for kind in ('dispatch','finish') for tail in ALIASES)


def sequence(symbols):
    s=symbols;base=s['bridge_call_return'];code=bytearray();parts={}
    def emit(name,raw,**fields):
        assert name not in parts
        parts[name]=dict(address=base+len(code),bytes=len(raw),hex=raw.hex(),**fields)
        code.extend(raw)
    def rip(name,opcode,target):
        following=base+len(code)+len(opcode)+4
        emit(name,opcode+struct.pack('<i',target-following),target=target)
    assert s['callback_dispatch_transport_site']==base
    emit('bridge_status',bytes.fromhex('49 89 c1'))
    assert base+len(code)==s['callback_dispatch_arguments_site']
    rip('frame_root',bytes.fromhex('48 8b 3d'),s['captured_frame'])
    emit('frame_length',b'\xbe'+struct.pack('<I',160))
    rip('runtime_root',bytes.fromhex('48 8d 15'),s['exec_fetch_context'])
    emit('runtime_length',b'\xb9'+struct.pack('<I',512))
    emit('frame_scalar',bytes.fromhex('49 89 f8'))
    assert base+len(code)==s['callback_dispatch_call_site'] and len(code)==30
    called=s['callback_dispatch_call_site'];returned=s['callback_dispatch_call_return']
    assert returned==called+5
    emit('native_call',b'\xe8'+struct.pack('<i',s[EXPORT]-returned),target=s[EXPORT])
    emit('terminal_compare',bytes.fromhex('48 83 f8 10'))
    branch=base+len(code)
    emit('terminal_branch',b'\x74'+struct.pack('<b',s['process_exit']-branch-2),target=s['process_exit'])
    assert base+len(code)==s['callback_dispatch_status_site']
    guard_site=base+len(code)
    emit('status_guard',bytes.fromhex('48 85 c0 0f 85')+
         struct.pack('<i',s['fatal_status']-guard_site-9),target=s['fatal_status'])
    assert base+len(code)==s['callback_dispatch_guard_return']==s['callback_dispatch_restore_frame_site']
    rip('restore_frame',bytes.fromhex('48 8b 05'),s['captured_frame'])
    assert base+len(code)==s['callback_dispatch_restore_return']
    emit('restore_alignment',bytes.fromhex('48 83 c4 08'),stack_change=-8)
    for register,raw in (('r15','41 5f'),('r14','41 5e'),('r13','41 5d'),('r12','41 5c'),('rbp','5d'),('rbx','5b')):
        emit('pop_'+register,bytes.fromhex(raw),stack_change=-8)
    emit('callback_ret',b'\xc3',stack_change=-8)
    assert base+len(code)==s['callback_dispatch_return_end']==s['process_exit']
    assert s['runtime_state']==s['exec_fetch_context']
    assert s['exec_fetch_context_end']==s['runtime_state']+512
    for tail in ALIASES:
        assert s['callback_finish_'+tail]==s['callback_dispatch_'+tail],tail
    return code,parts


def bind_parsed(parsed,symbols):
    assert LABELS<=set(symbols)
    code,parts=sequence(symbols);base=symbols['bridge_call_return']
    for image in parsed:
        assert LABELS<=set(image['symbols'])
        assert all(image['symbols'][name]['value']==symbols[name] for name in LABELS)
        assert images.disk.block.section_bytes_at(image,base,len(code))==code
    def joined(*names):return ''.join(parts[n]['hex'] for n in names)
    return dict(kind=KIND,site=base,end=base+len(code),bytes=len(code),hex=code.hex(),parts=parts,
        native_export=EXPORT,call_target=symbols[EXPORT],call_return=symbols['callback_dispatch_call_return'],
        root_bytes=[160,512],machine_argument_words=6,argument_words=6,
        frame_bytes=160,runtime_bytes=512,status_bits=64,bridge_status_bits=64,
        bridge_classification_bits=32,terminal_action_bits=64,terminal_action=16,success_status=0,
        admission_bytes_hex=parts['bridge_status']['hex'],
        argument_bytes_hex=joined('bridge_status','frame_root','frame_length','runtime_root','runtime_length','frame_scalar'),
        call_bytes_hex=parts['native_call']['hex'],
        terminal_selection_bytes_hex=joined('terminal_compare','terminal_branch'),
        status_guard_bytes_hex=parts['status_guard']['hex'],
        frame_restore_bytes_hex=parts['restore_frame']['hex'],
        epilogue_bytes_hex=joined('restore_alignment','pop_r15','pop_r14','pop_r13','pop_r12','pop_rbp','pop_rbx','callback_ret'),
        normal_completion_only=False,terminal_exit_bypasses_completion=True,
        frame_scalar_matches_passed_root=True,captured_frame_reloaded_after_success=True,
        returned_frame_register='rax',captured_slot=symbols['captured_frame'],
        architectural_return_is_status=False,assembly_callback_completion_publications=False,
        assembly_callback_result_classification=False,full_width_terminal_action_comparison=True,
        complete_bridge_result_in_sixth_argument=True,epilogue_pop_order=list(reversed(SAVED)))


def bind(linked,boot,symbols):
    return bind_parsed([images.image_elf(Path(path).read_bytes()) for path in (linked,boot)],symbols)
