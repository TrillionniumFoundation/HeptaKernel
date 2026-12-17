#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind exact FIONBIO dispatch bytes without executing native callees.

The same function accepts the linked ELF64 and boot ELF32 images. Its caller
must separately authenticate complete native text, metadata and stack bounds.
"""
from __future__ import annotations
from pathlib import Path
import hashlib
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('FIONBIO callback binding requires assertions')

KIND='hia-fionbio-nonblock-frame-v2'
DECLINE_U32=0xffffffa1
EXPORTS=('native_disk_init_nonblock_begin','native_disk_init_fionbio_frame',
    'native_disk_init_usercopy_frame','native_disk_init_nonblock_end')
LABELS=('nonblock_begin_arguments_site','nonblock_begin_call_site',
    'nonblock_begin_call_return','nonblock_begin_guard_return',
    'fionbio_arguments_site','fionbio_call_site','fionbio_call_return',
    'fionbio_decline_return','bridge_arguments_site','bridge_call_site',
    'bridge_call_return','nonblock_end_arguments_site','nonblock_end_call_site',
    'nonblock_end_call_return','callback_finish_arguments_site',
    'tls_get_owned_guard_return','process_exit','fatal_status','captured_frame',
    'system_context','system_context_end','user_first','user_second')

def _sha(raw):
    return hashlib.sha256(raw).hexdigest()

def _text(image,address,size):
    section=image['sections']['.text']
    offset=address-section['address']
    assert 0<=offset and 0<size and offset+size<=section['size']
    result=section['data'][offset:offset+size]
    assert len(result)==size
    return result

def bind_callback(linked,boot,symbols,parse_elf):
    """Recompute every instruction and branch in the complete dispatch interval."""
    s=symbols
    assert set(LABELS)|set(EXPORTS)<=set(s)
    assert s['system_context_end']==s['system_context']+122880
    assert s['user_second']==s['user_first']+4096
    parts=[]
    def append(name,address,raw):
        assert raw
        if parts:
            assert address==parts[-1]['address']+len(parts[-1]['raw'])
        parts.append(dict(name=name,address=address,raw=bytes(raw)))
    def pair_roots(site,status=False):
        result=bytearray(bytes.fromhex('41 89 c0') if status else b'')
        result.extend(bytes.fromhex('48 8b 3d')+
            struct.pack('<i',s['captured_frame']-(site+len(result)+7)))
        result.extend(b'\xbe'+struct.pack('<I',160))
        result.extend(bytes.fromhex('48 8d 15')+
            struct.pack('<i',s['system_context']-(site+len(result)+7)))
        result.extend(b'\xb9'+struct.pack('<I',122880))
        return bytes(result)
    def triple_roots(site,legacy_backing=False):
        result=bytearray(bytes.fromhex('48 8b 3d')+
            struct.pack('<i',s['captured_frame']-(site+7)))
        result.extend(b'\xbe'+struct.pack('<I',160))
        if legacy_backing:
            result.extend(bytes.fromhex('48 8d 15')+
                struct.pack('<i',s['user_first']-(site+len(result)+7)))
        else:
            result.extend(b'\xba'+struct.pack('<I',0x600000))
        result.extend(b'\xb9'+struct.pack('<I',8192 if legacy_backing else 4096))
        result.extend(bytes.fromhex('4c 8d 05')+
            struct.pack('<i',s['system_context']-(site+len(result)+7)))
        result.extend(bytes.fromhex('41 b9')+struct.pack('<I',122880))
        assert len(result)==(37 if legacy_backing else 35)
        return bytes(result)
    def call(name,target):
        site,end=s[name+'_call_site'],s[name+'_call_return']
        assert end==site+5
        append(name+'_call',site,b'\xe8'+struct.pack('<i',s[target]-end))

    begin=s['nonblock_begin_arguments_site']
    assert s['tls_get_owned_guard_return']==begin
    begin_args=pair_roots(begin)
    assert len(begin_args)==24 and begin+24==s['nonblock_begin_call_site']
    append('begin_arguments',begin,begin_args)
    call('nonblock_begin',EXPORTS[0])
    at=s['nonblock_begin_call_return']
    begin_guard=bytes.fromhex('48 85 c0 0f 85')+struct.pack('<i',s['fatal_status']-(at+9))
    assert at+9==s['nonblock_begin_guard_return']==s['fionbio_arguments_site']
    append('begin_full_u64_guard',at,begin_guard)

    at=s['fionbio_arguments_site'];new_args=triple_roots(at,legacy_backing=True)
    assert at+37==s['fionbio_call_site']
    append('fionbio_arguments',at,new_args)
    call('fionbio',EXPORTS[1])
    at=s['fionbio_call_return']
    dispatch=bytes.fromhex('83 f8 a1 75')+struct.pack('<b',s['nonblock_end_arguments_site']-(at+5))
    assert at+5==s['fionbio_decline_return']==s['bridge_arguments_site']
    append('fionbio_private_u32_decline_dispatch',at,dispatch)

    at=s['bridge_arguments_site'];old_args=triple_roots(at)
    assert at+35==s['bridge_call_site']
    append('original_provider_arguments',at,old_args)
    call('bridge',EXPORTS[2])
    assert s['bridge_call_return']==s['nonblock_end_arguments_site']
    at=s['nonblock_end_arguments_site'];end_args=pair_roots(at,status=True)
    assert len(end_args)==27 and at+27==s['nonblock_end_call_site']
    append('end_arguments_and_u32_status',at,end_args)
    call('nonblock_end',EXPORTS[3])
    at=s['nonblock_end_call_return']
    end_guard=bytes.fromhex('48 83 f8 10 74')+struct.pack('<b',s['process_exit']-(at+6))
    end_guard+=bytes.fromhex('48 85 c0 0f 85')+struct.pack('<i',s['fatal_status']-(at+15))
    assert at+15==s['callback_finish_arguments_site']
    append('original_full_u64_end_dispatch',at,end_guard)

    complete=b''.join(part['raw'] for part in parts)
    assert begin+len(complete)==s['callback_finish_arguments_site']
    assert len(complete)==172
    proofs=[]
    for path in (Path(linked),Path(boot)):
        raw=path.read_bytes();image=parse_elf(raw)
        assert all(image['symbols'][name]['value']==s[name] for name in (*LABELS,*EXPORTS))
        text_index=image['sections']['.text']['index']
        for name in set(LABELS)|set(EXPORTS):
            if name not in ('captured_frame','system_context','system_context_end','user_first','user_second'):
                assert image['symbols'][name]['section']==text_index
        assert _text(image,begin,len(complete))==complete
        for part in parts:
            assert _text(image,part['address'],len(part['raw']))==part['raw']
        assert path.read_bytes()==raw
        proofs.append(dict(bits=image['bits'],bytes=len(complete),sha256=_sha(complete)))
    assert proofs[0]['sha256']==proofs[1]['sha256']
    return dict(kind=KIND,interval_start=begin,interval_end=s['callback_finish_arguments_site'],
        bytes=len(complete),sha256=_sha(complete),hex=complete.hex(),
        parts=[dict(name=p['name'],address=p['address'],bytes_hex=p['raw'].hex()) for p in parts],
        images=proofs,native_exports=list(EXPORTS),provider_roots=[160,8192,122880],
        original_provider_roots=[160,4096,122880],legacy_backing_address=s['user_first'],
        legacy_user_window=[0x600000,0x602000],two_complete_legacy_pages=True,
        begin_root_bytes=[160,122880],begin_machine_words=4,end_machine_words=5,
        provider_machine_words=6,private_decline_u32=DECLINE_U32,
        private_decline_only_delegation=True,request_decisions_in_hia=True,
        begin_status_bits=64,end_status_bits=64,provider_status_bits=32,
        raw_frame_reloaded_before_each_call=True,all_argument_roots_reloaded=True,
        original_provider_only_after_private_decline=True,
        successful_begin_always_reconciled=True,all_provider_returns_reconciled_before_selection=True,
        terminal_status=16,normal_status=0,other_full_u64_end_status_fatal=True,
        added_stack_saves=0,complete_native_and_stack_binding_separately_required=True)
