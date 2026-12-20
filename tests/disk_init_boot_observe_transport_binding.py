#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact five-site observation transport; hardware providers remain separate."""
from __future__ import annotations
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Boot-observation binding requires assertions')
from virtio_blk_legacy_support import elf

KIND='hia-boot-observe-v2'
EXPORT='native_disk_init_boot_observe'
STAGES={
 'memory_rsp':('exec_fetch_context',512,2,bytes.fromhex('48 89 e1'),'caller-rsp-u64'),
 'loader_alias_retire_count':('loader_alias_retire_state',16,0,bytes.fromhex('31 c9'),'zero'),
 'loader_alias_retire_status':('loader_alias_retire_state',16,1,bytes.fromhex('48 89 c1'),'provider-u64'),
 'timer_start_count':('timer_start_state',16,0,bytes.fromhex('31 c9'),'zero'),
 'timer_start_status':('timer_start_state',16,1,bytes.fromhex('48 89 c1'),'provider-u64')}
ROOTS=(('exec_fetch_context',512),('loader_alias_retire_state',16),('timer_start_state',16))


def source_paths():
    return {Path(__file__).resolve()}


def arguments(symbols,site,root,size,event,capture):
    result=capture+bytes.fromhex('48 8d 3d')+struct.pack('<i',symbols[root]-(site+len(capture)+7))
    return result+b'\xbe'+struct.pack('<I',size)+b'\xba'+struct.pack('<I',event)


def provider_arguments(symbols,provider,site,*,request_delta=0):
    if provider=='loader_alias_retire':
        rows=((bytes.fromhex('48 8d 3d'),'paging_request',request_delta),
              (bytes.fromhex('48 8d 35'),'pml4',0),
              (bytes.fromhex('48 8d 15'),'loader_alias_retire_receipt',0))
    else:
        assert provider=='timer_start' and request_delta==0
        rows=((bytes.fromhex('48 8d 3d'),'irq_state',0),
              (bytes.fromhex('48 8d 35'),'gs_descriptor',0),
              (bytes.fromhex('48 8d 15'),'irq_top',0))
    result=bytearray()
    for opcode,target,delta in rows:
        result.extend(opcode+struct.pack('<i',symbols[target]+delta-(site+len(result)+7)))
    assert len(result)==21
    return bytes(result)


def section_bytes(image,address,size):
    section=image['sections']['.text'];at=address-section['address']
    assert 0<=at<at+size<=section['size']
    return section['data'][at:at+size]


def bind_site(linked,image,symbols,stage,exports):
    assert stage in STAGES
    root,size,event,capture,value_kind=STAGES[stage];prefix=stage+'_observe'
    site=symbols[prefix+'_arguments_site'];args=arguments(symbols,site,root,size,event,capture)
    called,returned=symbols[prefix+'_call_site'],symbols[prefix+'_call_return']
    assert len(args)==len(capture)+17 and site+len(args)==called and returned==called+5
    call=b'\xe8'+struct.pack('<i',symbols[EXPORT]-returned)
    guard=bytes.fromhex('48 85 c0 0f 85')+struct.pack('<i',symbols['fatal_status']-(returned+9))
    guard_return=symbols[prefix+'_guard_return'];assert returned+9==guard_return
    prior_site=site;prior=b'';following=b'';provider=None
    names={prefix+suffix for suffix in ('_arguments_site','_call_site','_call_return','_guard_return')}
    names|={root,'fatal_status',EXPORT}
    if stage=='memory_rsp':
        assert site==symbols['memory_rsp_capture_site']==symbols['descriptor_activate_return']==symbols['activation_start_guard_return']
        assert guard_return==symbols['memory_arguments_site']
        assert symbols[root]==symbols['runtime_state']
        following_symbol=exports['memory_admit']
        names|={'memory_rsp_capture_site','descriptor_activate_return','activation_start_guard_return','memory_arguments_site','runtime_state'}
    else:
        provider,operation=stage.rsplit('_',1)
        if event==0:
            assert operation=='count' and site==symbols[provider+'_count_site']
            assert guard_return==symbols[provider+'_arguments_site']
            following=provider_arguments(symbols,provider,guard_return)
            called_provider=symbols[provider+'_call_site'];provider_return=symbols[provider+'_call_return']
            assert guard_return+len(following)==called_provider and called_provider+5==provider_return
            assert provider_return==symbols[provider+'_status_observe_arguments_site']
            following+=b'\xe8'+struct.pack('<i',symbols[exports[provider]]-provider_return)
            before='pages_call_return' if provider=='loader_alias_retire' else 'setup_call_return'
            prior_site=symbols[before]
            prior=bytes.fromhex('48 85 c0 0f 85')+struct.pack('<i',symbols['fatal_status']-(prior_site+9))
            assert prior_site+9==site
            if provider=='loader_alias_retire':assert site==symbols['elf_pages_guard_return']
            following_symbol=exports[provider]
            names|={before,provider+'_count_site',provider+'_arguments_site',provider+'_call_site',provider+'_call_return',provider+'_status_observe_arguments_site'}
            names|=({'paging_request','pml4','loader_alias_retire_receipt','elf_pages_guard_return'} if provider=='loader_alias_retire' else {'irq_state','gs_descriptor','irq_top'})
        else:
            assert event==1 and operation=='status' and site==symbols[provider+'_call_return']
            prior_site=symbols[provider+'_call_site'];prior=b'\xe8'+struct.pack('<i',symbols[exports[provider]]-site)
            assert prior_site+5==site
            next_label='anon_init_arguments_site' if provider=='loader_alias_retire' else 'enter_progress_arguments_site'
            assert guard_return==symbols[provider+'_guard_return']==symbols[next_label]
            following_symbol=exports['anon_start'] if provider=='loader_alias_retire' else exports['boot_progress']
            names|={provider+'_call_site',provider+'_call_return',provider+'_guard_return',next_label}
        names.add(exports[provider])
    names.add(following_symbol)
    for path in (linked,image):
        parsed=elf(Path(path).read_bytes())
        assert all(parsed['symbols'][name]['value']==symbols[name] for name in names)
        for address,wanted in ((prior_site,prior),(site,args),(called,call),(returned,guard),(guard_return,following)):
            if wanted:assert section_bytes(parsed,address,len(wanted))==wanted,(path,stage,address)
    return dict(stage=stage,event=event,root_symbol=root,root_bytes=[size],machine_argument_words=4,
        value_kind=value_kind,value_capture_bytes_hex=capture.hex(),argument_site=site,
        argument_bytes_hex=args.hex(),call_site=called,call_bytes_hex=call.hex(),
        status_guard_bytes_hex=guard.hex(),guard_return=guard_return,status_bits=64,
        prior_bytes_hex=prior.hex(),following_provider_arguments_and_call_bytes_hex=following.hex(),
        following_symbol=following_symbol,native_export=EXPORT,
        full_width_failure_guard=True,assembly_observation_publications=False,kind=KIND)


def production_fragments(source):
    """Return three exact production slices containing the five observer calls."""
    if isinstance(source,str):source=source.encode()
    result={}
    for name,start,end in (
            ('memory','memory_rsp_capture_site','memory_arguments_site'),
            ('loader','loader_alias_retire_count_site','anon_init_arguments_site'),
            ('timer','timer_start_count_site','enter_progress_arguments_site')):
        first=(start+':\n').encode();last=(end+':\n').encode()
        assert source.count(first)==source.count(last)==1
        begin=source.index(first);finish=source.index(last,begin)+len(last)
        result[name]=source[begin:finish]
    assert sum(raw.count(b'call '+EXPORT.encode()+b'\n') for raw in result.values())==5
    return result
