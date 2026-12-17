#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prove the complete106 FIONBIO image and retain the original105 stack policy.

Complete objects and metadata are authenticated before exact original104
TLS/GET and105 NONBLOCK prefixes enter their unchanged graph analyzers.
The FIONBIO entries reuse the original Analyzer and its admitted providers.
"""
from __future__ import annotations
import check_disk_init_syscall_exit_stack as baseline
from check_disk_init_syscall_exit_stack import *
import disk_init_nonblock_build_support as nonblock_component
import disk_init_tls_runtime_binding_support as metadata_support
import disk_init_fionbio_inventory_codec as inventory_codec
import check_disk_init_nonblock_syscall_exit_stack as nonblock_baseline
import disk_init_fionbio_build_support as fionbio_component
import disk_init_fionbio_transport_binding as fionbio_transport
FIONBIO_KIND=fionbio_transport.KIND
FIONBIO_EXPORTS=tuple(fionbio_component.EXPORTS)
FIONBIO_POLICY=ROOT/'compatibility/disk-init-fionbio-syscall-exit-stack-abi.json'
EXPECTED_FIONBIO_POLICY={
    "schema": "heptakernel.disk-init-fionbio-syscall-exit-stack-abi.v1",
    "kind": "hia-fionbio-nonblock-frame-v2",
    "original_objects": 105,
    "total_objects": 106,
    "new_object_index": 105,
    "nonblock_checker": {
        "path": "tools/check_disk_init_nonblock_syscall_exit_stack.py",
        "git_blob": "8687d543d04766728703786df24ae3bc3d3fdfd2"
    },
    "fionbio_source": {
        "path": "src/disk_init_fionbio.hepta",
        "git_blob": "dc3c4c1d964218c4a3b9d784e6ed8bad75ff3b5d"
    },
    "exports": [
        "native_disk_init_fionbio_frame",
        "native_disk_init_fionbio_preflight",
        "native_disk_init_fionbio_commit"
    ],
    "roots": [
        160,
        8192,
        122880
    ],
    "legacy_range": [
        6291456,
        6299648
    ],
    "argument_bytes": 4,
    "private_decline_u32": 4294967201,
    "provider_status_bits": 32,
    "nonblock_status_bits": 64,
    "before_native_call_bytes": 224,
    "stack_bytes": 262144,
    "minimum_capacity_multiple": 3,
    "additional_reserve_bytes": 4096,
    "no_new_privileged_instruction_allowlist": True,
    "complete_metadata_before_prefix_analysis": True
}

NONBLOCK_KIND='hia-nonblock-frame-v1'
NONBLOCK_EXPORTS=('native_disk_init_nonblock_begin','native_disk_init_nonblock_end')
NONBLOCK_POLICY=ROOT/'compatibility/disk-init-nonblock-syscall-exit-stack-abi.json'
NONBLOCK_SYMBOLS={*NONBLOCK_EXPORTS,'nonblock_state','nonblock_state_end',
    'nonblock_begin_arguments_site','nonblock_begin_call_site','nonblock_begin_call_return',
    'nonblock_begin_guard_return','nonblock_end_arguments_site','nonblock_end_call_site',
    'nonblock_end_call_return'}


def source_paths():
    return set(baseline.source_paths())|set(fionbio_component.source_paths())|{
        FIONBIO_POLICY,Path(nonblock_baseline.__file__).resolve(),Path(fionbio_transport.__file__).resolve(),
        ROOT/'docs/native-disk-init-fionbio-runtime.md'}|set(nonblock_component.own_source_paths())|set(metadata_support.source_paths(fionbio=True))|{
        Path(__file__).resolve(),NONBLOCK_POLICY,Path(nonblock_component.__file__).resolve(),
        Path(inventory_codec.__file__).resolve(),
        nonblock_component.SOURCE,nonblock_component.ABI,
        ROOT/'tests/test_disk_init_nonblock_runtime_binding.py',
        ROOT/'docs/native-disk-init-nonblock-runtime.md'}


def load_policy():
    original=baseline.load_policy()
    selected=json.loads(NONBLOCK_POLICY.read_bytes())
    require(selected==EXPECTED_NONBLOCK_POLICY,'NONBLOCK proof policy differs from exact authored contract')
    for key in ('baseline_checker','baseline_policy','owner_source','owner_abi'):
        row=selected[key]
        require(sha((ROOT/row['path']).read_bytes())==row['sha256'],'NONBLOCK proof source identity changed: '+key)
    require((original['expected_derived_callback_debt'],original['minimum_capacity_multiple'],
        original['additional_reserve_bytes'])==(224,3,4096),'original stack policy was weakened')
    selected=json.loads(FIONBIO_POLICY.read_bytes())
    require(selected==EXPECTED_FIONBIO_POLICY,'FIONBIO stack policy differs from the authored contract')
    for key in ('nonblock_checker','fionbio_source'):
        row=selected[key]
        require(fionbio_component.author.git_blob((ROOT/row['path']).read_bytes())==row['git_blob'],
            'FIONBIO proof source identity changed: '+key)
    fionbio_component.source_binding()
    return original


def bind_fionbio_inventory(executable,images,rows):
    """Bind the whole106 inventory before any original prefix CFG analysis."""
    receipt=executable['fionbio_metadata_inventory'];path=Path(receipt['path'])
    require(identity(path)==receipt,'FIONBIO complete inventory input changed')
    raw=path.read_bytes();inventory=inventory_codec.loads_inventory(raw)
    require(inventory['kind']==metadata_support.FIONBIO_KIND,'FIONBIO complete inventory kind differs')
    require(len(rows)==106 and inventory['object_paths']==[row['path'] for row in rows]
        and inventory['object_sha256']==[row['object_sha256'] for row in rows],
        'FIONBIO complete inventory and whole-image raw objects differ')
    proofs=[metadata_support.bind_inventory(image,inventory) for image in images]
    require(proofs[0]==proofs[1],'FIONBIO metadata or declared relocations differ between images')
    require(proofs[0]['native_object_count']==106 and proofs[0]['fionbio_object']==rows[105]
        and proofs[0]['nonblock_object']==rows[104],'FIONBIO/NONBLOCK exact tail positions differ')
    require(path.read_bytes()==raw and identity(path)==receipt,'FIONBIO inventory changed during binding')
    return dict(input=receipt,complete_metadata=proofs[0]['metadata_inventory'],
        original_nonblock_owner=proofs[0]['nonblock'],fionbio=proofs[0]['fionbio_binding'],
        all106_objects_bound=True,all105_prefix_objects_preserved_in_order=True,
        full_section_tails_bound=True)


def bind_nonblock_physical(images,physical):
    """The mutable raw root is the live160-byte capture; context owns the tail."""
    s=physical['symbols'];roots={row['name']:row for row in physical['resident_roots']}
    require(NONBLOCK_SYMBOLS<=set(s),'NONBLOCK callback has incomplete symbols')
    raw=s['syscall_top']-160;context=s['system_context'];side=s['nonblock_state']
    require(s['syscall_top']-s['syscall_stack']==262144,'NONBLOCK stack reservation changed')
    require(s['system_context_end']==context+122880,'NONBLOCK context root extent changed')
    require(roots['system_context']==dict(name='system_context',start=context,
        end=context+122880,bytes=122880,kind='system-context'),'NONBLOCK root has no resident owner')
    require(side==context+119040 and s['nonblock_state_end']==side+160,
        'NONBLOCK sidecar is not the exact existing context tail')
    require(raw%16==0 and context%4096==0 and side%8==0,'NONBLOCK root alignment changed')
    require(context+122880<=s['syscall_stack'] or s['syscall_top']<=context,
        'NONBLOCK context aliases the active syscall stack')
    require(raw+160==s['syscall_top'],'NONBLOCK frame root excludes live capture bytes')
    for row in physical['native_usercopy_regions']:
        a,b=row['offset'],row['offset']+row['bytes']
        require(b<=119040 or 119200<=a,'NONBLOCK tail overlaps an original usercopy region')
    for image in images:
        require(all(image['symbols'][name]['value']==s[name] for name in NONBLOCK_SYMBOLS),
            'NONBLOCK symbols differ between exact ELF images')
        for name in NONBLOCK_SYMBOLS-{'nonblock_state','nonblock_state_end'}:
            require(image['symbols'][name]['section']==image['sections']['.text']['index'],
                'NONBLOCK control label moved outside executable text')
        loads=[row for row in image['segments'] if row['type']==1 and row['address']==row['physical']
            and row['physical']<=context and context+122880<=row['physical']+row['memory_bytes']]
        require(len(loads)==1 and loads[0]['flags']==6,'NONBLOCK context is not resident writable nonexecutable storage')
        require(image_binding.section_bytes(image,side,160,section='.data')==bytes(160),
            'NONBLOCK sidecar is not initialized zero')
    return dict(kind=NONBLOCK_KIND,raw=dict(address=raw,bytes=160),
        context=dict(address=context,bytes=122880),sidecar=dict(address=side,offset=119040,bytes=160),
        root_views_disjoint=True,raw_root_inside_original_capture=True,
        canonical_regions_preserved=True,sidecar_initialized_zero=True,
        exclusive_single_bsp_required=True,physical_alias_outside_admitted_roots_qualified=False)


def bind_fionbio_physical(images,physical):
    s=physical['symbols'];roots={row['name']:row for row in physical['resident_roots']}
    raw=s['syscall_top']-160;legacy=s['user_first'];context=s['system_context']
    require(roots['user_first']==dict(name='user_first',start=legacy,end=legacy+8192,
        bytes=8192,kind='copy-window'),'FIONBIO lacks the complete resident legacy backing')
    require(s['user_second']==legacy+4096 and legacy%4096==0,
        'FIONBIO two legacy pages are not contiguous and aligned')
    intervals=sorted(((raw,raw+160),(legacy,legacy+8192),(context,context+122880)))
    require(all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:])),
        'FIONBIO admitted roots physically alias')
    wanted=[dict(name='raw',address_source='captured_frame',derived_capture_address=raw,bytes=160),
        dict(name='legacy',address=legacy,bytes=8192),
        dict(name='context',address=context,bytes=122880)]
    require(physical['native_fionbio_views']==wanted,'FIONBIO complete physical-view report differs')
    control=set(FIONBIO_EXPORTS)|{'fionbio_arguments_site','fionbio_call_site',
        'fionbio_call_return','fionbio_decline_return'}
    for image in images:
        require(all(image['symbols'][name]['value']==s[name] and
            image['symbols'][name]['section']==image['sections']['.text']['index'] for name in control),
            'FIONBIO symbol or executable section changed')
        loads=[row for row in image['segments'] if row['type']==1 and row['address']==row['physical']
            and row['physical']<=legacy and legacy+8192<=row['physical']+row['memory_bytes']]
        require(len(loads)==1 and loads[0]['flags']==6,'FIONBIO legacy root is not resident RW/NX storage')
    return dict(kind=FIONBIO_KIND,views=wanted,legacy_user_range=[0x600000,0x602000],
        legacy_pages=[legacy,legacy+4096],last_complete_int=0x601ffc,argument_bytes=4,
        original_capture_and_context_roots=True,pairwise_disjoint=True,
        pointer_to_view_conversion=False,new_reservations=False)

def nonblock_native_bounds(instructions,rows,s,debt):
    """Analyze both actual entry CFGs within one exact ordinary object."""
    require(len(rows)==105,'NONBLOCK proof requires the complete105 inventory')
    prefix=rows[:104];row=rows[104]
    require(set(row['exports'])==set(NONBLOCK_EXPORTS),'NONBLOCK tail lacks its two exact exports')
    require(not set(NONBLOCK_EXPORTS)&{name for old in prefix for name in old['exports']},
        'NONBLOCK entry is duplicated in the original104 prefix')
    raw,parsed,exports,records=nonblock_component.inspect_caller(row)
    binding=nonblock_component.source_binding()
    require(row['object_sha256']==sha(raw),'NONBLOCK raw object hash changed')
    require(row['relocations']==[],'NONBLOCK object gained an external call')
    spans=[(row['text_base'],row['text_base']+row['text_bytes'])]
    require(parsed['sections']['.text']['size']==row['text_bytes'],'NONBLOCK complete text extent changed')
    require(all(row['exports'][name]==s[name] for name in NONBLOCK_EXPORTS),
        'NONBLOCK export addresses differ from whole-image symbols')
    for old in prefix:
        require(spans[0][1]<=old['text_base'] or old['text_base']+old['text_bytes']<=spans[0][0],
            'NONBLOCK text overlaps the original104 prefix')
    analyzer=stack.Analyzer(instructions,spans,s,-1,262144-debt)
    measured={}
    for name in NONBLOCK_EXPORTS:
        function=analyzer.function(s[name])
        require(function['return_sites']>0,'NONBLOCK component has no ordinary return')
        measured[name]=dict(function,with_callback_debt_bytes=debt+8+function['bytes'])
    require(not analyzer.handoff_sites,'NONBLOCK graph contains a stack handoff')
    for (address,mode),function in analyzer.functions.items():
        require(mode=='native' and spans[0][0]<=address<spans[0][1],
            'NONBLOCK reachable CFG escapes its admitted ordinary object')
        for call in function['calls']:
            require(spans[0][0]<=call['target']<spans[0][1],
                'NONBLOCK call escapes the one original object')
    return dict(kind=NONBLOCK_KIND,native_regions=1,object_index=104,object=row,
        original_prefix_objects=104,total_native_objects=105,abi_records=records,
        exports=measured,source=binding['source'],abi=binding['abi'],
        unchanged_original_analyzer=True,additional_privileged_allowlist=False,
        reachable_functions=len(analyzer.functions),ordinary_subgraph_admission_separately_required=True),analyzer


EXPECTED_NONBLOCK_POLICY={
    "schema": "heptakernel.disk-init-nonblock-syscall-exit-stack-abi.v1",
    "kind": "hia-nonblock-frame-v1",
    "baseline_checker": {
        "path": "tools/check_disk_init_syscall_exit_stack.py",
        "sha256": "ca9621b993ee545f678f393730ef50bdd81afdf9c466c2dee6659e8002d8f199"
    },
    "baseline_policy": {
        "path": "compatibility/disk-init-syscall-exit-stack-abi.json",
        "sha256": "027cc223acb95110e544d9b960617b085b29e36610ae9decd82472fead8548b0"
    },
    "owner_source": {
        "path": "src/disk_init_nonblock.hepta",
        "sha256": "bda4e5cb5830e7e21c17599a4376cfd06a9bcdd274fc98c7857caf35551d96e6"
    },
    "owner_abi": {
        "path": "compatibility/disk-init-nonblock-abi.json",
        "sha256": "6b3fa385517027ab67932e12a89e5fd561a4e0ea9ae6def0e19deac77290baac"
    },
    "original_objects": 104,
    "total_objects": 105,
    "new_object_index": 104,
    "exports": [
        "native_disk_init_nonblock_begin",
        "native_disk_init_nonblock_end"
    ],
    "roots": [
        160,
        122880
    ],
    "sidecar": [
        119040,
        119200
    ],
    "bridge_status_bits": 32,
    "owner_status_bits": 64,
    "before_native_call_bytes": 224,
    "stack_bytes": 262144,
    "minimum_capacity_multiple": 3,
    "additional_reserve_bytes": 4096,
    "required_tls_kind": "hia-tls-get-frame-v1",
    "only_original_ordinary_analyzer": True,
    "all_provider_returns_reconciled_before_selection": True,
    "no_new_privileged_instruction_allowlist": True
}


def bind_tls_callback(images,s,expected_tls_kind=TLS_KINDS[1]):
    """Consume the actual leaf, authority and frame calls without adding debt."""
    require(expected_tls_kind==TLS_KINDS[2], 'NONBLOCK callback requires the retained TLS GET kind')
    base=s['tls_active_gs_call_site'];code,parts,emit,rip=sequence(base)
    calls=[]
    def call(prefix,export):
        require(base+len(code)==s[prefix+'_call_site'] and
            s[prefix+'_call_return']==s[prefix+'_call_site']+5, 'TLS direct call boundary changed')
        emit(prefix+'_call',b'\xe8'+struct.pack('<i',s[export]-s[prefix+'_call_return']))
        calls.append(dict(address=s[prefix+'_call_site'],return_site=s[prefix+'_call_return'],
            target=s[export],target_name=export))
    call('tls_active_gs',TLS_EXPORTS[0])
    require(base+len(code)==s['tls_authorize_arguments_site'], 'TLS actual-GS result is not adjacent to authorize')
    emit('observed_active_gs',bytes.fromhex('49 89 c0'))
    rip('authorize_root',bytes.fromhex('48 8d 3d'),s['tls_context'])
    emit('authorize_root_length',b'\xbe'+struct.pack('<I',1024))
    rip('authorize_process',bytes.fromhex('48 8d 15'),s['process_state'])
    emit('authorize_process_length',b'\xb9'+struct.pack('<I',32))
    rip('expected_active_gs',bytes.fromhex('4c 8d 0d'),s['gs_descriptor'])
    require(base+len(code)-s['tls_authorize_arguments_site']==34, 'TLS authority register extent changed')
    call('tls_authorize',TLS_EXPORTS[1])
    emit('authorize_status_guard',b'\x48\x85\xc0\x0f\x85'+
        struct.pack('<i',s['fatal_status']-s['tls_authorize_call_return']-9))
    require(base+len(code)==s['tls_authorize_guard_return']==s['tls_frame_arguments_site'],
            'TLS authority full-u64 success boundary changed')
    rip('frame_root',bytes.fromhex('48 8b 3d'),s['captured_frame'])
    emit('frame_length',b'\xbe'+struct.pack('<I',160))
    rip('frame_tls_root',bytes.fromhex('48 8d 15'),s['tls_context'])
    emit('frame_tls_length',b'\xb9'+struct.pack('<I',1024))
    require(base+len(code)-s['tls_frame_arguments_site']==24, 'TLS raw-frame register extent changed')
    call('tls_frame',TLS_EXPORTS[2])
    emit('frame_full_status',bytes.fromhex('48 85 c0'))
    def near(label,opcode,target):
        emit(label,opcode+struct.pack('<i',target-(base+len(code)+len(opcode)+4)),target=target)
    def short(label,opcode,target):
        displacement=target-(base+len(code)+2)
        require(-128<=displacement<128, 'TLS continuation left its exact short branch range')
        emit(label,opcode+struct.pack('<b',displacement),target=target)
    if expected_tls_kind==TLS_KINDS[1]:
        short('frame_handled_finish',b'\x74',s['callback_finish_arguments_site'])
        emit('frame_unhandled_compare',bytes.fromhex('48 83 f8 01'))
        near('frame_other_status_fatal',b'\x0f\x85',s['fatal_status'])
        require(base+len(code)-s['tls_frame_call_return']==15 and
                base+len(code)==s['tls_frame_guard_return']==s['nonblock_begin_arguments_site'],
                'TLS full-u64 dispatch or bridge adjacency changed')
    else:
        near('frame_handled_finish',b'\x0f\x84',s['callback_finish_arguments_site'])
        emit('frame_unhandled_compare',bytes.fromhex('48 83 f8 01'))
        near('frame_unhandled_bridge',b'\x0f\x84',s['nonblock_begin_arguments_site'])
        emit('frame_get_owned_compare',bytes.fromhex('48 83 f8 02'))
        short('frame_get_owned_branch',b'\x74',s['tls_get_owned_arguments_site'])
        emit('frame_get_legacy_compare',bytes.fromhex('48 83 f8 03'))
        near('frame_other_status_fatal',b'\x0f\x85',s['fatal_status'])
        require(base+len(code)-s['tls_frame_call_return']==35 and
            base+len(code)==s['tls_frame_guard_return']==s['tls_get_legacy_arguments_site'],
            'GET full-u64 dispatch or legacy adjacency changed')
        for prefix,work,length,following in (
            ('tls_get_legacy',s['user_first'],8192,'tls_get_owned_arguments_site'),
            ('tls_get_owned',s['system_context'],122880,'nonblock_begin_arguments_site')):
            require(base+len(code)==s[prefix+'_arguments_site'], 'GET argument boundary changed')
            rip(prefix+'_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])
            emit(prefix+'_frame_bytes',b'\xbe'+struct.pack('<I',160))
            rip(prefix+'_tls',bytes.fromhex('48 8d 15'),s['tls_context'])
            emit(prefix+'_tls_bytes',b'\xb9'+struct.pack('<I',1024))
            rip(prefix+'_work',bytes.fromhex('4c 8d 05'),work)
            emit(prefix+'_work_bytes',bytes.fromhex('41 b9')+struct.pack('<I',length))
            require(base+len(code)-s[prefix+'_arguments_site']==37,
                'GET six-register argument extent changed')
            call(prefix,GET_EXPORT)
            emit(prefix+'_status_guard',b'\x48\x85\xc0\x0f\x85'+
                struct.pack('<i',s['fatal_status']-s[prefix+'_call_return']-9))
            if prefix=='tls_get_legacy':
                near(prefix+'_handled_finish',b'\xe9',s['callback_finish_arguments_site'])
                guard_bytes=14
            else:
                near(prefix+'_handled_finish',b'\xe9',s['callback_finish_arguments_site'])
                guard_bytes=14
            require(base+len(code)-s[prefix+'_call_return']==guard_bytes and
                base+len(code)==s[prefix+'_guard_return']==s[following],
                'GET zero status/finish or next-block boundary changed')
    for image in images:
        require(image_binding.section_bytes(image,base,len(code))==code,
                'TLS leaf/authority/frame transport or full-width status changed')
    return dict(kind=expected_tls_kind,site=base,end=base+len(code),hex=code.hex(),parts=parts,calls=calls,
        direct_call_sites=5 if expected_tls_kind==TLS_KINDS[2] else 3,status_bits=64,authorize_root_bytes=[1024,32],frame_root_bytes=[160,1024],
        authorize_machine_argument_words=6,frame_machine_argument_words=4,
        actual_active_gs_from_immediately_preceding_hia_leaf=True,expected_gs_is_exact_descriptor_symbol=True,
        handled_zero_target=s['callback_finish_arguments_site'],unhandled_one_target=s['nonblock_begin_arguments_site'],
        all_other_status_target=s['fatal_status'],additional_stack_bytes=0,
        captured_frame_slot_reloaded=True,assembly_payload_publications=False,
        get_owned_two_target=s['tls_get_owned_arguments_site'] if expected_tls_kind==TLS_KINDS[2] else None,
        get_legacy_three_target=s['tls_get_legacy_arguments_site'] if expected_tls_kind==TLS_KINDS[2] else None,
        get_full_status_guards_and_finish_bound=expected_tls_kind==TLS_KINDS[2])


def bind_callback(images,s,capture,instructions,expected_callback_kind,expected_tls_kind=TLS_KINDS[0]):
    base=s['syscall_callback'];code,parts,emit,rip=sequence(base)
    derived=0
    for register in SAVED:
        index=stack.REG64.index(register)
        raw=(b'\x41' if index>=8 else b'')+bytes([0x50+index%8])
        emit('push_'+register,raw,stack_change=8);derived+=8
    emit('align_callback',bytes.fromhex('48 83 ec 08'),stack_change=8);derived+=8
    emit('clear_direction',b'\xfc')
    require(expected_callback_kind in CALLBACK_KINDS, 'unknown requested callback observation kind')
    new_names={'callback_observe_arguments_site','callback_observe_call_site',
        'callback_observe_call_return','callback_observe_guard_return',OBSERVER_EXPORT}
    present=new_names&set(s)
    require(not present or present==new_names, 'partial HIA callback observation symbols')
    kind=CALLBACK_KINDS[1] if present else CALLBACK_KINDS[0]
    require(kind==expected_callback_kind, 'actual callback differs from explicitly requested observation kind')
    observer_call=None
    if kind==CALLBACK_KINDS[0]:
        rip('save_frame_pointer',bytes.fromhex('48 89 3d'),s['captured_frame'])
        rip('observe_frame_pointer',bytes.fromhex('48 89 3d'),s['runtime_state']+192)
        rip('observe_callback_rsp',bytes.fromhex('48 89 25'),s['runtime_state']+184)
        rip('count_callback',bytes.fromhex('48 ff 05'),s['runtime_state']+32)
        rip('phase12',bytes.fromhex('48 c7 05'),s['runtime_state']+16,struct.pack('<I',12))
    else:
        require(base+len(code)==s['callback_observe_arguments_site'],
                'HIA callback arguments do not follow the original saved-register prefix')
        emit('observer_frame_scalar',bytes.fromhex('49 89 f8'))
        emit('observer_rsp_scalar',bytes.fromhex('49 89 e1'))
        rip('observer_runtime_root',bytes.fromhex('48 8d 3d'),s['exec_fetch_context'])
        emit('observer_runtime_length',b'\xbe'+struct.pack('<I',512))
        rip('observer_captured_slot',bytes.fromhex('48 8d 15'),s['captured_frame'])
        emit('observer_slot_length',b'\xb9'+struct.pack('<I',8))
        require(base+len(code)==s['callback_observe_call_site'] and
                s['callback_observe_call_return']==s['callback_observe_call_site']+5 and
                s['callback_observe_call_site']-s['callback_observe_arguments_site']==30,
                'HIA callback observation call boundary changed')
        observer_call=dict(address=s['callback_observe_call_site'],
            return_site=s['callback_observe_call_return'],target=s[OBSERVER_EXPORT],target_name=OBSERVER_EXPORT)
        emit('observer_call',b'\xe8'+struct.pack('<i',s[OBSERVER_EXPORT]-s['callback_observe_call_return']))
        emit('observer_refusal_guard',b'\x48\x85\xc0\x0f\x85'+
            struct.pack('<i',s['fatal_status']-s['callback_observe_call_return']-9))
        require(base+len(code)==s['callback_observe_guard_return'],
                'HIA callback observation full-u64 guard boundary changed')
    require(expected_tls_kind in TLS_KINDS, 'unknown requested TLS callback kind')
    present=TLS_SYMBOLS&set(s)
    require(not present or present==TLS_SYMBOLS, 'partial TLS runtime symbols')
    get_present=GET_SYMBOLS&set(s)
    require(not get_present or get_present==GET_SYMBOLS, 'partial GET runtime symbols')
    require(not get_present or present, 'GET continuation without TLS authority graph')
    actual_tls_kind=TLS_KINDS[2] if get_present else (TLS_KINDS[1] if present else TLS_KINDS[0])
    require(actual_tls_kind==expected_tls_kind, 'actual TLS path differs from explicitly selected kind')
    tls_binding=None
    if actual_tls_kind in TLS_KINDS[1:]:
        require(kind==CALLBACK_KINDS[1] and base+len(code)==s['tls_active_gs_call_site'],
                'TLS calls do not follow successful native frame observation')
        tls_binding=bind_tls_callback(images,s,expected_tls_kind)
        emit('tls_calls_and_dispatch',bytes.fromhex(tls_binding['hex']))
    require(base+len(code)==s['nonblock_begin_arguments_site'], 'callback prefix boundary changed')
    require(base+len(code)==s['nonblock_begin_arguments_site'], 'TLS delegate bypasses NONBLOCK begin')
    rip('nonblock_begin_raw',bytes.fromhex('48 8b 3d'),s['captured_frame'])
    emit('nonblock_begin_raw_bytes',b'\xbe'+struct.pack('<I',160))
    rip('nonblock_begin_context',bytes.fromhex('48 8d 15'),s['system_context'])
    emit('nonblock_begin_context_bytes',b'\xb9'+struct.pack('<I',122880))
    require(base+len(code)==s['nonblock_begin_call_site'] and
        s['nonblock_begin_call_return']==s['nonblock_begin_call_site']+5,
        'NONBLOCK begin exact call boundary changed')
    emit('nonblock_begin_call',b'\xe8'+struct.pack('<i',s[NONBLOCK_EXPORTS[0]]-s['nonblock_begin_call_return']))
    emit('nonblock_begin_full_status_guard',b'\x48\x85\xc0\x0f\x85'+
        struct.pack('<i',s['fatal_status']-s['nonblock_begin_call_return']-9))
    require(base+len(code)==s['nonblock_begin_guard_return']==s['fionbio_arguments_site'],
        'NONBLOCK begin refusal is not a full-u64 guard before FIONBIO')
    rip('fionbio_raw',bytes.fromhex('48 8b 3d'),s['captured_frame'])
    emit('fionbio_raw_bytes',b'\xbe'+struct.pack('<I',160))
    rip('fionbio_legacy_backing',bytes.fromhex('48 8d 15'),s['user_first'])
    emit('fionbio_legacy_bytes',b'\xb9'+struct.pack('<I',8192))
    rip('fionbio_context',bytes.fromhex('4c 8d 05'),s['system_context'])
    emit('fionbio_context_bytes',bytes.fromhex('41 b9')+struct.pack('<I',122880))
    require(base+len(code)==s['fionbio_call_site'] and
        s['fionbio_call_return']==s['fionbio_call_site']+5,
        'FIONBIO exact six-register call boundary changed')
    emit('fionbio_call',b'\xe8'+struct.pack('<i',s[FIONBIO_EXPORTS[0]]-s['fionbio_call_return']))
    emit('fionbio_private_u32_decline',bytes.fromhex('83 f8 a1'))
    emit('fionbio_handled_to_reconcile',b'\x75'+
        struct.pack('<b',s['nonblock_end_arguments_site']-(base+len(code)+2)))
    require(base+len(code)==s['fionbio_decline_return']==s['bridge_arguments_site'],
        'FIONBIO private decline is not the sole route to the original provider')
    rip('bridge_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])
    emit('bridge_frame_length',b'\xbe'+struct.pack('<I',160))
    emit('bridge_user_window',b'\xba'+struct.pack('<I',0x600000))
    emit('bridge_user_length',b'\xb9'+struct.pack('<I',4096))
    rip('bridge_context',bytes.fromhex('4c 8d 05'),s['system_context'])
    emit('bridge_context_length',bytes.fromhex('41 b9')+struct.pack('<I',122880))
    require(base+len(code)==s['bridge_call_site'] and
            s['bridge_call_return']==s['bridge_call_site']+5, 'native bridge call boundary changed')
    emit('bridge_call',b'\xe8'+struct.pack('<i',s[BRIDGE_EXPORT]-s['bridge_call_return']),
         target=s[BRIDGE_EXPORT])
    require(base+len(code)==s['bridge_call_return']==s['nonblock_end_arguments_site'],
        'a provider return can bypass NONBLOCK end')
    emit('nonblock_bridge_u32_status',bytes.fromhex('41 89 c0'))
    rip('nonblock_end_raw',bytes.fromhex('48 8b 3d'),s['captured_frame'])
    emit('nonblock_end_raw_bytes',b'\xbe'+struct.pack('<I',160))
    rip('nonblock_end_context',bytes.fromhex('48 8d 15'),s['system_context'])
    emit('nonblock_end_context_bytes',b'\xb9'+struct.pack('<I',122880))
    require(base+len(code)==s['nonblock_end_call_site'] and
        s['nonblock_end_call_return']==s['nonblock_end_call_site']+5,
        'NONBLOCK end exact call boundary changed')
    emit('nonblock_end_call',b'\xe8'+struct.pack('<i',s[NONBLOCK_EXPORTS[1]]-s['nonblock_end_call_return']))
    for image in images:
        require(image_binding.section_bytes(image,base,len(code))==code,
                'callback frame/save/alignment/bridge transport bytes changed')
    comparison=instructions.get(s['nonblock_end_call_return'])
    require(comparison is not None and comparison.raw==bytes.fromhex('48 83 f8 10') and
            comparison.operation=='cmp' and compact(comparison.operands)=='rax,0x10',
            'terminal selection is not the full-u64 NONBLOCK end status-16 comparison')
    exit_branch=instructions.get(comparison.following)
    require(exit_branch is not None and exit_branch.operation=='je' and
            stack.direct_target(exit_branch)==s['process_exit'], 'terminal branch target changed')
    check=instructions.get(exit_branch.following)
    require(check is not None and check.raw==bytes.fromhex('48 85 c0') and
            check.operation=='test' and compact(check.operands)=='rax,rax', 'bridge refusal test changed')
    refusal=instructions.get(check.following)
    require(refusal is not None and refusal.operation=='jne' and
            stack.direct_target(refusal)==s['fatal_status'], 'bridge refusal branch target changed')
    require(s['boot_flow_end']==base<s['nonblock_begin_call_site']<s['nonblock_begin_guard_return']<
            s['bridge_call_site']<s['bridge_call_return']==s['nonblock_end_arguments_site']<
            s['nonblock_end_call_site']<s['nonblock_end_call_return']<
            s['process_exit']<s['process_halt']<s['trap_0'], 'callback/exit text ordering changed')
    before_call=capture['callback_entry_debt']+derived
    require(derived==8*len(SAVED)+8 and before_call%16==0, 'callback ABI stack alignment changed')
    # 224 is a checked consequence of actual capture and callback bytes, not
    # the starting assumption supplied to the native Analyzer.
    require(before_call==224, 'derived current callback checkpoint changed')
    return dict(site=base,bytes=len(code),hex=code.hex(),parts=parts,
        observation_kind=kind,observer_call=observer_call,tls_kind=actual_tls_kind,tls_binding=tls_binding,
        observer_scalar_frame=s['syscall_top']-capture['captured_frame_bytes'],
        observer_scalar_rsp=s['syscall_top']-before_call,
        capture_entry_debt=capture['callback_entry_debt'],callback_local_bytes=derived,
        derived_before_native_call_bytes=before_call,bridge_call=s['bridge_call_site'],
        bridge_return=s['bridge_call_return'],bridge_export=BRIDGE_EXPORT,
        fionbio_kind=FIONBIO_KIND,fionbio_call=s['fionbio_call_site'],fionbio_root_bytes=[160,8192,122880],
        private_decline_u32=0xffffffa1,nonblock_kind=NONBLOCK_KIND,nonblock_begin_call=s['nonblock_begin_call_site'],
        nonblock_end_call=s['nonblock_end_call_site'],nonblock_status_bits=64,
        provider_status_bits=32,every_provider_return_reconciled_before_selection=True,
        terminal_compare=dict(address=comparison.address,hex=comparison.raw.hex()),
        terminal_branch=dict(address=exit_branch.address,hex=exit_branch.raw.hex(),target=s['process_exit']),
        refusal_branch=dict(address=refusal.address,hex=refusal.raw.hex(),target=s['fatal_status']),
        normal_continuation=refusal.following,
        raw_frame=dict(address=s['syscall_top']-capture['captured_frame_bytes'],bytes=160,
            upper_exclusive=s['syscall_top'],separate_from_callback_and_native_frames=True),
        live_frame_root_is_intentionally_inside_owned_capture_prefix=True,
        callback_return_address_and_callee_saves_outside_raw_frame=True)


def prove(executable,physical_binding,*,expected_exit_kind=KINDS[1],expected_callback_kind=CALLBACK_KINDS[1],
          expected_finish_kind=FINISH_KINDS[1],expected_stop_kind=stack.STOP_KINDS[0],
          expected_tls_kind=TLS_KINDS[2],expected_nonblock_kind=NONBLOCK_KIND,expected_fionbio_kind=FIONBIO_KIND):
    """Authenticate106 before analyzing the unchanged104/105 prefixes."""
    require(expected_fionbio_kind==FIONBIO_KIND,'FIONBIO path requires explicit selection')
    require(expected_nonblock_kind==NONBLOCK_KIND, 'NONBLOCK path requires explicit selection')
    require(expected_tls_kind==TLS_KINDS[2], 'NONBLOCK path requires the retained TLS GET prefix')
    require(expected_exit_kind in KINDS, 'unsupported explicit exit proof kind')
    require(expected_callback_kind in CALLBACK_KINDS, 'unsupported explicit callback proof kind')
    require(expected_finish_kind in FINISH_KINDS, 'unsupported explicit callback finish proof kind')
    require(expected_tls_kind in TLS_KINDS, 'unsupported explicit TLS proof kind')
    source_before={str(path.relative_to(ROOT)):identity(path) for path in sorted(source_paths())}
    policy=load_policy();s=physical_binding['symbols']
    before_digest=sha(json.dumps(dict(executable=executable,physical=physical_binding,
        expected_exit_kind=expected_exit_kind,expected_callback_kind=expected_callback_kind,
        expected_finish_kind=expected_finish_kind,expected_stop_kind=expected_stop_kind,
        expected_tls_kind=expected_tls_kind,expected_nonblock_kind=expected_nonblock_kind,expected_fionbio_kind=expected_fionbio_kind),sort_keys=True,separators=(',',':')).encode())
    images,raw_images,rows=image_binding.bind_images(executable,s)
    fionbio_inventory=bind_fionbio_inventory(executable,images,rows)
    symbols=bind_relevant_symbols(images,physical_binding,expected_exit_kind,expected_callback_kind,expected_finish_kind,expected_tls_kind)
    stop_binding=stack.bind_stop_envelope(images,s,expected_stop_kind)
    physical=bind_physical(images,physical_binding,expected_tls_kind)
    nonblock_physical=bind_nonblock_physical(images,physical_binding)
    fionbio_physical=bind_fionbio_physical(images,physical_binding)
    fionbio_transport_binding=fionbio_transport.bind_callback(
        executable['linked']['path'],executable['image']['path'],s,elf)
    symbols.update({name:s[name] for name in sorted(NONBLOCK_SYMBOLS|set(FIONBIO_EXPORTS)|set(fionbio_transport.LABELS))})
    spans,names,bound_text=image_binding.bind_native(images,rows,s)
    bound_objects=bind_original_objects(images,rows,s)
    capture_release=bind_capture_lock(rows,policy)
    setup=bind_setup(images,s)
    critical={}
    for name in ('native_vfs_syscall_gs','native_syscall_setup',BRIDGE_EXPORT,FIONBIO_EXPORTS[0]):
        selected=[row for row in bound_objects if name in row['exports']]
        require(len(selected)==1, 'required syscall provider is not uniquely bound: '+name)
        critical[name]=selected[0]
    objdump_name=shutil.which('objdump')
    require(objdump_name is not None, 'objdump is required for syscall stack proof')
    objdump=Path(objdump_name).resolve()
    decoder_before=identity(objdump);python_before=identity(Path(sys.executable).resolve())
    section=images[0]['sections']['.text']
    start=s['syscall_callback'];end=section['address']+section['size']
    instructions=stack.decode(image_binding.section_bytes(images[0],start,end-start),start,objdump)
    capture=capture_entry(instructions,s)
    callback=bind_callback(images,s,capture,instructions,expected_callback_kind,expected_tls_kind)
    finish_binding=bind_finish(images,s,capture,callback,expected_finish_kind)
    native_normal_return=capture_return(instructions,s,capture,finish_binding)
    require(native_normal_return['end']==capture_release['text_base']+capture_release['text_bytes'],
            'native architectural return does not consume the complete released capture tail')
    exit_binding=bind_exit(images,s,expected_exit_kind)
    debt=callback['derived_before_native_call_bytes']
    require(debt==policy['expected_derived_callback_debt'], 'callback debt differs from checked policy')
    analyzer=stack.Analyzer(instructions,spans,s,-1,262144-debt)
    observer=None
    if callback['observer_call'] is not None:
        observer=analyzer.function(s[OBSERVER_EXPORT])
        require(observer['return_sites']>0, 'ordinary callback observer cannot return')
    bridge=analyzer.function(s[BRIDGE_EXPORT])
    require(bridge['return_sites']>0, 'current bridge has no normal return to the terminal selector')
    fionbio_entries={}
    for name in FIONBIO_EXPORTS:
        function=analyzer.function(s[name])
        require(function['return_sites']>0,'FIONBIO entry has no ordinary return: '+name)
        fionbio_entries[name]=dict(function,with_callback_debt_bytes=debt+8+function['bytes'])
    finish=None
    if finish_binding['call'] is not None:
        finish=analyzer.function(s[FINISH_EXPORT])
        require(finish['return_sites']>0, 'ordinary callback finish owner cannot return')
    publisher=None
    if exit_binding['call'] is not None:
        publisher=analyzer.function(s[PUBLISHER_EXPORT])
        require(publisher['return_sites']>0, 'ordinary exit publisher cannot return')
    # A publication refusal reaches fatal_status on this same syscall stack,
    # without the hardware/stub/GPR debt of the separate IST1 fault path.
    require(image_binding.section_bytes(images[0],s['fatal_status'],1)==b'\xfa' and
            image_binding.section_bytes(images[0],s['halt_forever'],4)==bytes.fromhex('fa f4 eb fc'),
            'same-stack fail-stop envelope changed')
    fatal=analyzer.function(s['fatal_status'],'boot')
    require(fatal['return_sites']==0 and len(fatal['calls'])==1 and
            fatal['calls'][0]['address']==s['stop_report_call_site'] and
            fatal['calls'][0]['caller_debt']==16, 'same-stack stop-report envelope changed')
    stop_target=fatal['calls'][0]['target']
    require(names.get(stop_target)==stop_binding['native_export'],
            'same-stack refusal calls a different explicitly selected stop target')
    reached=set();pending=[stop_target]
    while pending:
        address=pending.pop()
        if address in reached:continue
        reached.add(address)
        pending.extend(call['target'] for call in analyzer.functions[(address,'native')]['calls'])
    require(s['native_disk_init_stop_report'] in reached, 'same-stack refusal lost the original stop reporter')
    require(not analyzer.handoff_sites, 'syscall-exit native path reaches an unmodeled stack handoff')
    nonblock_graph,nonblock_analyzer=nonblock_native_bounds(instructions,rows[:105],s,debt)
    require(not set(analyzer.functions)&set(nonblock_analyzer.functions),
        'NONBLOCK graph overlaps original syscall CFG')
    tls_graph=tls_analyzer=None
    if expected_tls_kind in TLS_KINDS[1:]:
        tls_graph,tls_analyzer=tls_native_bounds(instructions,rows[:104],s,debt,expected_tls_kind)
        require(not set(analyzer.functions)&set(tls_analyzer.functions),
                'TLS graph overlaps an original syscall native call graph')
    get_graph=get_analyzer=None
    if expected_tls_kind==TLS_KINDS[2]:
        get_graph,get_analyzer=get_native_bounds(instructions,rows[:104],s,debt,analyzer,tls_analyzer)
    bounds=dict(capture_and_guard=capture['maximum_before_callback'],
        callback_prefix=debt,callback_observation=debt+(8+observer['bytes'] if observer else 0),
        bridge_call=debt+8+bridge['bytes'],
        callback_finish=debt+(8+finish['bytes'] if finish else 0),
        normal_native_return=native_normal_return['maximum_stack_bytes'],
        terminal_publication=debt+(8+publisher['bytes'] if publisher else 0),
        same_stack_fail_stop=debt+fatal['bytes'])
    if tls_graph:
        bounds.update({name:row['with_callback_debt_bytes'] for name,row in tls_graph['exports'].items()})
    if get_graph:bounds[GET_EXPORT]=get_graph['with_callback_debt_bytes']
    bounds.update({name:row['with_callback_debt_bytes'] for name,row in nonblock_graph['exports'].items()})
    bounds.update({name:row['with_callback_debt_bytes'] for name,row in fionbio_entries.items()})
    maximum=max(bounds.values())
    required=maximum*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    require(required<=262144, 'syscall stack lacks the unchanged transitive-bound margin')
    require(identity(objdump)==decoder_before and identity(Path(sys.executable).resolve())==python_before,
            'syscall proof decoder/interpreter changed')
    require({str(path.relative_to(ROOT)) for path in source_paths()}==set(source_before),
            'syscall checker input inventory changed')
    for relative,receipt in source_before.items():
        require(identity(ROOT/relative)==receipt, 'syscall checker/source/policy changed during proof')
    for row in bound_objects:
        require(identity(row['object']['path'])==row['object'], 'native object changed during syscall proof')
    require(identity(fionbio_inventory['input']['path'])==fionbio_inventory['input'],
        'NONBLOCK inventory input changed during syscall proof')
    for key,raw in zip(('linked','image'),raw_images,strict=True):
        require(Path(executable[key]['path']).read_bytes()==raw, 'syscall image changed during proof')
    require(sha(json.dumps(dict(executable=executable,physical=physical_binding,
        expected_exit_kind=expected_exit_kind,expected_callback_kind=expected_callback_kind,
        expected_finish_kind=expected_finish_kind,expected_stop_kind=expected_stop_kind,
        expected_tls_kind=expected_tls_kind,expected_nonblock_kind=expected_nonblock_kind,expected_fionbio_kind=expected_fionbio_kind),sort_keys=True,separators=(',',':')).encode())==before_digest,
        'syscall input receipt changed during proof')
    functions=[dict(row,name=names.get(address,'fatal_status' if address==s['fatal_status'] else 'function@'+hex(address)))
        for (address,mode),row in sorted(analyzer.functions.items())]
    if tls_analyzer:
        functions.extend(dict(row,name=names.get(address,'function@'+hex(address)),isolated_tls_analyzer=True)
            for (address,mode),row in sorted(tls_analyzer.functions.items()))
    if get_analyzer:
        existing=set(analyzer.functions)|set(tls_analyzer.functions)
        functions.extend(dict(row,name=names.get(address,'function@'+hex(address)),isolated_GET_analyzer=True)
            for (address,mode),row in sorted(get_analyzer.functions.items()) if (address,mode) not in existing)
    functions.extend(dict(row,name=names.get(address,'function@'+hex(address)),isolated_nonblock_analyzer=True)
        for (address,mode),row in sorted(nonblock_analyzer.functions.items()))
    require(len({(row['start'],row['mode']) for row in functions})==len(functions),
            'shared native function counted twice')
    reachable=set(analyzer.decoded_reachable)|(set(tls_analyzer.decoded_reachable) if tls_analyzer else set())
    if get_analyzer:reachable.update(get_analyzer.decoded_reachable)
    reachable.update(nonblock_analyzer.decoded_reachable)
    traps=set(analyzer.trap_sites)|(set(tls_analyzer.trap_sites) if tls_analyzer else set())
    if get_analyzer:traps.update(get_analyzer.trap_sites)
    traps.update(nonblock_analyzer.trap_sites)
    return dict(schema='heptakernel.disk-init-fionbio-syscall-exit-stack-proof.v1',status='PASS',
        scope=policy['scope'],expected_exit_kind=expected_exit_kind,actual_exit_kind=exit_binding['kind'],
        expected_callback_kind=expected_callback_kind,actual_callback_kind=callback['observation_kind'],
        expected_finish_kind=expected_finish_kind,actual_finish_kind=finish_binding['kind'],
        expected_tls_kind=expected_tls_kind,actual_tls_kind=callback['tls_kind'],tls_graph=tls_graph,
        get_graph=get_graph,GET_shared_provider_deduplication_bound=get_graph is not None,
        nonblock_kind=NONBLOCK_KIND,nonblock_graph=nonblock_graph,nonblock_physical_binding=nonblock_physical,
        fionbio_kind=FIONBIO_KIND,fionbio_entries=fionbio_entries,
        fionbio_physical_binding=fionbio_physical,fionbio_transport_binding=fionbio_transport_binding,
        fionbio_complete_inventory_binding=fionbio_inventory,complete106_authenticated=True,
        original105_prefix_reused_without_count_relaxation=True,
        fionbio_shared_provider_deduplication=True,new_privileged_instruction_allowlist=False,
        complete105_authenticated=True,original104_prefix_reused_without_count_relaxation=True,
        required_fault_capture_kind=FAULT_CAPTURE_KIND,
        expected_stop_kind=expected_stop_kind,fatal_path_kind=stop_binding['kind'],stop_binding=stop_binding,
        baseline_runtime_verification_required=True,configured_stack_bytes=262144,evaluated_stack_bytes=262144,
        hardware_stack_bytes=0,initial_stack_bytes=debt,initial_stack_bytes_derived_from_actual_instructions=True,
        captured_frame_bytes=capture['captured_frame_bytes'],callback_entry_debt=capture['callback_entry_debt'],
        callback_local_bytes=callback['callback_local_bytes'],
        observer_transitive_bound_bytes=observer['bytes'] if observer else 0,
        bridge_transitive_bound_bytes=bridge['bytes'],
        finish_transitive_bound_bytes=finish['bytes'] if finish else 0,
        publisher_transitive_bound_bytes=publisher['bytes'] if publisher else 0,
        fatal_transitive_bound_bytes=fatal['bytes'],component_bounds=bounds,
        maximum_stack_bytes=maximum,required_stack_bytes=required,
        minimum_capacity_multiple=3,additional_reserve_bytes=4096,unused_stack_bytes=262144-maximum,
        syscall_stack_address=s['syscall_stack'],syscall_top_address=s['syscall_top'],
        entry=capture,callback=callback,exit_binding=exit_binding,msr_setup=setup,
        finish_binding=finish_binding,native_normal_return=native_normal_return,
        capture_release=capture_release,critical_original_providers=critical,
        physical_binding=physical,relevant_symbol_binding=symbols,
        native_regions=len(spans),complete_native_text_binding=bound_text,
        complete_raw_object_binding=bound_objects,all_original_objects_reread=True,
        complete_loaded_text_sha256=sha(section['data']),
        actual_PT_LOAD_bytes_bound=True,native_rows_equal_in_both_images=True,
        functions=functions,reachable_functions=len(functions),
        native_reachable_instructions=len(reachable),
        synchronous_trap_sites=sorted(traps),further_exception_is_precondition_violation=True,
        explicit_resolved_indirect_callbacks=1,unresolved_indirect_calls=0,recursive_calls=0,
        unknown_instructions=0,unknown_stack_mutations=0,inconsistent_stack_merges=0,
        all_reachable_native_calls_analyzed=True,return_addresses_included=True,
        unchanged_boot_and_fault_analyzer=True,old_stack_reservations_unchanged=True,
        raw_frame_root_preserves_parent_call_frame=True,
        same_stack_fail_stop_bound=True,original_stop_report_reachable=True,
        ordinary_user_return_stack_bound=True,normal_return_frame_restored=True,
        ordinary_user_return_qualified=False,irq_or_nested_entry_qualified=False,
        fred_or_shadow_stack_qualified=False,runtime_qualified=False,guest_executions=0,
        privileged_host_executions=0,changed_image_executions=0,full_linux_acceptance='HOLD',
        preconditions=policy['preconditions'],limitations=policy['limitations'],
        images={key:executable[key] for key in ('linked','image')},
        decoder=decoder_before,interpreter=python_before,source_inputs=source_before,
        checker=source_before[str(Path(__file__).resolve().relative_to(ROOT))],
        policy=source_before[str(POLICY.relative_to(ROOT))],
        nonblock_policy=source_before[str(NONBLOCK_POLICY.relative_to(ROOT))],
        fionbio_policy=source_before[str(FIONBIO_POLICY.relative_to(ROOT))],all_inputs_reread=True)


def qualify(runtime_report):
    import build_disk_init_fionbio_runtime as runtime
    built=runtime.verify_runtime(runtime_report)
    proof=prove(built['executable'],built['physical_binding'],
        expected_exit_kind=KINDS[1],expected_callback_kind=CALLBACK_KINDS[1],
        expected_finish_kind=FINISH_KINDS[1],expected_stop_kind='hia-stop-start-v1',
        expected_tls_kind=TLS_KINDS[2],expected_nonblock_kind=NONBLOCK_KIND)
    require(proof==built['syscall_exit_stack_proof'],'saved FIONBIO proof differs from fresh complete-image proof')
    return proof


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();args.output=args.output.resolve();args.output.mkdir(parents=True,exist_ok=False)
    result=dict(status='FAIL',runtime_report=identity(args.runtime_report))
    try:
        result.update(status='PASS',proof=qualify(args.runtime_report),
            runtime_qualified=False,guest_executions=0,full_linux_acceptance='HOLD')
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        (args.output/'report.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status=result['status'],runtime_qualified=False,guest_executions=0)))


if __name__=='__main__':main()
