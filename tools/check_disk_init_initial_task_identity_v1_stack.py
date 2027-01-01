#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Separate default owned uname syscall proof, derived by its pinned author.

Original capture, physical-root, dispatcher, exit and stack-margin checks
remain. The bridge target and result schema are explicitly different.
No original checker is modified; this static proof grants no guest credit.
"""
from __future__ import annotations
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned uname syscall proof requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_syscall_exit_stack as original
import author_disk_init_initial_task_identity_runtime_v1 as author
author.check_originals()

CALLBACK_KINDS = original.CALLBACK_KINDS
DISPATCH_EXPORT = original.DISPATCH_EXPORT
DISPATCH_KINDS = original.DISPATCH_KINDS
FAULT_CAPTURE_KIND = original.FAULT_CAPTURE_KIND
KINDS = original.KINDS
OBSERVER_EXPORT = original.OBSERVER_EXPORT
POLICY = original.POLICY
PUBLISHER_EXPORT = original.PUBLISHER_EXPORT
Path = original.Path
SAVED = original.SAVED
SYSCALL_START_EXPORT = original.SYSCALL_START_EXPORT
analyze_dispatch = original.analyze_dispatch
bind_capture_lock = original.bind_capture_lock
bind_dispatch_objects = original.bind_dispatch_objects
bind_dispatch_selection = original.bind_dispatch_selection
bind_exit = original.bind_exit
bind_original_objects = original.bind_original_objects
bind_physical = original.bind_physical
bind_relevant_symbols = original.bind_relevant_symbols
bind_setup = original.bind_setup
capture_entry = original.capture_entry
compact = original.compact
dispatch_kind = original.dispatch_kind
identity = original.identity
image_binding = original.image_binding
json = original.json
load_policy = original.load_policy
require = original.require
sequence = original.sequence
sha = original.sha
shutil = original.shutil
stack = original.stack
import check_disk_init_getrusage_div_stack_v1 as arithmetic_stack
struct = original.struct
sys = original.sys
BRIDGE_EXPORT = 'native_disk_init_usercopy_frame'


def source_paths(*, callback_kind='legacy'):
    return set(original.source_paths(callback_kind=callback_kind)) | {
        Path(__file__).resolve(), Path(author.__file__).resolve(), Path(arithmetic_stack.__file__).resolve(), author.BOOT, author.LINKER}


def bind_callback(images,s,capture,instructions,expected_callback_kind,callback_kind='legacy'):
    expected_dispatch_kind=dispatch_kind(callback_kind)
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
    require(base+len(code)==s['initial_task_identity_select_arguments_site'], 'identity selector must follow observation guard')
    def identity_branch(label,target,short,near):
        address=base+len(code)
        displacement=target-address-2
        if -128<=displacement<128:
            emit(label,short+struct.pack('<b',displacement))
        else:
            emit(label,near+struct.pack('<i',target-address-len(near)-4))
    rip('identity_select_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])
    emit('identity_select_frame_length',b'\xbe'+struct.pack('<I',160))
    require(base+len(code)==s['initial_task_identity_select_call_site'] and
            s['initial_task_identity_select_call_return']==s['initial_task_identity_select_call_site']+5,
            'identity selector call boundary changed')
    emit('identity_select_call',b'\xe8'+struct.pack('<i',s[author.IDENTITY_SELECT]-s['initial_task_identity_select_call_return']),
         target=s[author.IDENTITY_SELECT])
    emit('identity_select_full64_zero',bytes.fromhex('48 85 c0'))
    identity_branch('identity_select_legacy',s['getrusage_select_arguments_site'],b'\x74',b'\x0f\x84')
    require(base+len(code)==s['initial_task_identity_select_legacy_guard_return'], 'identity zero guard boundary changed')
    emit('identity_select_full64_one',bytes.fromhex('48 83 f8 01'))
    identity_branch('identity_select_unknown',s['fatal_status'],b'\x75',b'\x0f\x85')
    require(base+len(code)==s['initial_task_identity_select_owned_guard_return']==s['initial_task_identity_frame_arguments_site'],
            'identity full-u64 one guard boundary changed')
    rip('identity_owned_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])
    emit('identity_owned_frame_length',b'\xbe'+struct.pack('<I',160))
    rip('identity_owned_process',bytes.fromhex('48 8d 15'),s['system_context']+79280)
    emit('identity_owned_process_length',b'\xb9'+struct.pack('<I',32))
    rip('identity_owned_record',bytes.fromhex('4c 8d 05'),s['initial_task_identity_owner'])
    emit('identity_owned_record_length',bytes.fromhex('41 b9')+struct.pack('<I',256))
    require(base+len(code)==s['initial_task_identity_frame_call_site'] and
            s['initial_task_identity_frame_call_return']==s['initial_task_identity_frame_call_site']+5,
            'identity frame call boundary changed')
    emit('identity_owned_call',b'\xe8'+struct.pack('<i',s[author.IDENTITY_FRAME]-s['initial_task_identity_frame_call_return']),
         target=s[author.IDENTITY_FRAME])
    emit('identity_owned_full64_status',bytes.fromhex('48 85 c0'))
    identity_branch('identity_owned_unknown_status',s['fatal_status'],b'\x75',b'\x0f\x85')
    require(base+len(code)==s['initial_task_identity_frame_status_guard_return'], 'identity full-u64 status guard boundary changed')
    identity_branch('identity_owned_completion',s['bridge_call_return'],b'\xeb',b'\xe9')
    require(base+len(code)==s['initial_task_identity_transport_end']==s['getrusage_select_arguments_site'],
            'identity route did not resume the complete retained nochild route')
    require(base+len(code)==s['getrusage_select_arguments_site'], 'selector must follow identity delegation')
    def route_branch(label,target,short,near):
        address=base+len(code)
        displacement=target-address-2
        if -128<=displacement<128:
            emit(label,short+struct.pack('<b',displacement))
        else:
            emit(label,near+struct.pack('<i',target-address-len(near)-4))
    rip('getrusage_select_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])
    emit('getrusage_select_frame_length',b'\xbe'+struct.pack('<I',160))
    require(base+len(code)==s['getrusage_select_call_site'] and
            s['getrusage_select_call_return']==s['getrusage_select_call_site']+5,
            'selector call boundary changed')
    emit('getrusage_select_call',b'\xe8'+struct.pack('<i',s[author.SELECT_EXPORT]-s['getrusage_select_call_return']),
         target=s[author.SELECT_EXPORT])
    emit('getrusage_select_full64_zero',bytes.fromhex('48 85 c0'))
    route_branch('getrusage_select_legacy',s['bridge_arguments_site'],b'\x74',b'\x0f\x84')
    require(base+len(code)==s['getrusage_select_legacy_guard_return'], 'selector zero guard boundary changed')
    emit('getrusage_select_full64_one',bytes.fromhex('48 83 f8 01'))
    route_branch('getrusage_select_unknown',s['fatal_status'],b'\x75',b'\x0f\x85')
    require(base+len(code)==s['getrusage_select_owned_guard_return']==s['getrusage_nochild_arguments_site'],
            'selector full-u64 one guard boundary changed')
    rip('getrusage_owned_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])
    emit('getrusage_owned_frame_length',b'\xbe'+struct.pack('<I',160))
    rip('getrusage_owned_owners',bytes.fromhex('48 8d 15'),s['system_context'])
    emit('getrusage_owned_owners_length',b'\xb9'+struct.pack('<I',65600))
    rip('getrusage_owned_scratch',bytes.fromhex('4c 8d 05'),s['getrusage_nochild_context'])
    emit('getrusage_owned_scratch_length',bytes.fromhex('41 b9')+struct.pack('<I',5344))
    require(base+len(code)==s['getrusage_nochild_call_site'] and
            s['getrusage_nochild_call_return']==s['getrusage_nochild_call_site']+5,
            'owned getrusage call boundary changed')
    emit('getrusage_owned_call',b'\xe8'+struct.pack('<i',s[author.EXPORT]-s['getrusage_nochild_call_return']),
         target=s[author.EXPORT])
    emit('getrusage_owned_full64_status',bytes.fromhex('48 85 c0'))
    route_branch('getrusage_owned_unknown_status',s['fatal_status'],b'\x75',b'\x0f\x85')
    require(base+len(code)==s['getrusage_nochild_status_guard_return'], 'owned full-u64 status guard boundary changed')
    route_branch('getrusage_owned_completion',s['bridge_call_return'],b'\xeb',b'\xe9')
    require(base+len(code)==s['getrusage_nochild_transport_end']==s['bridge_arguments_site'],
            'separate getrusage transport did not end at legacy arguments')
    require(base+len(code)==s['bridge_arguments_site'], 'callback prefix boundary changed')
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
    for image in images:
        require(image_binding.section_bytes(image,base,len(code))==code,
                'callback frame/save/alignment/bridge transport bytes changed')
    dispatch_names={'callback_dispatch_arguments_site','callback_dispatch_call_site',
        'callback_dispatch_call_return','callback_dispatch_action_site',
        'callback_dispatch_action_return','callback_dispatch_guard_return',DISPATCH_EXPORT}
    for available in (set(s),*(set(image['symbols']) for image in images)):
        present_dispatch=dispatch_names&available
        require(not present_dispatch or present_dispatch==dispatch_names, 'partial callback dispatch symbols')
        actual_dispatch_kind=DISPATCH_KINDS[1] if present_dispatch else DISPATCH_KINDS[0]
        require(actual_dispatch_kind==expected_dispatch_kind,
                'actual callback selection differs from explicitly requested dispatch kind')
    dispatch_transport=None
    if expected_dispatch_kind==DISPATCH_KINDS[1]:
        dispatch_transport,comparison,exit_branch,refusal=bind_dispatch_selection(images,s,instructions)
    else:
        comparison=instructions.get(s['bridge_call_return'])
        require(comparison is not None and comparison.raw==bytes.fromhex('83 f8 10') and
                comparison.operation=='cmp' and compact(comparison.operands)=='eax,0x10',
                'terminal selection is not the original u32 status-16 comparison')
        exit_branch=instructions.get(comparison.following)
        require(exit_branch is not None and exit_branch.operation=='je' and
                stack.direct_target(exit_branch)==s['process_exit'], 'terminal branch target changed')
        check=instructions.get(exit_branch.following)
        require(check is not None and check.raw==bytes.fromhex('85 c0') and
                check.operation=='test' and compact(check.operands)=='eax,eax', 'bridge refusal test changed')
        refusal=instructions.get(check.following)
        require(refusal is not None and refusal.operation=='jne' and
                stack.direct_target(refusal)==s['fatal_status'], 'bridge refusal branch target changed')
    require(s['boot_flow_end']==base<s['bridge_call_site']<s['bridge_call_return']<
            s['process_exit']<s['process_halt']<s['trap_0'], 'callback/exit text ordering changed')
    before_call=capture['callback_entry_debt']+derived
    require(derived==8*len(SAVED)+8 and before_call%16==0, 'callback ABI stack alignment changed')
    # 224 is a checked consequence of actual capture and callback bytes, not
    # the starting assumption supplied to the native Analyzer.
    require(before_call==224, 'derived current callback checkpoint changed')
    result=dict(site=base,bytes=len(code),hex=code.hex(),parts=parts,
        observation_kind=kind,observer_call=observer_call,
        observer_scalar_frame=s['syscall_top']-capture['captured_frame_bytes'],
        observer_scalar_rsp=s['syscall_top']-before_call,
        capture_entry_debt=capture['callback_entry_debt'],callback_local_bytes=derived,
        derived_before_native_call_bytes=before_call,bridge_call=s['bridge_call_site'],
        bridge_return=s['bridge_call_return'],bridge_export=BRIDGE_EXPORT,
        terminal_compare=dict(address=comparison.address,hex=comparison.raw.hex()),
        terminal_branch=dict(address=exit_branch.address,hex=exit_branch.raw.hex(),target=s['process_exit']),
        refusal_branch=dict(address=refusal.address,hex=refusal.raw.hex(),target=s['fatal_status']),
        raw_frame=dict(address=s['syscall_top']-capture['captured_frame_bytes'],bytes=160,
            upper_exclusive=s['syscall_top'],separate_from_callback_and_native_frames=True),
        live_frame_root_is_intentionally_inside_owned_capture_prefix=True,
        callback_return_address_and_callee_saves_outside_raw_frame=True)
    if dispatch_transport is not None:
        result.update(dispatch_kind=expected_dispatch_kind,dispatch_transport=dispatch_transport,
            dispatch_call=dict(address=s['callback_dispatch_call_site'],
                return_site=s['callback_dispatch_call_return'],target=s[DISPATCH_EXPORT],target_name=DISPATCH_EXPORT))
    return result


def prove(executable,physical_binding,*,expected_exit_kind=KINDS[1],expected_callback_kind=CALLBACK_KINDS[1],callback_kind='legacy'):
    """Prove a verified exact image; legacy baseline mode is always explicit."""
    author.check()
    require(expected_exit_kind in KINDS, 'unsupported explicit exit proof kind')
    require(expected_callback_kind in CALLBACK_KINDS, 'unsupported explicit callback proof kind')
    expected_dispatch_kind=dispatch_kind(callback_kind)
    source_before={str(path.resolve()):identity(path)
        for path in sorted(source_paths(callback_kind=callback_kind))}
    policy=load_policy();s=physical_binding['symbols']
    before_digest=sha(json.dumps(dict(executable=executable,physical=physical_binding,
        expected_exit_kind=expected_exit_kind,expected_callback_kind=expected_callback_kind,
        expected_dispatch_kind=expected_dispatch_kind),sort_keys=True,separators=(',',':')).encode())
    images,raw_images,rows=image_binding.bind_images(executable,s)
    symbols=bind_relevant_symbols(images,physical_binding,expected_exit_kind,expected_callback_kind,callback_kind)
    physical=bind_physical(images,physical_binding)
    spans,names,bound_text=image_binding.bind_native(images,rows,s)
    bound_objects=bind_original_objects(images,rows,s)
    require(len(rows)==len(bound_objects)==109, 'owned uname stack requires the full 109-object image')
    owned=[row for row in bound_objects if BRIDGE_EXPORT in row['exports']]
    require(len(owned)==1 and owned[0]['exports']=={BRIDGE_EXPORT:s[BRIDGE_EXPORT]},
            'owned uname bridge lacks a unique complete native owner')
    for image in images:
        symbol=image['symbols'][BRIDGE_EXPORT]
        require(symbol['value']==s[BRIDGE_EXPORT] and symbol['info']==18 and symbol['other']==0 and
                symbol['section']==image['sections']['.text']['index'] and symbol['size']>0 and
                owned[0]['text_base']<=symbol['value']<symbol['value']+symbol['size']<=
                owned[0]['text_base']+owned[0]['text_bytes'],
                'actual owned uname bridge symbol is not fully inside its bound executable object')
    capture_release=bind_capture_lock(rows,policy)
    setup=bind_setup(images,s)
    critical={}
    for name in ('native_vfs_syscall_gs','native_syscall_setup',BRIDGE_EXPORT,SYSCALL_START_EXPORT,author.SELECT_EXPORT,author.EXPORT,author.IDENTITY_SELECT,author.IDENTITY_FRAME):
        selected=[row for row in bound_objects if name in row['exports']]
        require(len(selected)==1, 'required syscall provider is not uniquely bound: '+name)
        critical[name]=selected[0]
    if expected_dispatch_kind==DISPATCH_KINDS[1]:
        critical.update(bind_dispatch_objects(bound_objects,s))
    objdump_name=shutil.which('objdump')
    require(objdump_name is not None, 'objdump is required for syscall stack proof')
    objdump=Path(objdump_name).resolve()
    decoder_before=identity(objdump);python_before=identity(Path(sys.executable).resolve())
    section=images[0]['sections']['.text']
    start=s['syscall_callback'];end=section['address']+section['size']
    instructions=stack.decode(image_binding.section_bytes(images[0],start,end-start),start,objdump)
    capture=capture_entry(instructions,s)
    callback=bind_callback(images,s,capture,instructions,expected_callback_kind,callback_kind)
    exit_binding=bind_exit(images,s,expected_exit_kind)
    debt=callback['derived_before_native_call_bytes']
    require(debt==policy['expected_derived_callback_debt'], 'callback debt differs from checked policy')
    analyzer=arithmetic_stack.Analyzer(instructions,spans,s,-1,262144-debt)
    observer=None
    if callback['observer_call'] is not None:
        observer=analyzer.function(s[OBSERVER_EXPORT])
        require(observer['return_sites']>0, 'ordinary callback observer cannot return')
    bridge=analyzer.function(s[BRIDGE_EXPORT])
    require(bridge['return_sites']>0, 'current bridge has no normal return to the terminal selector')
    getrusage_select=analyzer.function(s[author.SELECT_EXPORT])
    getrusage_owned=analyzer.function(s[author.EXPORT])
    require(getrusage_select['return_sites']>0 and getrusage_owned['return_sites']>0, 'getrusage owner must return')
    identity_select=analyzer.function(s[author.IDENTITY_SELECT])
    identity_frame=analyzer.function(s[author.IDENTITY_FRAME])
    require(identity_select['return_sites']>0 and identity_frame['return_sites']>0, 'identity owner must return')
    dispatch=None
    if expected_dispatch_kind==DISPATCH_KINDS[1]:
        dispatch=analyze_dispatch(analyzer,s,critical)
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
    require(names.get(stop_target) in ('native_disk_init_stop_report','native_disk_init_stop_start'),
            'same-stack refusal calls an unqualified stop target')
    reached=set();pending=[stop_target]
    while pending:
        address=pending.pop()
        if address in reached:continue
        reached.add(address)
        pending.extend(call['target'] for call in analyzer.functions[(address,'native')]['calls'])
    require(s['native_disk_init_stop_report'] in reached, 'same-stack refusal lost the original stop reporter')
    require(not analyzer.handoff_sites, 'syscall-exit native path reaches an unmodeled stack handoff')
    bounds=dict(capture_and_guard=capture['maximum_before_callback'],
        callback_prefix=debt,callback_observation=debt+(8+observer['bytes'] if observer else 0),
        bridge_call=debt+8+bridge['bytes'],
        identity_selector=debt+8+identity_select['bytes'],
        identity_frame=debt+8+identity_frame['bytes'],
        getrusage_selector=debt+8+getrusage_select['bytes'],
        getrusage_owned=debt+8+getrusage_owned['bytes'],
        terminal_publication=debt+(8+publisher['bytes'] if publisher else 0),
        same_stack_fail_stop=debt+fatal['bytes'])
    if dispatch is not None:bounds['callback_dispatch']=debt+8+dispatch['bytes']
    maximum=max(bounds.values())
    required=maximum*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    require(required<=262144, 'syscall stack lacks the unchanged transitive-bound margin')
    require(identity(objdump)==decoder_before and identity(Path(sys.executable).resolve())==python_before,
            'syscall proof decoder/interpreter changed')
    require({str(path.resolve()) for path in source_paths(callback_kind=callback_kind)}==set(source_before),
            'syscall checker input inventory changed')
    for relative,receipt in source_before.items():
        require(identity(Path(relative))==receipt, 'syscall checker/source/policy changed during proof')
    for row in bound_objects:
        require(identity(row['object']['path'])==row['object'], 'native object changed during syscall proof')
    for key,raw in zip(('linked','image'),raw_images,strict=True):
        require(Path(executable[key]['path']).read_bytes()==raw, 'syscall image changed during proof')
    require(sha(json.dumps(dict(executable=executable,physical=physical_binding,
        expected_exit_kind=expected_exit_kind,expected_callback_kind=expected_callback_kind,
        expected_dispatch_kind=expected_dispatch_kind),sort_keys=True,separators=(',',':')).encode())==before_digest,
        'syscall input receipt changed during proof')
    functions=[dict(row,name=names.get(address,'fatal_status' if address==s['fatal_status'] else 'function@'+hex(address)))
        for (address,mode),row in sorted(analyzer.functions.items())]
    result=dict(schema='heptakernel.disk-init-initial-task-identity-v1-stack-proof.v1',status='PASS',
        scope=policy['scope'],expected_exit_kind=expected_exit_kind,actual_exit_kind=exit_binding['kind'],
        expected_callback_kind=expected_callback_kind,actual_callback_kind=callback['observation_kind'],
        required_fault_capture_kind=FAULT_CAPTURE_KIND,
        baseline_runtime_verification_required=True,configured_stack_bytes=262144,evaluated_stack_bytes=262144,
        hardware_stack_bytes=0,initial_stack_bytes=debt,initial_stack_bytes_derived_from_actual_instructions=True,
        captured_frame_bytes=capture['captured_frame_bytes'],callback_entry_debt=capture['callback_entry_debt'],
        callback_local_bytes=callback['callback_local_bytes'],
        observer_transitive_bound_bytes=observer['bytes'] if observer else 0,
        stack_complement_sites=[dict(address=a,hex=instructions[a].raw.hex()) for a in sorted(analyzer.complement_sites)],
        stack_arithmetic_extension=arithmetic_stack.derivation(),
        stack_division_sites=[dict(address=a,hex=instructions[a].raw.hex()) for a in sorted(analyzer.division_sites)],
        bridge_transitive_bound_bytes=bridge['bytes'],
        identity_selector_transitive_bound_bytes=identity_select['bytes'],
        identity_frame_transitive_bound_bytes=identity_frame['bytes'],
        identity_status_full64_zero_required=True,identity_process_bytes=32,identity_owner_bytes=256,
        getrusage_selector_transitive_bound_bytes=getrusage_select['bytes'],
        getrusage_owned_transitive_bound_bytes=getrusage_owned['bytes'],
        getrusage_component_full64_zero_required=True,
        retained_bridge_separate_context_bytes=122880,new_getrusage_scratch_bytes=5344,
        publisher_transitive_bound_bytes=publisher['bytes'] if publisher else 0,
        fatal_transitive_bound_bytes=fatal['bytes'],component_bounds=bounds,
        maximum_stack_bytes=maximum,required_stack_bytes=required,
        minimum_capacity_multiple=3,additional_reserve_bytes=4096,unused_stack_bytes=262144-maximum,
        syscall_stack_address=s['syscall_stack'],syscall_top_address=s['syscall_top'],
        entry=capture,callback=callback,exit_binding=exit_binding,msr_setup=setup,
        capture_release=capture_release,critical_original_providers=critical,
        physical_binding=physical,relevant_symbol_binding=symbols,
        native_regions=len(spans),complete_native_text_binding=bound_text,
        complete_raw_object_binding=bound_objects,all_original_objects_reread=True,
        complete_loaded_text_sha256=sha(section['data']),
        actual_PT_LOAD_bytes_bound=True,native_rows_equal_in_both_images=True,
        functions=functions,reachable_functions=len(functions),
        native_reachable_instructions=len(analyzer.decoded_reachable),
        synchronous_trap_sites=sorted(analyzer.trap_sites),further_exception_is_precondition_violation=True,
        explicit_resolved_indirect_callbacks=1,unresolved_indirect_calls=0,recursive_calls=0,
        unknown_instructions=0,unknown_stack_mutations=0,inconsistent_stack_merges=0,
        all_reachable_native_calls_analyzed=True,return_addresses_included=True,
        unchanged_boot_and_fault_analyzer=True,old_stack_reservations_unchanged=True,
        raw_frame_root_preserves_parent_call_frame=True,
        same_stack_fail_stop_bound=True,original_stop_report_reachable=True,
        ordinary_user_return_qualified=False,irq_or_nested_entry_qualified=False,
        fred_or_shadow_stack_qualified=False,runtime_qualified=False,guest_executions=0,
        privileged_host_executions=0,changed_image_executions=0,full_linux_acceptance='HOLD',
        preconditions=policy['preconditions'],limitations=policy['limitations'],
        images={key:executable[key] for key in ('linked','image')},
        decoder=decoder_before,interpreter=python_before,source_inputs=source_before,
        checker=source_before[str(Path(__file__).resolve())],
        policy=source_before[str(POLICY.resolve())],all_inputs_reread=True)
    if dispatch is not None:
        result.update(schema='heptakernel.disk-init-initial-task-identity-v1-stack-proof.v2',
            callback_kind=callback_kind,
            expected_dispatch_kind=expected_dispatch_kind,actual_dispatch_kind=callback['dispatch_kind'],
            dispatch_transitive_bound_bytes=dispatch['bytes'],dispatch_peak_stack_bytes=bounds['callback_dispatch'],
            dispatch_provider_call=dispatch['provider_call'],
            dispatch_complete_original_provider_chain_bound=True)
    return result
