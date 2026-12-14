#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Negative controls for the exact-image CPL3 syscall-exit stack proof."""
from __future__ import annotations
import argparse
import ast
import copy
import json
from pathlib import Path
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Syscall-exit stack controls require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import check_disk_init_boot_stack as stack
import check_disk_init_syscall_exit_stack as proof

SCHEMA='heptakernel.disk-init-syscall-exit-stack-controls.v4'


def write_json(path,value):
    Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')


def source_paths():
    paths={Path(__file__).resolve(),*proof.source_paths()}
    pending,seen=[Path(__file__).resolve()],set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted(paths|seen)


def raw_at(executable,address,size):
    raw=Path(executable['linked']['path']).read_bytes()
    return proof.image_binding.section_bytes(stack.elf(raw),address,size)


def patch_symbol(raw,name,value):
    parsed=stack.elf(raw);indexed={row['index']:row for row in parsed['sections'].values()}
    count=0
    for row in indexed.values():
        if row['type']!=2:continue
        strings=indexed[row['link']]['data']
        for offset in range(0,row['size'],row['stride']):
            name_at=struct.unpack_from('<I',row['data'],offset)[0]
            candidate=strings[name_at:].split(b'\0',1)[0].decode()
            if candidate==name:
                count+=1
                at=row['offset']+offset+(8 if parsed['bits']==64 else 4)
                struct.pack_into('<Q' if parsed['bits']==64 else '<I',raw,at,value)
    assert count==1


def changed_images(output,name,executable,patches,*,both=True,raw_objects=False,symbols=None):
    directory=output/name;directory.mkdir()
    changed=copy.deepcopy(executable)
    raw_updates={}
    if raw_objects:
        for row in executable['executable_binding']['images'][0]['native']:
            relevant=[item for item in patches if row['text_base']<=item[0] and
                item[0]+len(item[1])<=row['text_base']+row['text_bytes']]
            if not relevant:continue
            raw=bytearray(Path(row['path']).read_bytes());parsed=stack.elf(raw)
            section=parsed['sections']['.text']
            for address,before,after in relevant:
                offset=section['offset']+address-row['text_base']
                assert raw[offset:offset+len(before)]==before and len(before)==len(after)
                raw[offset:offset+len(after)]=after
            path=directory/('native-'+str(len(raw_updates))+'.o');path.write_bytes(raw)
            raw_updates[row['path']]=dict(path=str(path),object_sha256=stack.sha(raw),
                original_text_sha256=stack.sha(raw[section['offset']:section['offset']+section['size']]))
        assert len(raw_updates)==1 and len(patches)>0
    for index,key in enumerate(('linked','image')):
        raw=bytearray(Path(executable[key]['path']).read_bytes());parsed=stack.elf(raw)
        section=parsed['sections']['.text']
        if both or index==0:
            for address,before,after in patches:
                offset=section['offset']+address-section['address']
                assert len(before)==len(after) and before!=after
                assert section['offset']<=offset and offset+len(before)<=section['offset']+section['size']
                assert raw[offset:offset+len(before)]==before
                raw[offset:offset+len(after)]=after
        for symbol,value in (symbols or {}).items():
            patch_symbol(raw,symbol,value)
        path=directory/(key+'.elf');path.write_bytes(raw)
        changed[key]=stack.identity(path)
        for row in changed['executable_binding']['images'][index]['native']:
            offset=section['offset']+row['text_base']-section['address']
            row['loaded_text_sha256']=stack.sha(raw[offset:offset+row['text_bytes']])
            if row['path'] in raw_updates:row.update(raw_updates[row['path']])
    write_json(directory/'patches.json',[dict(address=address,before=before.hex(),after=after.hex())
        for address,before,after in patches])
    write_json(directory/'symbol-changes.json',symbols or {})
    write_json(directory/'raw-object-updates.json',raw_updates)
    return changed


def reject(output,name,executable,physical,expected_kind,*,patches=(),both=True,raw_objects=False,
           physical_change=None,executable_change=None,symbols=None,stage='complete_proof',reason=None,
           expected_callback_kind=proof.CALLBACK_KINDS[1],
           expected_nonblock_kind=proof.NONBLOCK_KINDS[1],
           expected_completion_kind=proof.COMPLETION_KINDS[1]):
    changed=changed_images(output,name,executable,patches,both=both,raw_objects=raw_objects,symbols=symbols)
    binding=copy.deepcopy(physical)
    if physical_change is not None:physical_change(binding)
    if executable_change is not None:executable_change(changed)
    directory=output/name
    write_json(directory/'executable.json',changed);write_json(directory/'physical-binding.json',binding)
    try:
        if stage=='capture_entry':
            raw=Path(changed['linked']['path']).read_bytes();image=stack.elf(raw)
            text=image['sections']['.text'];start=binding['symbols']['syscall_callback']
            instructions=stack.decode(proof.image_binding.section_bytes(image,start,
                text['address']+text['size']-start),start,Path(shutil.which('objdump')).resolve())
            proof.capture_entry(instructions,binding['symbols'])
        else:
            assert stage=='complete_proof'
            proof.prove(changed,binding,expected_exit_kind=expected_kind,expected_callback_kind=expected_callback_kind,
                expected_nonblock_kind=expected_nonblock_kind,expected_completion_kind=expected_completion_kind)
    except (stack.ProofError,AssertionError) as error:
        observed=str(error)
        if reason is not None:
            acceptable=(reason,) if isinstance(reason,str) else tuple(reason)
            assert any(value in observed for value in acceptable),(name,acceptable,observed)
    else:
        raise AssertionError(('changed syscall-exit input was accepted',name,stage))
    result=dict(name=name,status='REJECT',stage=stage,reason=observed,
        expected_callback_kind=expected_callback_kind,expected_exit_kind=expected_kind,
        expected_nonblock_kind=expected_nonblock_kind,expected_completion_kind=expected_completion_kind,
        image_identities_and_loaded_native_hashes_refreshed=True,
        copied_raw_object_and_original_text_hash_refreshed=raw_objects,
        changed_images_executed=0,guest_executions=0,
        low_level_control_has_no_runtime_admission_credit=True,
        images={key:changed[key] for key in ('linked','image')},
        executable=stack.identity(directory/'executable.json'),
        physical=stack.identity(directory/'physical-binding.json'),
        patches=stack.identity(directory/'patches.json'),symbols=stack.identity(directory/'symbol-changes.json'),
        raw_object_updates=stack.identity(directory/'raw-object-updates.json'))
    write_json(directory/'result.json',result)
    assert json.loads((directory/'result.json').read_bytes())==result
    return result


def policy_reject(output,name,field,value):
    directory=output/name;directory.mkdir()
    original=proof.POLICY
    changed=json.loads(original.read_bytes());changed[field]=value
    target=directory/'policy.json';write_json(target,changed)
    try:
        proof.POLICY=target
        try:
            proof.load_policy()
        except stack.ProofError as error:
            reason=str(error)
        else:raise AssertionError(('changed stack policy accepted',name))
    finally:proof.POLICY=original
    result=dict(name=name,status='REJECT',stage='policy',reason=reason,
        changed_images_executed=0,guest_executions=0,policy=stack.identity(target))
    write_json(directory/'result.json',result)
    return result


def run_controls(runtime_report,output,*,expected_exit_kind=proof.KINDS[1],
                 expected_callback_kind=proof.CALLBACK_KINDS[1],
           expected_nonblock_kind=proof.NONBLOCK_KINDS[1],
           expected_completion_kind=proof.COMPLETION_KINDS[1]):
    runtime_report=Path(runtime_report).resolve();output=Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        full_linux_acceptance='HOLD',guest_executions=0,changed_images_executed=0,
        irq_or_nested_entry_qualified=False,ordinary_user_return_qualified=False)
    try:
        original_report=runtime_report.read_bytes()
        built=runtime.verify_runtime(runtime_report)
        executable,physical=built['executable'],built['physical_binding'];s=physical['symbols']
        result['runtime_report']=stack.identity(runtime_report)
        inputs={str(path.relative_to(ROOT)):stack.identity(path) for path in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert stack.sha(raw)==row['sha256'];target.write_bytes(raw)
        tools=dict(objdump=stack.identity(Path(shutil.which('objdump')).resolve()),
                   python=stack.identity(Path(sys.executable).resolve()))
        baseline=proof.prove(executable,physical,expected_exit_kind=expected_exit_kind,
            expected_callback_kind=expected_callback_kind,expected_nonblock_kind=expected_nonblock_kind,
            expected_completion_kind=expected_completion_kind)
        write_json(output/'proof.json',baseline)
        assert baseline['status']=='PASS' and baseline['actual_exit_kind']==expected_exit_kind
        assert baseline['actual_callback_kind']==expected_callback_kind
        assert baseline['actual_completion_kind']==expected_completion_kind
        assert baseline['normal_callback_ret_bound'] is True
        assert baseline['completion_binding']['derived_before_ret_bytes']==168
        assert baseline['completion_binding']['derived_after_ret_bytes']==160
        if expected_completion_kind==proof.COMPLETION_KINDS[1]:
            amount=baseline['completion_transitive_bound_bytes']
            assert amount>0 and baseline['component_bounds']['normal_completion']==224+8+amount
            assert baseline['completion_binding']['callback_return_target']==baseline['entry']['callback_return']
        added_observer_controls=9 if expected_callback_kind==proof.CALLBACK_KINDS[1] else 0
        expected_controls=49+added_observer_controls
        assert baseline['actual_nonblock_kind']==expected_nonblock_kind
        if expected_nonblock_kind==proof.NONBLOCK_KINDS[1]:
            for entry in ('begin','end'):
                bound=baseline['nonblock_'+entry+'_transitive_bound_bytes']
                assert bound>0 and baseline['component_bounds']['nonblock_'+entry]==224+8+bound
        assert baseline['hardware_stack_bytes']==0
        assert baseline['captured_frame_bytes']==20*8==160
        assert baseline['callback_entry_debt']==160+8==168
        assert baseline['callback_local_bytes']==6*8+8==56
        assert baseline['initial_stack_bytes']==168+56==224
        assert baseline['required_stack_bytes']==3*baseline['maximum_stack_bytes']+4096<=262144
        assert s['syscall_top']-s['syscall_stack']==262144
        controls=[]
        def reject_case(*arguments,**options):
            options.setdefault('expected_callback_kind',expected_callback_kind)
            options.setdefault('expected_nonblock_kind',expected_nonblock_kind)
            options.setdefault('expected_completion_kind',expected_completion_kind)
            return reject(*arguments,**options)
        def patch(name,address,after,*,before=None,**options):
            before=raw_at(executable,address,len(after)) if before is None else before
            controls.append(reject_case(output,name,executable,physical,expected_exit_kind,
                patches=[(address,before,after)],**options))
        def part(row):
            address=row['address'];raw=bytes.fromhex(row['hex'])
            assert raw_at(executable,address,len(raw))==raw
            return address,raw
        def displace(name,row,amount=1):
            address,raw=part(row)
            assert len(raw)==7
            value=struct.unpack_from('<i',raw,3)[0]
            patch(name,address+3,struct.pack('<i',value+amount),before=raw[3:])
        setup=baseline['msr_setup']
        for label in ('descriptor','callback','stack_top'):
            displace('setup-wrong-'+label,setup['gs_arguments'][label])
        address,raw=part(setup['setup_arguments']['high_alias'])
        patch('setup-wrong-lstar-alias',address+2,struct.pack('<Q',proof.HIGH_ALIAS+(1<<32)),before=raw[2:])
        cb=baseline['callback']['parts']
        address,raw=part(cb['push_rbx'])
        patch('callback-wrong-first-saved-register',address,b'\x50',before=b'\x53')
        address,raw=part(cb['align_callback'])
        patch('callback-wrong-stack-adjustment',address+3,b'\x10',before=b'\x08')
        address,raw=part(cb['clear_direction'])
        patch('callback-live-direction-set',address,b'\xfd',before=b'\xfc')
        displace('callback-wrong-frame-pointer-slot',cb['observer_captured_slot']
            if expected_callback_kind==proof.CALLBACK_KINDS[1] else cb['save_frame_pointer'])
        address,raw=part(cb['bridge_frame_length'])
        patch('bridge-frame-crosses-capture-boundary',address+1,struct.pack('<I',168),before=raw[1:])
        address,raw=part(cb['bridge_context_length'])
        patch('bridge-context-length-changed',address+2,struct.pack('<I',122888),before=raw[2:])
        address,raw=part(cb['bridge_user_window'])
        patch('bridge-user-window-address-changed',address+1,struct.pack('<I',0x600001),before=raw[1:])
        address,raw=part(cb['bridge_call'])
        patch('bridge-call-mid-function',address+1,struct.pack('<i',struct.unpack_from('<i',raw,1)[0]+1),
              before=raw[1:])
        comparison=baseline['callback']['terminal_compare']
        patch('exit-selector-status-changed',comparison['address']+len(bytes.fromhex(comparison['hex']))-1,b'\x11',before=b'\x10')
        branch=baseline['callback']['terminal_branch'];raw=bytes.fromhex(branch['hex']);address=branch['address']
        opcode_bytes=1 if len(raw)==2 else 2
        assert len(raw) in (2,6)
        patch('exit-selector-condition-reversed',address+opcode_bytes-1,
              bytes([raw[opcode_bytes-1]^1]),before=raw[opcode_bytes-1:opcode_bytes])
        displacement=int.from_bytes(raw[opcode_bytes:],'little',signed=True)
        patch('exit-selector-target-mid-publication',address+opcode_bytes,
              (displacement+1).to_bytes(len(raw)-opcode_bytes,'little',signed=True),before=raw[opcode_bytes:])
        exit_parts=baseline['exit_binding']['parts']
        if expected_exit_kind==proof.KINDS[1]:
            displace('exit-wrong-process-root',exit_parts['process_root'])
            address,raw=part(exit_parts['runtime_length'])
            patch('exit-wrong-runtime-size',address+1,struct.pack('<I',511),before=raw[1:])
            address,raw=part(exit_parts['native_publication'])
            patch('exit-call-mid-function',address+1,struct.pack('<i',struct.unpack_from('<i',raw,1)[0]+1),
                  before=raw[1:])
            address,raw=part(exit_parts['publication_refusal_guard'])
            patch('exit-status-guard-narrowed',address,b'\x90',before=b'\x48')
        else:
            displace('exit-wrong-status-source',exit_parts['load_exit_status'])
            displace('exit-wrong-status-target',exit_parts['publish_exit_status'])
            displace('exit-wrong-number-target',exit_parts['publish_terminating_syscall'])
            address,raw=part(exit_parts['publish_phase16'])
            patch('exit-wrong-terminal-phase',address+7,struct.pack('<I',15),before=raw[7:])
        address,raw=part(exit_parts['halt'])
        patch('exit-halt-deleted',address,b'\x90',before=b'\xf4')
        patch('fatal-path-enables-interrupts',s['fatal_status'],b'\xfb',before=b'\xfa')
        patch('fatal-halt-loop-target-changed',s['halt_forever']+3,b'\xfb',before=b'\xfc')
        address,raw=part(cb['clear_direction'])
        patch('elf-container-text-divergence',address,b'\xfd',before=b'\xfc',both=False)
        if expected_callback_kind==proof.CALLBACK_KINDS[1]:
            address,raw=part(cb['observer_frame_scalar'])
            patch('observer-frame-scalar-narrowed',address,b'\x41',before=b'\x49')
            address,raw=part(cb['observer_rsp_scalar'])
            patch('observer-rsp-scalar-register-changed',address+2,b'\xe0',before=b'\xe1')
            displace('observer-wrong-runtime-root',cb['observer_runtime_root'])
            address,raw=part(cb['observer_runtime_length'])
            patch('observer-wrong-runtime-length',address+1,struct.pack('<I',513),before=raw[1:])
            address,raw=part(cb['observer_slot_length'])
            patch('observer-wrong-captured-slot-length',address+1,struct.pack('<I',9),before=raw[1:])
            address,raw=part(cb['observer_call'])
            patch('observer-call-mid-function',address+1,
                struct.pack('<i',struct.unpack_from('<i',raw,1)[0]+1),before=raw[1:])
            address,raw=part(cb['observer_refusal_guard'])
            patch('observer-guard-narrowed',address,b'\x90',before=b'\x48')
            patch('observer-guard-condition-reversed',address+4,b'\x84',before=b'\x85')
            patch('observer-guard-target-changed',address+5,
                struct.pack('<i',struct.unpack_from('<i',raw,5)[0]+1),before=raw[5:])
            assert baseline['observer_transitive_bound_bytes']>0
            assert baseline['component_bounds']['callback_observation']==224+8+baseline['observer_transitive_bound_bytes']
            assert baseline['callback']['observer_scalar_frame']==s['syscall_top']-160
            assert baseline['callback']['observer_scalar_rsp']==s['syscall_top']-224
        assert len(controls)==23+added_observer_controls
        # These actual copied-byte controls directly exercise the entry-debt
        # parser. Their altered capture text intentionally lacks release/hash
        # custody, so this stage cannot qualify an altered runtime.
        entry={row['label']:row for row in baseline['entry']['steps'] if row['label'] is not None}
        def entry_patch(name,label,offset,after,before=None):
            row=entry[label];raw=bytes.fromhex(row['bytes_hex'])
            old=raw[offset:offset+len(after)] if before is None else before
            patch(name,row['address']+offset,after,before=old,stage='capture_entry')
        entry_patch('capture-missing-swapgs','trusted_kernel_gs',0,b'\x90\x90\x90',bytes.fromhex('0f 01 f8'))
        entry_patch('capture-wrong-stack-exchange-slot','kernel_stack_exchange',5,b'\x10',b'\x08')
        entry_patch('capture-wrong-synthesized-ss','synthesized_ss',1,b'\x3a',b'\x3b')
        entry_patch('capture-wrong-frame-pointer','captured_frame_pointer',2,b'\xe8',b'\xe0')
        entry_patch('capture-missing-flags-scratch','guard_flags_scratch',0,b'\x90',b'\x9c')
        entry_patch('capture-wrong-call-alignment','callback_call_alignment',3,b'\xf8',b'\xf0')
        entry_patch('capture-unbound-indirect-target','resolved_callback_call',1,b'\xd1',b'\xd0')
        guard=baseline['entry']['guards'][0]
        patch('capture-guard-target-mid-instruction',guard['address']+1,b'\x03',before=b'\x02',stage='capture_entry')
        entry_patch('capture-wrong-last-gpr','captured_r15',1,b'\x56',b'\x57')
        assert len(controls)==32+added_observer_controls

        # Increased native frames are patched in both copied ELF containers and
        # a copied raw object. This reaches the Analyzer rather than merely
        # failing an unchanged original-text hash. No changed object is run or
        # granted the original native prelink qualification.
        frame=None;internal=None
        rows=executable['executable_binding']['images'][0]['native']
        for function in baseline['functions']:
            if function['mode']!='native' or not function['calls']:continue
            prefix=raw_at(executable,function['start'],11)
            if prefix[:7]!=bytes.fromhex('55 48 89 e5 48 81 ec'):continue
            old=struct.unpack_from('<I',prefix,7)[0]
            if not (0<old<86000 and old%16==0):continue
            if frame is None:frame=(function['start']+7,old,function)
            owners=[row for row in rows if row['text_base']<=function['start']<row['text_base']+row['text_bytes']]
            assert len(owners)==1
            owner=owners[0];external={row['offset'] for row in owner['relocations']}
            for call in function['calls']:
                if call['address']+1-owner['text_base'] in external:continue
                raw=raw_at(executable,call['address'],5)
                if raw[0]==0xe8:
                    internal=(function,call,raw);break
            if frame is not None and internal is not None:break
        assert frame is not None and internal is not None, 'reachable canonical native controls are unavailable'
        address,old,function=frame
        result['native_frame_control']=dict(function=function['start'],address=address,original_bytes=old)
        patch('native-frame-insufficient-margin',address,struct.pack('<I',100000),
              before=struct.pack('<I',old),raw_objects=True,
              reason='syscall stack lacks the unchanged transitive-bound margin')
        patch('native-frame-exhausts-reservation',address,struct.pack('<I',262144),
              before=struct.pack('<I',old),raw_objects=True,reason='stack extent exhausted')
        patch('native-call-alignment-changed',address,struct.pack('<I',old+8),
              before=struct.pack('<I',old),raw_objects=True,reason='unaligned native call')
        function,call,raw=internal
        patch('native-internal-recursion',call['address']+1,
              struct.pack('<i',function['start']-(call['address']+5)),before=raw[1:],raw_objects=True,
              reason='recursive call graph')
        patch('native-unresolved-indirect-call',call['address'],bytes.fromhex('ff d0 90 90 90'),
              before=raw,raw_objects=True,reason='indirect or unsupported control transfer')
        assert len(controls)==37+added_observer_controls
        controls.append(reject_case(output,'actual-syscall-top-extent-changed',executable,physical,expected_exit_kind,
            symbols={'syscall_top':s['syscall_top']+16},
            physical_change=lambda value:value['symbols'].__setitem__('syscall_top',s['syscall_top']+16)))
        controls.append(reject_case(output,'claimed-process-root-does-not-match-symbol',executable,physical,expected_exit_kind,
            physical_change=lambda value:value['symbols'].__setitem__('process_state',s['process_state']+8)))
        def omit_capture(value):
            for image in value['executable_binding']['images']:
                image['native']=[row for row in image['native'] if proof.CAPTURE_EXPORT not in row['exports']]
        controls.append(reject_case(output,'native-inventory-omits-capture',executable,physical,expected_exit_kind,
            executable_change=omit_capture))
        def duplicate_object(value):
            for image in value['executable_binding']['images']:
                image['native'].append(copy.deepcopy(image['native'][-1]))
        controls.append(reject_case(output,'native-inventory-duplicates-object',executable,physical,expected_exit_kind,
            executable_change=duplicate_object))
        def writable_load_executable(value):
            patches=[]
            for key in ('linked','image'):
                path=Path(value[key]['path']);raw=bytearray(path.read_bytes());image=stack.elf(raw)
                if image['bits']==64:
                    phoff=struct.unpack_from('<Q',raw,32)[0]
                    stride,count=struct.unpack_from('<HH',raw,54)
                    flag_at=4
                else:
                    phoff=struct.unpack_from('<I',raw,28)[0]
                    stride,count=struct.unpack_from('<HH',raw,42)
                    flag_at=24
                selected=[]
                for index in range(count):
                    at=phoff+index*stride
                    if struct.unpack_from('<I',raw,at)[0]==1 and struct.unpack_from('<I',raw,at+flag_at)[0]==6:
                        selected.append(at+flag_at)
                assert len(selected)==1
                struct.pack_into('<I',raw,selected[0],7);path.write_bytes(raw)
                value[key]=stack.identity(path)
                patches.append(dict(image=key,file_offset=selected[0],before=6,after=7))
            write_json(Path(value['linked']['path']).parent/'program-header-changes.json',patches)
        controls.append(reject_case(output,'actual-writable-load-executable',executable,physical,expected_exit_kind,
            executable_change=writable_load_executable))
        assert len(controls)==42+added_observer_controls
        for name,field,value in (('policy-larger-stack','syscall_stack_bytes',524288),
                ('policy-smaller-multiple','minimum_capacity_multiple',2),
                ('policy-no-reserve','additional_reserve_bytes',0),
                ('policy-invented-hardware-frame','hardware_entry_stack_bytes',8)):
            controls.append(policy_reject(output,name,field,value))
        other_kind=proof.KINDS[1] if expected_exit_kind==proof.KINDS[0] else proof.KINDS[0]
        controls.append(reject_case(output,'wrong-explicit-exit-kind',executable,physical,other_kind))
        other_callback=proof.CALLBACK_KINDS[1] if expected_callback_kind==proof.CALLBACK_KINDS[0] else proof.CALLBACK_KINDS[0]
        controls.append(reject_case(output,'wrong-explicit-callback-kind',executable,physical,expected_exit_kind,
            expected_callback_kind=other_callback))
        other_nonblock=proof.NONBLOCK_KINDS[1] if expected_nonblock_kind==proof.NONBLOCK_KINDS[0] else proof.NONBLOCK_KINDS[0]
        # This new control changes only the explicit requested mode; both
        # immutable images are copied unchanged, with no new byte mutation.
        controls.append(reject_case(output,'wrong-explicit-nonblock-kind',executable,physical,expected_exit_kind,
            expected_nonblock_kind=other_nonblock))
        # Retain every preceding v3 control. New completion controls inspect
        # copied bytes or receipts only; no changed object or image is executed.
        assert len(controls)==len({row['name'] for row in controls})==expected_controls
        retained_controls=expected_controls
        other_completion=(proof.COMPLETION_KINDS[1] if expected_completion_kind==proof.COMPLETION_KINDS[0]
                          else proof.COMPLETION_KINDS[0])
        controls.append(reject_case(output,'wrong-explicit-completion-kind',executable,physical,expected_exit_kind,
            expected_completion_kind=other_completion))
        if expected_completion_kind==proof.COMPLETION_KINDS[1]:
            finish=baseline['completion_binding']
            parts={row['name']:row for row in finish['parts']}
            displace('completion-frame-root-offset',parts['frame_root'],8)
            row=parts['frame_length']
            patch('completion-frame-length',row['address']+1,struct.pack('<I',159))
            displace('completion-runtime-root-offset',parts['runtime_root'],8)
            row=parts['runtime_length']
            patch('completion-runtime-length',row['address']+1,struct.pack('<I',504))
            row=parts['frame_address_scalar']
            patch('completion-scalar-truncated',row['address'],bytes.fromhex('41 89 f8'))
            patch('completion-scalar-from-rsp',row['address'],bytes.fromhex('49 89 e0'))
            row=parts['completion_call'];address,raw=part(row)
            patch('completion-call-target',address+1,
                struct.pack('<i',struct.unpack_from('<i',raw,1)[0]+1),before=raw[1:])
            row=parts['completion_status_guard'];address,raw=part(row)
            patch('completion-low32-status-guard',address,bytes.fromhex('40 85 c0'),before=raw[:3])
            patch('completion-inverted-status-branch',address+4,b'\x84',before=raw[4:5])
            patch('completion-status-branch-target',address+5,
                struct.pack('<i',struct.unpack_from('<i',raw,5)[0]+1),before=raw[5:])
            displace('completion-reload-source-offset',parts['reload_captured_pointer'],8)
            row=parts['reload_captured_pointer'];address,raw=part(row)
            patch('completion-low32-pointer-reload',address,b'\x40',before=raw[:1])
            patch('completion-slot-address-returned',address+1,b'\x8d',before=raw[1:2])
            row=parts['release_alignment'];address,raw=part(row)
            patch('completion-unwind-direction',address+2,b'\xec',before=raw[2:3])
            patch('completion-unwind-size',address+3,b'\x10',before=raw[3:4])
            row=parts['pop_r15'];address,raw=part(row)
            patch('completion-first-pop-register',address+1,b'\x5e',before=raw[1:])
            row=parts['pop_rbx'];address,raw=part(row)
            patch('completion-final-pop-register',address,b'\x5d',before=raw)
            row=parts['callback_ret'];address,raw=part(row)
            patch('completion-return-opcode',address,b'\x90',before=raw)
            for name,label in (('completion-arguments-boundary','callback_finish_arguments_site'),
                               ('completion-return-label','callback_finish_return_site')):
                changed_value=s[label]+1
                controls.append(reject_case(output,name,executable,physical,expected_exit_kind,
                    symbols={label:changed_value},
                    physical_change=lambda value,label=label,changed_value=changed_value:
                        value['symbols'].__setitem__(label,changed_value)))
            def omit_finish(value):
                for image in value['executable_binding']['images']:
                    image['native']=[row for row in image['native']
                        if proof.COMPLETION_EXPORT not in row['exports']]
            controls.append(reject_case(output,'completion-native-inventory-omitted',executable,physical,expected_exit_kind,
                executable_change=omit_finish))
            selected=[]
            allowed=set(baseline['completion_reachable_functions'])
            for function in baseline['functions']:
                if function['mode']!='native' or function['start'] not in allowed or not function['calls']:continue
                prefix=raw_at(executable,function['start'],11)
                if prefix[:7]!=bytes.fromhex('55 48 89 e5 48 81 ec'):continue
                old=struct.unpack_from('<I',prefix,7)[0]
                if 0<old<86000 and old%16==0:
                    selected.append((function,old))
            assert selected,'reachable complete finish allocation witness unavailable'
            function,old=selected[0];address=function['start']+7
            result['completion_frame_control']=dict(function=function['start'],address=address,original_bytes=old,
                whole_object=baseline['completion_whole_native_object']['object'])
            patch('completion-frame-insufficient-margin',address,struct.pack('<I',100000),
                before=struct.pack('<I',old),raw_objects=True,
                reason='syscall stack lacks the unchanged transitive-bound margin')
            patch('completion-frame-exhausts-reservation',address,struct.pack('<I',262144),
                before=struct.pack('<I',old),raw_objects=True,reason='stack extent exhausted')
            patch('completion-loaded-frame-stale-original',address,struct.pack('<I',old+16),
                before=struct.pack('<I',old),raw_objects=False,
                reason='whole native text differs from reread original object')
            for name,field,value in (
                    ('completion-policy-root-bytes','completion_root_bytes',[152,512]),
                    ('completion-policy-argument-words','completion_machine_argument_words',4),
                    ('completion-policy-no-status-guard','completion_full_status_guard_before_unwind',False),
                    ('completion-policy-no-pointer-reload','completion_captured_pointer_reload_after_success',False),
                    ('completion-policy-architectural-return-credit','post_callback_architectural_return_qualified',True)):
                controls.append(policy_reject(output,name,field,value))
            assert len(controls)-retained_controls==30
        else:
            assert len(controls)-retained_controls==1
        expected_controls=len(controls)
        assert len(controls)==len({row['name'] for row in controls})==expected_controls
        assert all(row['status']=='REJECT' and row['changed_images_executed']==0 for row in controls)
        assert runtime_report.read_bytes()==original_report
        assert {str(path.relative_to(ROOT)) for path in source_paths()}==set(inputs)
        for name,row in inputs.items():
            assert stack.identity(ROOT/name)==row
            assert stack.sha((output/'inputs'/name).read_bytes())==row['sha256']
        for row in tools.values():assert stack.identity(row['path'])==row
        for key in ('linked','image'):assert stack.identity(executable[key]['path'])==executable[key]
        for row in baseline['complete_raw_object_binding']:
            assert stack.identity(row['object']['path'])==row['object']
        artifacts={str(path.relative_to(output)):stack.identity(path)
                   for path in sorted(output.rglob('*')) if path.is_file()}
        write_json(output/'artifacts.json',artifacts)
        assert all(stack.identity(output/name)==row for name,row in artifacts.items())
        result.update(status='PASS',rejection_controls=expected_controls,controls=controls,
            expected_callback_kind=expected_callback_kind,actual_callback_kind=baseline['actual_callback_kind'],
            observer_transitive_bound_bytes=baseline['observer_transitive_bound_bytes'],
            expected_nonblock_kind=expected_nonblock_kind,actual_nonblock_kind=baseline['actual_nonblock_kind'],
            expected_completion_kind=expected_completion_kind,actual_completion_kind=baseline['actual_completion_kind'],
            completion_transitive_bound_bytes=baseline['completion_transitive_bound_bytes'],
            retained_rejection_controls=retained_controls,completion_rejection_controls=expected_controls-retained_controls,
            normal_callback_pointer_return_bound=True,completion_controls_execute_changed_images=False,
            nonblock_begin_transitive_bound_bytes=baseline['nonblock_begin_transitive_bound_bytes'],
            nonblock_end_transitive_bound_bytes=baseline['nonblock_end_transitive_bound_bytes'],
            new_nonblock_control_is_requested_mode_only=True,new_nonblock_machine_code_mutation_controls=0,
            observer_argument_and_guard_controls=added_observer_controls,
            expected_exit_kind=expected_exit_kind,actual_exit_kind=baseline['actual_exit_kind'],
            original_runtime_verified=True,original_images_and_objects_unchanged=True,
            all_inputs_reread=True,source_inputs=inputs,tools=tools,
            initial_stack_bytes=baseline['initial_stack_bytes'],
            bridge_transitive_bound_bytes=baseline['bridge_transitive_bound_bytes'],
            publisher_transitive_bound_bytes=baseline['publisher_transitive_bound_bytes'],
            maximum_stack_bytes=baseline['maximum_stack_bytes'],
            required_stack_bytes=baseline['required_stack_bytes'],reserved_stack_bytes=262144,
            proof=stack.identity(output/'proof.json'),artifact_manifest=stack.identity(output/'artifacts.json'),
            actual_entry_debt_and_architectural_transport_controls=True,
            meaningful_native_capacity_alignment_recursion_and_indirect_controls=True,
            copied_native_mutations_have_no_runtime_admission_credit=True)
    except BaseException as error:
        result['error']=repr(error);raise
    finally:write_json(output/'report.json',result)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--exit-kind',choices=proof.KINDS,default=proof.KINDS[1])
    parser.add_argument('--callback-kind',choices=proof.CALLBACK_KINDS,default=proof.CALLBACK_KINDS[1])
    parser.add_argument('--nonblock-kind',choices=proof.NONBLOCK_KINDS,default=proof.NONBLOCK_KINDS[1])
    parser.add_argument('--completion-kind',choices=proof.COMPLETION_KINDS,default=proof.COMPLETION_KINDS[1])
    args=parser.parse_args()
    result=run_controls(args.runtime_report,args.output,expected_exit_kind=args.exit_kind,
        expected_callback_kind=args.callback_kind,expected_nonblock_kind=args.nonblock_kind,
        expected_completion_kind=args.completion_kind)
    print(json.dumps({key:result[key] for key in ('status','rejection_controls','actual_exit_kind','actual_callback_kind','actual_nonblock_kind','actual_completion_kind',
        'initial_stack_bytes','maximum_stack_bytes','required_stack_bytes',
        'reserved_stack_bytes','guest_executions','runtime_qualified')}))


if __name__=='__main__':
    main()
