#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserved223 stack refusals plus complete106 FIONBIO image controls.

The normal entry verifies the complete runtime first. run_image_controls is an
explicit static-image campaign and never grants runtime or guest admission.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Syscall-exit stack controls require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
from collections import Counter
import build_disk_init_fionbio_runtime as runtime
import check_disk_init_boot_stack as stack
import check_disk_init_fionbio_syscall_exit_stack as proof

SCHEMA='heptakernel.disk-init-fionbio-runtime-binding-controls.v1'
RUNTIME_ROOT=Path(runtime.__file__).resolve().parents[1]
assert RUNTIME_ROOT==Path(proof.ROOT).resolve()==Path(runtime.ROOT).resolve()
PRESERVED_CONTROL_SOURCE=RUNTIME_ROOT/'tests/test_disk_init_nonblock_runtime_binding.py'
PRESERVED_CONTROL_GIT_BLOB='0e5ce10639edf77e0035059545e884db24c9ba9f'


def write_json(path,value):
    Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')


def source_roots():
    return dict(runtime=RUNTIME_ROOT,additional_tests=ROOT)


def source_label(path):
    path=Path(path).absolute()
    if path.is_relative_to(RUNTIME_ROOT):return str(path.relative_to(RUNTIME_ROOT))
    assert ROOT!=RUNTIME_ROOT and path.is_relative_to(ROOT),path
    return 'additional-tests/'+str(path.relative_to(ROOT))


def source_paths():
    roots=set(source_roots().values())
    paths={Path(__file__).resolve(),PRESERVED_CONTROL_SOURCE,*proof.source_paths()}
    pending,seen=[Path(__file__).resolve()],set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert any(path.is_relative_to(root) for root in roots) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for root in roots:
                    for candidate in (root/suffix,root/'tools'/suffix,root/'tests'/suffix):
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


def refresh_fionbio_inventory(directory,original,changed,updates):
    """Refresh copied custody only, so CFG mutations reach the real analyzer."""
    source=original['fionbio_metadata_inventory']
    assert stack.identity(source['path'])==source
    inventory=json.loads(Path(source['path']).read_bytes())
    replacements={}
    originals={row['path']:row for row in original['executable_binding']['images'][0]['native']}
    for old_path,new in updates.items():
        old=originals[old_path]
        replacements[old_path]=new['path']
        replacements[old['object_sha256']]=new['object_sha256']
        replacements[old['original_text_sha256']]=new['original_text_sha256']
        assert Path(new['path']).stat().st_size==Path(old_path).stat().st_size
    def rewrite(value):
        if isinstance(value,str):return replacements.get(value,value)
        if isinstance(value,list):return [rewrite(item) for item in value]
        if isinstance(value,dict):return {key:rewrite(item) for key,item in value.items()}
        return value
    copied=directory/'complete106-metadata-inventory.json'
    write_json(copied,rewrite(inventory))
    changed['fionbio_metadata_inventory']=stack.identity(copied)


def nonblock_stage(stage,executable,physical):
    images,raw_images,rows=proof.image_binding.bind_images(executable,physical['symbols'])
    if stage=='nonblock_physical':
        proof.bind_nonblock_physical(images,physical)
        return
    proof.image_binding.bind_native(images,rows,physical['symbols'])
    proof.bind_original_objects(images,rows,physical['symbols'])
    proof.bind_fionbio_inventory(executable,images,rows)
    assert len(rows)==106
    if stage=='nonblock_inventory':return
    s=physical['symbols'];section=images[0]['sections']['.text'];start=s['syscall_callback']
    instructions=stack.decode(proof.image_binding.section_bytes(images[0],start,
        section['address']+section['size']-start),start,Path(shutil.which('objdump')).resolve())
    if stage=='nonblock_callback':
        capture=proof.capture_entry(instructions,s)
        proof.bind_callback(images,s,capture,instructions,proof.CALLBACK_KINDS[1],proof.TLS_KINDS[2])
        return
    assert stage=='nonblock_graph'
    graph,analyzer=proof.nonblock_native_bounds(instructions,rows[:105],s,224)
    peak=max(row['with_callback_debt_bytes'] for row in graph['exports'].values())
    proof.require(peak*3+4096<=262144,'syscall stack lacks the unchanged transitive-bound margin')


def nonblock_policy_reject(output,name,field,value):
    directory=output/name;directory.mkdir()
    original=proof.NONBLOCK_POLICY
    changed=json.loads(original.read_bytes());changed[field]=value
    target=directory/'policy.json';write_json(target,changed)
    try:
        proof.NONBLOCK_POLICY=target
        try:proof.load_policy()
        except stack.ProofError as error:reason=str(error)
        else:raise AssertionError(('changed NONBLOCK policy accepted',name))
    finally:proof.NONBLOCK_POLICY=original
    assert 'NONBLOCK proof policy differs' in reason
    result=dict(name=name,status='REJECT',stage='nonblock_policy',reason=reason,
        changed_images_executed=0,guest_executions=0,policy=stack.identity(target))
    write_json(directory/'result.json',result)
    return result


def nonblock_controls(executable,physical,baseline,output,controls,*,expected_exit_kind,
                      expected_callback_kind,expected_finish_kind,expected_stop_kind,expected_tls_kind):
    """44 new refusals; the full179 predecessor obligations run before these."""
    start=len(controls);s=physical['symbols'];parts=baseline['callback']['parts']
    options=dict(expected_callback_kind=expected_callback_kind,expected_finish_kind=expected_finish_kind,
        expected_stop_kind=expected_stop_kind,expected_tls_kind=expected_tls_kind)
    def reject_case(name,**kw):
        controls.append(reject(output,'nonblock-'+name,executable,physical,expected_exit_kind,
            **{**options,**kw}))
    def patch(name,address,before,after,stage='nonblock_callback',**kw):
        assert len(before)==len(after) and before!=after
        assert raw_at(executable,address,len(before))==before
        reject_case(name,patches=[(address,before,after)],stage=stage,**kw)
    def part_patch(name,key,offset,after,**kw):
        row=parts[key];raw=bytes.fromhex(row['hex'])
        patch(name,row['address']+offset,raw[offset:offset+len(after)],after,**kw)
    def displace(name,key,offset=3):
        raw=bytes.fromhex(parts[key]['hex'])
        part_patch(name,key,offset,struct.pack('<i',struct.unpack_from('<i',raw,offset)[0]+8))
    for phase in ('begin','end'):
        p='nonblock_'+phase
        part_patch(phase+'-slot-address-not-frame',p+'_raw',1,b'\x8d')
        displace(phase+'-raw-slot',p+'_raw')
        part_patch(phase+'-raw-length',p+'_raw_bytes',1,struct.pack('<I',168))
        displace(phase+'-context-root',p+'_context')
        part_patch(phase+'-context-length',p+'_context_bytes',1,struct.pack('<I',122879))
        displace(phase+'-call-target',p+'_call',1)
    part_patch('begin-status-narrowed','nonblock_begin_full_status_guard',0,b'\x90')
    part_patch('begin-status-reversed','nonblock_begin_full_status_guard',4,b'\x84')
    displace('begin-status-target','nonblock_begin_full_status_guard',5)
    part_patch('provider-status-not-u32','nonblock_bridge_u32_status',0,b'\x49')
    part_patch('provider-status-wrong-register','nonblock_bridge_u32_status',2,b'\xc8')
    terminal=baseline['callback']['terminal_compare'];raw=bytes.fromhex(terminal['hex'])
    assert raw==bytes.fromhex('48 83 f8 10')
    patch('terminal-end-status-narrowed',terminal['address'],b'\x48',b'\x90')
    branch=baseline['callback']['terminal_branch'];guard_at=branch['address']+len(bytes.fromhex(branch['hex']))
    guard=raw_at(executable,guard_at,9);assert guard[:5]==bytes.fromhex('48 85 c0 0f 85')
    patch('normal-end-status-narrowed',guard_at,b'\x48',b'\x90')
    patch('normal-end-status-reversed',guard_at+4,b'\x85',b'\x84')
    patch('normal-end-status-target',guard_at+5,guard[5:],
        struct.pack('<i',struct.unpack_from('<i',guard,5)[0]+1))
    assert len(controls)-start==21

    def side_shift(p):
        p['symbols']['nonblock_state']+=8;p['symbols']['nonblock_state_end']+=8
    reject_case('actual-sidecar-shifted',stage='nonblock_physical',
        symbols={'nonblock_state':s['nonblock_state']+8,'nonblock_state_end':s['nonblock_state_end']+8},
        physical_change=side_shift)
    reject_case('actual-sidecar-truncated',stage='nonblock_physical',
        symbols={'nonblock_state_end':s['nonblock_state_end']-8},
        physical_change=lambda p:p['symbols'].__setitem__('nonblock_state_end',s['nonblock_state_end']-8))
    reject_case('claimed-sidecar-mismatches-symbol',stage='nonblock_physical',
        physical_change=lambda p:p['symbols'].__setitem__('nonblock_state',s['nonblock_state']+8))
    def truncate_context(p):
        next(row for row in p['resident_roots'] if row['name']=='system_context')['bytes']=122879
    reject_case('resident-context-truncated',stage='nonblock_physical',physical_change=truncate_context)
    reject_case('original-usercopy-tail-overlap',stage='nonblock_physical',
        physical_change=lambda p:p['native_usercopy_regions'].append(dict(name='invalid-overlap',offset=119040,bytes=8)))
    def misalign_raw(p):
        p['symbols']['syscall_stack']+=8;p['symbols']['syscall_top']+=8
    reject_case('actual-raw-root-misaligned',stage='nonblock_physical',
        symbols={'syscall_stack':s['syscall_stack']+8,'syscall_top':s['syscall_top']+8},
        physical_change=misalign_raw)
    assert len(controls)-start==27

    def inventory_change(mutator):
        def change(value):
            receipt=value['fionbio_metadata_inventory'];path=Path(receipt['path'])
            data=json.loads(path.read_bytes());mutator(data);write_json(path,data)
            value['fionbio_metadata_inventory']=stack.identity(path)
        return change
    mutations=[
        ('kind-downgrade',lambda v:v.__setitem__('kind',proof.metadata_support.TLS_GET_KIND)),
        ('owner-omitted',lambda v:(v['object_paths'].pop(104),v['object_sha256'].pop(104))),
        ('owner-order-changed',lambda v:(v.__setitem__('object_paths',list(reversed(v['object_paths'][:105]))+v['object_paths'][105:]),
            v.__setitem__('object_sha256',list(reversed(v['object_sha256'][:105]))+v['object_sha256'][105:]))),
        ('undeclared-inventory-field',lambda v:v.__setitem__('accepted_unknown_tail',True)),
        ('owner-caller-hash',lambda v:v['nonblock']['caller'].__setitem__('object_sha256','0'*64)),
        ('owner-source-identity',lambda v:v['nonblock']['binding']['source'].__setitem__('sha256','0'*64)),
        ('owner-ABI-identity',lambda v:v['nonblock']['binding']['abi'].__setitem__('sha256','0'*64)),
    ]
    for name,mutator in mutations:
        reject_case('inventory-'+name,stage='nonblock_inventory',executable_change=inventory_change(mutator))
    assert len(controls)-start==34
    for name,field,value in (
        ('roots','roots',[160,122879]),('status-width','owner_status_bits',32),
        ('reservation','stack_bytes',524288),('owner-source','owner_source',dict(
            path='src/disk_init_nonblock.hepta',sha256='0'*64)),
        ('alternate-analyzer','only_original_ordinary_analyzer',False)):
        controls.append(nonblock_policy_reject(output,'nonblock-policy-'+name,field,value))
    assert len(controls)-start==39

    row=executable['executable_binding']['images'][0]['native'][104]
    assert set(row['exports'])==set(proof.NONBLOCK_EXPORTS)
    frame=internal=None
    for function in baseline['functions']:
        if not function.get('isolated_nonblock_analyzer') or not function['calls']:continue
        prefix=raw_at(executable,function['start'],11)
        if prefix[:7]!=bytes.fromhex('55 48 89 e5 48 81 ec'):continue
        old=struct.unpack_from('<I',prefix,7)[0]
        if not 0<old<86000 or old%16:continue
        if frame is None:frame=(function['start']+7,old)
        for call in function['calls']:
            raw=raw_at(executable,call['address'],5)
            assert row['text_base']<=call['target']<row['text_base']+row['text_bytes']
            if raw[0]==0xe8:internal=(function,call,raw);break
        if frame is not None and internal is not None:break
    assert frame is not None and internal is not None,'new real ordinary CFG controls unavailable'
    address,old=frame
    for name,value,reason in (('insufficient-margin',100000,'syscall stack lacks'),
        ('reservation-exhausted',262144,'stack extent exhausted'),('call-alignment',old+8,'unaligned native call')):
        patch('native-'+name,address,struct.pack('<I',old),struct.pack('<I',value),
            raw_objects=True,stage='nonblock_graph',reason=reason)
    function,call,raw=internal
    patch('native-recursion',call['address']+1,raw[1:],
        struct.pack('<i',function['start']-call['address']-5),
        raw_objects=True,stage='nonblock_graph',reason='recursive call graph')
    patch('native-indirect-call',call['address'],raw,bytes.fromhex('ff d0 90 90 90'),
        raw_objects=True,stage='nonblock_graph',reason='indirect or unsupported control transfer')
    assert len(controls)-start==44
    assert baseline['complete105_authenticated'] is True
    assert baseline['original104_prefix_reused_without_count_relaxation'] is True
    assert baseline['callback']['every_provider_return_reconciled_before_selection'] is True
    graph=baseline['nonblock_graph']
    assert graph['native_regions']==1 and graph['object_index']==104 and graph['total_native_objects']==105
    assert graph['unchanged_original_analyzer'] is True and graph['additional_privileged_allowlist'] is False
    for name in proof.NONBLOCK_EXPORTS:
        assert baseline['component_bounds'][name]==224+8+graph['exports'][name]['bytes']
    return 44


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
    refresh_fionbio_inventory(directory,executable,changed,raw_updates)
    write_json(directory/'patches.json',[dict(address=address,before=before.hex(),after=after.hex())
        for address,before,after in patches])
    write_json(directory/'symbol-changes.json',symbols or {})
    write_json(directory/'raw-object-updates.json',raw_updates)
    return changed


def reject(output,name,executable,physical,expected_kind,*,patches=(),both=True,raw_objects=False,
           physical_change=None,executable_change=None,symbols=None,stage='complete_proof',reason=None,
           expected_callback_kind=proof.CALLBACK_KINDS[1],expected_finish_kind=proof.FINISH_KINDS[1],
           expected_stop_kind=stack.STOP_KINDS[0],expected_tls_kind=proof.TLS_KINDS[0]):
    changed=changed_images(output,name,executable,patches,both=both,raw_objects=raw_objects,symbols=symbols)
    binding=copy.deepcopy(physical)
    if physical_change is not None:physical_change(binding)
    if executable_change is not None:executable_change(changed)
    directory=output/name
    write_json(directory/'executable.json',changed);write_json(directory/'physical-binding.json',binding)
    try:
        if stage in ('capture_entry','capture_return'):
            raw=Path(changed['linked']['path']).read_bytes();image=stack.elf(raw)
            text=image['sections']['.text'];start=binding['symbols']['syscall_callback']
            instructions=stack.decode(proof.image_binding.section_bytes(image,start,
                text['address']+text['size']-start),start,Path(shutil.which('objdump')).resolve())
            captured=proof.capture_entry(instructions,binding['symbols'])
            if stage=='capture_return':
                callback=proof.bind_callback([image],binding['symbols'],captured,instructions,expected_callback_kind,expected_tls_kind)
                finish=proof.bind_finish([image],binding['symbols'],captured,callback,expected_finish_kind)
                proof.capture_return(instructions,binding['symbols'],captured,finish)
        elif stage=='tls_callback':
            parsed=[stack.elf(Path(changed[key]['path']).read_bytes()) for key in ('linked','image')]
            proof.bind_tls_callback(parsed,binding['symbols'],expected_tls_kind)
        elif stage=='tls_physical':
            parsed=[stack.elf(Path(changed[key]['path']).read_bytes()) for key in ('linked','image')]
            proof.bind_physical(parsed,binding,expected_tls_kind)
        elif stage in ('fionbio_transport','fionbio_physical','fionbio_inventory','fionbio_graph','fionbio_tls_guard'):
            fionbio_stage(stage,changed,binding)
        elif stage in ('nonblock_callback','nonblock_physical','nonblock_inventory','nonblock_graph'):
            nonblock_stage(stage,changed,binding)
        elif stage in ('tls_graph','get_graph'):
            images,raw_images,rows=proof.image_binding.bind_images(changed,binding['symbols'])
            proof.image_binding.bind_native(images,rows,binding['symbols'])
            proof.bind_original_objects(images,rows,binding['symbols'])
            proof.bind_fionbio_inventory(changed,images,rows)
            assert len(rows)==106
            text=images[0]['sections']['.text'];start=binding['symbols']['syscall_callback']
            instructions=stack.decode(proof.image_binding.section_bytes(images[0],start,
                text['address']+text['size']-start),start,Path(shutil.which('objdump')).resolve())
            graph,tls_analyzer=proof.tls_native_bounds(instructions,rows[:104],binding['symbols'],224,expected_tls_kind)
            if stage=='get_graph':
                spans,names,bound=proof.image_binding.bind_native(images,rows,binding['symbols'])
                ordinary=stack.Analyzer(instructions,spans,binding['symbols'],-1,262144-224)
                for export_name in (proof.BRIDGE_EXPORT,proof.OBSERVER_EXPORT,proof.FINISH_EXPORT,proof.PUBLISHER_EXPORT):
                    ordinary.function(binding['symbols'][export_name])
                ordinary.function(binding['symbols']['fatal_status'],'boot')
                get_graph,_=proof.get_native_bounds(instructions,rows[:104],binding['symbols'],224,ordinary,tls_analyzer)
                peak=get_graph['with_callback_debt_bytes']
            else:
                peak=max(row['with_callback_debt_bytes'] for row in graph['exports'].values())
            proof.require(peak*3+4096<=262144,'syscall stack lacks the unchanged transitive-bound margin')
        else:
            assert stage=='complete_proof'
            proof.prove(changed,binding,expected_exit_kind=expected_kind,expected_callback_kind=expected_callback_kind,
                expected_finish_kind=expected_finish_kind,expected_stop_kind=expected_stop_kind,expected_tls_kind=expected_tls_kind)
    except (stack.ProofError,AssertionError) as error:
        observed=str(error)
        if reason is not None:
            acceptable=(reason,) if isinstance(reason,str) else tuple(reason)
            assert any(value in observed for value in acceptable),(name,acceptable,observed)
    else:
        raise AssertionError(('changed syscall-exit input was accepted',name,stage))
    result=dict(name=name,status='REJECT',stage=stage,reason=observed,
        expected_callback_kind=expected_callback_kind,expected_exit_kind=expected_kind,
        expected_finish_kind=expected_finish_kind,expected_stop_kind=expected_stop_kind,expected_tls_kind=expected_tls_kind,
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
    original=proof.baseline.POLICY
    changed=json.loads(original.read_bytes());changed[field]=value
    target=directory/'policy.json';write_json(target,changed)
    try:
        proof.baseline.POLICY=target
        try:
            proof.load_policy()
        except stack.ProofError as error:
            reason=str(error)
        else:raise AssertionError(('changed stack policy accepted',name))
    finally:proof.baseline.POLICY=original
    result=dict(name=name,status='REJECT',stage='policy',reason=reason,
        changed_images_executed=0,guest_executions=0,policy=stack.identity(target))
    write_json(directory/'result.json',result)
    return result


def tls_controls(executable,physical,baseline,output,controls,*,expected_exit_kind,
                 expected_callback_kind,expected_finish_kind,expected_stop_kind,
                 expected_tls_kind=proof.TLS_KINDS[1]):
    """Actual copied-byte and native-CFG controls beyond the preserved93."""
    start=len(controls);s=physical['symbols'];parts=baseline['callback']['tls_binding']['parts']
    options=dict(expected_callback_kind=expected_callback_kind,expected_finish_kind=expected_finish_kind,
        expected_stop_kind=expected_stop_kind,expected_tls_kind=expected_tls_kind)
    def reject_case(name,**kw):
        selected={**options,**kw}
        controls.append(reject(output,'tls-'+name,executable,physical,expected_exit_kind,**selected))
    def patch(name,part,offset,after,*,before=None,**kw):
        row=parts[part];raw=bytes.fromhex(row['hex']);address=row['address']+offset
        before=raw[offset:offset+len(after)] if before is None else before
        assert raw_at(executable,address,len(before))==before
        reject_case(name,patches=[(address,before,after)],stage='tls_callback',**kw)
    for stem in ('tls_active_gs','tls_authorize','tls_frame'):
        row=parts[stem+'_call'];raw=bytes.fromhex(row['hex'])
        patch(stem+'-mid-function',stem+'_call',1,struct.pack('<i',struct.unpack_from('<i',raw,1)[0]+1))
    patch('observed-gs-narrowed','observed_active_gs',0,b'\x41')
    patch('observed-gs-wrong-register','observed_active_gs',2,b'\xc8')
    for name in ('authorize_root','authorize_process','expected_active_gs'):
        raw=bytes.fromhex(parts[name]['hex'])
        patch(name+'-displaced',name,3,struct.pack('<i',struct.unpack_from('<i',raw,3)[0]+8))
    for name,value in (('authorize_root_length',1023),('authorize_process_length',31)):
        patch(name+'-changed',name,1,struct.pack('<I',value))
    patch('authorize-status-narrowed','authorize_status_guard',0,b'\x90')
    patch('authorize-status-reversed','authorize_status_guard',4,b'\x84')
    raw=bytes.fromhex(parts['authorize_status_guard']['hex'])
    patch('authorize-status-wrong-target','authorize_status_guard',5,struct.pack('<i',struct.unpack_from('<i',raw,5)[0]+1))
    patch('captured-slot-address-instead-of-pointer','frame_root',1,b'\x8d')
    for name in ('frame_root','frame_tls_root'):
        raw=bytes.fromhex(parts[name]['hex'])
        patch(name+'-displaced',name,3,struct.pack('<i',struct.unpack_from('<i',raw,3)[0]+8))
    for name,value in (('frame_length',168),('frame_tls_length',1025)):
        patch(name+'-changed',name,1,struct.pack('<I',value))
    patch('frame-status-narrowed','frame_full_status',0,b'\x90')
    raw=bytes.fromhex(parts['frame_handled_finish']['hex'])
    opbytes=1 if len(raw)==2 else 2
    assert len(raw) in (2,6)
    patch('handled-branch-reversed','frame_handled_finish',opbytes-1,bytes([raw[opbytes-1]^1]))
    displacement=int.from_bytes(raw[opbytes:],'little',signed=True)
    patch('handled-branch-wrong-target','frame_handled_finish',opbytes,
        (displacement+1).to_bytes(len(raw)-opbytes,'little',signed=True))
    patch('unhandled-status-narrowed','frame_unhandled_compare',0,b'\x90')
    patch('unhandled-status-two','frame_unhandled_compare',3,b'\x02')
    patch('other-status-branch-reversed','frame_other_status_fatal',1,b'\x84')
    raw=bytes.fromhex(parts['frame_other_status_fatal']['hex'])
    patch('other-status-wrong-target','frame_other_status_fatal',2,struct.pack('<i',struct.unpack_from('<i',raw,2)[0]+1))
    assert len(controls)-start==25
    reject_case('claimed-root-mismatches-actual-symbol',
        physical_change=lambda p:p['symbols'].__setitem__('tls_context',s['tls_context']+16))
    def resident(p,field,value):
        row=next(row for row in p['resident_roots'] if row['name']=='tls_context');row[field]=value
    reject_case('resident-root-truncated',stage='tls_physical',physical_change=lambda p:resident(p,'bytes',1016))
    reject_case('resident-root-readonly',stage='tls_physical',physical_change=lambda p:resident(p,'kind','readonly'))
    for stem,extent in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        def overlap(p,stem=stem,extent=extent):
            p['symbols'][stem+'_stack']=s['tls_context'];p['symbols'][stem+'_top']=s['tls_context']+extent
        reject_case('resident-root-overlaps-'+stem,stage='tls_physical',physical_change=overlap)
    reject_case('legacy-mode-cannot-hide-current-path',expected_tls_kind=proof.TLS_KINDS[0])
    for label,field,value in (('source-pin','tls_source_sha256','0'*64),
            ('analyzer-pin','tls_analyzer_sha256','0'*64),('transport-shape','tls_transports',{})):
        controls.append(policy_reject(output,'tls-policy-'+label,field,value))
    assert len(controls)-start==36
    graph=baseline['tls_graph'];frame=internal=None
    rows=executable['executable_binding']['images'][0]['native']
    for function in graph['functions']:
        if not function['calls']:continue
        prefix=raw_at(executable,function['start'],11)
        if prefix[:7]!=bytes.fromhex('55 48 89 e5 48 81 ec'):continue
        old=struct.unpack_from('<I',prefix,7)[0]
        if not (0<old<86000 and old%16==0):continue
        if frame is None:frame=(function['start']+7,old)
        owners=[row for row in rows if row['text_base']<=function['start']<row['text_base']+row['text_bytes']]
        assert len(owners)==1;row=owners[0];external={r['offset'] for r in row['relocations']}
        for call in function['calls']:
            if call['address']+1-row['text_base'] in external:continue
            raw=raw_at(executable,call['address'],5)
            if raw[0]==0xe8:internal=(function,call,raw);break
        if frame is not None and internal is not None:break
    assert frame is not None and internal is not None
    address,old=frame
    for name,value,reason in (('insufficient-margin',100000,'syscall stack lacks'),
        ('exhausted-reservation',262144,'stack extent exhausted'),('call-alignment',old+8,'unaligned native call')):
        reject_case('native-'+name,patches=[(address,struct.pack('<I',old),struct.pack('<I',value))],
            raw_objects=True,stage='tls_graph',reason=reason)
    function,call,raw=internal
    reject_case('native-recursion',patches=[(call['address']+1,raw[1:],
        struct.pack('<i',function['start']-call['address']-5))],raw_objects=True,stage='tls_graph',reason='recursive call graph')
    reject_case('native-indirect-call',patches=[(call['address'],raw,bytes.fromhex('ff d0 90 90 90'))],
        raw_objects=True,stage='tls_graph',reason='indirect or unsupported control transfer')
    assert len(controls)-start==41
    return 41



def get_controls(executable,physical,baseline,output,controls,*,expected_exit_kind,
                 expected_callback_kind,expected_finish_kind,expected_stop_kind):
    """Exercise both GET transports and the actual closed native caller graph."""
    start=len(controls);parts=baseline['callback']['tls_binding']['parts']
    options=dict(expected_callback_kind=expected_callback_kind,expected_finish_kind=expected_finish_kind,
        expected_stop_kind=expected_stop_kind,expected_tls_kind=proof.TLS_KINDS[2])
    def reject_case(name,**kw):
        controls.append(reject(output,'get-'+name,executable,physical,expected_exit_kind,**{**options,**kw}))
    def patch(name,part,offset,after,**kw):
        row=parts[part];raw=bytes.fromhex(row['hex']);before=raw[offset:offset+len(after)]
        assert len(before)==len(after) and before!=after
        address=row['address']+offset
        assert raw_at(executable,address,len(before))==before
        reject_case(name,patches=[(address,before,after)],stage='tls_callback',**kw)
    def displace(name,part,offset=3):
        raw=bytes.fromhex(parts[part]['hex'])
        patch(name,part,offset,struct.pack('<i',struct.unpack_from('<i',raw,offset)[0]+8))
    def branch(name,part):
        raw=bytes.fromhex(parts[part]['hex']);assert len(raw) in (2,6)
        n=1 if len(raw)==2 else 2
        patch(name+'-reversed',part,n-1,bytes([raw[n-1]^1]))
        delta=int.from_bytes(raw[n:],'little',signed=True)
        patch(name+'-target',part,n,(delta+1).to_bytes(len(raw)-n,'little',signed=True))
    branch('delegate-branch','frame_unhandled_bridge')
    for stem,value in (('owned',3),('legacy',2)):
        name='frame_get_'+stem+'_compare'
        patch(stem+'-code-narrowed',name,0,b'\x90')
        patch(stem+'-code-swapped',name,3,bytes([value]))
    branch('owned-branch','frame_get_owned_branch')
    assert len(controls)-start==8
    for stem,size in (('legacy',8192),('owned',122880)):
        p='tls_get_'+stem
        patch(stem+'-captured-address-instead-of-pointer',p+'_frame',1,b'\x8d')
        displace(stem+'-captured-slot',p+'_frame')
        patch(stem+'-raw-size',p+'_frame_bytes',1,struct.pack('<I',168))
        displace(stem+'-tls-root',p+'_tls')
        patch(stem+'-tls-size',p+'_tls_bytes',1,struct.pack('<I',1023))
        displace(stem+'-work-root',p+'_work')
        patch(stem+'-work-size',p+'_work_bytes',2,struct.pack('<I',size-1))
        patch(stem+'-work-register',p+'_work',2,b'\x0d')
        displace(stem+'-call-target',p+'_call',1)
        patch(stem+'-status-narrowed',p+'_status_guard',0,b'\x90')
        patch(stem+'-status-reversed',p+'_status_guard',4,b'\x84')
        displace(stem+'-status-target',p+'_status_guard',5)
        patch(stem+'-finish-deleted',p+'_handled_finish',0,b'\x90')
        raw=bytes.fromhex(parts[p+'_handled_finish']['hex'])
        assert (len(raw),raw[0])==(5,0xe9)  # Both exact106 continuations are near JMP.
        delta=int.from_bytes(raw[1:],'little',signed=True)
        patch(stem+'-finish-target',p+'_handled_finish',1,
            (delta+1).to_bytes(len(raw)-1,'little',signed=True))
    assert len(controls)-start==36
    reject_case('SET-only-mode-cannot-hide-copyout',expected_tls_kind=proof.TLS_KINDS[1])
    for label,field,value in (('source-pin','tls_get_source_sha256','0'*64),
            ('transport','tls_get_transports',{}),('shared-graph','tls_get_graph',{})):
        controls.append(policy_reject(output,'get-policy-'+label,field,value))
    assert len(controls)-start==40
    graph=baseline['get_graph']
    rows=executable['executable_binding']['images'][0]['native']
    caller=[row for row in rows if set(row['exports'])=={proof.GET_EXPORT}]
    assert len(caller)==1;row=caller[0]
    internal=frame=None
    for function in graph['functions']:
        if not row['text_base']<=function['start']<row['text_base']+row['text_bytes']:continue
        if not function['calls']:continue
        prefix=raw_at(executable,function['start'],11)
        if prefix[:7]!=bytes.fromhex('55 48 89 e5 48 81 ec'):continue
        old=struct.unpack_from('<I',prefix,7)[0]
        if not 0<old<86000 or old%16:continue
        if frame is None:frame=(function['start']+7,old)
        external={rel['offset'] for rel in row['relocations']}
        for call in function['calls']:
            if call['address']+1-row['text_base'] in external:continue
            raw=raw_at(executable,call['address'],5)
            if raw[0]==0xe8:internal=(function,call,raw);break
        if frame is not None and internal is not None:break
    assert frame is not None and internal is not None
    address,old=frame
    for name,value,reason in (('insufficient-margin',100000,'syscall stack lacks'),
            ('exhausted-reservation',262144,'stack extent exhausted'),
            ('call-alignment',old+8,'unaligned native call')):
        reject_case('native-'+name,patches=[(address,struct.pack('<I',old),struct.pack('<I',value))],
            raw_objects=True,stage='get_graph',reason=reason)
    function,call,raw=internal
    reject_case('native-recursion',patches=[(call['address']+1,raw[1:],
        struct.pack('<i',function['start']-call['address']-5))],
        raw_objects=True,stage='get_graph',reason='recursive call graph')
    reject_case('native-indirect-call',patches=[(call['address'],raw,bytes.fromhex('ff d0 90 90 90'))],
        raw_objects=True,stage='get_graph',reason='indirect or unsupported control transfer')
    assert len(controls)-start==45
    return 45



def assert_fionbio_baseline(baseline,executable,physical):
    assert baseline['schema']=='heptakernel.disk-init-fionbio-syscall-exit-stack-proof.v1'
    assert baseline['complete106_authenticated'] is True
    assert baseline['complete105_authenticated'] is True
    assert baseline['original105_prefix_reused_without_count_relaxation'] is True
    assert baseline['original104_prefix_reused_without_count_relaxation'] is True
    assert baseline['new_privileged_instruction_allowlist'] is False
    assert baseline['native_regions']==106
    assert len(baseline['complete_raw_object_binding'])==106
    assert all(len(image['native'])==106 for image in executable['executable_binding']['images'])
    rows=executable['executable_binding']['images'][0]['native']
    assert set(rows[104]['exports'])==set(proof.NONBLOCK_EXPORTS)
    assert set(rows[105]['exports'])==set(proof.FIONBIO_EXPORTS)
    assert baseline['nonblock_graph']['object_index']==104
    assert baseline['nonblock_graph']['total_native_objects']==105
    assert baseline['fionbio_kind']==proof.FIONBIO_KIND=='hia-fionbio-nonblock-frame-v2'
    assert set(baseline['fionbio_entries'])==set(proof.FIONBIO_EXPORTS)
    for name,row in baseline['fionbio_entries'].items():
        assert row['return_sites']>0
        assert row['with_callback_debt_bytes']==224+8+row['bytes']
        assert baseline['component_bounds'][name]==row['with_callback_debt_bytes']
    binding=baseline['fionbio_complete_inventory_binding']
    assert binding['input']==executable['fionbio_metadata_inventory']
    assert binding['all106_objects_bound'] is True
    assert binding['all105_prefix_objects_preserved_in_order'] is True
    assert binding['full_section_tails_bound'] is True
    selected=baseline['fionbio_physical_binding']
    assert selected['views']==physical['native_fionbio_views']
    assert selected['legacy_user_range']==[0x600000,0x602000]
    assert selected['last_complete_int']==0x601ffc and selected['argument_bytes']==4
    assert selected['pairwise_disjoint'] is True
    transport=baseline['fionbio_transport_binding']
    assert transport['bytes']==172 and transport['provider_roots']==[160,8192,122880]
    assert transport['original_provider_roots']==[160,4096,122880]
    assert transport['private_decline_u32']==0xffffffa1
    assert transport['private_decline_only_delegation'] is True
    assert transport['raw_frame_reloaded_before_each_call'] is True
    assert transport['all_argument_roots_reloaded'] is True
    assert transport['successful_begin_always_reconciled'] is True
    assert transport['all_provider_returns_reconciled_before_selection'] is True
    assert transport['begin_status_bits']==transport['end_status_bits']==64
    assert transport['provider_status_bits']==32 and transport['added_stack_saves']==0
    assert [image['bits'] for image in transport['images']]==[64,32]
    s=physical['symbols'];tls=baseline['callback']['tls_binding']['parts']
    assert s['tls_frame_guard_return']-s['tls_frame_call_return']==35
    assert bytes.fromhex(tls['frame_unhandled_bridge']['hex'])[:2]==bytes.fromhex('0f84')
    assert len(bytes.fromhex(tls['frame_unhandled_bridge']['hex']))==6
    for stem in ('legacy','owned'):
        raw=bytes.fromhex(tls['tls_get_'+stem+'_handled_finish']['hex'])
        assert len(raw)==5 and raw[0]==0xe9


def fionbio_stage(stage,executable,physical):
    s=physical['symbols']
    images,raw_images,rows=proof.image_binding.bind_images(executable,s)
    if stage=='fionbio_physical':
        proof.bind_fionbio_physical(images,physical)
        return
    if stage=='fionbio_transport':
        proof.fionbio_transport.bind_callback(executable['linked']['path'],
            executable['image']['path'],s,stack.elf)
        return
    if stage=='fionbio_tls_guard':
        proof.bind_tls_callback(images,s,proof.TLS_KINDS[2])
        return
    spans,names,bound=proof.image_binding.bind_native(images,rows,s)
    proof.bind_original_objects(images,rows,s)
    proof.bind_fionbio_inventory(executable,images,rows)
    assert len(rows)==106
    if stage=='fionbio_inventory':return
    assert stage=='fionbio_graph'
    section=images[0]['sections']['.text'];start=s['syscall_callback']
    instructions=stack.decode(proof.image_binding.section_bytes(images[0],start,
        section['address']+section['size']-start),start,Path(shutil.which('objdump')).resolve())
    analyzer=stack.Analyzer(instructions,spans,s,-1,262144-224)
    functions=[analyzer.function(s[name]) for name in proof.FIONBIO_EXPORTS]
    assert all(row['return_sites']>0 for row in functions)
    peak=max(224+8+row['bytes'] for row in functions)
    proof.require(peak*3+4096<=262144,'syscall stack lacks the unchanged transitive-bound margin')


def fionbio_policy_reject(output,name,field,value):
    directory=output/name;directory.mkdir()
    original=proof.FIONBIO_POLICY
    changed=json.loads(original.read_bytes());changed[field]=value
    target=directory/'policy.json';write_json(target,changed)
    try:
        proof.FIONBIO_POLICY=target
        try:proof.load_policy()
        except stack.ProofError as error:reason=str(error)
        else:raise AssertionError(('changed FIONBIO policy accepted',name))
    finally:proof.FIONBIO_POLICY=original
    assert 'FIONBIO stack policy differs' in reason
    result=dict(name=name,status='REJECT',stage='fionbio_policy',reason=reason,
        changed_images_executed=0,guest_executions=0,policy=stack.identity(target))
    write_json(directory/'result.json',result)
    return result


def fionbio_controls(executable,physical,baseline,output,controls,*,expected_exit_kind,
                     expected_callback_kind,expected_finish_kind,expected_stop_kind,expected_tls_kind):
    """55 concrete mutations after the unchanged223 predecessor obligations."""
    start=len(controls);s=physical['symbols'];parts=baseline['callback']['parts']
    options=dict(expected_callback_kind=expected_callback_kind,expected_finish_kind=expected_finish_kind,
        expected_stop_kind=expected_stop_kind,expected_tls_kind=expected_tls_kind)
    def reject_case(name,**kw):
        controls.append(reject(output,'fionbio-'+name,executable,physical,expected_exit_kind,
            **{**options,**kw}))
    def patch(name,address,before,after,*,stage='fionbio_transport',**kw):
        assert len(before)==len(after) and before!=after
        assert raw_at(executable,address,len(before))==before
        reject_case(name,patches=[(address,before,after)],stage=stage,**kw)
    def part_patch(name,key,offset,after,**kw):
        part=parts[key];raw=bytes.fromhex(part['hex'])
        patch(name,part['address']+offset,raw[offset:offset+len(after)],after,**kw)
    def displace(name,key,offset=3,amount=8,**kw):
        raw=bytes.fromhex(parts[key]['hex'])
        part_patch(name,key,offset,struct.pack('<i',struct.unpack_from('<i',raw,offset)[0]+amount),**kw)
    part_patch('raw-slot-address-not-pointer','fionbio_raw',1,b'\x8d')
    displace('raw-slot-displaced','fionbio_raw')
    part_patch('raw-pointer-narrowed','fionbio_raw',0,b'\x40')
    part_patch('raw-root-length','fionbio_raw_bytes',1,struct.pack('<I',168))
    displace('legacy-backing-displaced','fionbio_legacy_backing',amount=4096)
    part_patch('legacy-backing-dereferenced','fionbio_legacy_backing',1,b'\x8b')
    part_patch('legacy-window-truncated-to-one-page','fionbio_legacy_bytes',1,struct.pack('<I',4096))
    part_patch('legacy-backing-wrong-register','fionbio_legacy_backing',2,b'\x1d')
    displace('context-root-displaced','fionbio_context')
    part_patch('context-length','fionbio_context_bytes',2,struct.pack('<I',122879))
    part_patch('context-root-wrong-register','fionbio_context',2,b'\x0d')
    displace('call-mid-function','fionbio_call',offset=1,amount=1)
    part_patch('call-original-provider','fionbio_call',1,
        struct.pack('<i',s[proof.BRIDGE_EXPORT]-s['fionbio_call_return']))
    part_patch('private-decline-value','fionbio_private_u32_decline',2,b'\x01')
    part_patch('private-decline-wrong-register','fionbio_private_u32_decline',1,b'\xf9')
    part_patch('handled-branch-reversed','fionbio_handled_to_reconcile',0,b'\x74')
    row=parts['fionbio_handled_to_reconcile'];raw=bytes.fromhex(row['hex'])
    assert len(raw)==2 and raw[0]==0x75
    part_patch('handled-target-mid-reconcile','fionbio_handled_to_reconcile',1,
        struct.pack('<b',struct.unpack('<b',raw[1:])[0]+1))
    part_patch('handled-bypasses-reconcile','fionbio_handled_to_reconcile',1,
        struct.pack('<b',s['callback_finish_arguments_site']-row['address']-2))
    part_patch('fallback-frame-address-not-pointer','bridge_frame',1,b'\x8d')
    displace('fallback-frame-slot-displaced','bridge_frame')
    assert len(controls)-start==20

    tls=baseline['callback']['tls_binding']['parts']
    row=tls['frame_unhandled_bridge'];raw=bytes.fromhex(row['hex'])
    assert len(raw)==6 and raw[:2]==bytes.fromhex('0f84')
    patch('delegate-near-JE-replaced-by-short',row['address'],raw,
        bytes.fromhex('74 00 90 90 90 90'),stage='fionbio_tls_guard')
    patch('delegate-skips-nonblock-begin',row['address']+2,raw[2:],
        struct.pack('<i',s['fionbio_arguments_site']-row['address']-6),stage='fionbio_tls_guard')
    reject_case('old31-byte-TLS-frontier',stage='fionbio_tls_guard',
        symbols={'tls_frame_guard_return':s['tls_frame_guard_return']-4},
        physical_change=lambda p:p['symbols'].__setitem__('tls_frame_guard_return',s['tls_frame_guard_return']-4))
    row=tls['tls_get_owned_handled_finish'];raw=bytes.fromhex(row['hex'])
    assert len(raw)==5 and raw[0]==0xe9
    patch('owned-GET-near-JMP-replaced-by-short',row['address'],raw,
        bytes.fromhex('eb 00 90 90 90'),stage='fionbio_tls_guard')
    assert len(controls)-start==24

    def view(p,name,field,value):
        row=next(row for row in p['native_fionbio_views'] if row['name']==name);row[field]=value
    reject_case('physical-raw-length',stage='fionbio_physical',
        physical_change=lambda p:view(p,'raw','bytes',168))
    reject_case('physical-legacy-one-page',stage='fionbio_physical',
        physical_change=lambda p:view(p,'legacy','bytes',4096))
    reject_case('physical-legacy-base',stage='fionbio_physical',
        physical_change=lambda p:view(p,'legacy','address',s['user_first']+4096))
    reject_case('physical-context-length',stage='fionbio_physical',
        physical_change=lambda p:view(p,'context','bytes',122879))
    def truncate_resident(p):
        next(row for row in p['resident_roots'] if row['name']=='user_first')['bytes']=4096
    reject_case('physical-resident-window-truncated',stage='fionbio_physical',physical_change=truncate_resident)
    reject_case('physical-second-page-not-contiguous',stage='fionbio_physical',
        symbols={'user_second':s['user_second']+4096},
        physical_change=lambda p:p['symbols'].__setitem__('user_second',s['user_second']+4096))
    reject_case('physical-raw-capture-shifted',stage='fionbio_physical',
        physical_change=lambda p:view(p,'raw','derived_capture_address',s['syscall_top']-160+8))
    def alias_legacy(p):
        p['symbols']['user_first']=s['system_context']
        p['symbols']['user_second']=s['system_context']+4096
        resident=next(row for row in p['resident_roots'] if row['name']=='user_first')
        resident.update(start=s['system_context'],end=s['system_context']+8192,bytes=8192)
        view(p,'legacy','address',s['system_context'])
    reject_case('physical-legacy-aliases-context',stage='fionbio_physical',
        symbols={'user_first':s['system_context'],'user_second':s['system_context']+4096},
        physical_change=alias_legacy,reason='FIONBIO admitted roots physically alias')
    assert len(controls)-start==32

    def inventory_change(mutator):
        def change(value):
            receipt=value['fionbio_metadata_inventory'];path=Path(receipt['path'])
            data=json.loads(path.read_bytes());mutator(data);write_json(path,data)
            value['fionbio_metadata_inventory']=stack.identity(path)
        return change
    def reorder_tail(value):
        for field in ('object_paths','object_sha256'):
            value[field][104],value[field][105]=value[field][105],value[field][104]
    def frame_record(value):
        return next(row for row in value['fionbio']['native']['contract']['records']
            if row['kind']==2 and row['name']==proof.FIONBIO_EXPORTS[0])
    mutations=[
        ('kind-downgrade105',lambda v:v.__setitem__('kind',proof.metadata_support.NONBLOCK_KIND)),
        ('tail-object-omitted',lambda v:(v['object_paths'].pop(105),v['object_sha256'].pop(105))),
        ('typed-owner-omitted',lambda v:v.pop('fionbio')),
        ('tail-object-duplicated',lambda v:(v['object_paths'].append(v['object_paths'][105]),v['object_sha256'].append(v['object_sha256'][105]))),
        ('exact-tail-order',reorder_tail),
        ('undeclared-field',lambda v:v.__setitem__('accepted_unknown_tail',True)),
        ('caller-object-hash',lambda v:v['fionbio']['native'].__setitem__('object_sha256','0'*64)),
        ('source-identity',lambda v:v['fionbio']['binding']['source'].__setitem__('sha256','0'*64)),
        ('ABI-identity',lambda v:v['fionbio']['binding']['abi'].__setitem__('sha256','0'*64)),
        ('frame-root-type',lambda v:frame_record(v).__setitem__('parameters',[6,7,7])),
        ('frame-effects-widened',lambda v:frame_record(v).__setitem__('effects',31)),
    ]
    assert len(mutations)==11
    for name,mutator in mutations:
        reject_case('inventory-'+name,stage='fionbio_inventory',executable_change=inventory_change(mutator))
    assert len(controls)-start==43
    for name,field,value in (
        ('roots','roots',[160,4096,122880]),
        ('private-decline','private_decline_u32',1),
        ('provider-width','provider_status_bits',64),
        ('reservation','stack_bytes',524288),
        ('privileged-allowlist','no_new_privileged_instruction_allowlist',False),
        ('owner-index','new_object_index',104),
        ('source','fionbio_source',dict(path='src/disk_init_fionbio.hepta',git_blob='0'*40))):
        controls.append(fionbio_policy_reject(output,'fionbio-policy-'+name,field,value))
    assert len(controls)-start==50

    row=executable['executable_binding']['images'][0]['native'][105]
    assert set(row['exports'])==set(proof.FIONBIO_EXPORTS)
    external={rel['offset'] for rel in row['relocations']}
    frame=internal=None
    for function in baseline['functions']:
        if not row['text_base']<=function['start']<row['text_base']+row['text_bytes']:continue
        if not function['calls']:continue
        prefix=raw_at(executable,function['start'],11)
        if prefix[:7]!=bytes.fromhex('55 48 89 e5 48 81 ec'):continue
        old=struct.unpack_from('<I',prefix,7)[0]
        if not 0<old<86000 or old%16:continue
        if frame is None:frame=(function['start']+7,old)
        for call in function['calls']:
            if call['address']+1-row['text_base'] in external:continue
            if not row['text_base']<=call['target']<row['text_base']+row['text_bytes']:continue
            raw=raw_at(executable,call['address'],5)
            if raw[0]==0xe8:internal=(function,call,raw);break
        if frame is not None and internal is not None:break
    assert frame is not None and internal is not None,'actual FIONBIO CFG controls unavailable'
    address,old=frame
    for name,value,reason in (
        ('insufficient-margin',100000,'syscall stack lacks'),
        ('reservation-exhausted',262144,'stack extent exhausted'),
        ('call-alignment',old+8,'unaligned native call')):
        patch('native-'+name,address,struct.pack('<I',old),struct.pack('<I',value),
            raw_objects=True,stage='fionbio_graph',reason=reason)
    function,call,raw=internal
    patch('native-recursion',call['address']+1,raw[1:],
        struct.pack('<i',function['start']-call['address']-5),
        raw_objects=True,stage='fionbio_graph',reason='recursive call graph')
    patch('native-indirect-call',call['address'],raw,bytes.fromhex('ff d0 90 90 90'),
        raw_objects=True,stage='fionbio_graph',reason='indirect or unsupported control transfer')
    assert len(controls)-start==55
    assert all(row['name'].startswith('fionbio-') for row in controls[start:])
    return 55


def run_controls(runtime_report,output,*,expected_exit_kind=proof.KINDS[1],
                 expected_callback_kind=proof.CALLBACK_KINDS[1],expected_finish_kind=proof.FINISH_KINDS[1],
                 expected_stop_kind=stack.STOP_KINDS[1],expected_tls_kind=proof.TLS_KINDS[2]):
    """Full-runtime entry used by the original102 matrix."""
    return _campaign(runtime_report,output,expected_exit_kind=expected_exit_kind,
        expected_callback_kind=expected_callback_kind,expected_finish_kind=expected_finish_kind,
        expected_stop_kind=expected_stop_kind,expected_tls_kind=expected_tls_kind)


def run_image_controls(executable,physical,output):
    """Authenticate and mutate actual images without claiming runtime admission."""
    return _campaign(None,output,image_components=dict(executable=executable,physical_binding=physical),
        expected_exit_kind=proof.KINDS[1],expected_callback_kind=proof.CALLBACK_KINDS[1],
        expected_finish_kind=proof.FINISH_KINDS[1],expected_stop_kind=stack.STOP_KINDS[1],
        expected_tls_kind=proof.TLS_KINDS[2])


def _campaign(runtime_report,output,*,image_components=None,expected_exit_kind=proof.KINDS[1],
                 expected_callback_kind=proof.CALLBACK_KINDS[1],expected_finish_kind=proof.FINISH_KINDS[1],
                 expected_stop_kind=stack.STOP_KINDS[1],expected_tls_kind=proof.TLS_KINDS[2]):
    runtime_report=Path(runtime_report).resolve() if runtime_report is not None else None
    assert (runtime_report is None)==(image_components is not None)
    output=Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        full_linux_acceptance='HOLD',guest_executions=0,changed_images_executed=0,
        irq_or_nested_entry_qualified=False,ordinary_user_return_qualified=False)
    try:
        if image_components is None:
            original_report=runtime_report.read_bytes()
            built=runtime.verify_runtime(runtime_report)
            executable,physical=built['executable'],built['physical_binding']
            native_calls=built['native_call_binding']
        else:
            assert set(image_components)=={'executable','physical_binding'}
            original_report=None
            executable=copy.deepcopy(image_components['executable'])
            physical=copy.deepcopy(image_components['physical_binding'])
            native_calls=runtime.call_binding(executable['linked']['path'],
                executable['image']['path'],physical['symbols'])
        assert runtime.call_binding(executable['linked']['path'],
            executable['image']['path'],physical['symbols'])==native_calls
        preserved_bytes=PRESERVED_CONTROL_SOURCE.read_bytes()
        assert hashlib.sha1(b'blob '+str(len(preserved_bytes)).encode()+b'\0'+preserved_bytes).hexdigest()==PRESERVED_CONTROL_GIT_BLOB
        result.update(complete_runtime_verification_performed=runtime_report is not None,
            static_image_campaign_only=runtime_report is None,
            preserved_control_source=stack.identity(PRESERVED_CONTROL_SOURCE),
            preserved_control_source_git_blob=PRESERVED_CONTROL_GIT_BLOB,
            source_roots={name:str(path) for name,path in source_roots().items()})
        assert expected_exit_kind==proof.KINDS[1] and expected_callback_kind==proof.CALLBACK_KINDS[1]
        assert expected_finish_kind==proof.FINISH_KINDS[1] and expected_stop_kind==stack.STOP_KINDS[1]
        assert expected_tls_kind==proof.TLS_KINDS[2]
        s=physical['symbols']
        actual_calls=Counter(row['target_symbol'] for row in native_calls.values())
        assert actual_calls==Counter(runtime.CALLS.values())
        assert sum(actual_calls.values())==44 and len(actual_calls)==34
        assert actual_calls.pop(runtime.native.EXPORTS['fionbio_frame'])==1
        assert {name for name,row in native_calls.items()
            if row['target_symbol']==runtime.native.EXPORTS['fionbio_frame']}=={'fionbio'}
        assert sum(actual_calls.values())==43 and len(actual_calls)==33
        for name in proof.NONBLOCK_EXPORTS:assert actual_calls.pop(name)==1
        assert sum(actual_calls.values())==41 and len(actual_calls)==31
        assert actual_calls[runtime.native.EXPORTS['tls_get_copyout']]==2
        assert {name for name,row in native_calls.items()
            if row['target_symbol']==runtime.native.EXPORTS['tls_get_copyout']}=={'tls_get_legacy','tls_get_owned'}
        assert actual_calls[runtime.native.EXPORTS['boot_progress']]==4
        assert actual_calls[runtime.native.EXPORTS['boot_observe']]==7
        assert all(value==1 for name,value in actual_calls.items() if name not in
            {runtime.native.EXPORTS[k] for k in ('tls_get_copyout','boot_progress','boot_observe')})
        result['runtime_report']=stack.identity(runtime_report) if runtime_report is not None else None
        inputs={source_label(path):stack.identity(path) for path in source_paths()}
        assert len(inputs)==len(source_paths())
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(row['path']).read_bytes();assert stack.sha(raw)==row['sha256'];target.write_bytes(raw)
        tools=dict(objdump=stack.identity(Path(shutil.which('objdump')).resolve()),
                   python=stack.identity(Path(sys.executable).resolve()))
        baseline=proof.prove(executable,physical,expected_exit_kind=expected_exit_kind,
            expected_callback_kind=expected_callback_kind,expected_finish_kind=expected_finish_kind,
            expected_stop_kind=expected_stop_kind,expected_tls_kind=expected_tls_kind)
        assert_fionbio_baseline(baseline,executable,physical)
        write_json(output/'proof.json',baseline)
        assert baseline['status']=='PASS' and baseline['actual_exit_kind']==expected_exit_kind
        assert baseline['actual_callback_kind']==expected_callback_kind
        assert baseline['actual_finish_kind']==expected_finish_kind
        assert baseline['fatal_path_kind']==expected_stop_kind
        assert baseline['actual_tls_kind']==expected_tls_kind
        assert baseline['required_fault_capture_kind']==proof.FAULT_CAPTURE_KIND=='hia-fault-publish-v1'
        added_observer_controls=9 if expected_callback_kind==proof.CALLBACK_KINDS[1] else 0
        added_finish_controls=15 if expected_finish_kind==proof.FINISH_KINDS[1] else 5
        added_native_return_controls=7
        preserved_controls=49+added_observer_controls+added_finish_controls+added_native_return_controls
        expected_controls=preserved_controls+(13 if expected_stop_kind==stack.STOP_KINDS[1] else 0)
        preserved_pre_tls_controls=expected_controls
        if expected_tls_kind in proof.TLS_KINDS[1:]:expected_controls+=41
        if expected_tls_kind==proof.TLS_KINDS[2]:expected_controls+=45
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
            options.setdefault('expected_finish_kind',expected_finish_kind)
            options.setdefault('expected_stop_kind',expected_stop_kind)
            options.setdefault('expected_tls_kind',expected_tls_kind)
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
        patch('exit-selector-status-changed',comparison['address']+3,b'\x11',before=b'\x10')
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
        assert len(controls)==48+added_observer_controls
        finish_parts=baseline['finish_binding']['parts']
        if expected_finish_kind==proof.FINISH_KINDS[1]:
            displace('finish-wrong-frame-pointer-slot',finish_parts['finish_frame_root'])
            address,raw=part(finish_parts['finish_frame_length'])
            patch('finish-frame-length-changed',address+1,struct.pack('<I',168),before=raw[1:])
            displace('finish-wrong-runtime-root',finish_parts['finish_runtime_root'])
            address,raw=part(finish_parts['finish_runtime_length'])
            patch('finish-runtime-length-changed',address+1,struct.pack('<I',511),before=raw[1:])
            address,raw=part(finish_parts['finish_frame_scalar'])
            patch('finish-frame-scalar-narrowed',address,b'\x41',before=b'\x49')
            patch('finish-frame-scalar-register-changed',address+2,b'\xc0',before=b'\xf8')
            address,raw=part(finish_parts['finish_call'])
            patch('finish-call-mid-function',address+1,
                struct.pack('<i',struct.unpack_from('<i',raw,1)[0]+1),before=raw[1:])
            address,raw=part(finish_parts['finish_refusal_guard'])
            patch('finish-status-guard-narrowed',address,b'\x90',before=b'\x48')
            patch('finish-status-condition-reversed',address+4,b'\x84',before=b'\x85')
            patch('finish-status-target-changed',address+5,
                struct.pack('<i',struct.unpack_from('<i',raw,5)[0]+1),before=raw[5:])
            assert baseline['finish_transitive_bound_bytes']>0
            assert baseline['component_bounds']['callback_finish']==224+8+baseline['finish_transitive_bound_bytes']
        displace('finish-returned-frame-slot-changed',finish_parts['restore_returned_frame'])
        address,raw=part(finish_parts['restore_returned_frame'])
        patch('finish-returned-frame-narrowed',address,b'\x90',before=b'\x48')
        address,raw=part(finish_parts['unalign_callback'])
        patch('finish-wrong-stack-restoration',address+3,b'\x10',before=b'\x08')
        address,raw=part(finish_parts['pop_rbx'])
        patch('finish-wrong-saved-register',address,b'\x58',before=b'\x5b')
        address,raw=part(finish_parts['return_to_capture'])
        patch('finish-return-to-capture-deleted',address,b'\x90',before=b'\xc3')
        assert baseline['finish_binding']['full_width_frame_restored_to_rax'] is True
        assert baseline['finish_binding']['callback_ret_stack_bytes']==160
        assert baseline['ordinary_user_return_stack_bound'] is True
        assert len(controls)==48+added_observer_controls+added_finish_controls

        # These static controls alter the native return tail itself. They
        # deliberately bypass its unchanged release digest only to exercise
        # the instruction parser; no changed object is ever loaded or run.
        normal=baseline['native_normal_return']
        returned={row['label']:row for row in normal['steps'] if row['label'] is not None}
        def return_patch(name,label,offset,after,before=None):
            row=returned[label];raw=bytes.fromhex(row['bytes_hex'])
            old=raw[offset:offset+len(after)] if before is None else before
            patch(name,row['address']+offset,after,before=old,stage='capture_return')
        guard=normal['guards'][0]
        patch('return-guard-target-mid-instruction',guard['address']+1,b'\x03',before=b'\x02',stage='capture_return')
        return_patch('return-missing-flags-scratch','guard_flags_scratch',0,b'\x90',b'\x9c')
        return_patch('return-wrong-frame-stack','restore_original_capture_stack',2,b'\xc5',b'\xc4')
        return_patch('return-wrong-gpr-restore','restore_r15',1,b'\x5e',b'\x5f')
        return_patch('return-missing-swapgs','restore_user_gs',0,b'\x90\x90\x90',bytes.fromhex('0f 01 f8'))
        return_patch('return-iret-width-changed','architectural_user_return',0,b'\x90',b'\x48')
        return_patch('return-tail-trap-deleted','unreachable_after_iret',0,b'\x90\x90',bytes.fromhex('0f 0b'))
        assert normal['guard_count']==15 and normal['maximum_stack_bytes']==168
        assert normal['iret_frame_bytes']==40 and normal['local_stack_debt_at_handoff']==0
        other_finish=proof.FINISH_KINDS[1] if expected_finish_kind==proof.FINISH_KINDS[0] else proof.FINISH_KINDS[0]
        controls.append(reject_case(output,'wrong-explicit-finish-kind',executable,physical,expected_exit_kind,
            expected_finish_kind=other_finish))
        assert len(controls)==preserved_controls
        added_stop_controls = 0
        if expected_stop_kind == stack.STOP_KINDS[1]:
            stop_parts = baseline['stop_binding']['parts']
            # Authored instruction mutations; both image identities stay fresh.
            stop_mutations = [
                ('status-scalar-narrowed', 'status_scalar', 0, b'\x49', b'\x41'),
                ('status-from-other-register', 'status_scalar', 2, b'\xc0', b'\xc8'),
                ('runtime-length', 'runtime_bytes', 1, struct.pack('<I',512), struct.pack('<I',511)),
                ('observation-length', 'observation_bytes', 1, struct.pack('<I',16), struct.pack('<I',15)),
                ('r12-save-changed', 'save_r12', 1, b'\x54', b'\x55'),
                ('original-rsp-not-captured', 'save_rsp', 2, b'\xe4', b'\xe5'),
                ('alignment-mask-changed', 'align_rsp', 3, b'\xf0', b'\xf8'),
                ('stack-restore-changed', 'restore_rsp', 2, b'\xe4', b'\xec'),
                ('r12-pop-changed', 'restore_r12', 1, b'\x5c', b'\x5d'),
            ]
            for name, part_name, offset, before, after in stop_mutations:
                row = stop_parts[part_name]
                raw = bytes.fromhex(row['hex'])
                assert raw[offset:offset+len(before)] == before
                patch('stop-start-'+name,row['address']+offset,after,before=before,
                  reason='stop envelope byte binding failed')
            for part_name in ('runtime_root','observation_root'):
                row = stop_parts[part_name]
                raw = bytes.fromhex(row['hex'])
                assert len(raw) == 7 and raw[:3] in (bytes.fromhex('488d3d'),bytes.fromhex('488d15'))
                before = raw[3:]
                after = struct.pack('<i',struct.unpack('<i',before)[0]+8)
                name,offset = part_name+'-displaced',3
                patch('stop-start-'+name,row['address']+offset,after,before=before,
                  reason='stop envelope byte binding failed')
            row = stop_parts['native_call']
            raw = bytes.fromhex(row['hex'])
            assert len(raw)==5 and raw[:1]==b'\xe8'
            name,offset,before = 'wrong-native-target',1,raw[1:]
            after = struct.pack('<i',s['native_disk_init_stop_report']-(row['address']+5))
            patch('stop-start-'+name,row['address']+offset,after,before=before,
                  reason='stop envelope byte binding failed')
            controls.append(reject_case(output,'wrong-explicit-stop-kind',executable,physical,expected_exit_kind,
                expected_stop_kind=stack.STOP_KINDS[0]))
            added_stop_controls = 13
        assert len(controls)==preserved_pre_tls_controls
        added_tls_controls=0
        if expected_tls_kind in proof.TLS_KINDS[1:]:
            added_tls_controls=tls_controls(executable,physical,baseline,output,controls,
                expected_exit_kind=expected_exit_kind,expected_callback_kind=expected_callback_kind,
                expected_finish_kind=expected_finish_kind,expected_stop_kind=expected_stop_kind,
                expected_tls_kind=expected_tls_kind)
        added_get_controls=0
        if expected_tls_kind==proof.TLS_KINDS[2]:
            added_get_controls=get_controls(executable,physical,baseline,output,controls,
                expected_exit_kind=expected_exit_kind,expected_callback_kind=expected_callback_kind,
                expected_finish_kind=expected_finish_kind,expected_stop_kind=expected_stop_kind)
        assert len(controls)==expected_controls==179
        added_nonblock_controls=nonblock_controls(executable,physical,baseline,output,controls,
            expected_exit_kind=expected_exit_kind,expected_callback_kind=expected_callback_kind,
            expected_finish_kind=expected_finish_kind,expected_stop_kind=expected_stop_kind,
            expected_tls_kind=expected_tls_kind)
        expected_controls+=added_nonblock_controls
        assert len(controls)==expected_controls==223
        preserved_names=[row['name'] for row in controls]
        added_fionbio_controls=fionbio_controls(executable,physical,baseline,output,controls,
            expected_exit_kind=expected_exit_kind,expected_callback_kind=expected_callback_kind,
            expected_finish_kind=expected_finish_kind,expected_stop_kind=expected_stop_kind,
            expected_tls_kind=expected_tls_kind)
        assert [row['name'] for row in controls[:223]]==preserved_names
        expected_controls+=added_fionbio_controls
        assert len(controls)==len({row['name'] for row in controls})==expected_controls
        assert all(row['status']=='REJECT' and row['changed_images_executed']==0 for row in controls)
        if runtime_report is not None:assert runtime_report.read_bytes()==original_report
        assert {source_label(path) for path in source_paths()}==set(inputs)
        for name,row in inputs.items():
            assert stack.identity(row['path'])==row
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
            preserved_full_TLS_GET_rejection_controls=179,
            nonblock_binding_and_graph_controls=added_nonblock_controls,
            native_call_count=44,native_export_count=34,native_object_count=106,
            preserved_full_NONBLOCK_rejection_controls=223,
            fionbio_binding_and_graph_controls=added_fionbio_controls,
            preserved_current_call_count=43,preserved_current_export_count=33,
            preserved_current_native_object_count=105,
            fionbio_kind=baseline['fionbio_kind'],
            fionbio_entries=baseline['fionbio_entries'],
            fionbio_physical_binding=baseline['fionbio_physical_binding'],
            fionbio_transport_binding=baseline['fionbio_transport_binding'],
            fionbio_complete_inventory_binding=baseline['fionbio_complete_inventory_binding'],
            complete106_authenticated=baseline['complete106_authenticated'],
            original105_prefix_reused_without_count_relaxation=True,
            preserved_rejection_controls=preserved_controls,
            preserved_pre_tls_rejection_controls=preserved_pre_tls_controls,
            tls_argument_authority_dispatch_physical_and_native_controls=added_tls_controls,
            expected_tls_kind=expected_tls_kind,actual_tls_kind=baseline['actual_tls_kind'],
            tls_graph=baseline['tls_graph'],get_graph=baseline['get_graph'],
            get_dispatch_work_guard_and_shared_graph_controls=added_get_controls,
            stop_argument_alignment_restore_controls=added_stop_controls,
            expected_stop_kind=expected_stop_kind,fatal_path_kind=baseline['fatal_path_kind'],
            stop_binding=baseline['stop_binding'],
            expected_callback_kind=expected_callback_kind,actual_callback_kind=baseline['actual_callback_kind'],
            expected_finish_kind=expected_finish_kind,actual_finish_kind=baseline['actual_finish_kind'],
            finish_transitive_bound_bytes=baseline['finish_transitive_bound_bytes'],
            finish_argument_guard_and_restore_controls=added_finish_controls,
            native_return_instruction_controls=added_native_return_controls,
            ordinary_user_return_stack_bound=True,
            observer_transitive_bound_bytes=baseline['observer_transitive_bound_bytes'],
            observer_argument_and_guard_controls=added_observer_controls,
            expected_exit_kind=expected_exit_kind,actual_exit_kind=baseline['actual_exit_kind'],
            original_runtime_verified=runtime_report is not None,original_images_and_objects_unchanged=True,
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
    parser.add_argument('--finish-kind',choices=proof.FINISH_KINDS,default=proof.FINISH_KINDS[1])
    parser.add_argument('--stop-kind',choices=stack.STOP_KINDS,default=stack.STOP_KINDS[1])
    parser.add_argument('--tls-kind',choices=proof.TLS_KINDS,default=proof.TLS_KINDS[2])
    args=parser.parse_args()
    result=run_controls(args.runtime_report,args.output,expected_exit_kind=args.exit_kind,
        expected_callback_kind=args.callback_kind,expected_finish_kind=args.finish_kind,expected_stop_kind=args.stop_kind,expected_tls_kind=args.tls_kind)
    print(json.dumps({key:result[key] for key in ('status','rejection_controls','actual_exit_kind','actual_callback_kind','actual_finish_kind',
        'initial_stack_bytes','maximum_stack_bytes','required_stack_bytes',
        'reserved_stack_bytes','guest_executions','runtime_qualified')}))


if __name__=='__main__':
    main()


