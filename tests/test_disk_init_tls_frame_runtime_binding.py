#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind actual TLS authority, frame transport, six original objects and metadata.

Copied image mutations are supplied directly to production instruction and
metadata binders. No changed image, privileged terminal or user workload runs.
The full runtime verifier remains the entry gate for the normal test target.
"""
from __future__ import annotations
import argparse
from collections import Counter
import copy
import json
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_tls_frame_runtime_build_support as owner
import disk_init_tls_runtime_binding_support as support
import disk_init_bootcall_runtime_binding_support as bootcall
from test_disk_init_stop_start_runtime_binding import (
    patch_file,patch_text,section_header_field,reject,STACKS)
from test_disk_init_boot_observe_runtime_binding import symbol_entry_field

SCHEMA='heptakernel.disk-init-tls-frame-runtime-binding.v1'
ROLES=support.ROLES
SAMPLE='native_disk_init_tls_active_gs'
AUTHORIZE='native_disk_init_tls_authorize'
FRAME='native_disk_init_tls_frame'
EXPORTS=(SAMPLE,AUTHORIZE,FRAME)
SECTIONS=('.hia.abi','.hia.tcabi','.hia.kbuf','.hia.ktls')



def fionbio_context(built,selected):
    """Authenticate all106 bytes and metadata before exposing the retained105."""
    native=selected.native;current=built['native']
    assert selected.NATIVE_OBJECT_COUNT==106
    assert native.SCHEMA=='heptakernel.disk-init-fionbio-runtime-native-build.v1'
    assert current['schema']==native.SCHEMA and current['status']=='COMPILED'
    assert len(current['object_paths'])==len(current['object_sha256'])==current['linked_object_count']==106
    paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
    images=[runtime.elf(path.read_bytes()) for path in paths]
    assert [image['bits'] for image in images]==[64,32]
    for key,path in zip(('linked','image'),paths,strict=True):
        assert owner.identity(path)==built['executable'][key]
    inventory=native.metadata_inventory(current)
    assert inventory['kind']==support.FIONBIO_KIND
    observed=support.bind_inventory(images[0],inventory)
    assert observed==support.bind_inventory(images[1],inventory)
    executable=built['executable']['executable_binding']
    assert observed==executable['tls_frame_binding']==executable['tls_get_binding']
    assert observed['kind']==support.FIONBIO_KIND and observed['native_object_count']==106
    assert observed['retained_current_105_objects'] is True
    assert observed['all_106_raw_objects_reread'] is True
    assert observed['all_106_complete_original_texts_bound'] is True
    assert observed['fionbio_object']==executable['fionbio_owner_native_text']
    assert observed['fionbio_binding']==executable['fionbio_binding']
    metadata=observed['metadata_inventory']
    assert metadata==executable['fionbio_complete_metadata_inventory']
    assert metadata['kind']==support.FIONBIO_KIND and metadata['native_object_count']==106
    members=metadata['sections']['.hia.uabi']
    assert members['bytes']==9376
    assert [row['object_index'] for row in members['members']]==[75,103,105]
    assert [row['offset'] for row in members['members']]==[0,6432,7744]
    assert [row['bytes'] for row in members['members']]==[6432,1312,1632]
    assert members['complete_ordered_raw_concatenation'] and members['unknown_tail_rejected']
    userviews=observed['userviews_binding']
    assert userviews['kind']==support.FIONBIO_KIND and userviews['native_object_count']==106
    assert userviews['owner_object_indices']==[75,103,105]
    assert userviews['metadata_bytes']==9376 and userviews['metadata_offsets']==[0,6432,7744]
    assert userviews['metadata_member_bytes']==[6432,1312,1632]
    assert userviews['caller_count']==3 and userviews['record_counts']==[20,4,5]
    assert userviews['caller_external_call_counts']==[35,3,2]
    assert userviews['retained_NONBLOCK_prefix_object_count']==105
    assert userviews['explicit_three_caller_inventory'] is True
    for image in executable['images']:
        assert len(image['native'])==106 and image['native'][105]==observed['fionbio_object']
        assert [row['path'] for row in image['native']]==current['object_paths']
        assert [row['object_sha256'] for row in image['native']]==current['object_sha256']
    proof=built['syscall_exit_stack_proof']
    assert proof['schema']=='heptakernel.disk-init-fionbio-syscall-exit-stack-proof.v1'
    assert proof['status']=='PASS' and proof['native_regions']==106
    assert proof['complete106_authenticated'] is True
    assert proof['original105_prefix_reused_without_count_relaxation'] is True
    bound=proof['fionbio_complete_inventory_binding']
    assert bound['input']==built['executable']['fionbio_metadata_inventory']
    assert owner.identity(bound['input']['path'])==bound['input']
    assert bound['complete_metadata']==metadata and bound['fionbio']==observed['fionbio_binding']
    assert bound['original_nonblock_owner']==observed['nonblock']
    assert bound['all106_objects_bound'] and bound['all105_prefix_objects_preserved_in_order']
    assert bound['full_section_tails_bound'] is True
    previous=native.read_preserved_runtime(current)
    assert previous['schema']=='heptakernel.disk-init-nonblock-runtime-native-build.v1'
    assert previous['status']=='COMPILED' and previous['linked_object_count']==105
    assert current['object_paths'][:105]==previous['object_paths']
    assert current['object_sha256'][:105]==previous['object_sha256']
    return dict(native=native,current=current,previous=previous,inventory=inventory,
        observed=observed,paths=paths,images=images)


def fionbio_extension_controls(context,output,controls):
    """Reject extra106 corruption without weakening any retained105 control."""
    start=len(controls);native=context['native'];current=context['current']
    inventory=context['inventory'];images=context['images']
    key='preserved_fionbio_runtime_report'
    for label,field,value in (
            ('digest','sha256','0'*64),('size','bytes',current[key]['bytes']+1),
            ('path','path',str(output/'unrequested-fionbio-predecessor.json'))):
        changed=copy.deepcopy(current);changed[key][field]=value
        reject('fionbio-tls-predecessor-'+label,lambda:native.read_preserved_runtime(changed),
            controls,'authenticated106-to105-prefix')
    changed=copy.deepcopy(current);changed['fionbio_predecessor_storage']='unbound-json'
    reject('fionbio-tls-predecessor-storage',lambda:native.read_preserved_runtime(changed),
        controls,'authenticated106-to105-prefix')
    def check(label,changed):
        reject('fionbio-tls-inventory-'+label,lambda:support.bind_inventory(images[0],changed),
            controls,'strict106-complete-inventory')
    changed=copy.deepcopy(inventory);del changed['fionbio'];check('missing-component',changed)
    changed=copy.deepcopy(inventory)
    for key in ('object_paths','object_sha256'):del changed[key][105]
    check('missing-object105',changed)
    changed=copy.deepcopy(inventory);changed['object_sha256'][105]='0'*64
    check('object105-digest',changed)
    changed=copy.deepcopy(inventory);changed['kind']=support.NONBLOCK_KIND
    check('old105-kind-with106-tail',changed)
    changed=copy.deepcopy(inventory);changed['allow_unknown_tail']=True
    check('unknown-field',changed)
    changed=copy.deepcopy(inventory)
    for key in ('object_paths','object_sha256'):
        changed[key][104],changed[key][105]=changed[key][105],changed[key][104]
    check('owner-order',changed)
    changed=copy.deepcopy(inventory);changed['fionbio']['status']='FAIL'
    check('component-status',changed)
    changed=copy.deepcopy(inventory);changed['fionbio']['native']['object_sha256']='0'*64
    check('component-digest',changed)
    changed=copy.deepcopy(inventory);changed['fionbio']['native']['contract']['records'][0]['effects']=0
    check('component-contract',changed)
    strict=native.base.metadata_inventory(context['previous'])
    assert strict['kind']==support.NONBLOCK_KIND and len(strict['object_paths'])==105
    for image in images:
        reject(str(image['bits'])+'-strict105-cannot-ignore-FIONBIO',
            lambda:support.bind_inventory(image,strict),controls,'strict105-default-remains-strict')
    assert len(controls)-start==15


def tls_frame_layer(current):
    """Select the exact hash-bound103 prefix under the declared104/105 owner."""
    if current['schema']==owner.SCHEMA:return current
    if current['schema']=='heptakernel.disk-init-nonblock-runtime-native-build.v1':
        import disk_init_nonblock_runtime_build_support as nonblock_owner
        extended=current;current=nonblock_owner.read_preserved_runtime(extended)
        assert extended['linked_object_count']==105 and current['linked_object_count']==104
        assert current['schema']=='heptakernel.disk-init-tls-get-runtime-native-build.v1'
        assert extended['object_paths'][:104]==current['object_paths']
        assert extended['object_sha256'][:104]==current['object_sha256']
    assert current['schema']=='heptakernel.disk-init-tls-get-runtime-native-build.v1'
    import disk_init_tls_get_runtime_build_support as current_owner
    layer=current_owner.read_preserved_runtime(current)
    assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==103
    assert current['object_paths'][:103]==layer['object_paths']
    assert current['object_sha256'][:103]==layer['object_sha256']
    return layer


def predecessor_controls(layer,output,controls):
    start=len(controls)
    key='preserved_boot_observe_runtime_report'
    for label,field,value in (
        ('predecessor-digest','sha256','0'*64),
        ('predecessor-size','bytes',layer[key]['bytes']+1),
        ('predecessor-path','path',str(output/'unrequested-report.json'))):
        changed=copy.deepcopy(layer);changed[key][field]=value
        reject(label,lambda:owner.read_preserved_runtime(changed),controls,'preserved97-report')
    assert len(controls)-start==3


def transport_controls(paths,images,symbols,output,controls):
    start=len(controls);s=symbols
    for path,image in zip(paths,images,strict=True):
        bits=str(image['bits']);text=image['sections']['.text']
        def original(address,count):
            at=address-text['address']
            assert 0<=at and at+count<=len(text['data'])
            return text['data'][at:at+count]
        variants=[]
        for stage,target in (
            ('tls_active_gs',SAMPLE),('tls_authorize',AUTHORIZE),('tls_frame',FRAME)):
            address=s[stage+'_call_site'];before=original(address,5)
            assert before[0]==0xe8
            variants.append((stage+'-middle-of-export',address,
                b'\xe8'+struct.pack('<i',s[target]+1-address-5)))
        a=s['tls_authorize_arguments_site'];f=s['tls_frame_arguments_site']
        g=s['tls_authorize_call_return'];d=s['tls_frame_call_return']
        get_mode='tls_get_owned_call_site' in s
        fionbio='fionbio_call_site' in s
        if fionbio:assert get_mode and 'fionbio_arguments_site' in s
        variants.extend([
            ('sample-high-word-truncated',a,b'\x41\x89\xc0'),
            ('expected-gs-substituted-for-sample',a,b'\x4d\x89\xc8'),
            ('authorize-short-root',a+11,struct.pack('<I',1016)),
            ('authorize-short-process',a+23,struct.pack('<I',24)),
            ('authorize-u32-guard',g,b'\x40'),
            ('authorize-inverted-guard',g+4,b'\x84'),
            ('authorize-guard-skips-fatal',g+5,struct.pack('<i',s['tls_frame_arguments_site']-(g+9))),
            ('frame-pointer-address-instead-of-value',f+1,b'\x8d'),
            ('frame-short-captured-root',f+8,struct.pack('<I',152)),
            ('frame-short-tls-root',f+20,struct.pack('<I',1016)),
            ('frame-u32-status-test',d,b'\x40'),
            ('handled-inverted-branch',d+(4 if get_mode else 3),b'\x85' if get_mode else b'\x75'),
            ('handled-delegates-instead-of-finishing',d+(5 if get_mode else 4),
                struct.pack('<i',s['bridge_arguments_site']-(d+9)) if get_mode else struct.pack('<b',s['bridge_arguments_site']-(d+5))),
            ('delegate-u32-status-compare',d+(9 if get_mode else 5),b'\x40'),
            ('delegate-wrong-status',d+(12 if get_mode else 8),b'\x02'),
            ('delegate-inverted-fatal-branch',d+(30 if fionbio else (26 if get_mode else 10)),b'\x84'),
            ('delegate-guard-skips-fatal',d+(31 if fionbio else (27 if get_mode else 11)),struct.pack('<i',s['bridge_arguments_site']-(d+(35 if fionbio else (31 if get_mode else 15))))),
        ])
        for label,address in (
            ('authorize-tls-root-displacement',a+6),
            ('authorize-process-displacement',a+18),
            ('authorize-descriptor-displacement',a+30),
            ('frame-slot-displacement',f+3),
            ('frame-tls-root-displacement',f+15)):
            old=struct.unpack('<i',original(address,4))[0]
            variants.append((label,address,struct.pack('<i',old+8)))
        assert len(variants)==25
        for label,address,replacement in variants:
            name=bits+'-'+label
            changed=patch_text(path,image,output,name+'.elf',address,
                               original(address,len(replacement)),replacement)
            args=(changed,paths[1]) if image['bits']==64 else (paths[0],changed)
            reject(name,lambda:runtime.tls_frame_binding(*args,s),controls,'actual-tls-instruction-transport')
    assert len(controls)-start==50


def symbol_controls(paths,symbols,controls,*,nonblock_runtime=None,fionbio_runtime=None):
    start=len(controls)
    names=(
        'tls_active_gs_call_site','tls_active_gs_call_return',
        'tls_authorize_arguments_site','tls_authorize_call_site',
        'tls_authorize_call_return','tls_authorize_guard_return',
        'tls_frame_arguments_site','tls_frame_call_site',
        'tls_frame_call_return','tls_frame_guard_return',
        'callback_observe_guard_return','bridge_arguments_site',
        'callback_finish_arguments_site','fatal_status',
        'tls_context','tls_context_end','process_state','captured_frame',
        'gs_descriptor',SAMPLE,AUTHORIZE,FRAME)
    assert len(names)==22
    for name in names:
        changed=dict(symbols);changed[name]+=1
        # Under105 the retained bridge is bracketed after TLS delegation.
        # Keep its original negative control against the actual bridge owner.
        if fionbio_runtime is not None and name=='bridge_arguments_site':
            binder=fionbio_runtime.fionbio_callback_binding
        else:
            binder=(nonblock_runtime.nonblock_callback_binding
                if nonblock_runtime is not None and name=='bridge_arguments_site'
                else runtime.tls_frame_binding)
        reject('symbol-'+name,lambda:binder(*paths,changed),
               controls,'actual-tls-symbol-boundary')
    assert len(controls)-start==22


def physical_controls(symbols,loads,roots,controls):
    start=len(controls)
    def check(label,s=symbols,l=loads,r=roots):
        reject(label,lambda:runtime.tls_frame_physical_views(s,l,r),
               controls,'actual-tls-physical-roots')
    for name in ('tls_context','tls_context_end','exec_start_late_end',
            'process_state','frame_bridge_context_end','frame_bridge_context','system_context',
            'captured_frame','user_context','user_context_end','gs_descriptor'):
        changed=dict(symbols);changed[name]+=16 if name=='exec_start_late_end' else 8
        check('physical-symbol-'+name,s=changed)
    changed=dict(symbols);changed['elf_envelope']=symbols['tls_context']
    check('physical-elf-envelope-excludes-tls',s=changed)
    for name,size in STACKS:
        changed=dict(symbols)
        changed[name+'_stack']=symbols['tls_context']
        changed[name+'_top']=symbols['tls_context']+size
        check('physical-overlap-'+name,s=changed)
    own=[i for i,row in enumerate(roots) if row['name']=='tls_context']
    assert len(own)==1
    i=own[0]
    changed=copy.deepcopy(roots);del changed[i]
    check('physical-tls-resident-root-missing',r=changed)
    changed=copy.deepcopy(roots);changed.append(copy.deepcopy(changed[i]))
    check('physical-tls-resident-root-duplicate',r=changed)
    changed=copy.deepcopy(roots);changed[i]['bytes']-=8;changed[i]['end']-=8
    check('physical-tls-resident-root-short',r=changed)
    containing=[i for i,row in enumerate(loads)
                if row['physical']<=symbols['tls_context'] and
                symbols['tls_context_end']<=row['physical']+row['memory_bytes']]
    assert len(containing)==1
    i=containing[0]
    changed=copy.deepcopy(loads);del changed[i]
    check('physical-containing-load-missing',l=changed)
    changed=copy.deepcopy(loads);changed.append(copy.deepcopy(changed[i]))
    check('physical-containing-load-duplicate',l=changed)
    for flags in (5,7):
        changed=copy.deepcopy(loads);changed[i]['flags']=flags
        check('physical-containing-load-flags-'+str(flags),l=changed)
    changed=copy.deepcopy(loads)
    changed[i]['memory_bytes']=symbols['tls_context_end']-changed[i]['physical']-1
    check('physical-containing-load-short',l=changed)
    for name in ('system_context','captured_frame','user_context'):
        matches=[i for i,row in enumerate(roots) if row['name']==name]
        assert len(matches)==1;i=matches[0]
        changed=copy.deepcopy(roots);del changed[i]
        check('physical-parent-'+name+'-missing',r=changed)
        changed=copy.deepcopy(roots);changed.append(copy.deepcopy(changed[i]))
        check('physical-parent-'+name+'-duplicate',r=changed)
        changed=copy.deepcopy(roots);changed[i]['bytes']-=1;changed[i]['end']-=1
        check('physical-parent-'+name+'-short',r=changed)
    changed=copy.deepcopy(roots)
    changed.append(dict(name='unrequested_overlap',start=symbols['tls_context'],
        end=symbols['tls_context']+8,bytes=8,kind='mutable'))
    check('physical-extra-overlapping-resident',r=changed)
    assert len(controls)-start==34


def inventory_controls(layer,inventory,images,controls):
    start=len(controls)
    def check(label,changed):
        reject(label,lambda:support.bind_inventory(images[0],changed),
               controls,'strict103-inventory')
    changed=copy.deepcopy(inventory);del changed['kind']
    check('inventory-explicit-kind-missing',changed)
    changed=copy.deepcopy(inventory);changed['kind']=bootcall.BOOT_OBSERVE_KIND
    check('inventory-legacy97-kind',changed)
    changed=copy.deepcopy(inventory);changed['allow_unknown_tail']=True
    check('inventory-unknown-field',changed)
    for index in (96,102):
        changed=copy.deepcopy(inventory)
        for key in ('object_paths','object_sha256'):del changed[key][index]
        check('inventory-missing-object-'+str(index),changed)
    changed=copy.deepcopy(inventory)
    for key in ('object_paths','object_sha256'):changed[key].append(changed[key][-1])
    check('inventory-extra-object',changed)
    changed=copy.deepcopy(layer)
    for key in ('object_paths','object_sha256'):
        changed[key][0],changed[key][1]=changed[key][1],changed[key][0]
    reject('inventory-retained97-order',lambda:owner.metadata_inventory(changed),
           controls,'preserved97-object-prefix')
    for first,second in ((93,94),(97,98)):
        changed=copy.deepcopy(inventory)
        for key in ('object_paths','object_sha256'):
            changed[key][first],changed[key][second]=changed[key][second],changed[key][first]
        check('inventory-reordered-'+str(first)+'-'+str(second),changed)
    for label,key,value in (
            ('schema','schema','unrequested.schema'),
            ('status','status','FAIL'),
            ('native-count','native_object_count',5),
            ('role-order','object_roles',list(reversed(ROLES))),
            ('leaf-outside-gate','active_gs_leaf_outside_mixed_gate',False),
            ('unchanged-import-policy','tlscall_import_allowlist_unchanged',False)):
        changed=copy.deepcopy(inventory);changed['tls_frame'][key]=value
        check('inventory-component-'+label,changed)
    changed=copy.deepcopy(inventory);changed['object_sha256'][102]='0'*64
    check('inventory-leaf-digest',changed)
    legacy=owner.base.metadata_inventory(owner.read_preserved_runtime(layer))
    for image in images:
        reject(str(image['bits'])+'-strict97-cannot-ignore-tls',
            lambda:bootcall.bind_inventory(image,legacy),controls,'legacy97-mode-remains-strict')
    assert len(controls)-start==18


def metadata_controls(layer,inventory,paths,images,output,controls):
    start=len(controls);proof=support.bind_inventory(images[0],inventory)
    assert proof==support.bind_inventory(images[1],inventory)
    representatives=(FRAME,'native_disk_init_tls_accept_user_snapshot',
        'native_disk_init_arch_prctl_plan','native_x86_tls_snapshot',
        'native_x86_tls_set_commit',SAMPLE)
    for path,image in zip(paths,images,strict=True):
        prefix=str(image['bits']);raw=path.read_bytes();text=image['sections']['.text']
        def check(changed):
            return support.bind_inventory(runtime.elf(changed.read_bytes()),inventory)
        def change_text(label,address,replacement):
            offset=address-text['address'];before=text['data'][offset:offset+len(replacement)]
            changed=patch_text(path,image,output,prefix+'-'+label+'.elf',address,before,replacement)
            reject(prefix+'-'+label,lambda:check(changed),controls,'complete-six-object-native-text')
        for role,row in zip(ROLES,proof['objects'],strict=True):
            at=row['text_base'];byte=text['data'][at-text['address']]
            change_text('whole-text-'+role,at,bytes([byte^1]))
            for index,reloc in enumerate(row['relocations']):
                at=row['text_base']+reloc['offset']
                old=text['data'][at-text['address']:at-text['address']+4]
                value=struct.unpack('<i',old)[0]
                change_text('relocation-'+role+'-'+str(index),at,struct.pack('<i',value+1))
        for name in representatives:
            at,encoding,old=symbol_entry_field(raw,image,name,'size')
            changed=patch_file(path,output,prefix+'-export-size-'+name+'.elf',
                               at,struct.pack(encoding,old),struct.pack(encoding,old+1))
            reject(prefix+'-export-size-'+name,lambda:check(changed),controls,'actual-export-symbol-entry')
        for field in ('info','other'):
            at,encoding,old=symbol_entry_field(raw,image,FRAME,field)
            changed=patch_file(path,output,prefix+'-frame-export-'+field+'.elf',
                               at,struct.pack(encoding,old),struct.pack(encoding,old+1))
            reject(prefix+'-frame-export-'+field,lambda:check(changed),controls,'actual-export-symbol-entry')
        for name in EXPORTS:
            at,encoding,old=symbol_entry_field(raw,image,name,'value')
            changed=patch_file(path,output,prefix+'-export-address-'+name+'.elf',
                               at,struct.pack(encoding,old),struct.pack(encoding,old+1))
            reject(prefix+'-export-address-'+name,lambda:check(changed),controls,'actual-export-symbol-entry')
        members=[]
        for name,row in proof['metadata_inventory']['sections'].items():
            members.extend((name,member) for member in row['members'] if 97<=member['object_index']<103)
        assert len(members)==5
        for name,member in members:
            for label,relative in (('header',0),('record-contract',32+312)):
                at=image['sections'][name]['offset']+member['offset']+relative
                changed=patch_file(path,output,
                    prefix+'-metadata-'+str(member['object_index'])+'-'+label+'.elf',
                    at,raw[at:at+1],bytes([raw[at]^1]))
                reject(prefix+'-metadata-'+str(member['object_index'])+'-'+label,
                    lambda:check(changed),controls,'complete-ordered-metadata-member')
        for name in SECTIONS:
            section=image['sections'][name]
            for label,field,value in (('extra-tail','size',section['size']+8),
                    ('truncated-tail','size',section['size']-8),('allocated','flags',2)):
                at,encoding,old=section_header_field(raw,image,section,field)
                changed=patch_file(path,output,prefix+'-'+name+'-'+label+'.elf',
                    at,struct.pack(encoding,old),struct.pack(encoding,value))
                reject(prefix+'-'+name+'-'+label,lambda:check(changed),
                       controls,'whole-metadata-section-boundary')
        names=image['sections']['.shstrtab'];needle=b'.hia.tcabi\0'
        matches=[i for i in range(len(names['data'])) if names['data'].startswith(needle,i)]
        assert len(matches)==1
        at=names['offset']+matches[0]
        changed=patch_file(path,output,prefix+'-unknown-metadata-section.elf',
            at,needle,b'.hia.zzabi\0')
        reject(prefix+'-unknown-metadata-section',lambda:check(changed),
               controls,'complete-metadata-section-inventory')
    assert len(controls)-start==98
    return proof


def raw_contract_controls(layer,output,controls):
    start=len(controls);part=layer['tls_frame']
    raws=[Path(part['objects'][role]['path']).read_bytes() for role in ROLES]
    support._typed_contracts(raws,part)
    variants=[]
    for index,name in enumerate(('.hia.tcabi','.hia.abi','.hia.abi','.hia.kbuf','.hia.ktls')):
        parsed=support.object_elf(raws[index]);section=parsed['sections'][name]
        # All typed members retain the same 32-byte header / 320-byte record layout.
        for label,relative,value in (('result',24,10),('effects',32,0),('contract',312,99)):
            variants.append((ROLES[index]+'-'+label,index,section['offset']+32+relative,value))
    caller=support.object_elf(raws[0])['sections']['.hia.tcabi']
    # The final two public exports are independently fixed at six and four words.
    variants.extend([
        ('authorize-observation-scalar-width',0,caller['offset']+32+2*320+40+2*8,10),
        ('frame-root-readonly',0,caller['offset']+32+3*320+40+8,6),
        ('snapshot-import-no-privilege',0,caller['offset']+32+4*320+32,12),
    ])
    assert len(variants)==18
    for label,index,at,value in variants:
        changed=list(raws);mutable=bytearray(changed[index])
        assert struct.unpack_from('<Q',mutable,at)[0]!=value
        struct.pack_into('<Q',mutable,at,value);changed[index]=bytes(mutable)
        target=output/('raw-'+label+'.o');target.write_bytes(changed[index])
        # The direct contract reader sees actual changed bytes, without a stale file hash.
        reject('raw-'+label,lambda:support._typed_contracts(changed,part),
               controls,'independently-authored-raw-contract')
    assert len(controls)-start==18


def run(runtime_report,output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',runtime_report=owner.identity(runtime_report),
        native_executions=0,privileged_host_executions=0,guest_executions=0,
        runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        built=runtime.verify_runtime(runtime_report)
        current=built['native'];current_count=current['linked_object_count']
        assert current_count in (103,104,105,106)
        current_runtime=runtime.profile(built);nonblock=current_count==105
        fionbio=current_count==106;has_get=current_count in (104,105,106)
        if nonblock:assert current_runtime.NATIVE_OBJECT_COUNT==105
        extension=fionbio_context(built,current_runtime) if fionbio else None
        layer=tls_frame_layer(extension['previous'] if fionbio else current);part=layer['tls_frame']
        tls_kind='hia-tls-get-frame-v1' if has_get else 'hia-tls-set-frame-v1'
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==103
        previous=owner.read_preserved_runtime(layer)
        assert previous['linked_object_count']==97
        assert layer['object_paths'][:97]==previous['object_paths']
        assert layer['object_sha256'][:97]==previous['object_sha256']
        assert part['schema']=='heptakernel.disk-init-tls-frame-native.v1' and part['status']=='COMPILED'
        assert part['object_roles']==list(ROLES) and part['native_object_count']==6
        assert part['mixed_graph_roles']==list(ROLES[:5])
        gate=part['linked']['graph']
        assert (gate['objects'],gate['records'],gate['calls'])==(5,22,9)
        assert part['active_gs_leaf_outside_mixed_gate'] and part['tlscall_import_allowlist_unchanged']
        physical=built['physical_binding'];s=physical['symbols']
        loads=physical['allocated_load_segments'];roots=physical['resident_roots']
        paths=[Path(built['executable'][name]['path']) for name in ('linked','image')]
        images=[runtime.elf(path.read_bytes()) for path in paths]
        assert [image['bits'] for image in images]==[64,32]
        transport=runtime.tls_frame_binding(*paths,s)
        assert transport==built['native_tls_frame_binding']
        assert transport['kind']==tls_kind
        assert transport['native_exports']==list(EXPORTS)+([support.GET_EXPORT] if has_get else [])
        assert transport['root_bytes']==[1024,32,160]
        assert transport['authorize_machine_words']==6 and transport['frame_machine_words']==4
        assert transport['sampled_active_gs_bits']==64 and transport['extra_stack_saves']==0
        lengths=dict(sample_call_bytes_hex=5,authorize_argument_bytes_hex=34,
            authorize_call_bytes_hex=5,authorize_guard_bytes_hex=9,
            frame_argument_bytes_hex=24,frame_call_bytes_hex=5,
            frame_dispatch_bytes_hex=35 if fionbio else (31 if has_get else 15))
        assert {name:len(bytes.fromhex(transport[name])) for name in lengths}==lengths
        for name in ('sampled_active_gs_passed_in_r8','expected_gs_from_original_descriptor',
                'process_from_original_lifecycle_root','same_tls_root_for_authorize_and_frame',
                'full_u64_control_result','other_control_results_fail_stop','syscall_stack_proof_required'):
            assert transport[name] is True
        assert (transport['handled_status'],transport['delegate_status'])==(0,1)
        assert transport['handled_next_export']=='native_disk_init_callback_finish'
        assert transport['delegated_next_export']==('native_disk_init_nonblock_begin' if nonblock or fionbio else 'native_disk_init_usercopy_frame')
        assert transport['ordinary_user_return_qualified'] is False
        assert transport['general_linux_arch_prctl_qualified'] is False
        views=runtime.tls_frame_physical_views(s,loads,roots)
        assert views==physical['native_tls_frame_containment']
        assert views['views']==physical['native_tls_frame_views']==[
            dict(name='tls',address=s['tls_context'],bytes=1024,readonly=False),
            dict(name='process',address=s['process_state'],bytes=32,readonly=True),
            dict(name='captured_frame_slot',address=s['captured_frame'],bytes=8,readonly=True),
            dict(name='gs_descriptor',address=s['gs_descriptor'],bytes=32,readonly=True)]
        assert (views['root_bytes'],views['process_root_bytes'],views['captured_frame_bytes'])==(1024,32,160)
        assert views['expected_active_gs']==s['gs_descriptor']
        assert views['actual_process_root']==s['process_state']
        assert views['user_frame_address_source']=='captured_frame'
        for name in ('all_original_resident_parents_bound','all_resident_views_disjoint',
                'tls_root_excludes_all_reserved_stacks','old_resident_root_offsets_unchanged',
                'initialization_after_actual_capture_required','single_process_single_bsp'):
            assert views[name] is True
        inventory=current_runtime.native.metadata_inventory(current)
        observed=support.bind_inventory(images[0],inventory)
        assert observed==support.bind_inventory(images[1],inventory)
        executable=built['executable']['executable_binding']
        assert observed==executable['tls_frame_binding']
        assert observed['metadata_inventory']==executable['tls_complete_metadata_inventory']
        assert observed['native_object_count']==current_count and observed['original_runtime_object_count']==97
        assert observed['added_native_object_count']==6
        assert (observed['typed_object_count'],observed['typed_record_count'],
                observed['typed_external_relocations'],observed['independent_active_gs_leaf_count'])==(5,22,9,1)
        assert [row['path'] for row in observed['objects']]==layer['object_paths'][97:103]
        for image in executable['images']:
            assert len(image['native'])==current_count and image['native'][97:103]==observed['objects']
        metadata=observed['metadata_inventory']
        assert metadata['bootcall_owner_object_indices']==[93,94,95]
        assert metadata['bootcall_metadata_bytes']==2656
        assert metadata['tls_object_indices']==list(range(97,103))
        assert metadata['all_complete_sections_bound']
        assert metadata['sections']['.hia.babi']['bytes']==2656
        assert [row['offset'] for row in metadata['sections']['.hia.babi']['members']]==[0,672,1664]
        assert [row['object_index'] for row in metadata['sections']['.hia.abi']['members']
                if row['object_index']>=97]==([98,99,104] if nonblock or fionbio else [98,99])
        for name,index in (('.hia.tcabi',97),('.hia.kbuf',100),('.hia.ktls',101)):
            assert [row['object_index'] for row in metadata['sections'][name]['members']]==[index]
        for row in metadata['sections'].values():
            assert row['complete_ordered_raw_concatenation'] and row['unknown_tail_rejected']
        boot_metadata=bootcall.bind_inventory(images[0],inventory)
        assert boot_metadata==bootcall.bind_inventory(images[1],inventory)
        assert boot_metadata==executable['bootcall_metadata_inventory']
        assert boot_metadata['complete_runtime_metadata_inventory']==metadata
        assert boot_metadata['all_103_raw_objects_reread']
        assert boot_metadata['native_object_count']==current_count and boot_metadata['metadata_bytes']==2656
        assert not boot_metadata['original_whole_section_observer_executed']
        calls=runtime.call_binding(*paths,s)
        assert len(calls)==({103:39,104:41,105:43,106:44}[current_count])
        counts=Counter(row['target_symbol'] for row in calls.values())
        assert len(counts)==({103:30,104:31,105:33,106:34}[current_count])
        assert counts==Counter(current_runtime.CALLS.values())
        assert all(counts[name]==1 for name in EXPORTS)
        proof=built['syscall_exit_stack_proof']
        expected_schema={103:'heptakernel.disk-init-syscall-exit-stack-proof.v4',
            104:'heptakernel.disk-init-syscall-exit-stack-proof.v5',
            105:'heptakernel.disk-init-nonblock-syscall-exit-stack-proof.v1',
            106:'heptakernel.disk-init-fionbio-syscall-exit-stack-proof.v1'}[current_count]
        assert proof['schema']==expected_schema
        if nonblock:
            assert proof['complete105_authenticated'] is True
            assert proof['original104_prefix_reused_without_count_relaxation'] is True
            assert observed['all_105_raw_objects_reread'] is True
            assert observed['all_105_complete_original_texts_bound'] is True
        if fionbio:
            assert observed==extension['observed']
            assert proof['complete105_authenticated'] is True
            assert proof['original104_prefix_reused_without_count_relaxation'] is True
            assert observed['all_105_raw_objects_reread'] is True
            assert observed['all_105_complete_original_texts_bound'] is True
        assert proof['status']=='PASS' and proof['actual_tls_kind']==tls_kind
        assert proof['expected_tls_kind']==proof['actual_tls_kind']
        assert proof['native_regions']==current_count
        assert proof['initial_stack_bytes']==224
        assert proof['configured_stack_bytes']==proof['evaluated_stack_bytes']==262144
        assert (proof['minimum_capacity_multiple'],proof['additional_reserve_bytes'])==(3,4096)
        assert proof['required_stack_bytes']==3*proof['maximum_stack_bytes']+4096<=262144
        assert proof['callback']['tls_binding']['kind']==transport['kind']
        graph=proof['tls_graph']
        assert graph['kind']==transport['kind'] and graph['native_regions']==6
        assert graph['object_paths']==layer['object_paths'][97:103]
        assert graph['cross_object_call_count']==len(graph['cross_object_calls'])==9
        assert graph['all_six_object_roles_reachable'] and graph['exact_released_analyzer_unchanged']
        assert graph['swapgs_has_zero_synchronous_stack_debt']
        assert graph['gs_authority_requires_separate_runtime_binding']
        assert graph['asynchronous_safety_qualified'] is False
        for name in EXPORTS:
            component=part['active_gs']['stack'] if name==SAMPLE else part['stack']['exports'][name]
            row=graph['exports'][name]
            assert row['export_stack_bytes']==component['export_stack_bytes']
            assert row['with_one_call_return_bytes']==8+row['export_stack_bytes']
            assert row['with_callback_debt_bytes']==224+8+row['export_stack_bytes']
            assert row['return_sites']>0
        for key in ('boot_stack_proof','fault_stack_proof'):
            other=built[key];assert other['status']=='PASS' and other['native_regions']==current_count
            assert not any(row['start']==s[name] for row in other['functions'] for name in EXPORTS)
        controls=[]
        predecessor_controls(layer,output,controls)
        transport_controls(paths,images,s,output,controls)
        symbol_controls(paths,s,controls,nonblock_runtime=current_runtime if nonblock else None,
            fionbio_runtime=current_runtime if fionbio else None)
        physical_controls(s,loads,roots,controls)
        inventory_controls(layer,inventory,images,controls)
        assert metadata_controls(layer,inventory,paths,images,output,controls)==observed
        raw_contract_controls(layer,output,controls)
        assert len(controls)==len({row['name'] for row in controls})==243
        if fionbio:
            fionbio_extension_controls(extension,output,controls)
            assert len(controls)==len({row['name'] for row in controls})==258
        assert owner.identity(runtime_report)==report['runtime_report']
        assert owner.identity(layer['tls_frame_report']['path'])==layer['tls_frame_report']
        for name,path in zip(('linked','image'),paths,strict=True):
            assert owner.identity(path)==built['executable'][name]
        for path,digest in zip(layer['object_paths'],layer['object_sha256'],strict=True):
            assert owner.sha(Path(path).read_bytes())==digest
        for name,receipt in built['source_inputs'].items():assert owner.identity(runtime.ROOT/name)==receipt
        report.update(status='PASS',native_object_count=103,preserved_predecessor_objects=97,
            current_native_object_count=current_count,component_report=layer['tls_frame_report'],
            rejected_controls=len(controls),controls=controls,
            controls_by_stage=dict(Counter(row['stage'] for row in controls)),
            transport=transport,physical=views,metadata_inventory=metadata,
            tls_frame_binding=observed,bootcall_metadata_inventory=boot_metadata,
            tls_native_graph=graph,syscall_exit_stack_proof={name:proof[name] for name in (
                'schema','maximum_stack_bytes','required_stack_bytes','configured_stack_bytes',
                'initial_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes','native_regions')},
            original97_objects_preserved=True,native_objects_added=6,
            mixed_graph_objects=5,mixed_graph_records=22,mixed_graph_external_calls=9,
            independent_active_gs_leaf_objects=1,actual_all_native_call_sites=({103:39,104:41,105:43,106:44}[current_count]),
            current_source_TLS_logical_prefix=True,historical103_bytes_all_unchanged_claimed=False,
            actual_tls_call_sites=3,metadata_bootcall_bytes=2656,
            complete_metadata_sections_bound=True,ordinary_metadata_ordered_full_section_bound=True,
            sampled_gs_authority_transport_bound=True,raw_frame_captured_slot_bound=True,
            token_consumption_requires_original_source_binding=True,
            public_contracts_and_cross_profile_imports_bound=True,
            tlscall_import_allowlist_unchanged=True,extra_stack_saves=0,
            all_original_objects_reread=True,copied_image_controls_bypass_image_receipt=True,
            changed_images_executed=0,privileged_terminal_executions=0,
            general_linux_arch_prctl_qualified=False)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:(output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,default=Path('build/disk-init-tls-frame-binding'))
    args=parser.parse_args();result=run(args.runtime_report,args.output)
    print(json.dumps({key:result[key] for key in (
        'status','native_object_count','preserved_predecessor_objects','rejected_controls',
        'actual_all_native_call_sites','actual_tls_call_sites')}))


if __name__=='__main__':
    main()
