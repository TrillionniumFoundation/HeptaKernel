#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind real GET transports, complete dual User-view metadata and shared CFG.

The normal target first verifies the complete runtime report. Copied image
controls then enter production binders directly, bypassing stale image hashes.
No mutated machine code, privileged terminal or guest is executed here.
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
    raise SystemExit('TLS GET runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_tls_get_runtime_build_support as owner
import disk_init_tls_runtime_binding_support as support
import disk_init_bootcall_runtime_binding_support as bootcall
from test_disk_init_stop_start_runtime_binding import (
    patch_file,patch_text,section_header_field,reject)
from test_disk_init_boot_observe_runtime_binding import symbol_entry_field

SCHEMA='heptakernel.disk-init-tls-get-runtime-binding.v1'
KIND='hia-tls-get-frame-v1'
EXPORT=support.GET_EXPORT
GET_SYMBOLS=(EXPORT,)+tuple('tls_get_'+mode+suffix
    for mode in ('legacy','owned') for suffix in
    ('_arguments_site','_call_site','_call_return','_guard_return'))


def tls_get_layer(current):
    """Read the authenticated104 logical prefix without admitting unknown tails."""
    if current['schema']==owner.SCHEMA:
        assert current['linked_object_count']==104
        return current
    import disk_init_nonblock_runtime_build_support as nonblock_owner
    assert current['schema']==nonblock_owner.SCHEMA and current['linked_object_count']==105
    layer=nonblock_owner.read_preserved_runtime(current)
    assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==104
    assert current['object_paths'][:104]==layer['object_paths']
    assert current['object_sha256'][:104]==layer['object_sha256']
    return layer


def predecessor_controls(layer,output,controls):
    start=len(controls);key='preserved_tls_frame_runtime_report'
    for label,field,value in (
            ('digest','sha256','0'*64),
            ('size','bytes',layer[key]['bytes']+1)):
        changed=copy.deepcopy(layer);changed[key][field]=value
        reject('get-predecessor-'+label,lambda:owner.read_preserved_runtime(changed),
               controls,'preserved-current-source103-report')
    changed=copy.deepcopy(layer);changed['tls_get_predecessor_storage']='unbound-json'
    reject('get-predecessor-storage',lambda:owner.read_preserved_runtime(changed),
           controls,'preserved-current-source103-report')
    assert len(controls)-start==3


def inventory_controls(layer,inventory,images,controls):
    start=len(controls)
    def check(label,changed):
        reject('get-inventory-'+label,lambda:support.bind_inventory(images[0],changed),
               controls,'strict104-inventory')
    changed=copy.deepcopy(inventory);changed['kind']=support.TLS_FRAME_KIND
    check('SET-only-kind-with-GET-tail',changed)
    changed=copy.deepcopy(inventory);del changed['tls_get_copyout']
    check('component-missing',changed)
    changed=copy.deepcopy(inventory);changed['allow_unknown_tail']=True
    check('unknown-field',changed)
    changed=copy.deepcopy(inventory)
    for key in ('object_paths','object_sha256'):del changed[key][103]
    check('missing-caller103',changed)
    changed=copy.deepcopy(inventory)
    for key in ('object_paths','object_sha256'):changed[key][103]=changed[key][75]
    check('duplicate-original-caller',changed)
    changed=copy.deepcopy(inventory)
    for key in ('object_paths','object_sha256'):
        changed[key][75],changed[key][103]=changed[key][103],changed[key][75]
    check('caller-order-swapped',changed)
    for label,key,value in (('schema','schema','unrequested.get.schema'),
                           ('status','status','FAIL')):
        changed=copy.deepcopy(inventory);changed['tls_get_copyout'][key]=value
        check(label,changed)
    for label,section,field in (
            ('native-digest','native','object_sha256'),
            ('caller-digest','caller','sha256'),
            ('transfer-digest','transfer','sha256')):
        changed=copy.deepcopy(inventory);part=changed['tls_get_copyout']
        target=part['native'] if section=='native' else part['objects'][section]
        target[field]='0'*64;check(label,changed)
    changed=copy.deepcopy(inventory)
    changed['tls_get_copyout']['native']['contract']['records'][0]['parameters'][0]=6
    check('caller-contract-signature',changed)
    strict=dict(kind=support.TLS_FRAME_KIND,object_paths=inventory['object_paths'][:103],
        object_sha256=inventory['object_sha256'][:103],callers=inventory['callers'],
        tls_frame=inventory['tls_frame'])
    if layer is not None:
        previous=owner.read_preserved_runtime(layer)
        assert strict==owner.base.metadata_inventory(previous)
    assert len(strict['object_paths'])==103
    for image in images:
        reject(str(image['bits'])+'-strict103-cannot-ignore-GET',
            lambda:support.bind_inventory(image,strict),controls,'strict103-default-remains-strict')
    assert len(controls)-start==14


def transport_controls(paths,images,symbols,output,controls):
    start=len(controls);s=symbols
    for path,image in zip(paths,images,strict=True):
        bits=str(image['bits']);section=image['sections']['.text'];variants=[]
        def original(address,size):
            at=address-section['address']
            assert 0<=at and at+size<=len(section['data'])
            return section['data'][at:at+size]
        def add(label,address,after):
            assert original(address,len(after))!=after
            variants.append((label,address,after))
        def displacement(label,address):
            value=struct.unpack('<i',original(address,4))[0]
            add(label,address,struct.pack('<i',value+8))
        def short_branch(label,address):
            raw=original(address,2);assert raw[0] in (0x74,0x75)
            add(label+'-reversed',address,bytes([raw[0]^1]))
            value=struct.unpack('<b',raw[1:])[0]
            add(label+'-target',address+1,struct.pack('<b',value+1))
        d=s['tls_frame_call_return']
        if 'fionbio_call_site' in s:
            raw=original(d,35)
            assert raw[:5]==bytes.fromhex('48 85 c0 0f 84')
            assert raw[9:13]==bytes.fromhex('48 83 f8 01')
            assert raw[13:15]==bytes.fromhex('0f 84')
            assert raw[19:23]==bytes.fromhex('48 83 f8 02')
            assert raw[25:29]==bytes.fromhex('48 83 f8 03')
            assert raw[29:31]==bytes.fromhex('0f 85')
            add('delegate-branch-reversed',d+14,b'\x85')
            value=struct.unpack('<i',raw[15:19])[0]
            add('delegate-branch-target',d+15,struct.pack('<i',value+1))
            for mode,offset,value in (('owned',19,3),('legacy',25,2)):
                add(mode+'-control-narrowed',d+offset,b'\x40')
                add(mode+'-control-swapped',d+offset+3,bytes([value]))
            short_branch('owned-branch',d+23)
        else:
            raw=original(d,31)
            assert raw[:5]==bytes.fromhex('48 85 c0 0f 84')
            assert raw[9:13]==bytes.fromhex('48 83 f8 01')
            assert raw[15:19]==bytes.fromhex('48 83 f8 02')
            assert raw[21:25]==bytes.fromhex('48 83 f8 03')
            assert raw[25:27]==bytes.fromhex('0f 85')
            short_branch('delegate-branch',d+13)
            for mode,offset,value in (('owned',15,3),('legacy',21,2)):
                add(mode+'-control-narrowed',d+offset,b'\x40')
                add(mode+'-control-swapped',d+offset+3,bytes([value]))
            short_branch('owned-branch',d+19)
        assert len(variants)==8
        for mode,size in (('legacy',8192),('owned',122880)):
            p='tls_get_'+mode;a=s[p+'_arguments_site'];c=s[p+'_call_site'];g=s[p+'_call_return']
            nonblock='nonblock_begin_arguments_site' in s
            fionbio='fionbio_call_site' in s
            if fionbio:
                assert nonblock and 'fionbio_arguments_site' in s
                guard_bytes=14
            else:
                guard_bytes=14 if nonblock and mode=='legacy' else 11
            assert c-a==37 and g==c+5 and s[p+'_guard_return']==g+guard_bytes
            add(mode+'-captured-address-instead-of-value',a+1,b'\x8d')
            displacement(mode+'-captured-slot',a+3)
            add(mode+'-captured-size',a+8,struct.pack('<I',168))
            displacement(mode+'-tls-root',a+15)
            add(mode+'-tls-size',a+20,struct.pack('<I',1023))
            displacement(mode+'-work-root',a+27)
            add(mode+'-work-size',a+33,struct.pack('<I',size-1))
            add(mode+'-work-register',a+26,b'\x0d')
            displacement(mode+'-call-target',c+1)
            add(mode+'-status-narrowed',g,b'\x40')
            add(mode+'-status-reversed',g+4,b'\x84')
            displacement(mode+'-status-target',g+5)
            # The105 legacy continuation crosses178 bytes and uses rel32;
            # the owned continuation crosses125 bytes and retains rel8.
            wide=fionbio or (nonblock and mode=='legacy')
            assert original(g+9,1)==(b'\xe9' if wide else b'\xeb')
            add(mode+'-finish-deleted',g+9,b'\x90')
            encoding,size=('<i',4) if wide else ('<b',1)
            value=struct.unpack(encoding,original(g+10,size))[0]
            add(mode+'-finish-target',g+10,struct.pack(encoding,value+1))
        assert len(variants)==36
        for label,address,after in variants:
            name=bits+'-get-'+label
            changed=patch_text(path,image,output,name+'.elf',address,
                               original(address,len(after)),after)
            pair=(changed,paths[1]) if image['bits']==64 else (paths[0],changed)
            reject(name,lambda:runtime.tls_frame_binding(*pair,s),
                   controls,'actual-get-instruction-transport')
    assert len(controls)-start==72


def symbol_controls(paths,symbols,controls):
    start=len(controls)
    for name in (*GET_SYMBOLS,'tls_frame_guard_return'):
        changed=dict(symbols);changed[name]+=1
        reject('get-symbol-'+name,lambda:runtime.tls_frame_binding(*paths,changed),
               controls,'actual-get-symbol-boundary')
    assert len(controls)-start==10


def physical_controls(symbols,loads,roots,controls):
    start=len(controls)
    def check(label,s=symbols,l=loads,r=roots):
        reject('get-physical-'+label,lambda:runtime.tls_frame_physical_views(s,l,r),
               controls,'actual-get-work-root')
    for name in ('user_first','user_second','system_context','COPY_BASE'):
        changed=dict(symbols);changed[name]+=8
        check(name+'-address',s=changed)
    for name,field,value in (
            ('user_first','kind','readonly'),
            ('user_first','bytes',8191),
            ('system_context','bytes',122872)):
        matches=[i for i,row in enumerate(roots) if row['name']==name]
        assert len(matches)==1
        changed=copy.deepcopy(roots);changed[matches[0]][field]=value
        check(name+'-'+field,r=changed)
    matches=[i for i,row in enumerate(loads) if row['physical']<=symbols['tls_context'] and
             symbols['tls_context_end']<=row['physical']+row['memory_bytes']]
    assert len(matches)==1
    changed=copy.deepcopy(loads);changed[matches[0]]['flags']=4
    check('mutable-load-not-writable',l=changed)
    assert len(controls)-start==8


def metadata_controls(inventory,paths,images,output,controls):
    start=len(controls);positive=support.bind_inventory(images[0],inventory)
    assert positive==support.bind_inventory(images[1],inventory)
    row=positive['get_copyout_object']
    assert len(row['relocations'])==3
    for path,image in zip(paths,images,strict=True):
        prefix=str(image['bits'])+'-get-';raw=path.read_bytes();text=image['sections']['.text']
        def check(changed):
            support.bind_inventory(runtime.elf(changed.read_bytes()),inventory)
        def file_change(label,at,before,after,stage):
            changed=patch_file(path,output,prefix+label+'.elf',at,before,after)
            reject(prefix+label,lambda:check(changed),controls,stage)
        def text_change(label,address,after):
            offset=address-text['address'];before=text['data'][offset:offset+len(after)]
            changed=patch_text(path,image,output,prefix+label+'.elf',address,before,after)
            reject(prefix+label,lambda:check(changed),controls,'complete-get-native-text')
        at=row['text_base'];byte=text['data'][at-text['address']]
        text_change('whole-caller-text',at,bytes([byte^1]))
        for index,reloc in enumerate(row['relocations']):
            at=row['text_base']+reloc['offset'];offset=at-text['address']
            value=struct.unpack_from('<i',text['data'],offset)[0]
            text_change('relocation-'+str(index),at,struct.pack('<i',value+1))
        for field in ('size','info','other','value'):
            at,encoding,value=symbol_entry_field(raw,image,EXPORT,field)
            file_change('export-'+field,at,struct.pack(encoding,value),
                struct.pack(encoding,value+1),'actual-get-export-symbol-entry')
        section=image['sections']['.hia.uabi'];base=section['offset']+6432
        for label,at in (('new-header-magic',base),('new-header-count',base+16),
                         ('new-header-stride',base+24),('old-header-magic',section['offset'])):
            file_change(label,at,raw[at:at+1],bytes([raw[at]^1]),'complete-two-caller-metadata')
        for index in range(4):
            at=base+32+index*320+312
            file_change('record-contract-'+str(index),at,raw[at:at+1],bytes([raw[at]^1]),
                        'complete-two-caller-metadata')
        for label,field,value in (
                ('extra-tail','size',section['size']+8),
                ('short-tail','size',section['size']-8),
                ('allocated','flags',2),('wrong-type','type',7),('wrong-alignment','alignment',16)):
            at,encoding,old=section_header_field(raw,image,section,field)
            file_change(label,at,struct.pack(encoding,old),struct.pack(encoding,value),
                        'whole-userviews-section-boundary')
        if inventory['kind']==support.FIONBIO_KIND:
            assert section['size']==9376 and len(section['data'])==9376
            members=positive['metadata_inventory']['sections']['.hia.uabi']['members']
            assert [member['object_index'] for member in members]==[75,103,105]
            assert [member['offset'] for member in members]==[0,6432,7744]
            assert [member['bytes'] for member in members]==[6432,1312,1632]
            before=section['data'];after=before[6432:7744]+before[:6432]+before[7744:]
            third=section['offset']+7744
            for label,relative in (
                    ('magic',0),('count',16),('stride',24),
                    *((('contract-'+str(i)),32+i*320+312) for i in range(5))):
                at=third+relative
                file_change('fionbio-'+label,at,raw[at:at+1],bytes([raw[at]^1]),
                    'complete-third-caller-metadata')
        else:
            assert section['size']==7744 and len(section['data'])==7744
            before=section['data'];after=before[6432:]+before[:6432]
        file_change('two-callers-reordered',section['offset'],before,after,
                    'complete-two-caller-metadata')
        names=image['sections']['.shstrtab'];needle=b'.hia.uabi\0'
        matches=[i for i in range(len(names['data'])) if names['data'].startswith(needle,i)]
        assert len(matches)==1
        file_change('unknown-metadata-section',names['offset']+matches[0],needle,b'.hia.xabi\0',
                    'complete-metadata-section-inventory')
    assert len(controls)-start==(62 if inventory['kind']==support.FIONBIO_KIND else 46)
    return positive


def raw_contract_controls(part,output,controls):
    start=len(controls);raw=Path(part['native']['path']).read_bytes()
    inspector=lambda data:support.user_contract.inspect_object(
        data,imports=support.GET_IMPORTS,exports=support.GET_EXPORTS)
    assert inspector(raw)==part['native']['contract']
    parsed=support.object_elf(raw);section=parsed['sections']['.hia.uabi'];base=section['offset']
    variants=[('magic',base,b'X'),('record-count',base+16,struct.pack('<Q',5)),
              ('record-stride',base+24,struct.pack('<Q',328))]
    for index in range(4):
        at=base+32+index*320
        variants.append(('effects-'+str(index),at+32,struct.pack('<Q',0)))
        variants.append(('contract-'+str(index),at+312,struct.pack('<Q',1)))
    for index in range(1,4):
        variants.append(('import-readonly-'+str(index),base+32+index*320+40,struct.pack('<Q',7)))
    variants.append(('export-arity',base+32+16,struct.pack('<Q',2)))
    reloc=parsed['sections']['.rela.text'];assert reloc['size']==3*24
    for index in range(3):
        variants.append(('relocation-addend-'+str(index),reloc['offset']+index*24+16,
                         struct.pack('<q',0)))
    assert len(variants)==18
    for label,at,after in variants:
        before=raw[at:at+len(after)];assert before!=after
        changed=bytearray(raw);changed[at:at+len(after)]=after
        path=output/('get-raw-'+label+'.o');path.write_bytes(changed)
        # Actual changed object bytes go directly to the independent contract reader.
        reject('get-raw-'+label,lambda:inspector(bytes(changed)),
               controls,'independently-authored-get-raw-contract')
    assert len(controls)-start==18


def validate_graph(proof,part,inventory,userviews,*,native_count=104):
    expected_schema={104:'heptakernel.disk-init-syscall-exit-stack-proof.v5',
        105:'heptakernel.disk-init-nonblock-syscall-exit-stack-proof.v1',
        106:'heptakernel.disk-init-fionbio-syscall-exit-stack-proof.v1'}[native_count]
    assert proof['schema']==expected_schema
    if native_count==105:
        assert proof['complete105_authenticated'] is True
        assert proof['original104_prefix_reused_without_count_relaxation'] is True
    if native_count==106:
        assert proof['complete106_authenticated'] is True
        assert proof['original105_prefix_reused_without_count_relaxation'] is True
        assert proof['complete105_authenticated'] is True
        assert proof['original104_prefix_reused_without_count_relaxation'] is True
        assert inventory['kind']==support.FIONBIO_KIND
        bound=proof['fionbio_complete_inventory_binding']
        assert bound['all106_objects_bound'] and bound['all105_prefix_objects_preserved_in_order']
        assert bound['full_section_tails_bound'] is True
        assert bound['complete_metadata']['kind']==support.FIONBIO_KIND
        assert bound['complete_metadata']['native_object_count']==106
        assert bound['fionbio']==userviews['fionbio_binding']
        assert userviews['owner_object_indices']==[75,103,105]
    assert proof['status']=='PASS' and proof['expected_tls_kind']==proof['actual_tls_kind']==KIND
    assert proof['native_regions']==native_count and proof['initial_stack_bytes']==224
    assert proof['configured_stack_bytes']==proof['evaluated_stack_bytes']==262144
    assert (proof['minimum_capacity_multiple'],proof['additional_reserve_bytes'])==(3,4096)
    assert proof['required_stack_bytes']==3*proof['maximum_stack_bytes']+4096<=262144
    graph=proof['get_graph']
    assert graph['kind']==KIND and graph['export']==EXPORT
    assert graph['native_regions']==5 and graph['object_roles']==list(support.GET_ROLES)
    indices=userviews['get_object_indices']
    assert graph['object_paths']==[inventory['object_paths'][indices[role]] for role in support.GET_ROLES]
    assert graph['cross_object_call_count']==len(graph['cross_object_calls'])==4
    assert graph['caller_direct_import_count']==3
    expected=Counter({(0,'native_disk_init_arch_prctl_validate'):1,
        (0,'native_disk_init_usercopy_plan'):1,(0,'native_disk_init_usercopy'):1,
        (2,'native_disk_init_anon_ownership'):1})
    assert Counter((row['caller_role'],row['target_name']) for row in graph['cross_object_calls'])==expected
    assert graph['export_stack_bytes']==part['stack']['export_stack_bytes']==24376
    assert graph['with_one_call_return_bytes']==part['stack']['with_one_call_return_bytes']==24384
    assert graph['with_callback_debt_bytes']==224+24384
    assert graph['reachable_functions']==len(graph['functions'])==part['stack']['reachable_functions']==73
    assert graph['shared_original_functions'] and graph['shared_tls_functions']
    for field in ('all_five_object_roles_reachable','shared_provider_functions_exactly_equal',
            'original_TLS_graph_disjointness_preserved','no_new_privileged_allowlist',
            'kernel_scalar_copy_provider_not_misrepresented_as_typed','ordinary_return_only'):
        assert graph[field] is True
    assert graph['additional_callback_stack_saves']==0
    tls=proof['tls_graph']
    assert tls['kind']==KIND and tls['native_regions']==6 and tls['cross_object_call_count']==9
    assert tls['exact_released_analyzer_unchanged'] and tls['all_six_object_roles_reachable']
    assert tls['exports']['native_disk_init_tls_frame']['export_stack_bytes']==17064
    return graph


def run(runtime_report,output):
    runtime_report=Path(runtime_report).resolve();output=Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    controls=[]
    report=dict(schema=SCHEMA,status='FAIL',runtime_report=owner.identity(runtime_report),
        controls=controls,native_executions=0,privileged_host_executions=0,guest_executions=0,
        changed_images_executed=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        built=runtime.verify_runtime(runtime_report)
        current=built['native'];current_count=current['linked_object_count']
        assert current_count in (104,105,106)
        current_runtime=runtime.profile(built);nonblock=current_count==105
        fionbio=current_count==106
        assert current_runtime.NATIVE_OBJECT_COUNT==current_count
        if fionbio:
            from test_disk_init_tls_frame_runtime_binding import (
                fionbio_context,fionbio_extension_controls)
            extension=fionbio_context(built,current_runtime)
        else:extension=None
        layer=tls_get_layer(extension['previous'] if fionbio else current)
        previous=owner.read_preserved_runtime(layer)
        assert previous['linked_object_count']==103
        assert current['object_paths'][:103]==previous['object_paths']
        assert current['object_sha256'][:103]==previous['object_sha256']
        assert current['tls_get_predecessor_source']=='current-source-build'
        original97=owner.base.read_preserved_runtime(previous)
        assert original97['linked_object_count']==97
        assert current['object_paths'][:97]==original97['object_paths']
        assert current['object_sha256'][:97]==original97['object_sha256']
        part=layer['tls_get_copyout'];assert current['tls_get_copyout']==part
        assert part['schema']=='heptakernel.disk-init-tls-get-copyout-native.v1'
        assert part['status']=='COMPILED' and part['object_roles']==list(support.GET_ROLES)
        assert part['native_object_count']==5 and len(part['native']['contract']['records'])==4
        physical=built['physical_binding'];s=physical['symbols']
        loads=physical['allocated_load_segments'];roots=physical['resident_roots']
        paths=[Path(built['executable'][name]['path']) for name in ('linked','image')]
        images=[runtime.elf(path.read_bytes()) for path in paths]
        assert [image['bits'] for image in images]==[64,32]
        transport=runtime.tls_frame_binding(*paths,s)
        assert transport==built['native_tls_frame_binding'] and transport['kind']==KIND
        assert transport['control_domain']==[0,1,2,3] and transport['full_u64_control_result']
        assert transport['owned_get_status']==2 and transport['legacy_get_status']==3
        assert transport['get_copyout_machine_words']==6 and transport['extra_stack_saves']==0
        assert len(bytes.fromhex(transport['frame_dispatch_bytes_hex']))==(35 if fionbio else 31)
        assert transport['same_tls_root_for_get_copyout'] and transport['get_mode_bound_to_exact_work_root']
        modes=transport['get_copyout_transports']
        assert [row['mode'] for row in modes]==['legacy','owned']
        for row,work,size,token in zip(modes,('user_first','system_context'),(8192,122880),(3,2),strict=True):
            assert row['work_root']==work and row['work_address']==s[work]
            assert row['work_bytes']==size and row['token']==token
            assert row['root_bytes']==[160,1024,size] and row['machine_words']==6
            if fionbio:guard_bytes=14
            else:guard_bytes=14 if nonblock and row['mode']=='legacy' else 11
            assert [len(bytes.fromhex(row[key])) for key in
                ('argument_bytes_hex','call_bytes_hex','guard_bytes_hex')]==[37,5,guard_bytes]
            assert row['full_u64_result'] and row['handled_result']==0 and row['extra_stack_saves']==0
            assert row['next_export']=='native_disk_init_callback_finish'
        views=runtime.tls_frame_physical_views(s,loads,roots)
        assert views==physical['native_tls_frame_containment']
        assert views['views']==physical['native_tls_frame_views']
        assert views['legacy_user_virtual_range']==[0x600000,0x602000]
        assert views['legacy_user_backing_bytes']==8192 and views['owned_work_bytes']==122880
        assert views['all_original_resident_parents_bound'] and views['tls_root_excludes_all_reserved_stacks']
        assert views['get_copyout_work_roots']==[
            dict(name='system_context',start=s['system_context'],end=s['system_context']+122880,
                 bytes=122880,kind='system-context',one_shot_token=2),
            dict(name='user_first',start=s['user_first'],end=s['user_first']+8192,
                 bytes=8192,kind='copy-window',one_shot_token=3)]
        inventory=current_runtime.native.metadata_inventory(current)
        observed=support.bind_inventory(images[0],inventory)
        assert observed==support.bind_inventory(images[1],inventory)
        executable=built['executable']['executable_binding']
        assert observed==executable['tls_get_binding']
        assert observed['metadata_inventory']==executable['tls_get_complete_metadata_inventory']
        assert observed['native_object_count']==current_count and observed['all_104_raw_objects_reread']
        assert observed['all_104_complete_original_texts_bound']
        if nonblock:
            assert observed['kind']==support.NONBLOCK_KIND
            assert observed['retained_current_104_objects'] is True
            assert observed['all_105_raw_objects_reread'] is True
            assert observed['all_105_complete_original_texts_bound'] is True
        if fionbio:
            assert observed==extension['observed'] and observed['kind']==support.FIONBIO_KIND
            assert observed['retained_current_104_objects'] is True
            assert observed['all_105_raw_objects_reread'] is True
            assert observed['all_105_complete_original_texts_bound'] is True
        assert observed['historical103_objects_all_unchanged_claimed'] is False
        assert observed['current_tls_coordinator_object_index']==97
        assert observed['added_GET_caller_object_index']==103
        assert observed['typed_object_count']==5 and observed['typed_record_count']==22
        assert observed['typed_external_relocations']==9 and observed['independent_active_gs_leaf_count']==1
        for image in executable['images']:
            assert len(image['native'])==current_count
            assert image['native'][103]==observed['get_copyout_object']
            assert image['native'][97:103]==observed['objects']
        metadata=observed['metadata_inventory'];userviews=observed['userviews_binding']
        assert metadata['bootcall_owner_object_indices']==[93,94,95] and metadata['bootcall_metadata_bytes']==2656
        if fionbio:assert userviews['kind']==support.FIONBIO_KIND
        else:assert userviews['kind']==(support.NONBLOCK_KIND if nonblock else support.TLS_GET_KIND)
        assert userviews['native_object_count']==current_count
        if nonblock:
            assert userviews['retained_GET_prefix_object_count']==104
            assert userviews['ordinary_extension_object_index']==104
        if fionbio:
            assert userviews['owner_object_indices']==[75,103,105]
            assert userviews['metadata_bytes']==9376 and userviews['metadata_offsets']==[0,6432,7744]
            assert userviews['metadata_member_bytes']==[6432,1312,1632] and userviews['record_counts']==[20,4,5]
            assert userviews['caller_count']==3 and userviews['caller_external_call_counts']==[35,3,2]
            assert userviews['retained_NONBLOCK_prefix_object_count']==105
            assert userviews['retained_GET_prefix_object_count']==104
            assert userviews['ordinary_extension_object_index']==104
            assert userviews['added_FIONBIO_caller_object_index']==105
        else:
            assert userviews['owner_object_indices']==[75,103]
            assert userviews['metadata_bytes']==7744 and userviews['metadata_offsets']==[0,6432]
            assert userviews['metadata_member_bytes']==[6432,1312] and userviews['record_counts']==[20,4]
            assert userviews['caller_count']==2 and userviews['caller_external_call_counts']==[35,3]
        assert userviews['get_external_call_count']==4 and userviews['get_caller_direct_import_count']==3
        for name in ('complete_section_ordered_raw_concatenation','unknown_tail_rejected',
                'caller_and_provider_complete_texts_bound','ordinary_signatures_exactly_bound',
                'kernel_usercopy_six_scalar_transport_preserved'):
            assert userviews[name] is True
        assert userviews['kernel_usercopy_typed_metadata_invented'] is False
        assert userviews['original_single_whole_section_observer_executed'] is False
        assert userviews['mixed_profile_native_gate_claimed'] is False
        assert userviews['physical_authority_proved'] is False
        for row in metadata['sections'].values():
            assert row['complete_ordered_raw_concatenation'] and row['unknown_tail_rejected']
        boot_metadata=bootcall.bind_inventory(images[0],inventory)
        assert boot_metadata==bootcall.bind_inventory(images[1],inventory)
        assert boot_metadata==executable['bootcall_metadata_inventory']
        assert boot_metadata['complete_runtime_metadata_inventory']==metadata
        calls=runtime.call_binding(*paths,s)
        counts=Counter(row['target_symbol'] for row in calls.values())
        assert len(calls)=={104:41,105:43,106:44}[current_count]
        assert len(counts)=={104:31,105:33,106:34}[current_count]
        assert counts==Counter(current_runtime.CALLS.values())
        assert counts[EXPORT]==2
        assert {name for name,row in calls.items() if row['target_symbol']==EXPORT}=={
            'tls_get_legacy','tls_get_owned'}
        for name in ('native_disk_init_tls_active_gs','native_disk_init_tls_authorize','native_disk_init_tls_frame'):
            assert counts[name]==1
        graph=validate_graph(built['syscall_exit_stack_proof'],part,inventory,userviews,native_count=current_count)
        for key in ('boot_stack_proof','fault_stack_proof'):
            proof=built[key];assert proof['status']=='PASS' and proof['native_regions']==current_count
            assert all(row['start']!=s[EXPORT] for row in proof['functions'])
        predecessor_controls(layer,output,controls)
        inventory_controls(layer,inventory,images,controls)
        transport_controls(paths,images,s,output,controls)
        symbol_controls(paths,s,controls)
        physical_controls(s,loads,roots,controls)
        assert metadata_controls(inventory,paths,images,output,controls)==observed
        raw_contract_controls(part,output,controls)
        if fionbio:
            assert len(controls)==len({row['name'] for row in controls})==187
            fionbio_extension_controls(extension,output,controls)
            assert len(controls)==len({row['name'] for row in controls})==202
        else:
            assert len(controls)==len({row['name'] for row in controls})==171
        assert owner.identity(runtime_report)==report['runtime_report']
        assert owner.identity(current['tls_get_copyout_report']['path'])==current['tls_get_copyout_report']
        for name,path in zip(('linked','image'),paths,strict=True):
            assert owner.identity(path)==built['executable'][name]
        for path,digest in zip(current['object_paths'],current['object_sha256'],strict=True):
            assert owner.sha(Path(path).read_bytes())==digest
        for name,receipt in built['source_inputs'].items():assert owner.identity(runtime.ROOT/name)==receipt
        report.update(status='PASS',native_object_count=104,current_native_object_count=current_count,current_source_predecessor_objects=103,
            preserved_original_runtime_objects=97,current_source_logical_prefix=True,
            historical103_objects_all_unchanged_claimed=False,rewritten_coordinator_object_index=97,
            new_get_caller_object_index=103,runtime_report=owner.identity(runtime_report),
            component_report=layer['tls_get_copyout_report'],rejected_controls=len(controls),
            controls_by_stage=dict(Counter(row['stage'] for row in controls)),
            transport=transport,physical=views,metadata_inventory=metadata,userviews_binding=userviews,
            bootcall_metadata_inventory=boot_metadata,get_native_graph=graph,
            syscall_exit_stack_proof={key:built['syscall_exit_stack_proof'][key] for key in (
                'schema','maximum_stack_bytes','required_stack_bytes','configured_stack_bytes',
                'initial_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes','native_regions')},
            actual_all_native_call_sites={104:41,105:43,106:44}[current_count],actual_get_copyout_call_sites=2,
            get_graph_objects=5,get_graph_external_calls=4,get_caller_direct_imports=3,
            tls_graph_objects=6,tls_graph_external_calls=9,
            metadata_userviews_bytes=9376 if fionbio else 7744,metadata_bootcall_bytes=2656,
            complete_metadata_sections_bound=True,ordinary_metadata_ordered_full_section_bound=True,
            original_SET_source_bodies_preserved=True,tlscall_import_allowlist_unchanged=True,
            shared_native_functions_compared_exactly=True,extra_stack_saves=0,
            all_original_objects_reread=True,copied_image_controls_bypass_image_receipt=True,
            general_linux_arch_prctl_qualified=False)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:(output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,default=Path('build/disk-init-tls-get-binding'))
    args=parser.parse_args();result=run(args.runtime_report,args.output)
    print(json.dumps({key:result[key] for key in (
        'status','native_object_count','rejected_controls','actual_all_native_call_sites',
        'actual_get_copyout_call_sites')}))


if __name__=='__main__':
    main()
