# GENERATED SOURCE UNIT: current102 provenance v2.
# Only manifest-listed functions are extracted by the private loader.
# Historical build/CLI functions in this unit are not entry points.
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build a closed native boot-memory graph beside the frozen disk-init graph.

The 32-object disk/VFS, eight-object boot and four-object PMM graphs are
independently admitted by existing native gates. Thirteen privilege terminals are separately
bound. The frame adapter now lives inside the ordinary native frame bridge.
Final linking binds all 58 objects; it claims no unified mixed-profile gate.
"""
from __future__ import annotations
import json
from pathlib import Path
import re
import shutil
import struct
import sys
from types import SimpleNamespace
import time

if sys.flags.optimize:
    raise SystemExit('Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE')

import ext2_vfs_disk_exec_build_support as baseline
import disk_init_resource_layout as resource_layout
import bootstrap_hia_link_disjoint as disjoint
import bootstrap_hia_link_views as views
import vfs_fstat_support as metadata_owner
import vfs_path_stat_support as path_metadata_owner
import vfs_newfstatat_support as at_metadata_owner
import author_vfs_frame_newfstatat as frame_author
import author_vfs_frame_getcwd as getcwd_frame_author
import vfs_getcwd_support as getcwd_owner
import disk_init_elf_pages_support as pages_owner
import disk_init_user_context_support as context_owner
import disk_init_activation_support as activation_owner
import disk_init_timer_build_support as timer_owner
import disk_init_pmm_build_support as pmm_owner
import disk_init_user_memory_claim_build_support as user_memory_owner
import disk_init_loader_alias_retire_build_support as loader_retire_owner

ROOT=baseline.ROOT
SOURCE=ROOT/'src/disk_boot_memory.hepta'
ABI=ROOT/'compatibility/disk-boot-memory-abi.json'
MEMORY_EXPORT='native_disk_boot_memory'
FRAME_SOURCE=ROOT/'src/x86_vfs_frame_bridge.hepta'
FRAME_ABI=ROOT/'compatibility/x86-vfs-frame-bridge-abi.json'
FRAME_EXPORT='native_vfs_frame_bridge'
FSTAT_SOURCE=ROOT/'src/x86_vfs_fstat.hepta'
PATH_STAT_SOURCE=path_metadata_owner.SOURCE
PATH_STAT_ABI=path_metadata_owner.ABI
NEWFSTATAT_SOURCE=at_metadata_owner.SOURCE
NEWFSTATAT_ABI=at_metadata_owner.ABI
FRAME_AUTHOR=Path(getcwd_frame_author.__file__).resolve()
PREVIOUS_FRAME_AUTHOR=Path(frame_author.__file__).resolve()
GETCWD_SOURCE=getcwd_owner.SOURCE
GETCWD_ABI=getcwd_owner.ABI
LAYOUT_SOURCE=ROOT/'src/disk_init_elf_layout.hepta'
LAYOUT_ABI=ROOT/'compatibility/disk-init-elf-layout-abi.json'
LAYOUT_EXPORT='native_disk_init_elf_layout'
PAGING_SOURCE=ROOT/'src/disk_init_user_paging.hepta'
PAGING_ABI=ROOT/'compatibility/disk-init-user-paging-abi.json'
PAGING_EXPORT='native_disk_init_user_paging'
DESCRIPTOR_SOURCE=ROOT/'src/disk_init_descriptor_tables.hepta'
DESCRIPTOR_ABI=ROOT/'compatibility/disk-init-descriptor-tables-abi.json'
DESCRIPTOR_EXPORT='native_disk_init_descriptor_tables'
STACK_SOURCE=ROOT/'src/disk_init_start_stack.hepta'
STACK_ABI=ROOT/'compatibility/disk-init-start-stack-abi.json'
STACK_EXPORT='native_disk_exec_stack'
ORIGINAL_STACK_SOURCE=ROOT/'src/elf64_start_stack.hepta'
EXPORTS={**{k:v for k,v in baseline.EXPORTS.items() if k!='adapter'},
         'bridge':FRAME_EXPORT,'memory':MEMORY_EXPORT,'layout':LAYOUT_EXPORT,
         'paging':PAGING_EXPORT,'descriptors':DESCRIPTOR_EXPORT,'pages':pages_owner.EXPORT,
         'user_context':context_owner.EXPORT,'pmm':pmm_owner.EXPORT,'user_memory_claim':user_memory_owner.EXPORT,
         **activation_owner.EXPORTS,**timer_owner.EXPORTS,**loader_retire_owner.EXPORTS}
PROVIDERS={name:ROOT/'src'/(stem+'.hepta') for name,stem in
           (('mmap','multiboot_mmap'),('e820','e820_region'),('reservation','reservation_gate'))}
PROFILE=b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n'
sha,identity,image_elf=baseline.sha,baseline.identity,baseline.image_elf
disk,object_elf=baseline.disk,baseline.object_elf
sealed_objects,verify_originals=baseline.sealed_objects,baseline.verify_originals
_run,write_json=baseline._run,baseline.write_json
unified=baseline.unified


def memory_source_paths():
    paths={SOURCE,ABI,Path(__file__).resolve(),*PROVIDERS.values(),
           *disjoint.input_paths(),*views.input_paths(),*unified.prelink_input_paths()}
    for module in tuple(sys.modules.values()):
        name=getattr(module,'__file__',None)
        if name:
            path=Path(name).resolve()
            if path.is_relative_to(ROOT) and path.is_file():paths.add(path)
    return sorted(paths)


def frame_source_paths():
    return {FRAME_SOURCE,FRAME_ABI,FRAME_AUTHOR,PREVIOUS_FRAME_AUTHOR,frame_author.PREVIOUS_AUTHOR,
            GETCWD_SOURCE,GETCWD_ABI,Path(getcwd_owner.__file__).resolve(),
            Path(getcwd_owner.author.__file__).resolve()}


def source_paths():
    return sorted(set(baseline.source_paths(resource_layout.ARENA_PROFILE))|resource_layout.source_paths()|set(memory_source_paths())|set(path_metadata_owner.source_paths())|set(at_metadata_owner.source_paths())|pages_owner.source_paths()|context_owner.source_paths()|activation_owner.source_paths()|timer_owner.source_paths()|set(pmm_owner.source_paths())|set(user_memory_owner.source_paths())|set(loader_retire_owner.source_paths())|{*frame_source_paths(),FSTAT_SOURCE,LAYOUT_SOURCE,LAYOUT_ABI,PAGING_SOURCE,PAGING_ABI,DESCRIPTOR_SOURCE,DESCRIPTOR_ABI,STACK_SOURCE,STACK_ABI})


def frame_source_binding():
    """Invert getcwd and metadata layers while retaining their complete owners."""
    original_bridge=baseline.bridge.BRIDGE_SOURCE.read_bytes()
    adapter_path=ROOT/'src/x86_vfs_syscall_frame.hepta'
    original_adapter=adapter_path.read_bytes()
    old_export=b'exports(native_vfs_resident_bridge)\n'
    new_export=b'exports(native_vfs_resident_bridge,native_vfs_frame_bridge)\n'
    assert original_bridge.count(old_export)==1
    header,adapter=original_adapter.split(b'\n',1)
    assert header==b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
    assert adapter.startswith(b'fn f0(') and adapter.count(b'fn f0(')==1
    adapter=adapter.replace(b'fn f0(',b'fn frame_bridge_adapter(',1)
    prefix=original_bridge.replace(old_export,new_export,1)+adapter
    source=FRAME_SOURCE.read_bytes();raw_abi=FRAME_ABI.read_bytes()
    cwd_source=GETCWD_SOURCE.read_bytes();cwd_abi=GETCWD_ABI.read_bytes()
    assert sha(PREVIOUS_FRAME_AUTHOR.read_bytes())==getcwd_frame_author.PREVIOUS_AUTHOR_SHA256
    expected,expected_abi=getcwd_frame_author.compose(source,raw_abi,cwd_source,cwd_abi)
    assert source==expected and raw_abi==getcwd_frame_author.encoded(expected_abi)
    predecessor,previous_abi=getcwd_frame_author.inverse(source,raw_abi,cwd_source,cwd_abi)
    previous_source,previous_contract=frame_author.compose(predecessor)
    assert predecessor==previous_source and previous_abi==frame_author.encoded(previous_contract)
    getcwd_validation=getcwd_owner.binding()
    getcwd_body=getcwd_frame_author.component_body(cwd_source,cwd_abi)
    assert source.startswith(prefix)
    metadata_source=FSTAT_SOURCE.read_bytes()
    metadata_validation=metadata_owner.binding()
    metadata_body=metadata_owner.embedded_body()
    path_metadata_validation=path_metadata_owner.binding()
    path_header=b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(native_vfs_path_stat)\n'
    path_source=PATH_STAT_SOURCE.read_bytes()
    assert path_source.startswith(path_header)
    path_body=path_source[len(path_header):]
    at_metadata_validation=at_metadata_owner.binding()
    at_source=NEWFSTATAT_SOURCE.read_bytes()
    at_body=frame_author.component_body()
    assert at_source.endswith(at_body)
    appended=metadata_body+path_body+frame_author.SELECTOR+at_body+getcwd_body
    assert source.endswith(appended)
    wrapper=source[len(prefix):-len(appended)]
    assert wrapper.startswith(b'fn native_vfs_frame_bridge(')
    assert len(re.findall(rb'^fn ',wrapper,re.M))==1
    abi=json.loads(raw_abi)
    assert abi['schema']=='heptakernel.x86-vfs-frame-bridge-abi.v4'
    assert abi['source']==str(FRAME_SOURCE.relative_to(ROOT)) and abi['source_sha256']==sha(source)
    assert abi['original_bridge_source_sha256']==sha(original_bridge)
    assert abi['original_adapter_source_sha256']==sha(original_adapter)
    assert abi['profile']=='hepta.hia.program.disjoint.v1'
    assert abi['export']==FRAME_EXPORT and abi['result']=='u32'
    assert abi['arguments']==['raw:mutbuf','user:mutbuf','context:mutbuf']
    assert abi['exact_root_bytes']==[160,4096,13712]
    assert abi['context_regions']==dict(bridge=dict(offset=0,bytes=13536),
        saved=dict(offset=13536,bytes=128),adapter_request=dict(offset=13664,bytes=16),
        process=dict(offset=13680,bytes=32))
    assert abi['frame_adapter_inside_bridge'] and abi['assembly_frame_adapter_calls']==0
    assert abi['metadata_owner']==dict(source=str(FSTAT_SOURCE.relative_to(ROOT)),
        source_sha256=sha(metadata_source),local_function='native_vfs_fstat',
        syscall_number=5,stat_bytes=144,original_body_unchanged=True)
    path_contract=abi['path_stat_owner']
    assert path_contract['source']==str(PATH_STAT_SOURCE.relative_to(ROOT))
    assert path_contract['source_sha256']==sha(path_source)
    assert path_contract['abi']==str(PATH_STAT_ABI.relative_to(ROOT))
    assert path_contract['abi_sha256']==sha(PATH_STAT_ABI.read_bytes())
    assert path_contract['syscall_numbers']==[4,6] and path_contract['syscall_number_low32']
    assert path_contract['exact_root_bytes']==[224,4096,9024] and path_contract['result']=='u64'
    assert path_contract['local_function']=='native_vfs_path_stat'
    assert path_contract['original_body_unchanged'] and path_contract['complete_body_sha256']==sha(path_body)
    assert path_contract['complete_functions']==24 and path_contract['provider_calls_in_object']==2
    assert path_contract['context_views']==dict(namespace=dict(offset=0,bytes=96),
        packet=dict(offset=96,bytes=224),canonical_state=dict(offset=4512,bytes=9024),
        saved=dict(offset=13536,bytes=128))
    at_contract=abi['newfstatat_owner']
    assert at_contract['source']==str(NEWFSTATAT_SOURCE.relative_to(ROOT))
    assert at_contract['source_sha256']==sha(at_source)
    assert at_contract['abi']==str(NEWFSTATAT_ABI.relative_to(ROOT))
    assert at_contract['abi_sha256']==sha(NEWFSTATAT_ABI.read_bytes())
    assert at_contract['syscall_number']==262 and at_contract['syscall_number_low32']
    assert at_contract['exact_root_bytes']==[224,4096,9024] and at_contract['result']=='u64'
    assert at_contract['local_function']=='native_vfs_newfstatat'
    assert at_contract['original_body_unchanged'] and at_contract['complete_body_sha256']==sha(at_body)
    assert at_contract['complete_functions']==27 and at_contract['provider_calls_in_object']==2
    assert at_contract['context_views']==path_contract['context_views']
    assert at_contract['register_offsets']==dict(number=0,dirfd=24,pathname=32,output=40,flags=64)
    assert at_contract['dirfd_signed_low32'] and at_contract['flags_low32'] and at_contract['pathname_and_output_full64']
    assert abi['metadata_dispatch']==dict(syscall_numbers=[4,6,262],syscall_number_low32=True,
        local_selector='frame_path_metadata_select',selector_body_sha256=sha(frame_author.SELECTOR),
        existing_path_stat_numbers=[4,6],newfstatat_number=262,
        packet_provider='native_vfs_open_packet',provider_calls_in_object=2,
        existing_packet_branch_byte_identical=True,all_packet_loans_end_before_selector=True,
        full64_component_result_retained=True,no_additional_external_imports=True)
    assert (abi['ordinary_graph_objects'],abi['ordinary_abi_records'],
        abi['ordinary_rel32_calls'],abi['ordinary_prelink_capacity'])==(32,68,42,32)
    return dict(source=identity(FRAME_SOURCE),abi=identity(FRAME_ABI),contract=abi,
        original_bridge=identity(baseline.bridge.BRIDGE_SOURCE),original_adapter=identity(adapter_path),
        unchanged_original_body_prefix_sha256=sha(prefix),wrapper_sha256=sha(wrapper),
        metadata_owner=identity(FSTAT_SOURCE),metadata_body_sha256=sha(metadata_body),
        metadata_validation=metadata_validation,path_metadata_validation=path_metadata_validation,
        newfstatat_validation=at_metadata_validation,newfstatat_body_sha256=sha(at_body),
        metadata_selector_body_sha256=sha(frame_author.SELECTOR),previous_author=identity(PREVIOUS_FRAME_AUTHOR),
        path_metadata_body_sha256=sha(path_body),author=identity(FRAME_AUTHOR),
        getcwd_validation=getcwd_validation,getcwd_body_sha256=sha(getcwd_body),
        getcwd_source=identity(GETCWD_SOURCE),getcwd_abi=identity(GETCWD_ABI),
        getcwd_exact_predecessor=dict(source_sha256=sha(predecessor),abi_sha256=sha(previous_abi),
            previous_author_recomposition_byte_identical=True),
        getcwd_source_lineage=abi['getcwd_authoring'],source_lineage=abi['source_lineage'])


def build_frame_bridge(output,args,original):
    """Replace exactly the resident bridge object in the existing closed graph."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    binding=frame_source_binding()
    compiler=Path(args.disjoint_compiler_dir).resolve()/'compiler-rebuilt-2'
    compiled=output/'objects';compiled.mkdir()
    row=unified.strict.compile_twice(compiler,compiled,'frame-bridge',FRAME_SOURCE.read_bytes())
    row.update(source_identity=identity(compiled/'frame-bridge.hepta'),
        compile_outputs=[identity(compiled/f'frame-bridge.compile-{i}.stdout') for i in range(2)])
    paths=list(original['ordinary_graph']['object_paths'])
    hashes=list(original['ordinary_graph']['object_sha256'])
    old_path=original['ordinary']['bridge']['path']
    index=paths.index(old_path)
    assert index==26 and len(paths)==32
    paths[index],hashes[index]=row['path'],row['object_sha256']
    admission_dir=output/'admission';admission_dir.mkdir()
    admission=unified.admit_and_link(Path(args.core_compiler).resolve(),admission_dir,
        list(map(Path,paths)),exported=FRAME_EXPORT,expected_object_sha256=hashes)
    assert (admission['prelink']['objects'],admission['prelink']['records'],
        admission['prelink']['relocations'],admission['prelink']['object_capacity'])==(32,68,42,32)
    result=dict(binding=binding,native=row,replaced_index=index,
        replaced_object_sha256=original['ordinary_graph']['object_sha256'][index],
        graph=dict(object_paths=paths,object_sha256=hashes,**admission),
        gate_files={name:identity(admission_dir/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
        shared_library=identity(admission['linked']['path']))
    verify_frame_bridge(result,original)
    write_json(output/'report.json',result)
    return result


def verify_frame_bridge(frame,original):
    assert frame['binding']==frame_source_binding()
    row=frame['native'];source=FRAME_SOURCE.read_bytes()
    assert identity(row['source_identity']['path'])==row['source_identity']
    assert Path(row['source_identity']['path']).read_bytes()==source and row['source_sha256']==sha(source)
    assert row['compiler_sha256']==original['compiler_identities']['disjoint']['sha256']
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    for receipt in row['compile_outputs']:
        assert identity(receipt['path'])==receipt and Path(receipt['path']).read_bytes()==raw
    text=object_elf(raw)['sections']['.text']['data']
    assert sha(text)==row['text_sha256'] and len(text)==row['text_bytes']
    assert unified.strict.abi_records(Path(row['path']))==row['abi']
    packet_import=[entry for entry in row['abi'] if entry['name']=='native_vfs_open_packet']
    assert len(packet_import)==1 and packet_import[0]['kind']==1
    assert packet_import[0]['parameters']==[6,6,7] and packet_import[0]['calls']==2
    assert packet_import[0]['effects']==14 and packet_import[0]['register_words']==6
    graph=frame['graph'];prior=original['ordinary_graph'];index=frame['replaced_index']
    assert index==26 and frame['replaced_object_sha256']==prior['object_sha256'][index]
    assert graph['object_paths']==prior['object_paths'][:index]+[row['path']]+prior['object_paths'][index+1:]
    assert graph['object_sha256']==prior['object_sha256'][:index]+[row['object_sha256']]+prior['object_sha256'][index+1:]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(32,68,42,32,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        receipt=frame['gate_files'][name]
        assert identity(receipt['path'])==receipt and receipt['sha256']==gate[field]
    shared=frame['shared_library'];assert identity(shared['path'])==shared
    assert shared['path']==graph['linked']['path'] and shared['sha256']==graph['linked']['shared_sha256']
    assert _closure(graph['object_paths'])['closed']


def load_abi():
    result=json.loads(ABI.read_bytes())
    assert result['schema']=='heptakernel.disk-boot-memory-abi.v2'
    assert result['source']=='src/disk_boot_memory.hepta'
    assert result['source_sha256']==sha(SOURCE.read_bytes())
    assert result['profile']=='hepta.hia.program.disjoint.v1'
    assert result['export']==MEMORY_EXPORT and result['result']=='u64'
    assert result['arguments']==['lowmem:readbuf','extra:readbuf','work:mutbuf']
    assert result['exact_root_bytes']==[1048576,None,16384]
    assert result['extra_root_bytes_expression']=='0x5df000 - kernel_end'
    assert result['receipt_offset']==32 and result['receipt_version']==2
    assert result['request_location']==dict(root='work',offset=0,bytes=32,immutable=True)
    assert result['receipt_bytes']==128 and result['metadata_window']==[4096,655360]
    assert result['closed_graph']==dict(objects=4,abi_records=7,rel32_calls=3,
        native_gate_capacity=24,cross_graph_externs=0)
    return result


def adapted_source(name,raw):
    header,body=raw.split(b'\n',1)
    assert header==b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
    found=re.match(rb'fn ([A-Za-z_0-9]+)\(',body);assert found
    original=found.group(1);public=('boot_native_'+name).encode()
    assert not re.search(rb'"function"\s*:\s*"'+original+rb'"',body)
    changed=body.replace(b'fn '+original+b'(',b'fn '+public+b'(',1)
    assert changed.replace(b'fn '+public+b'(',b'fn '+original+b'(',1)==body
    return PROFILE+b'exports('+public+b')\n'+changed


def layout_source_binding():
    source=LAYOUT_SOURCE.read_bytes();abi=json.loads(LAYOUT_ABI.read_bytes())
    assert abi['schema']=='heptakernel.disk-init-elf-layout-abi.v1'
    assert abi['source']==str(LAYOUT_SOURCE.relative_to(ROOT)) and abi['source_sha256']==sha(source)
    assert source.startswith(PROFILE+b'exports('+LAYOUT_EXPORT.encode()+b')\n')
    assert abi['profile']=='hepta.hia.program.link-views.v1'
    assert abi['export']==LAYOUT_EXPORT and abi['result']=='u32'
    assert abi['arguments']==['image:readbuf','metadata:readbuf','stack:mutbuf']
    assert abi['image_bytes']==[176,65536]
    assert (abi['metadata_bytes'],abi['stack_request_bytes'])==(32,40)
    assert abi['status']==dict(success=0,bad_shape=1,metadata_binding=2,fixed_layout=8)
    assert abi['refusal_preserves_all_roots'] and abi['metadata_bound_to_same_immutable_image']
    assert abi['input_metadata_must_follow_complete_elf_admission'] and not abi['complete_elf_validator']
    return dict(source=identity(LAYOUT_SOURCE),abi=identity(LAYOUT_ABI),contract=abi)


def paging_source_binding():
    """Bind fixed table policy and the nonconcurrent publication contract."""
    source=PAGING_SOURCE.read_bytes();abi=json.loads(PAGING_ABI.read_bytes())
    assert abi['schema']=='heptakernel.disk-init-user-paging-abi.v3'
    assert abi['source']==str(PAGING_SOURCE.relative_to(ROOT)) and abi['source_sha256']==sha(source)
    assert source.startswith(PROFILE+b'exports('+PAGING_EXPORT.encode()+b')\n')
    assert abi['profile']=='hepta.hia.program.link-views.v1'
    assert abi['export']==PAGING_EXPORT and abi['result']=='u32'
    assert abi['arguments']==['request:readbuf','tables:mutbuf','receipt:mutbuf']
    assert abi['exact_root_bytes']==[320,24576,32]
    assert abi['request_header_bytes']==64
    assert abi['status']==dict(success=0,bad_shape=1,bad_request=2,
        bootstrap_table_state=3,receipt_not_empty=4)
    assert abi['request_fields']==[
        dict(name=name,offset=offset,type='u64',encoding='little-endian')
        for name,offset in zip(('version','kernel_start','kernel_end','tables_physical',
            'reserved_code_zero','reserved_data_zero','reserved_stack_zero','copy_physical'),range(0,64,8))]+[
        dict(name='published_user_memory_claim',offset=64,type='256-byte receipt',encoding='32 little-endian u64 words')]
    assert (abi['request_version'],abi['kernel_start'],abi['kernel_end_maximum'],
        abi['physical_alignment'])==(3,0x100000,0x5df000,4096)
    assert abi['physical_extent_bytes']==dict(tables=24576,copy=8192,stack=4096,
        code=4096,data0=4096,data1=4096,data2=4096,data3=4096)
    assert abi['table_page_order']==['pml4','pdpt','kernel_pd','copy_pt','user_pd','user_pt']
    assert abi['bootstrap_nonleaf_indices']==[0,256,512]
    assert abi['bootstrap_huge_indices']==[1024,1536]
    assert abi['admitted_hardware_bits']==dict(absent=0,huge_leaf=96,present_nonleaf=32)
    assert abi['published_entry_indices']==[513,1027,1536,1537,1552,1553,1554,1555,1556,
        2047,2048,2560,2562,2564,2565,2566,2567]
    assert abi['receipt_fields']==['version=1','tables_physical','published_entries=17','cr3_reload_required=1']
    assert abi['user_memory_claim']==dict(offset=64,bytes=256,magic_ascii='HKUSR001',
        magic=int.from_bytes(b'HKUSR001','little'),version=1,
        fields=['magic','version','page_count','page_bytes','used_metadata_bytes','arena_count',
            'free_before','free_after','alignment_pages','purpose','pool_low','pool_high',
            'stack_virtual_address','code_virtual_address','data_virtual_address','loader_alias',
            'stack_physical','code_physical','data0_physical','data1_physical','data2_physical','data3_physical',
            'stack_arena','code_arena','data0_arena','data1_arena','data2_arena','data3_arena',
            'reserved0','reserved1','reserved2','reserved3'],
        physical_offsets_in_request=list(range(192,240,8)),
        arena_offsets_in_request=list(range(240,288,8)),
        page_order=['stack','code','data0','data1','data2','data3'],page_count=6,physical_bytes=4096,
        metadata_used_bounds=[105,4096],arena_count_bounds=[1,32],each_arena_index_below_arena_count=True,
        free_before_bounds=[6,13311],free_after='free_before-6',alignment_pages=1,
        purpose_initial_user_memory=2,pool=[0xc01000,0x4000000],
        stack_virtual=0x40002000,code_virtual=0x40000000,data_virtual=0x40004000,loader_alias=0x610000,
        reserved_words_zero=True,six_pages_pairwise_distinct=True,physical_contiguity_required=False,
        actual_adjacent_owner_receipt_required=True,
        receipt_consistency_is_not_physical_provenance=True,no_release_during_boot=True)
    assert abi['loader_aliases']==dict(base=0x610000,bytes=20480,
        page_order=['code','data0','data1','data2','data3'],copy_pt_indices=list(range(16,21)),
        supervisor_only=True,writable=True,executable=False)
    for name in ('all3072_existing_entries_validated','all_fixed_physical_extents_inside_image',
        'allocated_user_pages_come_only_from_validated_adjacent_claim',
        'all_physical_extents_pairwise_disjoint','caller_binds_physical_root_provenance',
        'caller_excludes_other_live_roots_from_user_backings','caller_owns_all_named_physical_extents',
        'caller_reloads_cr3_before_alias_use','external_mutable_roots_disjoint',
        'nonpublished_table_bytes_preserved','one_bsp_interrupts_disabled',
        'page_table_stores_are_bytewise','receipt_initially_zero','refusal_preserves_all_roots'):
        assert abi[name] is True,name
    for name in ('atomic_live_pte_update_qualified','smp_qualified','tlb_invalidation_performed',
        'all_physical_extents_inside_image'):
        assert abi[name] is False,name
    assert abi['full_linux_acceptance']=='HOLD'
    assert abi['publication_preconditions']==dict(
        active_roots_use_unaffected_identity_mapping=['code','stack','tables','request','receipt'],
        active_identity_exclusive_max=0x600000,
        no_alias_access_from_first_store_through_success_and_completed_cr3_reload=True,
        no_alias_access_actors=['BSP','interrupt handlers','NMI handlers','exception handlers',
            'device actors using these virtual translations'],
        target_virtual_ranges=[['0x600000','0x800000'],['0x40000000','0x40200000']],
        full_modified_parent_pointer_ranges=[['0x600000','0x800000'],['0x40000000','0x80000000']],
        shared_supervisor_high_alias_ranges=[['0xffff800000600000','0xffff800000800000'],
            ['0xffff800040000000','0xffff800080000000']],
        one_bsp_and_if_off_alone_are_sufficient=False,bounded_boot_publication_only=True,
        allocated_user_pages_identity_window=['0xc01000','0x4000000'],
        allocated_user_page_bytes_accessed_during_table_publication=False)
    return dict(source=identity(PAGING_SOURCE),abi=identity(PAGING_ABI),contract=abi)


def descriptor_source_binding():
    """Bind descriptor construction to the resident, exclusive boot contract."""
    source=DESCRIPTOR_SOURCE.read_bytes();abi=json.loads(DESCRIPTOR_ABI.read_bytes())
    assert abi['schema']=='heptakernel.disk-init-descriptor-tables-abi.v2'
    assert abi['source']==str(DESCRIPTOR_SOURCE.relative_to(ROOT)) and abi['source_sha256']==sha(source)
    assert source.startswith(PROFILE+b'exports('+DESCRIPTOR_EXPORT.encode()+b')\n')
    assert abi['profile']=='hepta.hia.program.link-views.v1'
    assert abi['export']==DESCRIPTOR_EXPORT and abi['result']=='u32'
    assert abi['arguments']==['request:readbuf','tables:mutbuf','gdt:mutbuf']
    assert abi['exact_root_bytes']==[2128,4200,72]
    assert abi['status']==dict(success=0,bad_shape=1,bad_request=2,initial_state=3,bad_target=4)
    assert (abi['request_version'],abi['kernel_start'],abi['kernel_end_maximum'])==(2,0x100000,0x5df000)
    assert abi['tables_layout']==dict(idt=dict(offset=0,bytes=4096),tss=dict(offset=4096,bytes=104))
    assert abi['idt_gate']==dict(selector=0x18,ist='0 for vector 32; 1 for all other vectors',irq_vector=32,irq_target='direct native_irq_user export, bound by the caller',type_attributes=0x8e,reserved=0)
    assert abi['irq_stack_bytes']==262144 and abi['fault_stack_bytes']==16384
    assert abi['gdt_tables_fault_stack_irq_stack_pairwise_disjoint']
    assert abi['gdt_changed_entries']==[1,4,5] and abi['gdt_tss_type_before_ltr']==0x89
    assert abi['initial_gdt_accessed_allowed_entries']==[1,2,3]
    assert abi['tss']==dict(rsp0='irq_stack_top',ist1='fault_stack_top',iomap_base=104)
    assert abi['all_targets_validated_before_first_store'] and abi['refusal_preserves_all_roots']
    assert abi['initial_idt_tss_all_zero'] and abi['publication_is_bytewise']
    assert not abi['privileged_activation_performed'] and not abi['atomic_live_descriptor_update_qualified']
    assert not abi['smp_qualified'] and abi['full_linux_acceptance']=='HOLD'
    return dict(source=identity(DESCRIPTOR_SOURCE),abi=identity(DESCRIPTOR_ABI),contract=abi)


def build_boot_graph(output,args,memory):
    """Admit memory owners with ELF, paging, descriptors and user context."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    binding=layout_source_binding()
    paging_binding=paging_source_binding()
    descriptor_binding=descriptor_source_binding()
    compiler=Path(args.views_compiler_dir).resolve()/'compiler-rebuilt-2'
    compiled=output/'objects';compiled.mkdir()
    policies=[]
    for name,path in (('elf-layout',LAYOUT_SOURCE),('user-paging',PAGING_SOURCE),('descriptor-tables',DESCRIPTOR_SOURCE),('user-context',context_owner.SOURCE)):
        row=unified.strict.compile_twice(compiler,compiled,name,path.read_bytes())
        row.update(source_identity=identity(compiled/(name+'.hepta')),
            compile_outputs=[identity(compiled/f'{name}.compile-{i}.stdout') for i in range(2)])
        policies.append(row)
    paths=memory['graph']['object_paths']+[row['path'] for row in policies]
    hashes=memory['graph']['object_sha256']+[row['object_sha256'] for row in policies]
    gate=output/'admission';gate.mkdir()
    admission=unified.admit_and_link(Path(args.core_compiler).resolve(),gate,list(map(Path,paths)),
        exported=LAYOUT_EXPORT,expected_object_sha256=hashes)
    result=dict(binding=binding,native=policies[0],paging_binding=paging_binding,paging_native=policies[1],
        descriptor_binding=descriptor_binding,descriptor_native=policies[2],
        user_context_binding=context_owner.binding(),user_context_native=policies[3],
        graph=dict(object_paths=paths,object_sha256=hashes,**admission),
        closure=_closure(paths),original_memory_graph_unchanged=True,
        gate_files={name:identity(gate/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
        shared_library=identity(admission['linked']['path']))
    verify_boot_graph(result,memory)
    write_json(output/'report.json',result)
    return result


def verify_boot_graph(boot,memory):
    assert boot['binding']==layout_source_binding()
    assert boot['paging_binding']==paging_source_binding()
    assert boot['descriptor_binding']==descriptor_source_binding()
    assert boot['user_context_binding']==context_owner.binding()
    policies=[boot['native'],boot['paging_native'],boot['descriptor_native'],boot['user_context_native']]
    for row,path in zip(policies,(LAYOUT_SOURCE,PAGING_SOURCE,DESCRIPTOR_SOURCE,context_owner.SOURCE),strict=True):
        source=path.read_bytes()
        assert identity(row['source_identity']['path'])==row['source_identity']
        assert Path(row['source_identity']['path']).read_bytes()==source and row['source_sha256']==sha(source)
        assert row['compiler_sha256']==memory['compiler_identities']['views']['sha256']
        raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
        assert len(row['compile_outputs'])==2
        for receipt in row['compile_outputs']:
            assert identity(receipt['path'])==receipt and Path(receipt['path']).read_bytes()==raw
        text=object_elf(raw)['sections']['.text']['data']
        assert sha(text)==row['text_sha256'] and len(text)==row['text_bytes']
        assert unified.strict.abi_records(Path(row['path']))==row['abi']
    graph=boot['graph'];prior=memory['graph']
    assert graph['object_paths']==prior['object_paths']+[row['path'] for row in policies]
    assert graph['object_sha256']==prior['object_sha256']+[row['object_sha256'] for row in policies]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(8,11,3,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    closure=_closure(graph['object_paths']);assert closure==boot['closure']
    assert closure['exports']==sorted(memory['closure']['exports']+[LAYOUT_EXPORT,PAGING_EXPORT,DESCRIPTOR_EXPORT,context_owner.EXPORT])
    assert closure['imports']==memory['closure']['imports']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        receipt=boot['gate_files'][name]
        assert identity(receipt['path'])==receipt and receipt['sha256']==gate[field]
    shared=boot['shared_library'];assert identity(shared['path'])==shared
    assert shared['path']==graph['linked']['path'] and shared['sha256']==graph['linked']['shared_sha256']


def stack_source_binding():
    """Retain the original complete admission and private byte helpers."""
    original=ORIGINAL_STACK_SOURCE.read_bytes()
    header,body=original.split(b'\n',1)
    assert header==b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
    marker=b'block store_stack(p4:mutbuf,m4:mutbuf,base4:u64,entry4:u64,phdr4:u64,phnum4:u64)\n'
    assert body.count(marker)==1
    prefix=body[:body.index(marker)]
    helpers=body[body.index(b'fn read_word('):]
    assert prefix.count(b'fn f0(')==1
    retained=PROFILE+b'exports('+STACK_EXPORT.encode()+b')\n'+prefix.replace(
        b'fn f0(',b'fn '+STACK_EXPORT.encode()+b'(',1)
    source=STACK_SOURCE.read_bytes()
    assert source.startswith(retained) and source.endswith(helpers)
    publication=source[len(retained):-len(helpers)]
    assert publication.startswith(marker) and publication.endswith(b'\nend\n')
    assert source.count(b'\nfn ')==3
    abi=json.loads(STACK_ABI.read_bytes())
    assert abi['schema']=='heptakernel.disk-init-start-stack-abi.v2'
    assert abi['source']==str(STACK_SOURCE.relative_to(ROOT)) and abi['source_sha256']==sha(source)
    assert abi['profile']=='hepta.hia.program.link-views.v1'
    assert abi['export']==STACK_EXPORT and abi['result']=='u32'
    assert abi['arguments']==['request:readbuf','page:mutbuf','receipt:mutbuf']
    assert abi['exact_root_bytes']==[40,4096,16]
    assert abi['status']==dict(success=0,bad_request=1,bad_size=2,bad_values=3)
    assert (abi['argc'],abi['envc'],abi['argv0'])==(1,0,'/bin/init')
    assert (abi['stack_offset'],abi['vector_bytes'],abi['string_offset'],
            abi['string_capacity'],abi['published_bytes'])==(3904,128,4032,64,192)
    assert abi['initial_rsp_alignment']==16 and abi['untouched_prefix_bytes']==0
    assert abi['initialized_page_bytes']==4096 and abi['initialization_after_admission']
    assert abi['argv0_nul_terminated'] and abi['refusal_preserves_all_roots']
    assert abi['external_mutable_roots_disjoint'] and not abi['arbitrary_argv']
    assert abi['retained_admission']==dict(source=str(ORIGINAL_STACK_SOURCE.relative_to(ROOT)),
        source_sha256=sha(original),prefix_sha256=sha(prefix),helpers_sha256=sha(helpers),
        only_public_name_changed=True)
    return dict(source=identity(STACK_SOURCE),abi=identity(STACK_ABI),contract=abi,
        original_source=identity(ORIGINAL_STACK_SOURCE),admission_prefix_sha256=sha(retained),
        publication_sha256=sha(publication),helpers_sha256=sha(helpers))


def build_init_stack(output,args,original,frame):
    """Replace only the default stack provider in the already closed graph."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    binding=stack_source_binding()
    compiler=Path(args.views_compiler_dir).resolve()/'compiler-rebuilt-2'
    compiled=output/'objects';compiled.mkdir()
    row=unified.strict.compile_twice(compiler,compiled,'init-stack',STACK_SOURCE.read_bytes())
    row.update(source_identity=identity(compiled/'init-stack.hepta'),
        compile_outputs=[identity(compiled/f'init-stack.compile-{i}.stdout') for i in range(2)])
    paths=list(frame['graph']['object_paths'])
    hashes=list(frame['graph']['object_sha256'])
    prior=original['ordinary_provider_adaptations']['stack']
    index=paths.index(prior['path'])
    assert index==31 and len(paths)==32
    paths[index],hashes[index]=row['path'],row['object_sha256']
    gate=output/'admission';gate.mkdir()
    admission=unified.admit_and_link(Path(args.core_compiler).resolve(),gate,list(map(Path,paths)),
        exported=STACK_EXPORT,expected_object_sha256=hashes)
    result=dict(binding=binding,native=row,replaced_index=index,
        replaced_object_sha256=frame['graph']['object_sha256'][index],
        graph=dict(object_paths=paths,object_sha256=hashes,**admission),
        closure=_closure(paths),original_stack_and_frame_graph_preserved=True,
        gate_files={name:identity(gate/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
        shared_library=identity(admission['linked']['path']))
    verify_init_stack(result,original,frame)
    write_json(output/'report.json',result)
    return result


def verify_init_stack(stack,original,frame):
    assert stack['binding']==stack_source_binding()
    row=stack['native'];source=STACK_SOURCE.read_bytes()
    assert identity(row['source_identity']['path'])==row['source_identity']
    assert Path(row['source_identity']['path']).read_bytes()==source and row['source_sha256']==sha(source)
    assert row['compiler_sha256']==original['compiler_identities']['views']['sha256']
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    for receipt in row['compile_outputs']:
        assert identity(receipt['path'])==receipt and Path(receipt['path']).read_bytes()==raw
    text=object_elf(raw)['sections']['.text']['data']
    assert sha(text)==row['text_sha256'] and len(text)==row['text_bytes']
    assert unified.strict.abi_records(Path(row['path']))==row['abi']
    graph=stack['graph'];prior=frame['graph'];index=stack['replaced_index']
    assert index==31 and prior['object_paths'][index]==original['ordinary_provider_adaptations']['stack']['path']
    assert stack['replaced_object_sha256']==prior['object_sha256'][index]
    assert graph['object_paths']==prior['object_paths'][:index]+[row['path']]+prior['object_paths'][index+1:]
    assert graph['object_sha256']==prior['object_sha256'][:index]+[row['object_sha256']]+prior['object_sha256'][index+1:]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(32,68,42,32,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    assert _closure(graph['object_paths'])==stack['closure']==_closure(prior['object_paths'])
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        receipt=stack['gate_files'][name]
        assert identity(receipt['path'])==receipt and receipt['sha256']==gate[field]
    shared=stack['shared_library'];assert identity(shared['path'])==shared
    assert shared['path']==graph['linked']['path'] and shared['sha256']==graph['linked']['shared_sha256']


def _snapshot(output,sources):
    for index,(path,row) in enumerate(sorted(sources.items())):
        path=Path(path)
        relative=path.relative_to(ROOT) if path.is_relative_to(ROOT) else Path('external')/str(index)/path.name
        target=output/'inputs'/relative;target.parent.mkdir(parents=True,exist_ok=True)
        raw=path.read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)


def _closure(paths):
    records=[row for path in paths for row in unified.strict.abi_records(Path(path))]
    exports=[row['name'] for row in records if row['kind']==2]
    imports=[row['name'] for row in records if row['kind']==1]
    assert len(exports)==len(set(exports)) and set(imports)<=set(exports)
    return dict(exports=sorted(exports),imports=sorted(imports),closed=True)


def build_memory(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    sources={str(path):identity(path) for path in memory_source_paths()}
    compilers=dict(core=Path(args.core_compiler).resolve(),
        views=Path(args.views_compiler_dir).resolve()/'compiler-rebuilt-2',
        disjoint=Path(args.disjoint_compiler_dir).resolve()/'compiler-rebuilt-2')
    report=dict(schema='heptakernel.disk-boot-memory-native-build.v1',status='FAIL',
        output=str(output),source_inputs=sources,objects={},runtime_qualified=False,
        host_physical_authenticity_claimed=False,full_linux_acceptance='HOLD')
    try:
        report['abi']=load_abi();report['abi_identity']=identity(ABI)
        report['toolchains']=dict(views=views.validate_compiler(compilers['views'].parent),
            disjoint=disjoint.validate_compiler(compilers['disjoint'].parent))
        lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(compilers['core'].read_bytes())==lock['compiler_sha256']
        report['compiler_identities']={name:identity(path) for name,path in compilers.items()}
        report['tools']={name:identity(Path(shutil.which(name)).resolve()) for name in ('ld','nm')}
        compiled=output/'objects';compiled.mkdir()
        for name,path in [('owner',SOURCE),*PROVIDERS.items()]:
            raw=path.read_bytes();source=raw if name=='owner' else adapted_source(name,raw)
            compiler=compilers['disjoint' if name=='owner' else 'views']
            row=unified.strict.compile_twice(compiler,compiled,name,source)
            row.update(original_source_identity=identity(path),source_identity=identity(compiled/(name+'.hepta')),
                complete_body_preserved_except_public_definition=name!='owner',
                complete_source_unchanged=name=='owner',
                compile_outputs=[identity(compiled/(name+f'.compile-{i}.stdout')) for i in range(2)])
            report['objects'][name]=row
        paths=[report['objects'][name]['path'] for name in ('owner',*PROVIDERS)]
        hashes=[report['objects'][name]['object_sha256'] for name in ('owner',*PROVIDERS)]
        gate=output/'admission';gate.mkdir()
        admission=unified.admit_and_link(compilers['core'],gate,list(map(Path,paths)),
            exported=MEMORY_EXPORT,expected_object_sha256=hashes)
        assert (admission['prelink']['objects'],admission['prelink']['records'],
                admission['prelink']['relocations'],admission['prelink']['object_capacity'])==(4,7,3,24)
        report['graph']=dict(object_paths=paths,object_sha256=hashes,**admission)
        report['closure']=_closure(paths)
        assert report['closure']['exports']==sorted([MEMORY_EXPORT,*('boot_native_'+n for n in PROVIDERS)])
        assert report['closure']['imports']==sorted('boot_native_'+n for n in PROVIDERS)
        report['gate_files']={name:identity(gate/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')}
        report['shared_library']=identity(admission['linked']['path'])
        _snapshot(output,sources);verify_memory(report)
        report.update(status='COMPILED',native_prelink_pass=True,every_original_source_reread=True)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:write_json(output/'report.json',report)
    return report


def verify_memory(built):
    for group in ('source_inputs','compiler_identities','tools'):
        for row in built[group].values():assert identity(row['path'])==row
    assert identity(ABI)==built['abi_identity'] and built['abi']==load_abi()
    graph=built['graph']
    assert len(graph['object_paths'])==len(graph['object_sha256'])==4
    for index,(name,path) in enumerate([('owner',SOURCE),*PROVIDERS.items()]):
        row=built['objects'][name];source=path.read_bytes() if name=='owner' else adapted_source(name,path.read_bytes())
        assert identity(path)==row['original_source_identity']
        assert Path(row['source_identity']['path']).read_bytes()==source and identity(row['source_identity']['path'])==row['source_identity']
        assert sha(source)==row['source_sha256']
        assert row['compiler_sha256']==built['compiler_identities']['disjoint' if name=='owner' else 'views']['sha256']
        assert graph['object_paths'][index]==row['path'] and graph['object_sha256'][index]==row['object_sha256']
        raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
        for receipt in row['compile_outputs']:
            assert identity(receipt['path'])==receipt and Path(receipt['path']).read_bytes()==raw
        text=object_elf(raw)['sections']['.text']['data']
        assert sha(text)==row['text_sha256'] and len(text)==row['text_bytes']
        assert unified.strict.abi_records(Path(row['path']))==row['abi']
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(4,7,3,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    assert _closure(graph['object_paths'])==built['closure']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=built['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    shared=built['shared_library'];assert identity(shared['path'])==shared
    assert shared['path']==graph['linked']['path'] and shared['sha256']==graph['linked']['shared_sha256']


def build(output,args):
    assert getattr(args,'disk_init_resource_profile',resource_layout.ARENA_PROFILE)==resource_layout.ARENA_PROFILE
    selected_args=dict(vars(args));selected_args['disk_init_resource_profile']=resource_layout.ARENA_PROFILE
    args=SimpleNamespace(**selected_args)
    resource_layout.binding()
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-runtime-native-build.v1',status='FAIL',output=str(output),
        runtime_qualified=False,unified_mixed_profile_gate_claimed=False,mixed_profile_prelink_claimed=False)
    try:
        original=baseline.build(output/'disk-exec',args)
        activation=activation_owner.build(output/'activation',args,original)
        timer=timer_owner.build(output/'timer',args,original)
        loader_retire=loader_retire_owner.build(output/'loader-alias-retire',args,original)
        pmm=pmm_owner.build(output/'pmm',args)
        user_memory_claim=user_memory_owner.build(output/'user-memory-claim',args,base_pmm=pmm)
        memory=build_memory(output/'boot-memory',args)
        boot=build_boot_graph(output/'boot-policy',args,memory)
        frame=build_frame_bridge(output/'frame-bridge',args,original)
        stack=build_init_stack(output/'init-stack',args,original,frame)
        pages=pages_owner.build_runtime_replacement(output/'init-pages',args,original,stack)
        sources=dict(original['source_inputs'])
        for path in resource_layout.source_paths():sources[str(path)]=identity(path)
        for path,row in memory['source_inputs'].items():
            assert path not in sources or sources[path]==row;sources[path]=row
        for path in {*frame_source_paths(),LAYOUT_SOURCE,LAYOUT_ABI,PAGING_SOURCE,PAGING_ABI,DESCRIPTOR_SOURCE,DESCRIPTOR_ABI,STACK_SOURCE,STACK_ABI}|set(path_metadata_owner.source_paths())|set(at_metadata_owner.source_paths())|pages_owner.source_paths()|context_owner.source_paths()|activation_owner.source_paths()|timer_owner.source_paths()|set(pmm_owner.source_paths())|set(user_memory_owner.source_paths())|set(loader_retire_owner.source_paths()):sources[str(path)]=identity(path)
        standalone={name:row for name,row in original['standalone'].items() if name!='adapter'}
        standalone.update(activation['standalone'])
        standalone.update(timer['standalone'])
        standalone.update(loader_retire['standalone'])
        adapter_path=original['standalone']['adapter']['path']
        selected=[(path,digest) for path,digest in
            zip(original['object_paths'][32:],original['object_sha256'][32:],strict=True)
            if path!=adapter_path]
        selected.extend(zip(activation['object_paths'],activation['object_sha256'],strict=True))
        selected.extend(zip(timer['object_paths'],timer['object_sha256'],strict=True))
        assert len(selected)==13
        paths=pages['graph']['object_paths']+[path for path,_ in selected]+boot['graph']['object_paths']+user_memory_claim['graph']['object_paths']+loader_retire['object_paths']
        hashes=pages['graph']['object_sha256']+[digest for _,digest in selected]+boot['graph']['object_sha256']+user_memory_claim['graph']['object_sha256']+loader_retire['object_sha256']
        report.update(source_inputs=sources,exports=EXPORTS,resource_profile=original['resource_profile'],
            baseline_report=identity(output/'disk-exec/report.json'),memory_report=identity(output/'boot-memory/report.json'),
            baseline_verifier=identity(Path(baseline.__file__).resolve()),
            compiler_identities=original['compiler_identities'],tools=original['tools'],toolchains=original['toolchains'],
            standalone=standalone,activation=activation,timer=timer,pmm=pmm,user_memory_claim=user_memory_claim,loader_alias_retire=loader_retire,
            ordinary_graph=pages['graph'],boot_graph=boot['graph'],pmm_graph=user_memory_claim['graph'],frame_bridge=frame,boot_policy=boot,init_stack=stack,init_pages=pages,
            abi=memory['abi'],object_paths=paths,object_sha256=hashes,
            ordinary_object_count=32,boot_object_count=8,pmm_object_count=4,standalone_object_count=14,linked_object_count=58,
            assembly_frame_adapter_calls=0,frame_sequence_owned_by_hia=True,
            closed_graphs=dict(disk_vfs=_closure(pages['graph']['object_paths']),boot_memory=boot['closure'],pmm=_closure(user_memory_claim['graph']['object_paths'])),
            default_init_argc=1,default_init_argv0='/bin/init',default_stack_receipt_bytes=192)
        _snapshot(output,sources);verify_build(report)
        report.update(status='COMPILED',independently_admitted_closed_graphs=True,every_original_source_reread=True)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:write_json(output/'report.json',report)
    return report


def verify_build(built, *, _v2):
    assert {str(path) for path in resource_layout.source_paths()}<=set(built['source_inputs'])
    resource_layout.binding()
    for name in ('baseline_report','memory_report','baseline_verifier'):
        assert identity(built[name]['path'])==built[name]
    original=json.loads(Path(built['baseline_report']['path']).read_bytes())
    memory=json.loads(Path(built['memory_report']['path']).read_bytes())
    baseline.verify_build(original);verify_memory(memory)
    assert built['resource_profile']==original['resource_profile']==resource_layout.terminal_binding(resource_layout.ARENA_PROFILE)
    activation=built['activation'];activation_owner.verify(activation,original)
    timer=built['timer'];timer_owner.verify(timer,original)
    loader_retire=built['loader_alias_retire'];loader_retire_owner.verify(loader_retire,original)
    pmm=built['pmm'];pmm_owner.verify(pmm)
    user_memory_claim=built['user_memory_claim'];user_memory_owner.verify(user_memory_claim)
    assert user_memory_claim['base_pmm']==pmm
    boot=built['boot_policy'];verify_boot_graph(boot,memory)
    verify_frame_bridge(built['frame_bridge'],original)
    stack=built['init_stack'];verify_init_stack(stack,original,built['frame_bridge'])
    pages=built['init_pages'];pages_owner.verify_runtime_replacement(pages,original,stack)
    baseline.bridge.baseline.verify_build(built)
    assert built['ordinary_graph']==pages['graph'] and built['boot_graph']==boot['graph'] and built['pmm_graph']==user_memory_claim['graph']
    assert (built['default_init_argc'],built['default_init_argv0'],built['default_stack_receipt_bytes'])==(1,'/bin/init',192)
    selected=[(path,digest) for path,digest in
        zip(original['object_paths'][32:],original['object_sha256'][32:],strict=True)
        if path!=original['standalone']['adapter']['path']]
    selected.extend(zip(activation['object_paths'],activation['object_sha256'],strict=True))
    selected.extend(zip(timer['object_paths'],timer['object_sha256'],strict=True))
    assert len(selected)==13
    assert built['object_paths']==built['ordinary_graph']['object_paths']+[path for path,_ in selected]+boot['graph']['object_paths']+user_memory_claim['graph']['object_paths']+loader_retire['object_paths']
    assert built['object_sha256']==built['ordinary_graph']['object_sha256']+[digest for _,digest in selected]+boot['graph']['object_sha256']+user_memory_claim['graph']['object_sha256']+loader_retire['object_sha256']
    assert len(set(built['object_paths']))==58
    assert built['exports']==EXPORTS and built['abi']==load_abi()
    assert built['standalone']=={**{name:row for name,row in original['standalone'].items() if name!='adapter'},**activation['standalone'],**timer['standalone'],**loader_retire['standalone']}
    assert (built['ordinary_object_count'],built['boot_object_count'],built['pmm_object_count'],built['standalone_object_count'],built['linked_object_count'])==(32,8,4,14,58)
    assert built['assembly_frame_adapter_calls']==0 and built['frame_sequence_owned_by_hia']
    closures=built['closed_graphs']
    assert closures==dict(disk_vfs=_closure(built['ordinary_graph']['object_paths']),
                         boot_memory=boot['closure'],pmm=_closure(user_memory_claim['graph']['object_paths']))
    for name,left in closures.items():
        for other,right in closures.items():
            if name==other:continue
            assert not set(left['exports'])&set(right['exports'])
            assert not set(left['imports'])&set(right['exports'])
    assert not built['unified_mixed_profile_gate_claimed'] and not built['mixed_profile_prelink_claimed']


# Preserve all native-text, relocation, sealing and ELF load checks. The
# additions bind every closed graph and the actual page-rounded kernel end.
def linked_binding(built, linked, image, *, _v2):
    """Resolve only declared rel32 calls, compare every native text/load byte."""
    _v2.require_qualified('disk_init_memory_build_support', built)
    files = [Path(linked).read_bytes(), Path(image).read_bytes()]
    parsed = [image_elf(raw) for raw in files]
    assert [p['bits'] for p in parsed] == [64, 32]
    results, previous = [], None
    for raw, final in zip(files, parsed):
        assert final['kind'] == 2 and final['entry'] == final['symbols']['_start']['value']
        allocated = {name: (s['address'], s['size'], s['flags'], s['type'], s['data'])
                     for name, s in final['sections'].items() if s['flags'] & 2}
        if previous is not None:
            assert allocated == previous
        previous = allocated
        loads = [row for row in final['segments'] if row['type'] == 1]
        assert loads and all(row['address'] == row['physical'] for row in loads)
        ordered = sorted(loads, key=lambda row: row['address'])
        assert all(0x100000 <= row['address'] < row['address'] + row['memory_bytes'] <= 0x5df000
                   and row['flags'] in (5, 6) for row in ordered)
        assert all(a['address'] + a['memory_bytes'] <= b['address'] for a, b in zip(ordered, ordered[1:]))
        for name, section in final['sections'].items():
            if not section['flags'] & 2 or not section['size']:
                continue
            start, end = section['address'], section['address'] + section['size']
            owners = [row for row in loads if row['address'] <= start and end <= row['address'] + row['memory_bytes']]
            assert len(owners) == 1, name
            owner = owners[0]
            assert bool(section['flags'] & 1) == bool(owner['flags'] & 2)
            assert not section['flags'] & 4 or owner['flags'] & 1
            if section['type'] != 8:
                offset = owner['offset'] + start - owner['address']
                assert offset + section['size'] <= owner['offset'] + owner['file_bytes']
                assert raw[offset:offset + section['size']] == section['data']
        native = []
        for path, digest in zip(built['object_paths'], built['object_sha256'], strict=True):
            original_bytes = Path(path).read_bytes()
            assert sha(original_bytes) == digest
            original = object_elf(original_bytes)
            text = original['sections']['.text']
            exports = {name: row for name, row in original['symbols'].items()
                       if row['info'] == 18 and row['section'] == text['index']}
            assert exports
            bases = {final['symbols'][name]['value'] - row['value'] for name, row in exports.items()}
            assert len(bases) == 1
            base = bases.pop()
            wanted = bytearray(text['data'])
            relocations = []
            relocation = original['sections'].get('.rela.text', dict(size=0, data=b''))
            assert all(not row['size'] or name == '.rela.text'
                       for name, row in original['sections'].items() if row['type'] in (4, 9))
            for at in range(0, relocation['size'], 24):
                offset, info, addend = struct.unpack_from('<QQq', relocation['data'], at)
                target_name = original['records'][info >> 32]['name']
                target = final['symbols'][target_name]['value']
                assert info & 0xffffffff == 4 and addend == -4
                assert 1 <= offset and offset + 4 <= len(wanted)
                assert wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4)
                displacement = target + addend - base - offset
                assert -(1 << 31) <= displacement < 1 << 31
                struct.pack_into('<i', wanted, offset, displacement)
                relocations.append(dict(offset=offset, target=target_name, address=target, displacement=displacement))
            assert disk.block.section_bytes_at(final, base, len(wanted)) == wanted
            native.append(dict(path=path, object_sha256=digest, text_base=base,
                text_bytes=len(wanted), original_text_sha256=sha(text['data']),
                loaded_text_sha256=sha(wanted), exports={name: final['symbols'][name]['value'] for name in exports},
                relocations=relocations))
        results.append(dict(bits=final['bits'], native=native, load_segments=loads))
    assert results[0]['native'] == results[1]['native']
    assert sum(len(row['relocations']) for row in results[0]['native']) == \
        built['ordinary_graph']['prelink']['relocations'] + built['boot_graph']['prelink']['relocations'] + built['pmm_graph']['prelink']['relocations']
    final=parsed[0]
    assert final['symbols']['__kernel_start']['value']==0x100000
    top=final['symbols']['__kernel_end']['value']
    assert top%4096==0 and 0x100000<top<=0x5df000
    assert max(row['address']+row['memory_bytes'] for row in final['segments'] if row['type']==1)<=top
    return dict(images=results, all_native_text_bytes_bound=True,
                kernel_reserved_interval=[0x100000,top],
                independently_admitted_boot_objects=8,independently_admitted_pmm_objects=4,
                unified_mixed_profile_gate_claimed=False,
                allocated_sections_identical=True, loaded_bytes_checked=True,
                ordinary_prelink_object_count=len(built['ordinary_graph']['object_paths']), separately_bound_privilege_objects=len(built['standalone']),
                mixed_profile_prelink_claimed=False)


def link_native(output, observer, linker, built):
    """Link exact sealed inputs and return the final ELF64/ELF32 identities."""
    verify_build(built)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    observer, linker = Path(observer).resolve(), Path(linker).resolve()
    observer_id, linker_id = identity(observer), identity(linker)
    linked, image = output / 'guest.elf', output / 'guest32.elf'
    assert not linked.exists() and not image.exists()
    with sealed_objects([observer], [observer_id['sha256']]) as boot, \
            sealed_objects(built['object_paths'], built['object_sha256']) as native:
        _run(output, 'link', [built['tools']['ld']['path'], '-nostdlib', '-z', 'noexecstack',
            '-z', 'max-page-size=0x1000', '-T', linker, '-o', linked,
            *boot['paths'], *native['paths']], pass_fds=boot['descriptors'] + native['descriptors'])
        verify_originals([observer], boot['payloads'])
        verify_originals(built['object_paths'], native['payloads'])
        sealing = dict(objects=len(native['paths']), object_sha256=native['sha256'],
                       seals=native['seals'], observer_seals=boot['seals'])
    assert not _run(output, 'undefined', [built['tools']['nm']['path'], '-u', linked]).strip()
    _run(output, 'convert', [built['tools']['objcopy']['path'], '-O', 'elf32-i386', linked, image])
    assert identity(observer) == observer_id and identity(linker) == linker_id
    proof = linked_binding(built, linked, image)
    result = dict(linked=identity(linked), image=identity(image), observer=observer_id,
                  linker=linker_id, sealed_inputs=sealing, executable_binding=proof,
                  image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output / 'link-report.json', result)
    return result
