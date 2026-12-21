#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and verify fixed disk-init runtime without a user program or QEMU."""
from __future__ import annotations
import argparse,json,re,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Native runtime verification requires Python assertions; disable -O and PYTHONOPTIMIZE')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import disk_init_callback_dispatch_runtime_build_support as native
import author_disk_init_callback_dispatch_boot as boot_author
import check_disk_init_boot_stack as boot_stack
import check_disk_init_fault_stack as fault_stack
import check_disk_init_syscall_exit_stack as syscall_exit_stack
import check_disk_init_callback_dispatch_stack as callback_finish_stack
import disk_init_resource_layout as resource_layout
from test_x86_virtio_blk_legacy import artifact_manifest,command,executable
BOOT=ROOT/'arch/x86_64/disk_init_callback_dispatch_boot.S'
LINKER=ROOT/'arch/x86_64/disk_init_boot.ld'
WRAPPER=ROOT/'tools/ensure_disk_init_runtime.py'
sha,identity,elf=native.sha,native.identity,native.image_elf
COMPILERS=('core-compiler','kernel-compiler-dir','views-compiler-dir','subviews-compiler-dir','disjoint-compiler-dir','capture-compiler-dir','user-frame-compiler-dir','irq-compiler-dir','vm-views-compiler-dir','user-views-compiler-dir','anoncall-compiler-dir','bootcall-compiler-dir','timercall-compiler-dir')
CALLS={name:symbol for name,symbol in native.EXPORTS.items() if name in ('descriptors','memory','memory_start','paging','loader_alias_retire','anon_init','stop_report','snapshot','exec_start','pages','stack','user_context','timer_activate','syscall_start','enter','bridge')}
CALLS['descriptors']=native.EXPORTS['descriptor_start']
CALLS['memory']=native.EXPORTS['memory_admit']
CALLS['stack']=native.EXPORTS['stack_start']
CALLS['user_context']=native.EXPORTS['context_start']
CALLS['pages']=native.EXPORTS['pages_start']
CALLS['anon_init']=native.EXPORTS['anon_start']
CALLS['paging']=native.EXPORTS['paging_start']
CALLS['fault_publish']=native.EXPORTS['fault_publish']
CALLS['exit_publish']=native.EXPORTS['exit_publish']
CALLS['callback_observe']=native.EXPORTS['callback_observe']
CALLS['callback_dispatch']=native.EXPORTS['callback_dispatch']
CALLS['stop_report']=native.EXPORTS['stop_start']
CALLS['activation_start']=native.EXPORTS['activation_start']
CALLS['paging_activate']=native.EXPORTS['paging_activate']
CALLS['device_prepare']=native.EXPORTS['device_prepare']
CALLS['import_prepare']=native.EXPORTS['import_prepare']
CALLS['loader_alias_retire']=native.EXPORTS['loader_alias_start']
CALLS['import']='ext2_vfs_import'
RESERVATIONS=(('kernel-image',None,None),('dma',0x5df000,0x5ea000),('device-context',0x5ef000,0x5f1000),('snapshot',0x7ff000,0xc01000))
def write_json(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def check_assembly_disassembly(dis,observer):
    """Scan every original line except the uniquely bound objdump file header."""
    lines=dis.splitlines(keepends=True)
    header=f'{observer}:     file format elf64-x86-64\n'
    headers=[line for line in lines if 'file format' in line]
    assert headers==[header],('unexpected objdump file header',str(observer),headers)
    # The caller retains the complete disassembly for its log and relocations.
    dis=''.join(line for line in lines if line!=header)
    assert not re.search(r'\b(?:swapgs|iretq?|iretl|sysretq?|syscall|lidt|ltr)\b',dis)
    assert not re.search(r'\bint\s+\$0x80|\bout\s+[^\n]*\$0xf4',dis)
    assert not re.search(r'\bout\w*\s+[^\n]*\$0x(?:21|a1|e9)\b',dis)

def runtime_source_paths():return set(boot_stack.source_paths())|set(fault_stack.source_paths())|set(syscall_exit_stack.source_paths(callback_kind='native-dispatch'))|set(callback_finish_stack.source_paths())|resource_layout.source_paths()|{ROOT/'tests/test_disk_init_callback_dispatch_runtime_binding_contract.py',ROOT/'tests/test_disk_init_callback_dispatch_runtime_build_support.py',ROOT/'tests/test_disk_init_callback_dispatch_image_binding.py',ROOT/'tests/test_disk_init_callback_dispatch_image_binding_controls.py',Path(__file__).resolve(),BOOT,LINKER,WRAPPER,Path(boot_author.__file__).resolve(),boot_author.ORIGINAL,ROOT/'tests/test_disk_init_syscall_start_runtime_binding.py',ROOT/'tests/test_disk_init_timer_activate_runtime_binding.py',ROOT/'tests/test_disk_init_timercall_runtime_binding.py',ROOT/'docs/native-disk-init-timer-activate-runtime.md',ROOT/'docs/native-disk-init-loader-alias-start-runtime.md',ROOT/'tests/test_disk_init_loader_alias_start_runtime_binding.py',ROOT/'docs/native-disk-init-callback-dispatch-runtime.md',ROOT/'tests/test_disk_init_callback_dispatch_runtime_binding.py',ROOT/'tools/disk_init_runtime.mk',ROOT/'tests/test_disk_init_build_cache.py',ROOT/'tests/test_disk_init_runtime_disassembly.py',ROOT/'tests/test_disk_init_memory_start_runtime_binding.py',ROOT/'tests/test_disk_init_memory_admit_runtime_binding.py',ROOT/'tests/test_disk_init_exec_start_runtime_binding.py',ROOT/'tests/test_disk_init_stack_start_runtime_binding.py',ROOT/'tests/test_disk_init_context_start_runtime_binding.py',ROOT/'tests/test_disk_init_pages_start_runtime_binding.py',ROOT/'tests/test_disk_init_anon_start_runtime_binding.py',ROOT/'tests/test_disk_init_paging_start_runtime_binding.py',ROOT/'tests/test_disk_init_fault_publish_runtime_binding.py',ROOT/'tests/test_disk_init_fault_publish_transport.py',ROOT/'tests/test_disk_init_exit_publish_runtime_binding.py',ROOT/'tests/test_disk_init_exit_publish_transport.py',ROOT/'tests/test_disk_init_callback_observe_runtime_binding.py',ROOT/'tests/test_disk_init_callback_observe_transport.py',ROOT/'tests/test_disk_init_callback_finish_runtime_binding.py',ROOT/'tests/test_disk_init_callback_finish_transport.py',ROOT/'tests/test_disk_init_stop_start_runtime_binding.py',ROOT/'tests/test_disk_init_stop_start_transport.py',ROOT/'tests/test_disk_init_activation_start_runtime_binding.py',ROOT/'tests/test_disk_init_activation_start_transport.py',ROOT/'tests/test_disk_init_paging_activate_runtime_binding.py',ROOT/'tests/test_disk_init_paging_activate_transport.py',ROOT/'tests/test_disk_init_descriptor_start_runtime_binding.py',ROOT/'tests/test_disk_init_descriptor_start_transport.py',ROOT/'tests/test_disk_init_device_prepare_runtime_binding.py',ROOT/'tests/test_disk_init_import_prepare_runtime_binding.py',ROOT/'tests/test_disk_init_import_prepare_transport.py',ROOT/'tests/fixtures/disk_init_import_prepare_transport.c',ROOT/'tests/test_disk_init_device_prepare_transport.py',ROOT/'tests/fixtures/disk_init_device_prepare_transport.c',ROOT/'tests/test_disk_init_cr3_refusal.py',ROOT/'tests/test_disk_init_resource_layout.py',ROOT/'tests/test_disk_init_arena_entry.py',ROOT/'tests/fixtures/disk_init_arena_entry.S',ROOT/'tests/fixtures/disk_init_arena_entry.ld',ROOT/'tests/test_x86_virtio_blk_legacy.py',ROOT/'tests/disk_init_runtime_support.py'}
def source_paths():
    boot_author.check(BOOT)
    return sorted(set(native.source_paths())|runtime_source_paths())
ROOTS=(('gdt',72,'mutable'),('boot_request',32,'request'),('exec_fetch_context',512,'mutable'),
 ('startup',152,'mutable'),('system_context',122880,'system-context'),('pml4',24576,'page-tables'),
 ('idt',4200,'descriptor-table'),
 ('user_first',8192,'copy-window'),('boot_work',16384,'boot-work'),
 ('boot_stack',65536,'stack'),('fault_stack',16384,'stack'),
 ('syscall_stack',262144,'stack'),('irq_stack',262144,'stack'),('user_context',192,'mutable'),
 ('captured_frame',8,'mutable'),
 ('fault_record',256,'mutable'),
 ('elf_page_work',488,'mutable'),
 ('elf_envelope',65576,'mutable'),
 ('descriptor_request',2128,'readonly'),('descriptor_state',16,'mutable'),('elf_pages_state',16,'mutable'),
 ('gdt_ptr',10,'readonly'),('idt_ptr',10,'readonly'),('activation_state',32,'mutable'),
 ('user_context_request',80,'readonly'),('user_context_state',16,'mutable'),
 ('paging_receipt',32,'mutable'),('paging_reload_state',16,'mutable'),
 ('pic_mask_state',16,'mutable'),('stop_report_state',16,'mutable'),
 ('irq_state',256,'mutable'),('timer_start_state',16,'mutable'),
 ('pmm_init_state',16,'mutable'),('anon_init_state',16,'mutable'),
 ('user_memory_claim_state',16,'mutable'),('loader_alias_retire_state',16,'mutable'),
 ('loader_alias_retire_receipt',64,'mutable'))

SYSTEM_REGIONS=(('anon_context',0,40960),('pmm_work',40960,12288),
 ('paging_request',53248,64),('user_memory_work',53312,12288),
 ('frame_bridge_context',65600,13712))
ANON_REGIONS=(('anon_state',256,128),('anon_request',384,64),
 ('anon_map_reply',448,32),('anon_pmm_request',480,32),('anon_pmm_reply',512,24),
 ('anon_publish_request',544,128),('anon_zero_request',672,64),('anon_shadow_reply',736,16),
 ('pmm_metadata',4096,4096),('anon_book',8192,544),('anon_transition_request',9280,544),
 ('anon_stage_metadata',12288,4096),('anon_stage_book',16384,544),
 ('anon_before_metadata',20480,4096),('anon_shadow_request',24576,5216),
 ('anon_pt_a',32768,4096),('anon_pt_b',36864,4096))

def exec_start_physical_views(symbols,loads,resident_roots):
    """Prove the late aggregate over existing storage without adding a root."""
    late=symbols['startup'];late_end=symbols['exec_start_late_end']
    assert late==0x4c11d0 and symbols['elf_file']==late+1256
    assert symbols['exec_prepare_startup_end']==late+152
    assert late_end==symbols['elf_file']+65536==late+66792
    assert symbols['exec_fetch_context']==symbols['runtime_state']
    assert symbols['exec_fetch_context_end']==symbols['runtime_state']+512
    views=[dict(name='disk',address=0x800000,bytes=4194304,readonly=True),
        dict(name='runtime',address=symbols['runtime_state'],bytes=512,readonly=False),
        dict(name='late',address=late,bytes=66792,readonly=False)]
    intervals=sorted((v['address'],v['address']+v['bytes']) for v in views)
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[name+'_stack'],symbols[name+'_top'];assert last-first==size
        assert all(end<=first or last<=start for start,end in intervals)
    for view in views[1:]:
        first,last=view['address'],view['address']+view['bytes']
        owners=[s for s in loads if s['physical']<=first<last<=s['physical']+s['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==6
    contained=[]
    for root in resident_roots:
        if root['start']<late_end and late<root['end']:
            assert late<=root['start']<root['end']<=late_end and root['kind']!='stack'
            contained.append(dict(name=root['name'],offset=root['start']-late,bytes=root['bytes']))
    assert {'startup','elf_page_work','elf_envelope'}<=set(row['name'] for row in contained)
    assert not any(root['name']=='exec_start_late' for root in resident_roots)
    reserved=symbols['descriptor_state_reserved'];observation=symbols['descriptor_state']
    assert reserved==late+736 and reserved+16==symbols['elf_pages_state']
    assert observation==symbols['idt']+4200 and observation+16<=late
    assert not any(root['start']<reserved+16 and reserved<root['end'] for root in resident_roots)
    return dict(views=views,late_regions=dict(startup=[0,152],preserved_gap=[152,1104],image=[1256,65536]),
        contained_resident_roots=contained,three_views_pairwise_disjoint=True,
        all_four_active_stacks_excluded=True,existing_resident_inventory_unchanged=True,
        resident_inventory_unchanged_scope='ROOTS names and declared byte sizes only',
        descriptor_observation_relocation=dict(old_address=reserved,new_address=observation,bytes=16),
        reserved_preserved_gap=[736,16],
        late_pt_load_flags=6,runtime_pt_load_flags=6,request_relocation=False,
        readonly_disk_borrow_is_not_hardware_write_protection=True)

def context_start_physical_views(symbols,loads,resident_roots):
    """Bind the existing late aggregate, excluding every live stack."""
    base=symbols['user_context'];end=symbols['user_context_state']+16
    assert base==symbols['irq_top'] and base%16==0 and end==base+1280
    offsets=dict(user_context=0,gs_descriptor=0,initial_frame=32,user_context_end=192,
        captured_frame=192,fault_record=208,startup=464,load_reply=464,
        stack_request=496,stack_receipt=536,startup_end=552,load_scratch=552,
        exec_prepare_startup_end=616,elf_page_work=624,elf_page_work_end=1112,
        paging_receipt=1120,paging_reload_state=1152,pic_mask_state=1168,
        stop_report_state=1184,descriptor_state_reserved=1200,elf_pages_state=1216,
        activation_state=1232,user_context_state=1264,irq_state=1280)
    assert all(symbols[name]==base+offset for name,offset in offsets.items())
    views=[dict(name='request',address=symbols['user_context_request'],bytes=80,readonly=True),
        dict(name='late',address=base,bytes=1280,readonly=False)]
    intervals=sorted((v['address'],v['address']+v['bytes']) for v in views)
    assert intervals[0][1]<=intervals[1][0]
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[name+'_stack'],symbols[name+'_top'];assert last-first==size
        assert all(stop<=first or last<=start for start,stop in intervals)
    for view in views:
        first,last=view['address'],view['address']+view['bytes']
        owners=[p for p in loads if p['physical']<=first<last<=p['physical']+p['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==(5 if view['readonly'] else 6)
    contained=[]
    for root in resident_roots:
        if root['start']<end and base<root['end']:
            assert base<=root['start']<root['end']<=end and root['kind']!='stack'
            contained.append(dict(name=root['name'],offset=root['start']-base,bytes=root['bytes']))
    assert {row['name'] for row in contained}=={'user_context','captured_frame','fault_record','startup',
        'elf_page_work','paging_receipt','paging_reload_state','pic_mask_state','stop_report_state',
        'elf_pages_state','activation_state','user_context_state'}
    assert not any(row['name']=='context_start_late' for row in resident_roots)
    reserved=symbols['descriptor_state_reserved'];observation=symbols['descriptor_state']
    assert reserved==base+1200 and reserved+16==symbols['elf_pages_state']
    assert observation==symbols['idt']+4200 and observation+16<=base
    assert not any(row['start']<reserved+16 and reserved<row['end'] for row in resident_roots)
    return dict(views=views,late_base=base,late_bytes=1280,region_offsets=offsets,
        provider_regions=dict(startup=[464,88],context=[0,192]),counter_fields=dict(calls=1264,status=1272),
        contained_resident_roots=contained,all_four_active_stacks_excluded=True,
        existing_resident_inventory_unchanged=True,
        resident_inventory_unchanged_scope='ROOTS names and declared byte sizes only',
        descriptor_observation_relocation=dict(old_address=reserved,new_address=observation,bytes=16),
        reserved_preserved_gap=[1200,16],relocated_observation_outside_context_aggregate=True,
        request_relocation=False,
        aggregate_starts_at_irq_stack_exclusive_end=True,pt_load_permissions_unchanged=True)

def pages_start_physical_views(symbols,loads,resident_roots):
    """Bind the unchanged late aggregate and the original supervisor alias."""
    retained=exec_start_physical_views(symbols,loads,resident_roots)
    late=symbols['startup'];end=symbols['exec_start_late_end']
    offsets=dict(elf_page_work=160,elf_pages_summary=600,elf_page_work_end=648,
        elf_pages_state=752,elf_envelope=1216,elf_file=1256,exec_start_late_end=66792)
    assert all(symbols[name]==late+offset for name,offset in offsets.items())
    assert symbols['user_memory_work']==symbols['paging_request']+64
    assert symbols['copy_pt']==symbols['pml4']+12288 and symbols['pml4']%4096==0
    assert symbols['__kernel_end']<=0x5df000<0x610000
    contract=json.loads((ROOT/'compatibility/disk-init-user-paging-abi.json').read_bytes())
    assert contract['allocated_user_pages_come_only_from_validated_adjacent_claim']
    assert contract['caller_reloads_cr3_before_alias_use']
    assert contract['loader_aliases']==dict(base=0x610000,bytes=20480,copy_pt_indices=[16,17,18,19,20],
        executable=False,page_order=['code','data0','data1','data2','data3'],supervisor_only=True,writable=True)
    claim=contract['user_memory_claim']
    assert claim['offset']==64 and claim['bytes']==256 and claim['no_release_during_boot']
    assert [at-64 for at in claim['physical_offsets_in_request'][1:]]==[136,144,152,160,168]
    assert claim['pool']==[0xc01000,0x4000000] and claim['physical_contiguity_required'] is False
    views=[dict(retained['views'][1]),dict(retained['views'][2]),
        dict(name='pages',address=0x610000,bytes=20480,readonly=False,supervisor_virtual_alias=True)]
    intervals=sorted((v['address'],v['address']+v['bytes']) for v in views)
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[name+'_stack'],symbols[name+'_top'];assert last-first==size
        assert all(stop<=first or last<=start for start,stop in intervals)
    assert not any(root['name']=='pages_start_late' for root in resident_roots)
    return dict(views=views,late_base=late,late_bytes=end-late,region_offsets=offsets,
        provider_regions=dict(envelope=[1216,65576],work=[160,488]),
        counter_fields=dict(calls=752,status=760),summary_copies=[[624,80],[632,88],[616,208]],
        literal_provider_regions_pairwise_disjoint=True,
        contained_resident_roots=retained['contained_resident_roots'],
        existing_resident_inventory_unchanged=True,all_four_active_stacks_excluded=True,
        resident_inventory_unchanged_scope='ROOTS names and declared byte sizes only',
        descriptor_observation_relocation=retained['descriptor_observation_relocation'],
        reserved_preserved_gap=retained['reserved_preserved_gap'],
        runtime_pt_load_flags=6,late_pt_load_flags=6,
        loader_alias=dict(virtual=0x610000,bytes=20480,writable=True,executable=False,user_accessible=False,
            claim_receipt_address=symbols['user_memory_work'],claim_receipt_bytes=256,
            physical_frame_offsets=[136,144,152,160,168],physical_page_bytes=4096,
            page_order=['code','data0','data1','data2','data3'],physical_contiguity_required=False,
            allocation_window=[0xc01000,0x4000000],copy_pt=symbols['copy_pt'],
            pte_indices=[16,17,18,19,20],pte_flags=0x8000000000000003),
        final_alias_values_require_guest_observation=True,request_relocation=False)

def anon_start_physical_views(symbols,loads,resident_roots):
    """Bind exact prefix/observation views without adding or relocating roots."""
    system=symbols['system_context'];end=system+65600
    observation=symbols['anon_init_state'];observation_end=observation+16
    assert system==symbols['anon_context'] and system%4096==0
    assert symbols['system_context_end']==system+122880
    offsets=dict(anon_context=0,anon_context_end=40960,pmm_work=40960,
        paging_request=53248,user_memory_work=53312,user_memory_work_end=65600,
        paging_request_end=65600,frame_bridge_context=65600)
    assert all(symbols[name]==system+offset for name,offset in offsets.items())
    assert observation==symbols['loader_alias_retire_receipt']+64
    assert observation_end==symbols['elf_envelope'] and observation%16==0
    views=[dict(name='system',address=system,bytes=65600,readonly=False),
        dict(name='observation',address=observation,bytes=16,readonly=False)]
    intervals=sorted((row['address'],row['address']+row['bytes']) for row in views)
    assert intervals[0][1]<=intervals[1][0]
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[name+'_stack'],symbols[name+'_top'];assert last-first==size
        assert all(stop<=first or last<=start for start,stop in intervals)
    for first,last in intervals:
        owners=[p for p in loads if p['physical']<=first<last<=p['physical']+p['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==6
    parents=[r for r in resident_roots if r['start']<end and system<r['end']]
    assert parents==[dict(name='system_context',start=system,end=system+122880,bytes=122880,kind='system-context')]
    states=[r for r in resident_roots if r['start']<observation_end and observation<r['end']]
    assert states==[dict(name='anon_init_state',start=observation,end=observation_end,bytes=16,kind='mutable')]
    assert not any(r['name'] in ('anon_start_system','anon_start_observation') for r in resident_roots)
    provider_views=[dict(name='pool',address=symbols['pmm_work'],bytes=12288,readonly=True),
        dict(name='claim',address=symbols['user_memory_work'],bytes=12288,readonly=True),
        dict(name='context',address=symbols['anon_context'],bytes=40960,readonly=False)]
    provider_intervals=sorted((r['address'],r['address']+r['bytes']) for r in provider_views)
    assert all(a[1]<=b[0] for a,b in zip(provider_intervals,provider_intervals[1:]))
    assert all(system<=first<last<=end for first,last in provider_intervals)
    return dict(views=views,system_parent=parents[0],observation_parent=states[0],region_offsets=offsets,
        provider_views=provider_views,provider_regions=dict(context=[0,40960],pool=[40960,12288],claim=[53312,12288]),
        preserved_paging_header=[53248,64],counter_fields=dict(calls=0,status=8),
        all_four_active_stacks_excluded=True,two_public_roots_pairwise_disjoint=True,
        provider_regions_pairwise_disjoint=True,existing_resident_inventory_unchanged=True,
        observation_uses_existing_anon_init_state=True,pt_load_permissions_unchanged=True,
        new_resident_roots=0,request_relocation=False)

def paging_start_physical_views(symbols,loads,resident_roots):
    """Bind the existing boot-request aggregate and the separate receipt."""
    startup=symbols['boot_request'];end=symbols['boot_stack']
    assert (startup,end)==(0x400050,0x42d000) and end-startup==184240
    offsets=dict(boot_request=0,exec_fetch_context=32,runtime_state=32,
        system_context=4016,anon_context=4016,paging_request=57264,
        user_memory_work=57328,pml4=126896,pdpt=130992,kernel_pd=135088,
        copy_pt=139184,user_pd=143280,user_pt=147376,idt=151472,descriptor_state=155672,boot_work=167856,boot_stack=184240)
    assert all(symbols[name]==startup+offset for name,offset in offsets.items())
    reserved=symbols['descriptor_state_reserved'];observation=symbols['descriptor_state']
    assert observation==symbols['idt']+4200
    assert reserved==symbols['user_context']+1200 and reserved>=end
    assert reserved+16==symbols['elf_pages_state']
    assert not any(r['start']<reserved+16 and reserved<r['end'] for r in resident_roots)
    assert [r for r in resident_roots if r['name']=='descriptor_state']==[
        dict(name='descriptor_state',start=observation,end=observation+16,bytes=16,kind='mutable')]
    assert symbols['runtime_state']+30*8==startup+272
    assert symbols['runtime_state']+31*8==startup+280
    assert symbols['paging_request']+320==symbols['user_memory_work']+256
    assert symbols['pml4']%4096==0 and symbols['paging_receipt']%16==0
    views=[dict(name='startup',address=startup,bytes=184240,readonly=False),
        dict(name='receipt',address=symbols['paging_receipt'],bytes=32,readonly=False)]
    intervals=sorted((r['address'],r['address']+r['bytes']) for r in views)
    assert intervals[0][1]<=intervals[1][0]
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[name+'_stack'],symbols[name+'_top'];assert last-first==size
        assert all(stop<=first or last<=start for start,stop in intervals)
    for first,last in intervals:
        owners=[p for p in loads if p['physical']<=first<last<=p['physical']+p['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==6
    contained=[]
    for root in resident_roots:
        if root['start']<end and startup<root['end']:
            assert startup<=root['start']<root['end']<=end and root['kind']!='stack'
            contained.append(dict(name=root['name'],offset=root['start']-startup,bytes=root['bytes']))
    assert {r['name'] for r in contained}=={'boot_request','exec_fetch_context','system_context','pml4','idt','descriptor_state','user_first','boot_work'}
    receipt=symbols['paging_receipt']
    receipt_roots=[r for r in resident_roots if r['start']<receipt+32 and receipt<r['end']]
    assert receipt_roots==[dict(name='paging_receipt',start=receipt,end=receipt+32,bytes=32,kind='mutable')]
    assert not any(r['name']=='paging_start_startup' for r in resident_roots)
    provider_views=[dict(name='request',address=symbols['paging_request'],bytes=320,readonly=True),
        dict(name='tables',address=symbols['pml4'],bytes=24576,readonly=False),
        dict(name='receipt',address=receipt,bytes=32,readonly=False)]
    provider_intervals=sorted((r['address'],r['address']+r['bytes']) for r in provider_views)
    assert all(a[1]<=b[0] for a,b in zip(provider_intervals,provider_intervals[1:]))
    return dict(views=views,region_offsets=offsets,provider_views=provider_views,
        provider_regions=dict(request=[57264,320],tables=[126896,24576],receipt=[0,32]),
        counter_fields=dict(calls=272,status=280),
        startup_preserved_regions=[[0,272],[288,126608],[151472,32768]],
        contained_resident_roots=contained,receipt_root=receipt_roots[0],
        existing_resident_inventory_unchanged=True,
        resident_inventory_unchanged_scope='ROOTS names and declared byte sizes only',
        descriptor_observation_relocation=dict(old_address=symbols['descriptor_state_reserved'],
            new_address=symbols['descriptor_state'],bytes=16),
        descriptor_observation_preserved_region=[155672,16],
        former_observation_slot_outside_startup_aggregate=True,two_public_roots_pairwise_disjoint=True,
        provider_regions_pairwise_disjoint=True,all_four_active_stacks_excluded=True,
        startup_ends_at_boot_stack_exclusive_start=True,pt_load_permissions_unchanged=True,
        phase2_kept_before_memory_start=True,phase_offset_in_preserved_region=48,
        request_uses_original_adjacent_claim=True,request_relocation=False,new_resident_roots=0)

def callback_observe_physical_views(symbols,loads,resident_roots):
    """Bind both original observation roots outside all four active stacks."""
    runtime=symbols['exec_fetch_context'];slot=symbols['captured_frame']
    assert runtime==symbols['runtime_state'] and symbols['exec_fetch_context_end']==runtime+512
    assert slot==symbols['user_context_end']
    views=[dict(name='runtime',address=runtime,bytes=512,readonly=False),
           dict(name='captured_slot',address=slot,bytes=8,readonly=False)]
    intervals=sorted((row['address'],row['address']+row['bytes']) for row in views)
    assert intervals[0][1]<=intervals[1][0]
    roots={row['name']:row for row in resident_roots}
    assert roots['exec_fetch_context']==dict(name='exec_fetch_context',start=runtime,end=runtime+512,bytes=512,kind='mutable')
    assert roots['captured_frame']==dict(name='captured_frame',start=slot,end=slot+8,bytes=8,kind='mutable')
    for start,end in intervals:
        owners=[load for load in loads if load['physical']<=start<end<=load['physical']+load['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==6
        for stem,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            first,last=symbols[stem+'_stack'],symbols[stem+'_top']
            assert last-first==size and (end<=first or last<=start)
    return dict(views=views,all_four_active_stacks_excluded=True,
        original_resident_roots_unchanged=True,new_resident_roots=0,
        root_bytes=[512,8],runtime_preserved_bytes=480,
        scalar_addresses_dereferenced=False,scalar_provenance_requires_syscall_stack_proof=True)

def callback_finish_physical_views(symbols,loads,resident_roots):
    """Bind the captured syscall frame and original runtime completion root."""
    observed=callback_observe_physical_views(symbols,loads,resident_roots)
    runtime=symbols['runtime_state'];first,last=symbols['syscall_stack'],symbols['syscall_top']
    assert last-first==262144 and first%16==last%16==0
    frame=last-160
    roots={row['name']:row for row in resident_roots}
    assert roots['syscall_stack']==dict(name='syscall_stack',start=first,end=last,bytes=262144,kind='stack')
    assert first<=frame<frame+160==last
    assert runtime+512<=first or last<=runtime
    for stem,size in (('boot',65536),('fault',16384),('irq',262144)):
        lower,upper=symbols[stem+'_stack'],symbols[stem+'_top']
        assert upper-lower==size and (last<=lower or upper<=frame)
    for start,end in ((frame,last),(runtime,runtime+512)):
        owners=[load for load in loads if load['physical']<=start<end<=load['physical']+load['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==6
    return dict(views=[dict(name='frame',address=frame,bytes=160,readonly=True),
                      dict(name='runtime',address=runtime,bytes=512,readonly=False)],
        root_bytes=[160,512],captured_slot=symbols['captured_frame'],frame_scalar=frame,
        frame_is_top_160_bytes_of_syscall_stack=True,frame_root_readonly=True,
        frame_and_runtime_pairwise_disjoint=True,other_active_stacks_excluded=True,
        runtime_all_four_active_stacks_excluded=observed['all_four_active_stacks_excluded'],
        original_resident_roots_unchanged=True,new_resident_roots=0,
        runtime_preserved_bytes=480,actual_capture_and_slot_stability_requires_syscall_stack_proof=True)

def callback_dispatch_physical_views(symbols,loads,resident_roots):
    """Retain the original finish roots for the native dispatch boundary."""
    retained=callback_finish_physical_views(symbols,loads,resident_roots)
    assert retained['root_bytes']==[160,512] and retained['new_resident_roots']==0
    return dict(retained,dispatcher_export=native.EXPORTS['callback_dispatch'],
        provider_export=native.EXPORTS['callback_finish'],
        original_finish_provider_views_preserved=True,
        bridge_result_is_opaque_full_u64_scalar=True,
        complete_bridge_result_transport_required=True,
        dispatch_action_and_normal_return_stack_proofs_required=True)

def stop_start_physical_views(symbols,loads,resident_roots):
    """Bind the two existing mutable stop-coordination roots outside stacks."""
    runtime=symbols['exec_fetch_context'];observation=symbols['stop_report_state']
    assert runtime==symbols['runtime_state'] and symbols['exec_fetch_context_end']==runtime+512
    views=[dict(name='runtime',address=runtime,bytes=512,readonly=False),
           dict(name='observation',address=observation,bytes=16,readonly=False)]
    intervals=sorted((row['address'],row['address']+row['bytes']) for row in views)
    assert intervals[0][1]<=intervals[1][0]
    roots={row['name']:row for row in resident_roots}
    assert roots['exec_fetch_context']==dict(name='exec_fetch_context',start=runtime,end=runtime+512,bytes=512,kind='mutable')
    assert roots['stop_report_state']==dict(name='stop_report_state',start=observation,end=observation+16,bytes=16,kind='mutable')
    for first,last in intervals:
        owners=[load for load in loads if load['physical']<=first<last<=load['physical']+load['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==6
        for stem,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            start,end=symbols[stem+'_stack'],symbols[stem+'_top']
            assert end-start==size and (last<=start or end<=first)
    return dict(views=views,root_bytes=[512,16],runtime_preserved_bytes=496,
        public_roots_pairwise_disjoint=True,all_four_active_stacks_excluded=True,
        original_resident_roots_unchanged=True,new_resident_roots=0,
        pt_load_permissions_unchanged=True)

def activation_start_physical_views(symbols,loads,resident_roots):
    """Bind existing activation observations and both terminal authorities."""
    roots={row['name']:row for row in resident_roots}
    regions=[]
    for name,size,kind,flags in (('activation_state',32,'mutable',6),
            ('idt_ptr',10,'readonly',5),('idt',4200,'descriptor-table',6),('gdt',72,'mutable',6)):
        start=symbols[name];end=start+size
        assert roots[name]==dict(name=name,start=start,end=end,bytes=size,kind=kind)
        owners=[load for load in loads if load['physical']<=start<end<=load['physical']+load['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==flags
        for stem,reserved in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            first,last=symbols[stem+'_stack'],symbols[stem+'_top']
            assert last-first==reserved and (end<=first or last<=start)
        regions.append(dict(name=name,address=start,bytes=size,readonly=kind=='readonly'))
    intervals=sorted((row['address'],row['address']+row['bytes']) for row in regions)
    assert all(left[1]<=right[0] for left,right in zip(intervals,intervals[1:]))
    assert symbols['tss']==symbols['idt']+4096
    return dict(views=[regions[0]],terminal_authority_regions=regions[1:],
        observation_root_bytes=32,idtr_address=symbols['idt_ptr'],idtr_bytes=10,tss_selector=0x20,
        idt_table_bytes=4096,tss_address=symbols['tss'],tss_bytes=104,
        original_regions_pairwise_disjoint=True,all_four_active_stacks_excluded=True,
        original_resident_roots_unchanged=True,new_resident_roots=0,
        actual_descriptor_bytes_require_boot_policy_binding=True,
        compiler_proves_physical_authority=False)

def paging_activate_physical_views(symbols,loads,resident_roots):
    """Borrow exactly two adjacent observation roots and retain CR3 authority."""
    observation=symbols['paging_reload_state'];end=observation+32
    assert symbols['pic_mask_state']==observation+16 and observation%16==0
    expected=[dict(name='paging_reload_state',start=observation,end=observation+16,bytes=16,kind='mutable'),
              dict(name='pic_mask_state',start=observation+16,end=end,bytes=16,kind='mutable')]
    overlapping=[row for row in resident_roots if row['start']<end and observation<row['end']]
    assert sorted(overlapping,key=lambda row:row['start'])==expected
    table=symbols['pml4'];table_end=table+24576
    assert table%4096==0 and 0<table<table_end<=0x600000
    table_roots=[row for row in resident_roots if row['start']<table_end and table<row['end']]
    assert table_roots==[dict(name='pml4',start=table,end=table_end,bytes=24576,kind='page-tables')]
    assert end<=table or table_end<=observation
    for first,last in ((observation,end),(table,table_end)):
        owners=[load for load in loads if load['physical']<=first<last<=load['physical']+load['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==6
        for stem,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            lower,upper=symbols[stem+'_stack'],symbols[stem+'_top']
            assert upper-lower==size and (last<=lower or upper<=first)
    return dict(views=[dict(name='observation',address=observation,bytes=32,readonly=False)],
        observation_root_bytes=32,observation_resident_roots=expected,
        observation_offsets=dict(reload_calls=0,reload_status=8,pic_calls=16,pic_status=24),
        joint_observation_authority=True,observation_roots_exactly_adjacent=True,
        terminal_authority_regions=[dict(name='pml4',address=table,bytes=24576,readonly=False)],
        expected_root=table,candidate_root=table,physical_bits=32,
        original_regions_pairwise_disjoint=True,all_four_active_stacks_excluded=True,
        original_resident_roots_unchanged=True,new_resident_roots=0,
        no_overlapping_aggregate_root=True,pt_load_permissions_unchanged=True,
        live_cr3_and_interrupt_state_require_original_terminal=True,
        compiler_proves_physical_authority=False)

def device_prepare_physical_views(symbols,loads,resident_roots,reservations):
    """Bind the resident runtime and the separately admitted ordinary-RAM view."""
    geometry=resource_layout.load_abi()['geometry'];device=geometry['device_context']
    assert device==dict(address=0x5f0000,bytes=256,reservation=[0x5ef000,0x5f1000])
    first=device['address'];last=first+device['bytes'];base=symbols['runtime_state']
    assert symbols['CTX']==first and base==symbols['exec_fetch_context']
    assert symbols['exec_fetch_context_end']==base+512
    roots={row['name']:row for row in resident_roots};assert len(roots)==len(resident_roots)
    runtime_root=dict(name='exec_fetch_context',start=base,end=base+512,bytes=512,kind='mutable')
    assert roots['exec_fetch_context']==runtime_root
    assert [r for r in resident_roots if r['start']<base+512 and base<r['end']]==[runtime_root]
    assert not any(r['start']<last and first<r['end'] for r in resident_roots)
    expected=dict(name='device-context',start=0x5ef000,end=0x5f1000)
    assert [r for r in reservations if r['start']<last and first<r['end']]==[expected]
    assert expected['start']<=first<last<=expected['end']
    assert symbols['__kernel_end']<=geometry['kernel_end_maximum']<expected['start']
    owners=[row for row in loads if row['physical']<=base<base+512<=row['physical']+row['memory_bytes']]
    assert len(owners)==1 and owners[0]['flags']==6
    assert not any(row['physical']<last and first<row['physical']+row['memory_bytes'] for row in loads)
    views=[dict(name='runtime',address=base,bytes=512,readonly=False,external_reservation=False),
        dict(name='device',address=first,bytes=256,readonly=False,external_reservation=True)]
    intervals=sorted((row['address'],row['address']+row['bytes']) for row in views)
    assert intervals[0][1]<=intervals[1][0]
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        start,end=symbols[name+'_stack'],symbols[name+'_top'];assert end-start==size
        assert all(stop<=start or end<=begin for begin,stop in intervals)
    for key in ('dma','snapshot'):
        start,end=geometry[key]['reservation']
        assert last<=start or end<=first
    assert first>>21==(last-1)>>21==2
    assert expected['end']<geometry['unaffected_identity_exclusive_maximum']==0x600000
    assert geometry['unchanged_identity_pde_indices']==[0,1,2]
    paging=json.loads((ROOT/'compatibility/disk-init-user-paging-abi.json').read_bytes())
    assert paging['publication_preconditions']['active_identity_exclusive_max']==0x600000
    assert 1026 not in paging['published_entry_indices'] and 1027 in paging['published_entry_indices']
    memory=json.loads((ROOT/'compatibility/disk-boot-memory-abi.json').read_bytes())
    reservation=dict(name='context-with-guard-pages',start=expected['start'],end=expected['end'])
    assert reservation in memory['permanent_regions']
    assert memory['source_sha256']==sha((ROOT/memory['source']).read_bytes())
    assert [r for r in memory['receipt_fields'] if r['name'].startswith('context_reserved_')]==[
        dict(name='context_reserved_start',offset=96,type='u64',encoding='little-endian'),
        dict(name='context_reserved_end',offset=104,type='u64',encoding='little-endian')]
    return dict(views=views,root_bytes=[512,256],runtime_resident_root=runtime_root,
        device_external_reservation=expected,device_address=first,device_bytes=256,
        runtime_fields=dict(phase=16,snapshot_count=48,device_admitted=144),
        runtime_preserved_regions=[[0,16],[24,24],[56,88],[152,360]],preserved_runtime_bytes=488,
        pairwise_disjoint=True,all_four_active_stacks_excluded=True,
        existing_external_reservation_reused=True,device_view_outside_every_elf_load=True,
        device_view_outside_every_elf_resident_root=True,device_is_ordinary_ram=True,
        device_zeroing_is_not_elf_zero_fill=True,new_allocations=0,new_elf_resident_roots=0,
        memory_admission_contract=identity(ROOT/'compatibility/disk-boot-memory-abi.json'),
        memory_receipt_context_offsets=[96,104],requires_actual_native_memory_admission=True,
        mapping=dict(identity=True,supervisor=True,writable=True,identity_pde_index=2,
            global_table_word_index=1026,expected_entry_without_hardware_ad=0x400083,
            hardware_ad_mask=0x60,unchanged_by_page_publication=True,
            unaffected_identity_exclusive_maximum=0x600000),
        actual_mapping_requires_guest_observation=True,compiler_proves_physical_authority=False,
        no_device_or_dma_io_in_component=True,atomic_multiword_publication_claimed=False)

def import_prepare_physical_views(symbols,loads,resident_roots):
    """Bind the single existing runtime root and the separate import views."""
    base=symbols['runtime_state'];end=base+512
    assert base==symbols['exec_fetch_context'] and symbols['exec_fetch_context_end']==end
    roots={row['name']:row for row in resident_roots};assert len(roots)==len(resident_roots)
    expected=dict(name='exec_fetch_context',start=base,end=end,bytes=512,kind='mutable')
    assert roots['exec_fetch_context']==expected
    assert [row for row in resident_roots if row['start']<end and base<row['end']]==[expected]
    owners=[row for row in loads if row['physical']<=base<end<=row['physical']+row['memory_bytes']]
    assert len(owners)==1 and owners[0]['flags']==6
    for stem,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        lower,upper=symbols[stem+'_stack'],symbols[stem+'_top']
        assert upper-lower==size and (end<=lower or upper<=base)
    request=symbols['import_request'];request_end=symbols['import_request_end']
    assert request_end-request==107
    assert roots['import_request']==dict(name='import_request',start=request,end=request_end,bytes=107,kind='readonly')
    owners=[row for row in loads if row['physical']<=request<request_end<=row['physical']+row['memory_bytes']]
    assert len(owners)==1 and owners[0]['flags']==5
    state=symbols['state'];system=symbols['system_context']
    assert state==symbols['frame_bridge_context']+4512==system+70112
    assert symbols['system_context_end']==system+122880
    assert roots['system_context']==dict(name='system_context',start=system,end=system+122880,bytes=122880,kind='system-context')
    assert system<=state<state+9024<=system+122880
    provider_views=[dict(name='disk',address=0x800000,bytes=4194304,readonly=True),
        dict(name='request',address=request,bytes=107,readonly=True),
        dict(name='state',address=state,bytes=9024,readonly=False)]
    intervals=sorted((row['address'],row['address']+row['bytes']) for row in provider_views)
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    assert all(stop<=base or end<=start for start,stop in intervals)
    return dict(views=[dict(name='runtime',address=base,bytes=512,readonly=False)],
        root_bytes=[512],runtime_resident_root=expected,runtime_pt_load_flags=6,
        runtime_fields=dict(phase=16,import_count=56),
        modified_regions=dict(phase=[16,8],import_count=[56,8]),
        preserved_regions=[[0,16],[24,32],[64,448]],preserved_bytes=496,
        publication_order=['publish_phase4','wrapped_import_count'],
        existing_runtime_root_only=True,all_four_active_stacks_excluded=True,
        new_allocations=0,new_elf_resident_roots=0,
        original_import_provider_regions=provider_views,
        original_import_regions_pairwise_disjoint=True,runtime_excluded_from_import_provider_views=True,
        readonly_request_pt_load_flags=5,original_resident_root_names_and_sizes_unchanged=True,
        compiler_proves_physical_authority=False)


def descriptor_start_physical_views(symbols,loads,resident_roots):
    """Borrow only the adjacent table/observation roots and the original GDT."""
    table=symbols['idt'];observation=symbols['descriptor_state']
    reserved=symbols['descriptor_state_reserved']
    assert table%4096==0 and symbols['gdt']%16==0 and observation%8==0
    assert symbols['tss']==table+4096 and observation==table+4200
    assert symbols['descriptor_tables_observation_end']==table+4216
    assert reserved==symbols['user_context']+1200 and reserved+16==symbols['elf_pages_state']
    assert symbols['stop_report_state']+16==reserved
    roots={row['name']:row for row in resident_roots}
    assert len(roots)==len(resident_roots)
    expected=[dict(name='idt',start=table,end=table+4200,bytes=4200,kind='descriptor-table'),
        dict(name='descriptor_state',start=observation,end=observation+16,bytes=16,kind='mutable')]
    assert sorted((r for r in resident_roots if r['start']<table+4216 and table<r['end']),
        key=lambda r:r['start'])==expected
    assert roots['descriptor_request']==dict(name='descriptor_request',start=symbols['descriptor_request'],
        end=symbols['descriptor_request']+2128,bytes=2128,kind='readonly')
    assert roots['gdt']==dict(name='gdt',start=symbols['gdt'],end=symbols['gdt']+72,bytes=72,kind='mutable')
    assert not any(r['start']<reserved+16 and reserved<r['end'] for r in resident_roots)
    views=[dict(name='request',address=symbols['descriptor_request'],bytes=2128,readonly=True),
        dict(name='tables_and_observation',address=table,bytes=4216,readonly=False),
        dict(name='gdt',address=symbols['gdt'],bytes=72,readonly=False)]
    intervals=sorted((v['address'],v['address']+v['bytes']) for v in views)
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    for view in views:
        first,last=view['address'],view['address']+view['bytes']
        owners=[p for p in loads if p['physical']<=first<last<=p['physical']+p['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==(5 if view['readonly'] else 6)
    for stem,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[stem+'_stack'],symbols[stem+'_top']
        assert last-first==size
        assert all(stop<=first or last<=start for start,stop in intervals)
    paging=roots['pml4']
    assert paging==dict(name='pml4',start=symbols['pml4'],end=symbols['pml4']+24576,
        bytes=24576,kind='page-tables')
    assert all(stop<=paging['start'] or paging['end']<=start for start,stop in intervals)
    zero_regions=[]
    for name,first,size in (('tables_and_observation',table,4216),('descriptor_state_reserved',reserved,16)):
        owners=[p for p in loads if p['physical']<=first<first+size<=p['physical']+p['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==6
        assert owners[0]['physical']+owners[0]['file_bytes']<=first
        zero_regions.append(dict(name=name,address=first,bytes=size,initial_value=0,
            authority='ELF PT_LOAD zero-filled memory tail'))
    assert observation-symbols['boot_request']==155672
    assert 151472<=155672 and 155672+16<=184240
    assert 552<=1200 and 1200+16<=1264
    return dict(views=views,root_bytes=[2128,4216,72],provider_root_bytes=[2128,4200,72],
        provider_regions=dict(request=[0,2128],tables=[0,4200],gdt=[0,72]),
        counter_fields=dict(calls=4200,status=4208),observation_resident_roots=expected,
        joint_table_observation_authority=True,table_and_observation_exactly_adjacent=True,
        no_overlapping_aggregate_root=True,all_four_active_stacks_excluded=True,
        live_page_tables_excluded=True,request_and_mutable_roots_pairwise_disjoint=True,
        initial_zero_regions=zero_regions,descriptor_observation_relocation=dict(
            old_address=reserved,new_address=observation,bytes=16,
            old_context_offset=1200,new_paging_startup_offset=155672),
        old_context_slot_reserved_without_resident_authority=True,
        old_slot_outside_context_provider_writes=True,new_observation_inside_paging_preserved_region=True,
        new_resident_roots=0,resident_root_names_and_declared_sizes_unchanged=True,
        descriptor_observation_address_unchanged=False,compiler_proves_physical_authority=False,
        atomic_live_descriptor_update_claimed=False)

def timer_activate_physical_views(symbols,loads,resident_roots):
    """Bind the coordinator observation and original terminal roots."""
    inventory={row['name']:row for row in resident_roots}
    specifications=(('observation','timer_start_state',16,'timer_start_state'),
        ('state','irq_state',256,'irq_state'),('descriptor','gs_descriptor',32,'user_context'),
        ('irq_stack','irq_stack',262144,'irq_stack'))
    views=[]
    for name,symbol,size,root_name in specifications:
        first=symbols[symbol];last=first+size;owner=inventory[root_name]
        assert first%8==0 and owner['start']<=first<last<=owner['end']
        if name!='descriptor':assert (owner['start'],owner['bytes'])==(first,size)
        else:assert first==symbols['user_context']==owner['start'] and owner['bytes']==192
        segments=[row for row in loads if row['physical']<=first<last<=row['physical']+row['memory_bytes']]
        assert len(segments)==1 and segments[0]['flags']==6
        views.append(dict(name=name,address=first,bytes=size,readonly=False,resident_root=root_name))
    spans=sorted((row['address'],row['address']+row['bytes']) for row in views)
    assert all(left[1]<=right[0] for left,right in zip(spans,spans[1:]))
    assert symbols['irq_top']==symbols['irq_stack']+262144
    assert symbols['irq_top']%16==0 and symbols['gs_descriptor']%16==0
    for name in ('boot','fault','syscall'):
        first,last=symbols[name+'_stack'],symbols[name+'_top']
        assert all(stop<=first or last<=start for start,stop in spans)
    observation=views[0]
    segment=next(row for row in loads if row['physical']<=observation['address']<
                 observation['address']+16<=row['physical']+row['memory_bytes'])
    offset=observation['address']-segment['physical']
    assert observation['address']%16==0
    assert 0<=segment['file_bytes']<=offset and offset+16<=segment['memory_bytes']
    return dict(views=views,observation_bytes=16,observation_fields=dict(calls=0,status=8),
        original_provider_roots_unchanged=True,descriptor_is_existing_context_prefix=True,
        complete_original_irq_stack_retained=True,all_four_view_intervals_disjoint=True,
        other_live_stacks_excluded=True,all_roots_in_writable_pt_load=True,
        elf_initial_observation_zero=True,loaded_bss_zero_fill_required=True,
        observation_wholly_in_pt_load_zero_fill=True,
        pt_load_zero_fill=[segment['physical']+segment['file_bytes'],segment['physical']+segment['memory_bytes']],
        one_bsp_exclusive_stable_roots_required=True,compiler_physical_authority_claimed=False)


def loader_alias_start_physical_views(symbols,loads,resident_roots):
    """Bind all four roots, including the complete existing observation state."""
    inventory={row['name']:row for row in resident_roots}
    specifications=(('request','paging_request',320,'system_context',True),
        ('tables','pml4',24576,'pml4',False),
        ('receipt','loader_alias_retire_receipt',64,'loader_alias_retire_receipt',False),
        ('state','loader_alias_retire_state',16,'loader_alias_retire_state',False))
    views=[]
    for name,symbol,size,root_name,readonly in specifications:
        first=symbols[symbol];last=first+size;owner=inventory[root_name]
        assert type(first) is int and 0x100000<=first<last<=0x5df000
        assert first%(4096 if name=='tables' else 8)==0
        assert owner['start']<=first<last<=owner['end']
        if name!='request':assert (owner['start'],owner['bytes'],owner['end'])==(first,size,last)
        else:assert owner['start']==symbols['system_context'] and owner['bytes']==122880
        segments=[row for row in loads if row['physical']<=first<last<=row['physical']+row['memory_bytes']]
        assert len(segments)==1 and segments[0]['flags']==6
        views.append(dict(name=name,address=first,bytes=size,readonly=readonly,resident_root=root_name))
    spans=sorted((row['address'],row['address']+row['bytes']) for row in views)
    assert all(left[1]<=right[0] for left,right in zip(spans,spans[1:]))
    for name in ('boot','fault','syscall','irq'):
        first,last=symbols[name+'_stack'],symbols[name+'_top']
        assert first<last and all(stop<=first or last<=start for start,stop in spans)
    state=views[3]
    segment=next(row for row in loads if row['physical']<=state['address']<
                 state['address']+16<=row['physical']+row['memory_bytes'])
    offset=state['address']-segment['physical']
    assert 0<=segment['file_bytes']<=offset and offset+16<=segment['memory_bytes']
    return dict(views=views,root_bytes=[320,24576,64,16],
        state_fields=dict(calls=0,status=8),full_state_extent_bytes=16,
        original_provider_roots_unchanged=True,no_new_resident_root=True,
        all_four_view_intervals_disjoint=True,all_live_stacks_excluded=True,
        writable_nonexecutable_pt_load=True,unaffected_identity_below_6m=True,
        state_admitted_physical_window=[0x100000,0x5df000],
        state_wholly_in_pt_load_zero_fill=True,elf_initial_state_zero=True,
        loaded_bss_zero_fill_required=True,
        pt_load_zero_fill=[segment['physical']+segment['file_bytes'],segment['physical']+segment['memory_bytes']],
        request_and_ownership_receipt_stable_required=True,
        exclusive_bsp_no_reentry_required=True,compiler_physical_authority_claimed=False)


def physical_binding(path):
    image=elf(Path(path).read_bytes());symbols={n:r['value'] for n,r in image['symbols'].items()}
    start,end=symbols['__kernel_start'],symbols['__kernel_end']
    assert start==0x100000 and end%4096==0 and end<=0x5df000
    ranges=[dict(name=n,start=start if a is None else a,end=end if b is None else b) for n,a,b in RESERVATIONS]
    assert end<0x5df000
    ranges.insert(1,dict(name='loader-extra-metadata',start=end,end=0x5df000))
    assert all(a['end']<=b['start'] for a,b in zip(ranges,ranges[1:]))
    loads=[s for s in image['segments'] if s['type']==1]
    assert loads and all(start<=s['physical']<s['physical']+s['memory_bytes']<=end for s in loads)
    writable=[s for s in loads if s['flags']&2]
    assert len(writable)==1 and writable[0]['flags']==6
    assert writable[0]['physical']==symbols['__writable_start']>=resource_layout.WRITABLE_FLOOR
    assert all(resource_layout.WRITABLE_FLOOR<=symbols[name]<end for name in
               ('system_context','pml4','boot_stack','fault_stack','syscall_stack','irq_stack','user_context'))
    memory_admit_base=symbols['boot_request'];memory_admit_end=symbols['boot_stack']
    assert (memory_admit_base,memory_admit_end)==(0x400050,0x42d000)
    assert memory_admit_end-memory_admit_base==184240
    assert symbols['runtime_state']+16-memory_admit_base==48
    assert symbols['runtime_state']+16*8-memory_admit_base==160
    assert symbols['runtime_state']+17*8-memory_admit_base==168
    assert symbols['runtime_state']+29*8-memory_admit_base==264
    assert symbols['boot_work']-memory_admit_base==167856
    assert symbols['boot_work']+16384==memory_admit_end
    assert writable[0]['physical']<=memory_admit_base<memory_admit_end<=writable[0]['physical']+writable[0]['memory_bytes']
    memory_admit_roots=[dict(name='low',address=0,bytes=1048576,readonly=True),
        dict(name='extra',address=end,bytes=0x5df000-end,readonly=True),
        dict(name='startup',address=memory_admit_base,bytes=184240,readonly=False)]
    memory_admit_ranges=sorted((row['address'],row['address']+row['bytes']) for row in memory_admit_roots)
    assert all(a[1]<=b[0] for a,b in zip(memory_admit_ranges,memory_admit_ranges[1:]))
    memory_admit_regions=dict(request=[0,32],phase=[48,8],memory_count=[160,8],
        memory_status=[168,8],captured_rsp=[264,8],work=[167856,16384])
    roots=[dict(name=n,start=symbols[n],end=symbols[n]+b,bytes=b,kind=k) for n,b,k in ROOTS]
    roots.append(dict(name='import_request',start=symbols['import_request'],end=symbols['import_request_end'],bytes=symbols['import_request_end']-symbols['import_request'],kind='readonly'))
    roots.sort(key=lambda r:r['start']);assert all(a['end']<=b['start'] for a,b in zip(roots,roots[1:])),roots
    for root in roots:
        owners=[s for s in loads if s['physical']<=root['start'] and root['end']<=s['physical']+s['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==(5 if root['kind']=='readonly' else 6),(root,owners)
    for n in ('pml4','pdpt','kernel_pd','copy_pt','user_pd','user_pt','idt','user_first','user_second','boot_work','pmm_work','pmm_metadata','system_context','anon_context','anon_pt_a','anon_pt_b'):
        assert symbols[n]%4096==0,n
    assert symbols['initial_frame']%16==0
    assert symbols['saved']%16==0 and symbols['gs_descriptor']%16==0
    assert symbols['idt_ptr']%16==0
    assert symbols['user_context']==symbols['gs_descriptor']
    assert symbols['initial_frame']==symbols['user_context']+32
    assert symbols['user_context_end']==symbols['user_context']+192
    assert symbols['startup']%16==0 and symbols['startup']==symbols['load_reply']
    assert symbols['stack_request']==symbols['startup']+32
    assert symbols['stack_receipt']==symbols['startup']+72
    assert symbols['startup_end']==symbols['startup']+88
    assert symbols['load_scratch']==symbols['startup_end']
    assert symbols['exec_prepare_startup_end']==symbols['startup']+152
    assert not {name+suffix for name in ('exec_fetch','exec_prepare') for suffix in
        ('_arguments_site','_call_site','_call_return','_guard_return')} & set(symbols)
    assert 'exec_fetch_refusal' not in symbols
    assert not {'load_call_site','load_call_return','layout_call_site','layout_call_return','layout_refusal'} & set(symbols)
    assert all(name not in symbols for name in ('user_stack','user_page','user_data'))
    assert symbols['user_memory_work']==symbols['paging_request']+64
    assert symbols['user_memory_work_end']==symbols['user_memory_work']+12288
    assert symbols['paging_request_end']==symbols['paging_request']+12352
    assert symbols['paging_request_end']==symbols['user_memory_work_end']
    assert symbols['pmm_work']==symbols['pmm_metadata']+36864
    assert symbols['paging_request']==symbols['pmm_metadata']+49152
    assert symbols['user_memory_work']==symbols['pmm_metadata']+49216
    assert symbols['user_memory_work_end']==symbols['pmm_metadata']+61504
    assert symbols['user_memory_claim_state']==symbols['pmm_init_state']+16
    assert symbols['memory_start_counters_end']==symbols['pmm_init_state']+32
    assert not {name+suffix for name in ('pmm','user_memory_claim') for suffix in
                ('_count_site','_arguments_site','_call_site','_call_return','_guard_return')} & set(symbols)
    memory_start_roots=[dict(name=name,address=symbols[symbol],bytes=size,readonly=readonly)
        for name,symbol,size,readonly in (('boot','boot_work',16384,True),
            ('memory','pmm_metadata',61504,False),('counters','pmm_init_state',32,False))]
    memory_start_ranges=sorted((row['address'],row['address']+row['bytes']) for row in memory_start_roots)
    assert all(a[1]<=b[0] for a,b in zip(memory_start_ranges,memory_start_ranges[1:]))
    assert symbols['system_context']<=symbols['pmm_metadata']<symbols['user_memory_work_end']<=symbols['system_context_end']
    assert all(start<=first<last<=end for first,last in memory_start_ranges)
    for index,name in enumerate(('pml4','pdpt','kernel_pd','copy_pt','user_pd','user_pt')):
        assert symbols[name]==symbols['pml4']+index*4096
    assert all(start<=root['start']<root['end']<=end<resource_layout.IDENTITY_LIMIT for root in roots)
    assert symbols['user_second']==symbols['user_first']+4096
    assert symbols['tss']==symbols['idt']+4096 and symbols['gdt']%16==0
    assert symbols['trap_table']==symbols['descriptor_request']+80
    assert symbols['elf_page_work_end']==symbols['elf_page_work']+488
    for name,offset in (('elf_page_selectors',0),('load_plans',80),('plan_status',280),
                        ('fill_receipts',320),('fill_status',400),('elf_pages_summary',440)):
        assert symbols[name]==symbols['elf_page_work']+offset
    assert symbols['elf_file']==symbols['elf_envelope']+40
    assert symbols['exec_fetch_context']==symbols['runtime_state']
    assert symbols['exec_fetch_work']==symbols['exec_fetch_context']+256
    assert symbols['exec_fetch_context_end']==symbols['exec_fetch_context']+512
    assert symbols['file_stat']==symbols['exec_fetch_context']+416
    assert not {'exec_stat_request','exec_read_request','invoke_parser','parser_call_site','parser_call_return'} & set(symbols)
    for n,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        assert symbols[n+'_top']-symbols[n+'_stack']==size and symbols[n+'_top']%16==0
    for n,offset in (('namespace',0),('packet',96),('arena',320),('state',4512)):
        assert symbols[n]==symbols['bridge_context']+offset
    assert symbols['frame_bridge_context']==symbols['bridge_context']
    assert symbols['saved']==symbols['frame_bridge_context']+13536
    assert symbols['adapter_request']==symbols['frame_bridge_context']+13664
    assert symbols['process_state']==symbols['frame_bridge_context']+13680
    assert symbols['frame_bridge_context_end']==symbols['frame_bridge_context']+13712
    assert symbols['system_context_end']==symbols['system_context']+122880
    assert symbols['anon_context_end']==symbols['anon_context']+40960
    system_children=[]
    for name,offset,size in SYSTEM_REGIONS:
        assert symbols[name]==symbols['system_context']+offset
        system_children.append(dict(name=name,offset=offset,bytes=size,address=symbols[name]))
    assert all(a['offset']+a['bytes']<=b['offset'] for a,b in zip(system_children,system_children[1:]))
    anon_children=[]
    for name,offset,size in ANON_REGIONS:
        assert symbols[name]==symbols['anon_context']+offset
        anon_children.append(dict(name=name,offset=offset,bytes=size,address=symbols[name]))
    assert all(a['offset']+a['bytes']<=b['offset'] for a,b in zip(anon_children,anon_children[1:]))
    usercopy_regions=[dict(name=name,address=symbols['system_context']+row['offset'],**row)
        for name,row in native.frame_owner.REGIONS.items()]
    assert all(a['offset']+a['bytes']<=b['offset'] for a,b in zip(usercopy_regions,usercopy_regions[1:]))
    assert usercopy_regions[-1]['offset']+usercopy_regions[-1]['bytes']<=122880
    regions={row['name']:row for row in usercopy_regions}
    assert regions['stage']['address']==symbols['arena']+96 and regions['stage']['address']%4==0
    assert regions['request']['address']==symbols['frame_bridge_context_end']
    assert regions['owners']['address']%4096==0
    assert all(regions[name]['address']%8==0 for name in ('plan','path_request','path_plan'))
    assert (regions['path_request']['offset'],regions['path_request']['bytes'])==(79704,64)
    assert (regions['path_plan']['offset'],regions['path_plan']['bytes'])==(79768,192)
    assert {name:{key:row[key] for key in ('offset','bytes')} for name,row in regions.items() if name in native.frame_owner.author.iovec.REGIONS}==native.frame_owner.author.iovec.REGIONS
    assert all(regions[name]['address']%8==0 for name in native.frame_owner.author.iovec.REGIONS)
    assert all(start<=row['address']<row['address']+row['bytes']<=end for row in usercopy_regions)
    assert '.user' not in image['sections']
    exec_start_views=exec_start_physical_views(symbols,loads,roots)
    context_start_views=context_start_physical_views(symbols,loads,roots)
    pages_start_views=pages_start_physical_views(symbols,loads,roots)
    anon_start_views=anon_start_physical_views(symbols,loads,roots)
    paging_start_views=paging_start_physical_views(symbols,loads,roots)
    callback_observe_views=callback_observe_physical_views(symbols,loads,roots)
    callback_finish_views=callback_finish_physical_views(symbols,loads,roots)
    callback_dispatch_views=callback_dispatch_physical_views(symbols,loads,roots)
    stop_start_views=stop_start_physical_views(symbols,loads,roots)
    activation_start_views=activation_start_physical_views(symbols,loads,roots)
    paging_activate_views=paging_activate_physical_views(symbols,loads,roots)
    descriptor_start_views=descriptor_start_physical_views(symbols,loads,roots)
    device_prepare_views=device_prepare_physical_views(symbols,loads,roots,ranges)
    import_prepare_views=import_prepare_physical_views(symbols,loads,roots)
    timer_activate_views=timer_activate_physical_views(symbols,loads,roots)
    loader_alias_start_views=loader_alias_start_physical_views(symbols,loads,roots)
    return dict(symbols=symbols,ownership_reservations=ranges,resident_roots=roots,
      native_exec_start_views=exec_start_views['views'],native_exec_start_containment=exec_start_views,
      native_context_start_views=context_start_views['views'],native_context_start_containment=context_start_views,
      native_pages_start_views=pages_start_views['views'],native_pages_start_containment=pages_start_views,
      native_anon_start_views=anon_start_views['views'],native_anon_start_containment=anon_start_views,
      native_paging_start_views=paging_start_views['views'],native_paging_start_containment=paging_start_views,
      native_callback_observe_views=callback_observe_views['views'],native_callback_observe_containment=callback_observe_views,
      native_callback_finish_views=callback_finish_views['views'],native_callback_finish_containment=callback_finish_views,
      native_callback_dispatch_views=callback_dispatch_views['views'],native_callback_dispatch_containment=callback_dispatch_views,
      native_stop_start_views=stop_start_views['views'],native_stop_start_containment=stop_start_views,
      native_activation_start_views=activation_start_views['views'],native_activation_start_containment=activation_start_views,
      native_paging_activate_views=paging_activate_views['views'],native_paging_activate_containment=paging_activate_views,
      native_descriptor_start_views=descriptor_start_views['views'],native_descriptor_start_containment=descriptor_start_views,
      native_device_prepare_views=device_prepare_views['views'],native_device_prepare_containment=device_prepare_views,
      native_import_prepare_views=import_prepare_views['views'],native_import_prepare_containment=import_prepare_views,
      native_timer_activate_views=timer_activate_views['views'],native_timer_activate_containment=timer_activate_views,
      native_loader_alias_start_views=loader_alias_start_views['views'],native_loader_alias_start_containment=loader_alias_start_views,
      allocated_load_segments=[{k:v for k,v in s.items() if k!='data'} for s in loads],
      all_resource_intervals_disjoint=True,all_resident_roots_disjoint=True,
      composite_system_context=dict(address=symbols['system_context'],bytes=122880,
        children=system_children,anonymous_children=anon_children,
        children_contained_and_pairwise_disjoint=True,
        intentional_parent_child_aliases_only=True),
      native_anon_init_views=[dict(name='pool',address=symbols['pmm_work'],bytes=12288,readonly=True),
        dict(name='claim',address=symbols['user_memory_work'],bytes=12288,readonly=True),
        dict(name='context',address=symbols['anon_context'],bytes=40960)],
      native_vm_frame_views=[dict(name='raw',address_source='captured_frame',bytes=160),
        dict(name='user',address=0x600000,bytes=4096),
        dict(name='context',address=symbols['system_context'],bytes=81920)],
      native_usercopy_frame_views=[dict(name='raw',address_source='captured_frame',bytes=160),
        dict(name='user',address=0x600000,bytes=4096),
        dict(name='context',address=symbols['system_context'],bytes=122880)],
      native_usercopy_regions=usercopy_regions,
      native_usercopy_transport_views=[dict(regions[name],readonly=name!='stage')
        for name in ('plan','owners','stage')],
      native_usercopy_path_input_plan_views=[dict(regions[name],readonly=name!='path_plan')
        for name in ('path_request','owners','path_plan')],
      native_usercopy_path_input_transport_views=[dict(regions[name],readonly=name!='stage')
        for name in ('path_plan','owners','stage')],
      native_usercopy_iovec_plan_views=[dict(regions[name],readonly=name!='iovec_copy_plan')
        for name in ('iovec_copy_request','owners','iovec_copy_plan')],
      native_usercopy_iovec_transport_views=[dict(regions[name],readonly=name!='stage')
        for name in ('iovec_copy_plan','owners','stage')],
      native_usercopy_iovec_scratch_regions=[dict(regions[name]) for name in native.frame_owner.author.iovec.REGIONS],
      native_usercopy_iovec_legacy_vm_prefix_bytes=81920,
      native_usercopy_path_input=dict(syscalls=[2,4,6,257,262],copy_direction=0,maximum_capture_bytes=64,
        request_offset=79704,plan_offset=79768,independent_output_plan_offset=79512,
        complete_legacy_snapshot_bytes=4096,private_packet_restored=True,
        legacy_output_bytes=144,legacy_output_full_interval_required=True),
      native_usercopy_open_views=[
        dict(name='packet',address=regions['packet']['address'],bytes=224,readonly=False),
        dict(name='stage',address=regions['stage']['address'],bytes=4096,readonly=False),
        dict(name='state',address=regions['vfs_state']['address'],bytes=9024,readonly=False)],
      native_usercopy_open=dict(syscalls=[2,257],providers=['native_vfs_legacy_open','vfs_open_syscalls'],
        original_provider_bodies_unchanged=True,private_number_and_path_restored=True,
        full_u32_errno_sign_extension=True,owned_start_required=True),
      native_usercopy_fionread_views=[
        dict(name='request',address=regions['request']['address'],bytes=128,readonly=True),
        dict(name='stage',address=regions['stage']['address'],bytes=4096,readonly=False),
        dict(name='state',address=regions['vfs_state']['address'],bytes=8992,readonly=False)],
      native_usercopy_fionread=dict(syscall=16,command=21531,provider='vfs_fionread_syscalls',
        bytes=4,stage_offset=0,provider_virtual_address=0x600000,copy_direction=1,
        complete_admission_before_user_write=True,incomplete_plan_skips_terminal=True,
        full_private_number_and_pointer_restored=True,pin_tail_not_borrowed=True,
        canonical_state_unchanged=True,no_read_mode_precondition=True),
      native_usercopy_cloexec_views=[
        dict(name='request',address=regions['request']['address'],bytes=128,readonly=True),
        dict(name='reply',address=regions['stage']['address'],bytes=96,readonly=False),
        dict(name='state',address=regions['vfs_state']['address'],bytes=8992,readonly=False)],
      native_usercopy_cloexec=dict(syscall=16,commands=[21584,21585],provider='vfs_dupfd_syscalls',
        effect_mask=14,private_number=72,private_command=2,
        private_arguments_by_command={'21584':0,'21585':1},
        full_private_number_command_argument_restored=True,pin_tail_not_borrowed=True,
        reply_result_offset=0,reply_result_bytes=8,reply_preserved_full_width=True,
        structural_success=0,structural_failure_errno=-5,
        argument_pointer_ignored=True,planner_calls=0,transfer_calls=0,
        selected_descriptor_flag_only=True,alias_descriptor_flags_unchanged=True,
        ofd_cursor_and_flags_unchanged=True,file_and_user_bytes_unchanged=True),
      native_usercopy_transport_roots_contained_aligned_disjoint=True,
      native_usercopy_fstat_views=[
        dict(name='saved',address=regions['request']['address'],bytes=128,readonly=True),
        dict(name='user',address=regions['stage']['address'],bytes=4096,readonly=False),
        dict(name='state',address=regions['vfs_state']['address'],bytes=9024,readonly=True)],
      native_usercopy_fstat_output=dict(syscall=5,provider='native_vfs_fstat',
        address=regions['stage']['address'],bytes=144,stage_offset=0,
        provider_virtual_address=0x600000,copy_direction=1,
        complete_result=0,partial_or_zero_result=-14,inconsistent_transfer_result=-5,
        metadata_errors_precede_copy=True,canonical_state_readonly=True,no_vfs_commit=True),
      native_boot_views=[dict(name='lowmem',address=0,bytes=1048576),dict(name='extra',address=end,bytes=0x5df000-end),dict(name='work',address=symbols['boot_work'],bytes=16384)],
      native_memory_admit_views=memory_admit_roots,native_memory_admit_regions=memory_admit_regions,
      native_memory_admit_preserved_regions=[[0,48],[56,104],[176,167680]],
      native_memory_admit_aliases=dict(startup_base='boot_request',startup_end='boot_stack',
        inactive_parent_subviews_only=True,root_intervals_pairwise_disjoint=True,active_stack_excluded=True),
      native_memory_start_views=memory_start_roots,
      native_memory_start_regions=dict(metadata=[0,4096],pmm_work=[36864,12288],claim_work=[49216,12288]),
      native_memory_start_preserved_regions=[[4096,32768],[49152,64]],
      native_memory_start_counter_views=dict(pmm=[0,16],claim=[16,16]),
      native_memory_start_aliases=dict(memory_parent='system_context',
        counter_members=['pmm_init_state','user_memory_claim_state'],
        existing_resident_roots_retained=True,three_call_views_pairwise_disjoint=True),
      native_pmm_views=[dict(name='boot_work',address=symbols['boot_work'],bytes=16384,readonly=True),
        dict(name='work',address=symbols['pmm_work'],bytes=12288),dict(name='metadata',address=symbols['pmm_metadata'],bytes=4096)],
      native_user_memory_claim_views=[dict(name='pmm_work',address=symbols['pmm_work'],bytes=12288,readonly=True),
        dict(name='metadata',address=symbols['pmm_metadata'],bytes=4096),dict(name='work',address=symbols['user_memory_work'],bytes=12288)],
      native_paging_views=[dict(name='request',address=symbols['paging_request'],bytes=320),dict(name='tables',address=symbols['pml4'],bytes=24576),dict(name='receipt',address=symbols['paging_receipt'],bytes=32)],
      native_paging_request_words=[3,start,end,symbols['pml4'],0,0,0,symbols['user_first']],
      native_paging_claim_receipt=dict(address=symbols['user_memory_work'],bytes=256,request_offset=64),
      user_stack_physical_source=dict(receipt='user_memory_work',byte_offset=128,bytes=4096,allocation_window=[0xc01000,0x4000000]),
      user_memory_physical_sources=dict(receipt='user_memory_work',byte_offset=128,page_bytes=4096,
        page_order=['stack','code','data0','data1','data2','data3'],physical_contiguity_required=False),
      supervisor_loader_alias=dict(virtual=0x610000,bytes=20480,writable=True,executable=False,user_accessible=False,
        retired_after_successful_native_elf_fill=True),
      native_loader_alias_retire_roots=[dict(name='request',address=symbols['paging_request'],bytes=320,readonly=True),
        dict(name='tables',address=symbols['pml4'],bytes=24576),
        dict(name='receipt',address=symbols['loader_alias_retire_receipt'],bytes=64)],
      native_descriptor_views=[dict(name='request',address=symbols['descriptor_request'],bytes=2128),
        dict(name='tables',address=symbols['idt'],bytes=4200),dict(name='gdt',address=symbols['gdt'],bytes=72)],
      native_elf_page_views=[dict(name='envelope',address=symbols['elf_envelope'],capacity=65576),
        dict(name='pages',address=0x610000,bytes=20480,supervisor_virtual_alias=True),dict(name='work',address=symbols['elf_page_work'],bytes=488)],
      native_exec_fetch_views=[dict(name='disk',address=0x800000,bytes=4194304,readonly=True),
        dict(name='context',address=symbols['exec_fetch_context'],bytes=512),
        dict(name='image',address=symbols['elf_file'],bytes=65536)],
      native_exec_fetch_aliases=dict(runtime_observations=[symbols['runtime_state'],256],
        private_work=[symbols['exec_fetch_work'],256],stat_reply=[symbols['file_stat'],48]),
      native_exec_prepare_views=[dict(name='image',address=symbols['elf_file'],capacity=65536,readonly=True),
        dict(name='runtime',address=symbols['runtime_state'],bytes=512),
        dict(name='startup',address=symbols['startup'],bytes=152)],
      native_exec_prepare_startup_aliases=dict(metadata=[symbols['load_reply'],32],
        stack_request=[symbols['stack_request'],40],stack_receipt=[symbols['stack_receipt'],16],
        load_scratch=[symbols['load_scratch'],64],user_context_prefix_bytes=88),
      native_user_context_views=[dict(name='request',address=symbols['user_context_request'],bytes=80),
        dict(name='startup',address=symbols['startup'],bytes=88),dict(name='context',address=symbols['user_context'],bytes=192)],
      publication_roots_use_unaffected_identity_below_6m=True,
      active_writable_roots_above_previous_4m_boundary=True,
      resource_layout_profile=resource_layout.ARENA_PROFILE,
      writable_load_start=symbols['__writable_start'],
      caller_low_info_map_window=[0x1000,0xa0000],extra_metadata_window=[end,0x5df000],extra_e820_admitted_before_read=True,full_lowmem_view_is_available_ram_claimed=False,
      fixed_user_layout=dict(code=0x40000000,code_bytes=4096,stack=0x40002000,stack_bytes=4096,data=0x40004000,data_bytes=16384,copy=0x600000,copy_bytes=4096,unmapped=[0x40001000,0x40003000]),
      actual_multiboot_resource_admission_required_before_device_writes=True)

def call_binding(linked,boot,symbols):
    rows={}
    for name,target in CALLS.items():
        site,end=symbols[name+'_call_site'],symbols[name+'_call_return'];assert end==site+5
        actual=[]
        for path in (linked,boot):
            parsed=elf(Path(path).read_bytes());section=parsed['sections']['.text']
            at=site-section['address'];code=section['data'][at:at+5]
            assert len(code)==5 and code[0]==0xe8 and end+struct.unpack_from('<i',code,1)[0]==symbols[target]
            actual.append(code)
        assert actual[0]==actual[1]
        rows[name]=dict(call_site=site,return_site=end,target=symbols[target],target_symbol=target,bytes_hex=actual[0].hex(),sha256=sha(actual[0]))
    return rows

def callback_observe_binding(linked,boot,symbols):
    """Bind the actual saved-register prefix, full scalars and success guard."""
    start=symbols['syscall_callback'];site=symbols['callback_observe_arguments_site']
    prefix=bytes.fromhex('53 55 41 54 41 55 41 56 41 57 48 83 ec 08 fc')
    assert start+len(prefix)==site and start==symbols['boot_flow_end']
    arguments=bytearray(bytes.fromhex('49 89 f8 49 89 e1'))
    for opcode,target,immediate in (
        (bytes.fromhex('48 8d 3d'),'exec_fetch_context',b'\xbe'+struct.pack('<I',512)),
        (bytes.fromhex('48 8d 15'),'captured_frame',b'\xb9'+struct.pack('<I',8))):
        arguments.extend(opcode+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
        arguments.extend(immediate)
    called,returned=symbols['callback_observe_call_site'],symbols['callback_observe_call_return']
    assert len(arguments)==30 and site+len(arguments)==called and returned==called+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['callback_observe']]-returned)
    guard=bytes.fromhex('48 85 c0 0f 85')+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['callback_observe_guard_return']==symbols['bridge_arguments_site']
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for address,wanted in ((start,prefix),(site,arguments),(called,call),(returned,guard)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted
    return dict(native_export=native.EXPORTS['callback_observe'],root_bytes=[512,8],
        saved_prefix_bytes_hex=prefix.hex(),argument_bytes_hex=arguments.hex(),
        call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),status_bits=64,
        actual_incoming_frame_and_callback_rsp_preserved=True,machine_argument_words=6,
        runtime_fields=dict(phase=16,callback_count=32,callback_rsp=184,frame=192),
        assembly_callback_observation_publications=False,
        next_native_export=native.EXPORTS['bridge'],syscall_stack_proof_required=True)

def callback_finish_binding(linked,boot,symbols):
    """Bind normal admission, both roots, full status, and frame restoration."""
    admitted=symbols['bridge_call_return'];site=symbols['callback_finish_arguments_site']
    admission=bytearray(bytes.fromhex('83 f8 10 74'))
    admission.extend(struct.pack('<b',symbols['process_exit']-(admitted+5)))
    admission.extend(bytes.fromhex('85 c0 0f 85'))
    admission.extend(struct.pack('<i',symbols['fatal_status']-(admitted+13)))
    assert admitted+len(admission)==site
    arguments=bytearray(bytes.fromhex('48 8b 3d'))
    arguments.extend(struct.pack('<i',symbols['captured_frame']-(site+7)))
    arguments.extend(b'\xbe'+struct.pack('<I',160))
    arguments.extend(bytes.fromhex('48 8d 15'))
    arguments.extend(struct.pack('<i',symbols['exec_fetch_context']-(site+19)))
    arguments.extend(b'\xb9'+struct.pack('<I',512))
    arguments.extend(bytes.fromhex('49 89 f8'))
    called,returned=symbols['callback_finish_call_site'],symbols['callback_finish_call_return']
    assert len(arguments)==27 and site+len(arguments)==called and returned==called+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['callback_finish']]-returned)
    guard=bytes.fromhex('48 85 c0 0f 85')+struct.pack('<i',symbols['fatal_status']-(returned+9))
    restore=symbols['callback_finish_restore_frame_site']
    assert returned+len(guard)==symbols['callback_finish_guard_return']==restore
    frame_restore=bytes.fromhex('48 8b 05')+struct.pack('<i',symbols['captured_frame']-(restore+7))
    epilogue=bytes.fromhex('48 83 c4 08 41 5f 41 5e 41 5d 41 5c 5d 5b c3')
    assert restore+len(frame_restore)==symbols['callback_finish_restore_return']
    assert symbols['callback_finish_restore_return']+len(epilogue)==symbols['callback_finish_return_end']==symbols['process_exit']
    assert symbols['runtime_state']==symbols['exec_fetch_context']
    assert symbols['exec_fetch_context_end']==symbols['runtime_state']+512
    names={'bridge_call_return','callback_finish_arguments_site','callback_finish_call_site',
        'callback_finish_call_return','callback_finish_guard_return','callback_finish_restore_frame_site',
        'callback_finish_restore_return','callback_finish_return_end','process_exit','fatal_status',
        'captured_frame','runtime_state','exec_fetch_context','exec_fetch_context_end',native.EXPORTS['callback_finish']}
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        assert all(parsed['symbols'][name]['value']==symbols[name] for name in names)
        for address,wanted in ((admitted,admission),(site,arguments),(called,call),
                (returned,guard),(restore,frame_restore),(symbols['callback_finish_restore_return'],epilogue)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted
    return dict(native_export=native.EXPORTS['callback_finish'],root_bytes=[160,512],
        admission_bytes_hex=admission.hex(),argument_bytes_hex=arguments.hex(),
        call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),
        frame_restore_bytes_hex=frame_restore.hex(),epilogue_bytes_hex=epilogue.hex(),
        machine_argument_words=5,status_bits=64,success_status=0,
        normal_completion_only=True,terminal_exit_bypasses_completion=True,
        frame_scalar_matches_passed_root=True,captured_frame_reloaded_after_success=True,
        architectural_callback_return_is_captured_frame=True,architectural_return_is_status=False,
        runtime_fields=dict(phase=16,completed_returns=40,syscall_result=112,returned_frame=200),
        assembly_callback_completion_publications=False,original_saved_register_restore=True,
        syscall_stack_proof_required=True)


def callback_dispatch_binding(linked,boot,symbols):
    """Bind full bridge status, all six words, canonical action and normal RET."""
    site=symbols['callback_dispatch_arguments_site']
    assert site==symbols['bridge_call_return']
    arguments=bytearray(bytes.fromhex('49 89 c1 48 8b 3d'))
    arguments.extend(struct.pack('<i',symbols['captured_frame']-(site+10)))
    arguments.extend(b'\xbe'+struct.pack('<I',160))
    arguments.extend(bytes.fromhex('48 8d 15'))
    arguments.extend(struct.pack('<i',symbols['exec_fetch_context']-(site+22)))
    arguments.extend(b'\xb9'+struct.pack('<I',512))
    arguments.extend(bytes.fromhex('49 89 f8'))
    called,returned=symbols['callback_dispatch_call_site'],symbols['callback_dispatch_call_return']
    assert len(arguments)==30 and site+len(arguments)==called and returned==called+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['callback_dispatch']]-returned)
    assert returned==symbols['callback_dispatch_action_site']
    action=bytes.fromhex('48 83 f8 10 74')+struct.pack('<b',symbols['process_exit']-(returned+6))
    action_return=symbols['callback_dispatch_action_return']
    assert len(action)==6 and action_return==returned+len(action)
    guard=bytes.fromhex('48 85 c0 0f 85')+struct.pack('<i',symbols['fatal_status']-(action_return+9))
    restore=symbols['callback_finish_restore_frame_site']
    assert action_return+len(guard)==symbols['callback_dispatch_guard_return']==restore
    frame_restore=bytes.fromhex('48 8b 05')+struct.pack('<i',symbols['captured_frame']-(restore+7))
    epilogue=bytes.fromhex('48 83 c4 08 41 5f 41 5e 41 5d 41 5c 5d 5b c3')
    assert restore+len(frame_restore)==symbols['callback_finish_restore_return']
    assert symbols['callback_finish_restore_return']+len(epilogue)==symbols['callback_finish_return_end']==symbols['process_exit']
    assert symbols['runtime_state']==symbols['exec_fetch_context']
    assert symbols['exec_fetch_context_end']==symbols['runtime_state']+512
    removed={'callback_finish_arguments_site','callback_finish_call_site',
        'callback_finish_call_return','callback_finish_guard_return'}
    assert not removed&set(symbols)
    names={'bridge_call_return','callback_dispatch_arguments_site','callback_dispatch_call_site',
        'callback_dispatch_call_return','callback_dispatch_action_site','callback_dispatch_action_return',
        'callback_dispatch_guard_return','callback_finish_restore_frame_site',
        'callback_finish_restore_return','callback_finish_return_end','process_exit','fatal_status',
        'captured_frame','runtime_state','exec_fetch_context','exec_fetch_context_end',
        native.EXPORTS['callback_dispatch'],native.EXPORTS['callback_finish']}
    code_names=names-{'captured_frame','runtime_state','exec_fetch_context','exec_fetch_context_end'}
    for path,bits in zip((linked,boot),(64,32),strict=True):
        parsed=elf(Path(path).read_bytes())
        assert parsed['bits']==bits
        assert not removed&set(parsed['symbols'])
        assert all(parsed['symbols'][name]['value']==symbols[name] for name in names)
        assert all(parsed['symbols'][name]['section']==parsed['sections']['.text']['index'] for name in code_names)
        for address,wanted in ((site,arguments),(called,call),(returned,action),
                (action_return,guard),(restore,frame_restore),(symbols['callback_finish_restore_return'],epilogue)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted
    return dict(native_export=native.EXPORTS['callback_dispatch'],provider_export=native.EXPORTS['callback_finish'],
        root_bytes=[160,512],argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),
        action_bytes_hex=action.hex(),status_guard_bytes_hex=guard.hex(),
        frame_restore_bytes_hex=frame_restore.hex(),epilogue_bytes_hex=epilogue.hex(),
        bridge_status_register='r9',bridge_status_bits=64,normal_completion_only=True,
        assembly_bridge_classification=False,bridge_result_saved_before_root_materialization=True,
        assembly_direct_finish_call=False,
        machine_argument_words=6,bridge_result_argument_bits=64,bridge_classification_bits=32,
        terminal_action_bits=64,terminal_action=16,status_bits=64,success_status=0,
        complete_bridge_rax_preserved_in_r9=True,bridge_result_copied_before_root_materialization=True,
        bridge_classification_owned_by_hia=True,assembly_bridge_result_classification=False,
        assembly_direct_callback_finish_calls=0,original_finish_provider_shared=True,
        terminal_exit_bypasses_completion=True,frame_scalar_matches_passed_root=True,
        captured_frame_reloaded_after_success=True,architectural_callback_return_is_captured_frame=True,
        architectural_return_is_status=False,original_process_exit_owner_preserved=True,
        runtime_fields=dict(phase=16,completed_returns=40,syscall_result=112,returned_frame=200),
        assembly_callback_completion_publications=False,original_saved_register_restore=True,
        syscall_stack_proof_required=True)

def exit_publish_binding(linked,boot,symbols):
    """Bind original terminal admission, exact views and full-width refusal."""
    site=symbols['exit_publish_arguments_site']
    assert site==symbols['process_exit']
    arguments=bytearray()
    for prefix,target,length in ((b'\x48\x8d\x3d','process_state',32),
                                 (b'\x48\x8d\x15','exec_fetch_context',512)):
        arguments.extend(prefix+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
        arguments.extend((b'\xbe' if target=='process_state' else b'\xb9')+struct.pack('<I',length))
    call_site=symbols['exit_publish_call_site'];returned=symbols['exit_publish_call_return']
    assert len(arguments)==24 and site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['exit_publish']]-returned)
    guard=bytes.fromhex('48 85 c0 0f 85')+struct.pack('<i',symbols['fatal_status']-(returned+9))
    guard_return=symbols['exit_publish_guard_return']
    assert returned+len(guard)==guard_return and symbols['process_halt']==guard_return+1
    terminal_site=symbols['bridge_call_return']
    terminal=bytes.fromhex('83 f8 10 74')+struct.pack('<b',site-(terminal_site+5))
    selection={}
    if 'callback_dispatch_action_site' in symbols:
        dispatch=callback_dispatch_binding(linked,boot,symbols)
        terminal_site=symbols['callback_dispatch_action_site']
        terminal=bytes.fromhex('48 83 f8 10 74')+struct.pack('<b',site-(terminal_site+6))
        assert terminal_site+len(terminal)==symbols['callback_dispatch_action_return']
        assert terminal.hex()==dispatch['action_bytes_hex']
        selection=dict(terminal_bridge_result_argument_bits=64,terminal_bridge_classification_owned_by_hia=True,
            terminal_dispatch_return=symbols['callback_dispatch_call_return'],
            terminal_action_site=terminal_site,terminal_action_bits=64,
            terminal_selection_site=terminal_site,terminal_selection_status_bits=64,
            terminal_selection_kind='hia-callback-dispatch-v1',terminal_action=16,
            complete_bridge_status_transported=True)
    halt=bytes.fromhex('fa f4 eb fd')
    assert symbols['runtime_state']==symbols['exec_fetch_context']
    assert symbols['exec_fetch_context_end']==symbols['runtime_state']+512
    assert symbols['process_state']==symbols['frame_bridge_context']+13680
    assert symbols['frame_bridge_context_end']==symbols['process_state']+32
    assert symbols['frame_bridge_context']==symbols['system_context']+65600
    assert symbols['system_context']<=symbols['process_state']<symbols['process_state']+32<=symbols['system_context_end']
    stacks=[]
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[name+'_stack'],symbols[name+'_top']
        assert first%16==last%16==0 and last-first==size
        stacks.append((first,last))
    roots=[('process_state',32),('exec_fetch_context',512)]
    intervals=sorted((symbols[name],symbols[name]+size) for name,size in roots)
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    assert all(end<=first or last<=start for start,end in intervals for first,last in stacks)
    names={'exit_publish_arguments_site','exit_publish_call_site','exit_publish_call_return',
        'exit_publish_guard_return','process_exit','process_halt','bridge_call_return','fatal_status',
        native.EXPORTS['exit_publish'],'process_state','frame_bridge_context','frame_bridge_context_end',
        'system_context','system_context_end','exec_fetch_context','exec_fetch_context_end','runtime_state'}
    names.update(stem+suffix for stem in ('boot','fault','syscall','irq') for suffix in ('_stack','_top'))
    if selection:
        names.update(('callback_dispatch_action_site','callback_dispatch_action_return'))
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes());section=parsed['sections']['.text']
        assert all(parsed['symbols'][name]['value']==symbols[name] for name in names)
        for address,wanted in ((site,bytes(arguments)),(call_site,call),(returned,guard),
                               (guard_return,halt),(terminal_site,terminal)):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
        for name,size in roots:
            address=symbols[name]
            loads=[row for row in parsed['segments'] if row['type']==1 and
                row['address']==row['physical'] and row['physical']<=address and
                address+size<=row['physical']+row['memory_bytes']]
            assert len(loads)==1 and loads[0]['flags']==6
    return dict(native_export=native.EXPORTS['exit_publish'],root_bytes=[32,512],
        argument_site=site,argument_bytes_hex=arguments.hex(),call_site=call_site,
        call_bytes_hex=call.hex(),guard_site=returned,guard_bytes_hex=guard.hex(),
        guard_return=guard_return,coordinator_status_bits=64,success_status=0,
        refusal_target=symbols['fatal_status'],terminal_bridge_status_bits=32,terminal_bridge_status=16,
        terminal_bridge_return=symbols['bridge_call_return'],terminal_branch_bytes_hex=terminal.hex(),
        original_terminal_entry_preserved=True,process_address=symbols['process_state'],
        runtime_address=symbols['runtime_state'],process_view_readonly=True,
        process_record_revalidated=False,descriptor_cleanup_performed=False,
        process_record_within_original_frame_context=True,root_views_pairwise_disjoint=True,
        root_views_disjoint_from_all_stacks=True,root_backing_writable_nonexecutable=True,
        process_exit_publication_owned_by_hia=True,assembly_process_exit_publication=False,
        architecture_halt_retained=True,halt_bytes_hex=halt.hex(),
        syscall_exit_stack_proof_required=True,terminal_path_only=True,
        ordinary_user_return_qualified=False,nested_entry_qualified=False,**selection)

def fault_publish_binding(linked,boot,symbols):
    """Bind exact owned capture transport, diagnostic return and restored IST RSP."""
    site=symbols['fault_publish_arguments_site']
    arguments=bytearray(bytes.fromhex('48 89 e7')+b'\xbe'+struct.pack('<I',208))
    for prefix,target,immediate in (
            (b'\x48\x8d\x15','fault_record',b'\xb9'+struct.pack('<I',256)),
            (b'\x4c\x8d\x05','exec_fetch_context',b'\x41\xb9'+struct.pack('<I',512))):
        arguments.extend(prefix+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
        arguments.extend(immediate)
    call_site=symbols['fault_publish_call_site'];returned=symbols['fault_publish_call_return']
    assert len(arguments)==33 and site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['fault_publish']]-returned)
    restore=bytes.fromhex('48 83 c4 20')
    assert returned+len(restore)==symbols['fault_publish_restore_return']==symbols['fatal_status']
    assert symbols['fatal_trap']<site<call_site<returned<symbols['fatal_status']<symbols['halt_forever']
    assert symbols['runtime_state']==symbols['exec_fetch_context']
    assert symbols['exec_fetch_context_end']==symbols['runtime_state']+512
    stacks=[]
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[name+'_stack'],symbols[name+'_top']
        assert first%16==last%16==0 and last-first==size
        stacks.append((first,last))
    capture=(symbols['fault_top']-208,symbols['fault_top'])
    assert symbols['fault_stack']<=capture[0] and capture[0]%16==0
    roots=[('fault_record',256),('exec_fetch_context',512)]
    intervals=sorted((symbols[name],symbols[name]+size) for name,size in roots)
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    assert all(end<=first or last<=start for start,end in intervals for first,last in stacks)
    names={'fault_publish_arguments_site','fault_publish_call_site','fault_publish_call_return',
        'fault_publish_restore_return','fatal_trap','fatal_status','halt_forever',
        native.EXPORTS['fault_publish'],'fault_record','exec_fetch_context','exec_fetch_context_end','runtime_state'}
    names.update(stem+suffix for stem in ('boot','fault','syscall','irq') for suffix in ('_stack','_top'))
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes());section=parsed['sections']['.text']
        assert all(parsed['symbols'][name]['value']==symbols[name] for name in names)
        for address,wanted in ((site,bytes(arguments)),(call_site,call),(returned,restore),
                               (symbols['fatal_status'],b'\xfa')):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
        for name,size in roots:
            address=symbols[name]
            loads=[row for row in parsed['segments'] if row['type']==1 and
                row['address']==row['physical'] and row['physical']<=address and
                address+size<=row['physical']+row['memory_bytes']]
            assert len(loads)==1 and loads[0]['flags']==6
    return dict(native_export=native.EXPORTS['fault_publish'],root_bytes=[208,256,512],
        argument_site=site,argument_bytes_hex=arguments.hex(),call_site=call_site,
        call_bytes_hex=call.hex(),restore_site=returned,restore_bytes_hex=restore.hex(),
        capture_address=capture[0],capture_end=capture[1],capture_in_private_fault_stack=True,
        capture_readonly=True,capture_controls_bytes=32,original_frame_bytes=176,
        control_word_order=['cr2','cr3','cr0','cr4'],
        record_address=symbols['fault_record'],runtime_address=symbols['runtime_state'],
        mutable_roots_disjoint_from_all_stacks=True,mutable_roots_pairwise_disjoint=True,
        mutable_roots_writable_nonexecutable=True,diagnostic_bits=64,
        normal_return_is_diagnostic_not_success_status=True,
        diagnostic_forwarded_unchanged_to_fatal_status=True,
        restored_fault_rsp=symbols['fault_top']-176,temporary_stack_bytes_released=32,
        fault_record_publication_owned_by_hia=True,assembly_fault_record_publication=False,
        architecture_capture_and_control_reads_remain_in_assembly=True,
        fault_stack_proof_required=True,first_entry_only=True,nested_entry_qualified=False)

def exec_start_binding(linked,boot,symbols):
    """Bind the ordinary owner, its three views, and the common fatal sink."""
    site=symbols['exec_start_arguments_site']
    arguments=bytearray(b'\xbf'+struct.pack('<I',0x800000)+b'\xbe'+struct.pack('<I',4194304))
    for prefix,target,immediate in ((b'\x48\x8d\x15','exec_fetch_context',b'\xb9'+struct.pack('<I',512)),
            (b'\x4c\x8d\x05','startup',b'\x41\xb9'+struct.pack('<I',66792))):
        arguments.extend(prefix+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
        arguments.extend(immediate)
    call_site=symbols['exec_start_call_site'];returned=symbols['exec_start_call_return']
    assert site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['exec_start']]-returned)
    guard=b'\x85\xc0\x0f\x85'+struct.pack('<i',symbols['exec_start_refusal']-(returned+8))
    assert returned+len(guard)==symbols['exec_start_guard_return']
    handoff=pages_start_binding(linked,boot,symbols)
    assert symbols['exec_start_guard_return']==symbols['elf_pages_arguments_site']
    refusal_site=symbols['exec_start_refusal']
    refusal=(b'\x48\x8b\x05'+struct.pack('<i',symbols['runtime_state']+24-(refusal_site+7))+
        b'\xe9'+struct.pack('<i',symbols['fatal_status']-(refusal_site+12)))
    assert symbols['boot_flow_end']==refusal_site+len(refusal)
    initial=b'HDKINIT1'+struct.pack('<Q',1)+bytes(496)
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for address,wanted in ((site,arguments),(call_site,call),(returned,guard),
                (refusal_site,refusal),(symbols['exec_fetch_context'],initial)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted
    return dict(native_export=native.EXPORTS['exec_start'],root_bytes=[4194304,512,66792],
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),
        phase8_after_success_owned_by_hia=True,next_native_export=handoff['native_export'],refusal_bytes_hex=refusal.hex(),
        initial_context_sha256=sha(initial),status_bits=32,published_diagnostic_bits=64,
        published_diagnostic_offset=24,provider_fetch_diagnostic_offset=304,
        late_regions=dict(startup=[0,152],preserved_gap=[152,1104],image=[1256,65536]),
        runtime_observation_offsets=dict(phase=16,parser_calls=64,load_calls=72,file_size=160,entry=168),
        status_classes=dict(success=0,shape_refusal=1,fetch_refusal=2,prepare_refusal=3),
        original_provider_objects_unchanged=True,shape_checks_precede_calls_and_writes=True,
        full_width_diagnostic_copy_owned_by_hia=True,zero_diagnostic_refusals_preserved=True,
        common_fatal_sink_consumes_already_published_diagnostic=True,phase8_requires_owner_success=True,
        assembly_direct_fetch_prepare_calls=0,request_relocation=False,pt_load_permission_change=False,
        execve_qualified=False)

def paging_start_binding(linked,boot,symbols):
    """Bind the ordinary caller without folding in a particular CR3 variant."""
    assert 'paging_count_site' not in symbols
    site=symbols['paging_arguments_site'];assert site==symbols['memory_start_guard_return']
    arguments=bytearray()
    for prefix,target,immediate in (
            (b'\x48\x8d\x3d','boot_request',b'\xbe'+struct.pack('<I',184240)),
            (b'\x48\x8d\x15','paging_receipt',b'\xb9'+struct.pack('<I',32))):
        arguments.extend(prefix+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
        arguments.extend(immediate)
    call_site=symbols['paging_call_site'];returned=symbols['paging_call_return']
    assert len(arguments)==24 and site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['paging_start']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['paging_cr3_reload_site']
    for path in (linked,boot):
        section=elf(Path(path).read_bytes())['sections']['.text']
        for address,wanted in ((site,bytes(arguments)),(call_site,call),(returned,guard)):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
    return dict(native_export=native.EXPORTS['paging_start'],provider_export=native.EXPORTS['paging'],
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),
        root_bytes=[184240,32],provider_root_bytes=[320,24576,32],
        request_offset=57264,tables_offset=126896,counter_offset=272,status_offset=280,
        provider_status_bits=32,coordinator_status_bits=64,original_provider_retained=True,
        assembly_count_or_status_publications=False,phase2_publication_remains_before_memory_start=True,
        cr3_reload_binding_required=True,cr3_reload_remains_after_success=True)

def paging_activate_binding(linked,boot,symbols):
    """Bind joint observations, three full-width scalars and one refusal guard."""
    site=symbols['paging_activate_arguments_site']
    assert site==symbols['paging_cr3_reload_site']
    assert symbols['pic_mask_state']==symbols['paging_reload_state']+16
    arguments=(b'\x48\x8d\x3d'+struct.pack('<i',symbols['paging_reload_state']-(site+7))+
        b'\xbe'+struct.pack('<I',32)+
        b'\x48\x8d\x15'+struct.pack('<i',symbols['pml4']-(site+19))+
        b'\x48\x8d\x0d'+struct.pack('<i',symbols['pml4']-(site+26))+
        b'\x41\xb8'+struct.pack('<I',32))
    called=symbols['paging_activate_call_site'];returned=symbols['paging_activate_call_return']
    assert len(arguments)==32 and site+len(arguments)==called and called+5==returned
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['paging_activate']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['paging_activate_guard_return']==symbols['paging_cr3_reload_return']==symbols['device_context_initialize_site']
    names=('paging_activate_arguments_site','paging_cr3_reload_site','paging_activate_call_site',
        'paging_activate_call_return','paging_activate_guard_return','paging_cr3_reload_return',
        'device_context_initialize_site','paging_reload_state','pic_mask_state','pml4','fatal_status',native.EXPORTS['paging_activate'])
    removed={'paging_reload_arguments_site','paging_reload_call_site','paging_reload_call_return',
        'pic_mask_count_site','pic_mask_call_site','pic_mask_call_return','pic_mask_guard_return'}
    assert not removed&set(symbols)
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes());section=parsed['sections']['.text']
        assert all(parsed['symbols'][name]['value']==symbols[name] for name in names)
        assert not removed&set(parsed['symbols'])
        for address,wanted in ((site,arguments),(called,call),(returned,guard)):
            at=address-section['address']
            assert at>=0 and section['data'][at:at+len(wanted)]==wanted,(address,wanted.hex())
    return dict(native_export=native.EXPORTS['paging_activate'],
        terminal_exports=[native.EXPORTS['paging_reload'],native.EXPORTS['pic_mask']],
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),
        observation_root_bytes=32,observation_address=symbols['paging_reload_state'],
        expected_scalar=symbols['pml4'],candidate_scalar=symbols['pml4'],physical_bits_scalar=32,
        machine_argument_words=5,status_bits=64,terminal_status_bits=64,
        observation_count_and_status_owned_by_hia=True,assembly_observation_publications=False,
        assembly_direct_terminal_calls=0,cr3_then_pic_order_owned_by_hia=True,
        reload_refusal_preserves_pic_observations=True,device_context_only_after_zero=True,
        page_publication_order_requires_paging_binding=True,
        device_initialization_bytes_require_pic_binding=True)


def paging_binding(linked,boot,symbols):
    """Bind fixed paging header, claim storage and the CR3/PIC coordinator.

    The page-table owner writes ordinary bytes only. This architecture boundary is
    qualified for the exclusive bootstrap, before devices or user execution.
    Both final image encodings must carry the same arguments and status guard.
    """
    request=struct.pack('<8Q',3,symbols['__kernel_start'],symbols['__kernel_end'],
                        symbols['pml4'],0,0,0,symbols['user_first'])
    composite=request+bytes(12288)
    coordinator=paging_start_binding(linked,boot,symbols)
    argument_site=symbols['paging_arguments_site']
    arguments=bytes.fromhex(coordinator['argument_bytes_hex'])
    returned=symbols['paging_call_return'];reload_site=symbols['paging_cr3_reload_site']
    guard=bytes.fromhex(coordinator['status_guard_bytes_hex'])
    assert returned+len(guard)==reload_site
    activation=paging_activate_binding(linked,boot,symbols)
    assert reload_site==symbols['paging_activate_arguments_site']
    assert symbols['paging_activate_guard_return']==symbols['device_context_initialize_site']<symbols['snapshot_call_site']
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for section_name,address,wanted in (
                ('.data',symbols['paging_request'],composite),
                ('.text',argument_site,bytes(arguments)),('.text',returned,guard)):
            section=parsed['sections'][section_name];offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,section_name,address)
    return dict(request_sha256=sha(request),request_words=list(struct.unpack('<8Q',request)),
                coordinator_export=coordinator['native_export'],provider_export=coordinator['provider_export'],
                coordinator_root_bytes=[184240,32],coordinator_status_bits=64,provider_status_bits=32,
                count_and_status_owned_by_hia=True,assembly_paging_provider_calls=0,
                request_bytes=320,fixed_header_bytes=64,composite_root_bytes=12352,
                initial_composite_sha256=sha(composite),initial_claim_work_zero=True,
                claim_receipt_address=symbols['user_memory_work'],claim_receipt_bytes=256,
                argument_site=argument_site,argument_bytes_hex=arguments.hex(),
                status_guard_site=returned,status_guard_bytes_hex=guard.hex(),
                cr3_reload_site=reload_site,cr3_reload_return=symbols['paging_cr3_reload_return'],
                paging_activate_binding=activation,paging_activation_coordinator_export=activation['native_export'],
                cr3_reload_argument_bytes_hex=activation['argument_bytes_hex'],
                cr3_reload_status_guard_bytes_hex=activation['status_guard_bytes_hex'],cr3_reload_result_bits=64,
                cr3_reload_native_export=native.EXPORTS['paging_reload'],cr3_reload_owned_by_hia=True,
                cr3_and_pic_observations_owned_by_hia=True,assembly_activation_terminal_calls=0,
                cr3_reload_expected=symbols['pml4'],cr3_reload_candidate=symbols['pml4'],
                cr3_reload_physical_bits=32,reload_required_before_alias_use=True,
                fixed_header_matches_actual_physical_roots=True,
                all_user_physical_pages_from_original_native_claim_receipt=True,
                loader_alias=0x610000,loader_alias_bytes=20480,published_entries=17,
                atomic_live_mapping_update_claimed=False,smp_tlb_shootdown_claimed=False)

def device_prepare_binding(linked,boot,symbols):
    """Bind four ABI words, both success handoffs, and the original snapshot call."""
    activation=paging_activate_binding(linked,boot,symbols)
    site=symbols['device_prepare_arguments_site']
    assert site==symbols['device_context_initialize_site']==symbols['paging_activate_guard_return']
    args=b'\x48\x8d\x3d'+struct.pack('<i',symbols['exec_fetch_context']-(site+7))
    args+=b'\xbe'+struct.pack('<I',512)+b'\xba'+struct.pack('<I',0x5f0000)+b'\xb9'+struct.pack('<I',256)
    called=symbols['device_prepare_call_site'];returned=symbols['device_prepare_call_return']
    assert len(args)==22 and called==site+len(args) and returned==called+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['device_prepare']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    snapshot=symbols['snapshot_arguments_site']
    assert returned+len(guard)==symbols['device_prepare_guard_return']==symbols['device_context_initialize_return']==snapshot
    following=b'\xbf'+struct.pack('<I',0x800000)+b'\xbe'+struct.pack('<I',4194304)
    following+=b'\x31\xd2\xb9'+struct.pack('<I',8192)+b'\x41\xb8'+struct.pack('<I',1000000)
    snapshot_call=symbols['snapshot_call_site'];snapshot_return=symbols['snapshot_call_return']
    assert len(following)==23 and snapshot+len(following)==snapshot_call and snapshot_call+5==snapshot_return
    snapshot_code=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['snapshot']]-snapshot_return)
    names=('device_prepare_arguments_site','device_context_initialize_site','paging_activate_guard_return',
        'device_prepare_call_site','device_prepare_call_return','device_prepare_guard_return',
        'device_context_initialize_return','snapshot_arguments_site','snapshot_call_site','snapshot_call_return',
        'exec_fetch_context','runtime_state','CTX','fatal_status',native.EXPORTS['device_prepare'],native.EXPORTS['snapshot'])
    assert symbols['CTX']==0x5f0000 and symbols['runtime_state']==symbols['exec_fetch_context']
    assert not {'device_zero_site','device_admitted_publication_site','device_phase_publication_site',
        'snapshot_count_publication_site'}&set(symbols)
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes());text=parsed['sections']['.text']
        assert all(parsed['symbols'][name]['value']==symbols[name] for name in names)
        for address,wanted in ((site,args),(called,call),(returned,guard),
                (snapshot,following),(snapshot_call,snapshot_code)):
            offset=address-text['address']
            assert 0<=offset and offset+len(wanted)<=text['size']
            assert text['data'][offset:offset+len(wanted)]==wanted
    return dict(native_export=native.EXPORTS['device_prepare'],root_bytes=[512,256],machine_argument_words=4,
        argument_bytes_hex=args.hex(),call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),status_bits=64,
        paging_activate_binding=activation,only_after_paging_activate_zero=True,
        snapshot_argument_bytes_hex=following.hex(),snapshot_call_bytes_hex=snapshot_code.hex(),
        snapshot_export=native.EXPORTS['snapshot'],snapshot_only_after_device_prepare_zero=True,
        device_prepare_arguments_site=site,device_prepare_call_site=called,device_prepare_call_return=returned,
        device_prepare_guard_return=snapshot,device_context_initialize_site=site,
        device_context_initialize_return=snapshot,snapshot_arguments_site=snapshot,
        device_context_bytes=256,device_context_address=0x5f0000,
        runtime_fields=dict(phase=16,snapshot_count=48,device_admitted=144),
        publication_order=['zero_device_context_256','publish_device_admitted_1','publish_phase3','wrapped_snapshot_count'],
        device_preparation_owned_by_hia=True,assembly_device_context_zeroing=False,
        assembly_device_prepare_publications=False,original_snapshot_arguments_preserved=True,
        original_snapshot_provider_unchanged=True,external_component_imports=0,
        no_privileged_or_device_operations_in_component=True)


def import_prepare_binding(linked,boot,symbols):
    """Bind snapshot success, the ordinary owner, then the original import."""
    snapshot=symbols['snapshot_arguments_site'];snapshot_call=symbols['snapshot_call_site']
    snapshot_return=symbols['snapshot_call_return'];site=symbols['import_prepare_arguments_site']
    preceding=b'\xbf'+struct.pack('<I',0x800000)+b'\xbe'+struct.pack('<I',4194304)
    preceding+=b'\x31\xd2\xb9'+struct.pack('<I',8192)+b'\x41\xb8'+struct.pack('<I',1000000)
    assert len(preceding)==23 and snapshot+23==snapshot_call and snapshot_call+5==snapshot_return
    snapshot_code=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['snapshot']]-snapshot_return)
    snapshot_guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(snapshot_return+9))
    assert snapshot_return+9==symbols['snapshot_guard_return']==site
    args=b'\x48\x8d\x3d'+struct.pack('<i',symbols['exec_fetch_context']-(site+7))
    args+=b'\xbe'+struct.pack('<I',512)
    called=symbols['import_prepare_call_site'];returned=symbols['import_prepare_call_return']
    assert len(args)==12 and site+12==called and called+5==returned
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['import_prepare']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    following_site=symbols['import_arguments_site']
    assert returned+9==symbols['import_prepare_guard_return']==following_site
    following=b'\xbf'+struct.pack('<I',0x800000)+b'\xbe'+struct.pack('<I',4194304)
    following+=b'\x48\x8d\x15'+struct.pack('<i',symbols['import_request']-(following_site+17))
    request_bytes=symbols['import_request_end']-symbols['import_request'];assert request_bytes==107
    following+=b'\xb9'+struct.pack('<I',request_bytes)
    following+=b'\x4c\x8d\x05'+struct.pack('<i',symbols['state']-(following_site+29))
    following+=b'\x41\xb9'+struct.pack('<I',9024)
    import_call=symbols['import_call_site'];import_return=symbols['import_call_return']
    assert len(following)==35 and following_site+35==import_call and import_call+5==import_return
    import_code=b'\xe8'+struct.pack('<i',symbols[CALLS['import']]-import_return)
    import_guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(import_return+9))
    assert import_return+9==symbols['import_guard_return']==symbols['exec_start_arguments_site']
    assert symbols['runtime_state']==symbols['exec_fetch_context']
    assert symbols['exec_fetch_context_end']==symbols['runtime_state']+512
    names=('snapshot_arguments_site','snapshot_call_site','snapshot_call_return','snapshot_guard_return',
        'import_prepare_arguments_site','import_prepare_call_site','import_prepare_call_return',
        'import_prepare_guard_return','import_arguments_site','import_call_site','import_call_return',
        'import_guard_return','exec_start_arguments_site','exec_fetch_context','runtime_state',
        'exec_fetch_context_end','import_request','import_request_end','state','fatal_status',
        native.EXPORTS['snapshot'],native.EXPORTS['import_prepare'],CALLS['import'])
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes());text=parsed['sections']['.text']
        assert all(parsed['symbols'][name]['value']==symbols[name] for name in names)
        for address,wanted in ((snapshot,preceding),(snapshot_call,snapshot_code),(snapshot_return,snapshot_guard),
                (site,args),(called,call),(returned,guard),(following_site,following),
                (import_call,import_code),(import_return,import_guard)):
            offset=address-text['address']
            assert 0<=offset and offset+len(wanted)<=text['size']
            assert text['data'][offset:offset+len(wanted)]==wanted
    return dict(native_export=native.EXPORTS['import_prepare'],root_bytes=[512],machine_argument_words=2,
        argument_bytes_hex=args.hex(),call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),status_bits=64,
        snapshot_export=native.EXPORTS['snapshot'],snapshot_argument_bytes_hex=preceding.hex(),
        snapshot_call_bytes_hex=snapshot_code.hex(),snapshot_status_guard_bytes_hex=snapshot_guard.hex(),
        import_export=CALLS['import'],import_argument_bytes_hex=following.hex(),
        import_call_bytes_hex=import_code.hex(),import_status_guard_bytes_hex=import_guard.hex(),
        import_prepare_arguments_site=site,import_prepare_call_site=called,import_prepare_call_return=returned,
        import_prepare_guard_return=following_site,snapshot_guard_return=site,
        import_arguments_site=following_site,import_guard_return=import_return+9,
        runtime_fields=dict(phase=16,import_count=56),preserved_runtime_bytes=496,
        publication_order=['publish_phase4','wrapped_import_count'],
        only_after_snapshot_zero=True,import_only_after_import_prepare_zero=True,
        snapshot_refusal_preserves_import_fields=True,import_refusal_keeps_published_fields=True,
        original_snapshot_arguments_preserved=True,original_snapshot_provider_unchanged=True,
        original_import_arguments_preserved=True,original_import_provider_unchanged=True,
        import_preparation_owned_by_hia=True,assembly_import_prepare_publications=False,
        external_component_imports=0,no_privileged_or_device_operations_in_component=True)


def pic_binding(linked,boot,symbols):
    """Bind PIC completion, HIA device preparation, and the original snapshot handoff."""
    preparation=device_prepare_binding(linked,boot,symbols)
    activation=preparation['paging_activate_binding']
    return dict(native_export=native.EXPORTS['pic_mask'],coordinator_export=activation['native_export'],
        paging_activate_binding=activation,device_prepare_binding=preparation,
        status_guard_bytes_hex=activation['status_guard_bytes_hex'],status_bits=64,
        device_context_bytes=256,device_to_snapshot_bytes_hex=preparation['snapshot_argument_bytes_hex'],
        snapshot_call_bytes_hex=preparation['snapshot_call_bytes_hex'],
        device_context_initialize_site=preparation['device_context_initialize_site'],
        device_context_initialize_return=preparation['device_context_initialize_return'],
        after_successful_cr3_reload=True,before_device_context_initialization=True,
        device_and_snapshot_only_after_coordinator_zero=True,snapshot_only_after_device_prepare_zero=True,
        count_and_status_owned_by_hia=True,assembly_observation_publications=False,
        assembly_direct_pic_calls=0,assembly_pic_port_writes=False,
        device_preparation_owned_by_hia=True,assembly_device_context_zeroing=False,
        assembly_device_prepare_publications=False)

def stop_start_transport_binding(linked,boot,symbols):
    """Bind full-width stop coordination arguments and exact native stack restore."""
    args_site=symbols['stop_report_arguments_site']
    assert symbols['exec_fetch_context']==symbols['runtime_state']
    assert symbols['exec_fetch_context_end']==symbols['runtime_state']+512
    arguments=bytearray(b'\x41\x54\x49\x89\xe4\x48\x83\xe4\xf0\x49\x89\xc0')
    for opcode,target,length_opcode,size in (
            (b'\x48\x8d\x3d','exec_fetch_context',b'\xbe',512),
            (b'\x48\x8d\x15','stop_report_state',b'\xb9',16)):
        arguments.extend(opcode+struct.pack('<i',symbols[target]-(args_site+len(arguments)+7)))
        arguments.extend(length_opcode+struct.pack('<I',size))
    assert len(arguments)==36 and args_site+len(arguments)==symbols['stop_report_call_site']
    site=symbols['stop_report_call_site'];returned=symbols['stop_report_call_return']
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['stop_start']]-(site+5))
    assert site+len(call)==returned
    restore=b'\x4c\x89\xe4\x41\x5c'
    assert returned+len(restore)==symbols['stop_report_restore_return']
    names=('stop_report_arguments_site','stop_report_call_site','stop_report_call_return',
        'stop_report_restore_return','exec_fetch_context','exec_fetch_context_end',
        'runtime_state','stop_report_state',native.EXPORTS['stop_start'])
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes());section=parsed['sections']['.text']
        assert all(parsed['symbols'][name]['value']==symbols[name] for name in names)
        for address,wanted in ((args_site,arguments),(site,call),(returned,restore)):
            at=address-section['address']
            assert at>=0 and section['data'][at:at+len(wanted)]==wanted,(address,bytes(wanted).hex())
    return dict(native_export=native.EXPORTS['stop_start'],terminal_export=native.EXPORTS['stop_report'],
        argument_site=args_site,arguments_bytes_hex=bytes(arguments).hex(),
        call_bytes_hex=call.hex(),restore_bytes_hex=restore.hex(),root_bytes=[512,16],
        phase_bits=64,status_bits=64,native_result_bits=64,
        original_status_preserved_before_call=True,original_status_register='r8',
        call_stack_alignment=16,original_rsp_and_r12_restored=True,
        fatal_status_and_stopped_owned_by_hia=True,report_observation_owned_by_hia=True,
        assembly_fatal_publications=False,assembly_report_observation_publications=False,
        assembly_direct_terminal_calls=0)


def stop_report_binding(linked,boot,symbols):
    """Bind the coordinator inside the unchanged CLI, restore and halt envelope."""
    binding=stop_start_transport_binding(linked,boot,symbols)
    fatal=symbols['fatal_status'];halt=symbols['halt_forever']
    assert fatal+1==symbols['stop_report_arguments_site']
    assert symbols['stop_report_restore_return']==halt
    assert 'stop_report_count_site' not in symbols
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes());section=parsed['sections']['.text']
        assert parsed['symbols']['fatal_status']['value']==fatal
        assert parsed['symbols']['halt_forever']['value']==halt
        assert 'stop_report_count_site' not in parsed['symbols']
        for address,wanted in ((fatal,b'\xfa'),(halt,b'\xfa\xf4\xeb\xfc')):
            at=address-section['address']
            assert at>=0 and section['data'][at:at+len(wanted)]==wanted
    return dict(**binding,interrupt_disable_bytes_hex='fa',halt_bytes_hex='faf4ebfc',
        interrupts_disabled_before_call=True,every_native_result_leads_to_halt=True,
        assembly_debug_port_writes=False,fault_path_kind='hia-stop-start-v1')


def activation_start_binding(linked,boot,symbols):
    """Bind one activation owner, a full-width refusal and the original RSP capture."""
    site=symbols['activation_start_arguments_site']
    assert site==symbols['descriptor_activate_site']
    arguments=(b'\x48\x8d\x3d'+struct.pack('<i',symbols['activation_state']-(site+7))+
        b'\xbe'+struct.pack('<I',32)+
        b'\x48\x8d\x15'+struct.pack('<i',symbols['idt_ptr']-(site+19))+
        b'\xb9'+struct.pack('<I',0x20))
    called=symbols['activation_start_call_site'];returned=symbols['activation_start_call_return']
    assert len(arguments)==24 and site+len(arguments)==called and called+5==returned
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['activation_start']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    capture=symbols['memory_rsp_capture_site']
    assert returned+len(guard)==symbols['activation_start_guard_return']==symbols['descriptor_activate_return']==capture
    observed=b'\x48\x89\x25'+struct.pack('<i',symbols['runtime_state']+232-(capture+7))
    assert capture+len(observed)==symbols['memory_arguments_site']
    names=('activation_start_arguments_site','descriptor_activate_site','activation_start_call_site',
        'activation_start_call_return','activation_start_guard_return','descriptor_activate_return',
        'memory_rsp_capture_site','memory_arguments_site','activation_state','idt_ptr','runtime_state',
        'fatal_status',native.EXPORTS['activation_start'])
    removed={name+suffix for name in ('idt_activate','tss_activate') for suffix in
        ('_arguments_site','_call_site','_call_return','_guard_return')}
    assert not removed&set(symbols)
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes());section=parsed['sections']['.text']
        assert all(parsed['symbols'][name]['value']==symbols[name] for name in names)
        assert not removed&set(parsed['symbols'])
        for address,wanted in ((site,arguments),(called,call),(returned,guard),(capture,observed)):
            at=address-section['address']
            assert at>=0 and section['data'][at:at+len(wanted)]==wanted,(address,wanted.hex())
    return dict(native_export=native.EXPORTS['activation_start'],
        terminal_exports=[native.EXPORTS['idt_activate'],native.EXPORTS['tss_activate']],
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),
        status_guard_bytes_hex=guard.hex(),memory_rsp_capture_bytes_hex=observed.hex(),
        observation_root_bytes=32,idtr_scalar=symbols['idt_ptr'],selector_scalar=0x20,
        machine_argument_words=4,status_bits=64,terminal_status_bits=64,
        observation_count_and_status_owned_by_hia=True,assembly_observation_publications=False,
        assembly_direct_terminal_calls=0,idt_then_tss_order_owned_by_hia=True,
        descriptor_constructor_success_required=True,memory_rsp_capture_only_after_zero=True,
        constructor_order_requires_boot_policy_binding=True)


def descriptor_start_binding(linked,boot,symbols):
    """Bind all six arguments, the one owner call, and its full-width refusal guard."""
    site=symbols['descriptor_start_arguments_site']
    assert site==symbols['descriptor_arguments_site']==symbols['long64']+17
    args=bytearray()
    for opcode,target,immediate in (
            (b'\x48\x8d\x3d','descriptor_request',b'\xbe'+struct.pack('<I',2128)),
            (b'\x48\x8d\x15','idt',b'\xb9'+struct.pack('<I',4216)),
            (b'\x4c\x8d\x05','gdt',b'\x41\xb9'+struct.pack('<I',72))):
        args.extend(opcode+struct.pack('<i',symbols[target]-(site+len(args)+7)))
        args.extend(immediate)
    called=symbols['descriptor_start_call_site'];returned=symbols['descriptor_start_call_return']
    assert called==symbols['descriptors_call_site']==site+len(args)
    assert returned==symbols['descriptors_call_return']==called+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['descriptor_start']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['descriptor_start_guard_return']==symbols['descriptor_activate_site']==symbols['activation_start_arguments_site']
    assert not {'descriptor_count_site','descriptor_status_site','descriptor_start_count_site',
        'descriptor_start_status_site'}&set(symbols)
    names=('descriptor_start_arguments_site','descriptor_arguments_site','long64',
        'descriptor_start_call_site','descriptors_call_site','descriptor_start_call_return',
        'descriptors_call_return','descriptor_start_guard_return','descriptor_activate_site',
        'activation_start_arguments_site','descriptor_request','idt','gdt','fatal_status',
        native.EXPORTS['descriptor_start'])
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes());section=parsed['sections']['.text']
        assert all(parsed['symbols'][name]['value']==symbols[name] for name in names)
        for address,wanted in ((site,bytes(args)),(called,call),(returned,guard)):
            offset=address-section['address']
            assert 0<=offset and offset+len(wanted)<=section['size']
            assert section['data'][offset:offset+len(wanted)]==wanted
    return dict(native_export=native.EXPORTS['descriptor_start'],argument_bytes_hex=args.hex(),
        call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),
        root_bytes=[2128,4216,72],provider_root_bytes=[2128,4200,72],
        coordinator_status_bits=64,provider_status_bits=32,counter_offset=4200,status_offset=4208,
        provider_result_zero_extended=True,one_coordinator_call_site=True,
        initial_rsp_setup_immediately_before_arguments=True,
        activation_only_after_full_width_zero=True,assembly_count_or_status_publications=False,
        original_descriptor_provider_called_by_hia=True,original_provider_body_unchanged=True,
        counter_increment_wraps_before_provider=True,previous_status_preserved_until_return=True,
        no_descriptor_activation_inside_coordinator=True)

def boot_policy_binding(linked,boot,symbols):
    """Bind actual descriptor activation and the one-call ELF page boundary."""
    descriptor_request=struct.pack('<266Q',2,symbols['__kernel_start'],symbols['__kernel_end'],
        symbols['gdt'],symbols['idt'],symbols['tss'],symbols['fault_stack'],symbols['fault_top'],
        symbols['irq_stack'],symbols['irq_top'],
        *(symbols['native_disk_init_irq_user'] if i==32 else symbols['trap_'+str(i)] for i in range(256)))
    descriptor=descriptor_start_binding(linked,boot,symbols)
    descriptor_site=symbols['descriptor_arguments_site']
    descriptor_args=bytes.fromhex(descriptor['argument_bytes_hex'])
    returned=symbols['descriptors_call_return']
    descriptor_guard=bytes.fromhex(descriptor['status_guard_bytes_hex'])
    activation_site=symbols['descriptor_activate_site']
    assert returned+len(descriptor_guard)==activation_site
    activation=activation_start_binding(linked,boot,symbols)

    def rip(code,base,opcode,target,offset=0):
        assert len(opcode)==3
        code.extend(opcode+struct.pack('<i',symbols[target]+offset-(base+len(code)+7)))
    page_coordinator=pages_start_binding(linked,boot,symbols)
    pages_site=symbols['elf_pages_arguments_site']
    pages_args=bytes.fromhex(page_coordinator['argument_bytes_hex'])
    pages_return=symbols['pages_call_return']
    pages_guard=bytes.fromhex(page_coordinator['status_guard_bytes_hex'])

    context_request=struct.pack('<10Q',2,symbols['__kernel_start'],symbols['__kernel_end'],
        symbols['syscall_callback'],symbols['syscall_stack'],symbols['syscall_top'],symbols['user_context'],0,
        symbols['native_disk_init_timer_irq'],symbols['irq_state'])
    coordinator=context_start_binding(linked,boot,symbols)
    context_site=symbols['user_context_arguments_site']
    context_args=bytes.fromhex(coordinator['argument_bytes_hex'])
    context_return=symbols['user_context_call_return']
    context_guard=bytes.fromhex(coordinator['status_guard_bytes_hex'])
    syscall_coordinator=syscall_start_binding(linked,boot,symbols)
    syscall_site=symbols['syscall_start_arguments_site']
    syscall_args=bytes.fromhex(syscall_coordinator['argument_bytes_hex'])
    assert context_return+len(context_guard)==symbols['user_context_guard_return']==syscall_site
    assert syscall_site+len(syscall_args)==symbols['syscall_start_call_site']

    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes());text=parsed['sections']['.text']
        for i in range(256):
            target=symbols['native_disk_init_irq_user'] if i==32 else symbols['trap_'+str(i)]
            assert text['address']<=target<text['address']+text['size']
        assert text['address']<=symbols['syscall_callback']<text['address']+text['size']
        for section_name,address,wanted in (
                ('.rodata',symbols['descriptor_request'],descriptor_request),
                ('.rodata',symbols['idt_ptr'],struct.pack('<HQ',4095,symbols['idt'])),
                ('.rodata',symbols['gdt_ptr'],struct.pack('<HQ',71,symbols['gdt'])),
                ('.text',descriptor_site,bytes(descriptor_args)),
                ('.text',returned,descriptor_guard),
                ('.text',pages_site,bytes(pages_args)),('.text',pages_return,bytes(pages_guard)),
                ('.rodata',symbols['user_context_request'],context_request),
                ('.text',context_site,bytes(context_args)),
                ('.text',context_return,context_guard),('.text',syscall_site,syscall_args)):
            section=parsed['sections'][section_name];offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,section_name,address)
    return dict(descriptors=dict(request_sha256=sha(descriptor_request),request_bytes=2128,
        all256_targets_bound_to_executable_labels=True,argument_bytes_hex=descriptor_args.hex(),
        status_guard_bytes_hex=descriptor_guard.hex(),descriptor_coordinator=descriptor,
        descriptor_coordinator_export=native.EXPORTS['descriptor_start'],
        descriptor_root_bytes=[2128,4216,72],descriptor_provider_root_bytes=[2128,4200,72],
        descriptor_observations_owned_by_hia=True,assembly_descriptor_observation_publications=False,
        descriptor_result_bits=64,descriptor_provider_result_bits=32,
        activation_only_after_success=True,activation_owned_by_native_hia=True,
        activation_coordinator=activation,activation_coordinator_export=native.EXPORTS['activation_start'],
        observation_count_and_status_owned_by_hia=True,assembly_direct_activation_terminal_calls=0,
        memory_rsp_capture_immediately_after_success=True,
        activation_result_bits=64,activation_in_assembly=False,
        atomic_live_update_claimed=False),
        elf_pages=dict(argument_bytes_hex=pages_args.hex(),status_guard_bytes_hex=pages_guard.hex(),
            coordinator_export=page_coordinator['native_export'],phase_count_status_and_summaries_owned_by_hia=True,
            contiguous_page_root_bytes=20480,work_root_bytes=488,envelope_size_from_actual_file=True,
            supervisor_loader_alias=0x610000,independent_physical_page_backings=True,
            loader_alias_ready_before_native_fill=True,loader_alias_user_accessible=False,
            one_coordinator_call_site=True,assembly_plan_fill_loops=False),
        user_context=dict(request_sha256=sha(context_request),request_words=list(struct.unpack('<10Q',context_request)),
            argument_bytes_hex=context_args.hex(),status_guard_bytes_hex=context_guard.hex(),
            coordinator_export=coordinator['native_export'],invocation_count_and_status_owned_by_hia=True,
            startup_root_bytes=88,context_root_bytes=192,callback_bound_to_executable_label=True,
            startup_uses_original_adjacent_native_outputs=True,syscall_start_arguments_reloaded_bytes_hex=syscall_args.hex(),
            initial_gs_and_frame_publication_in_assembly=False))


def memory_admit_binding(linked,boot,symbols):
    """Bind the machine observation and one native memory-admission call."""
    capture=symbols['memory_rsp_capture_site']
    assert capture==symbols['descriptor_activate_return']
    rsp_bytes=b'\x48\x89\x25'+struct.pack('<i',symbols['runtime_state']+29*8-(capture+7))
    site=symbols['memory_arguments_site'];assert capture+len(rsp_bytes)==site
    arguments=bytearray(b'\x31\xff\xbe'+struct.pack('<I',1048576))
    arguments.extend(b'\x48\x8d\x15'+struct.pack('<i',symbols['__kernel_end']-(site+len(arguments)+7)))
    arguments.extend(b'\xb9'+struct.pack('<I',0x5df000)+b'\x48\x29\xd1')
    arguments.extend(b'\x4c\x8d\x05'+struct.pack('<i',symbols['boot_request']-(site+len(arguments)+7)))
    arguments.extend(b'\x41\xb9'+struct.pack('<I',184240))
    assert len(arguments)==35 and site+len(arguments)==symbols['memory_call_site']
    call=symbols['memory_call_site'];returned=symbols['memory_call_return']
    assert call+5==returned
    call_bytes=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['memory_admit']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)+11==symbols['memory_start_arguments_site']
    assert symbols['boot_stack']-symbols['boot_request']==184240
    assert symbols['boot_work']-symbols['boot_request']==167856
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for address,wanted in ((capture,rsp_bytes),(site,arguments),(call,call_bytes),(returned,guard)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted
    return dict(native_export=native.EXPORTS['memory_admit'],
        original_provider_export=native.EXPORTS['memory'],root_bytes=[1048576,None,184240],
        dynamic_extra_interval=[symbols['__kernel_end'],0x5df000],
        captured_rsp_bytes_hex=rsp_bytes.hex(),argument_bytes_hex=arguments.hex(),
        call_bytes_hex=call_bytes.hex(),status_guard_bytes_hex=guard.hex(),
        phase_count_copy_status_owned_by_hia=True,assembly_original_provider_calls=0,
        full_status_bits=64,wrapping_counter_bits=64,copy_before_provider_including_busy_refusal=True,
        startup_base_symbol='boot_request',startup_end_symbol='boot_stack',
        startup_offsets=dict(phase=48,memory_count=160,memory_status=168,captured_rsp=264,work=167856),
        untouched_startup_regions=[[0,48],[56,104],[176,167680]],
        startup_root_excludes_active_boot_stack=True,physical_storage_relocated=False,
        original_rsp_observation_retained=True,rsp_observation_precedes_hia_phase1=True,
        provider_visible_order_preserved=True,identical_intermediate_instruction_timing_claimed=False,
        original_provider_objects_unchanged=True,native_closed_graph_objects=5,
        native_closed_graph_abi_records=9,native_closed_graph_calls=4)


def memory_start_binding(linked,boot,symbols):
    """Bind the admitted three-root coordinator between memory and paging."""
    prior=symbols['memory_call_return']
    memory_guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(prior+9))
    phase=prior+len(memory_guard)
    phase_bytes=(b'\x48\xc7\x05'+struct.pack('<i',symbols['runtime_state']+16-(phase+11))+
                 struct.pack('<I',2))
    site=symbols['memory_start_arguments_site'];assert phase+len(phase_bytes)==site
    arguments=bytearray()
    for opcode,target,immediate in (
            (b'\x48\x8d\x3d','boot_work',b'\xbe'+struct.pack('<I',16384)),
            (b'\x48\x8d\x15','pmm_metadata',b'\xb9'+struct.pack('<I',61504)),
            (b'\x4c\x8d\x05','pmm_init_state',b'\x41\xb9'+struct.pack('<I',32))):
        arguments.extend(opcode+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
        arguments.extend(immediate)
    assert site+len(arguments)==symbols['memory_start_call_site']
    returned=symbols['memory_start_call_return']
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['memory_start_guard_return']==symbols['paging_arguments_site']
    paging_handoff=paging_start_binding(linked,boot,symbols)
    assert symbols['user_memory_claim_state']==symbols['pmm_init_state']+16
    assert symbols['memory_start_counters_end']==symbols['pmm_init_state']+32
    assert symbols['pmm_work']==symbols['pmm_metadata']+36864
    assert symbols['user_memory_work']==symbols['pmm_metadata']+49216
    assert symbols['user_memory_work_end']==symbols['pmm_metadata']+61504
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for address,wanted in ((prior,memory_guard),(phase,phase_bytes),(site,arguments),
                               (returned,guard)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted
    return dict(native_export=native.EXPORTS['memory_start'],root_bytes=[16384,61504,32],
        memory_guard_bytes_hex=memory_guard.hex(),phase_bytes_hex=phase_bytes.hex(),
        argument_bytes_hex=arguments.hex(),status_guard_bytes_hex=guard.hex(),
        next_native_export=paging_handoff['native_export'],next_argument_bytes_hex=paging_handoff['argument_bytes_hex'],
        paging_count_owned_by_hia=True,status_bits=64,
        counter_fields=dict(pmm_count=0,pmm_status=8,claim_count=16,claim_status=24),
        original_provider_exports=[native.EXPORTS['pmm'],native.EXPORTS['user_memory_claim']],
        provider_call_order_owned_by_hia=True,wrapping_counters_owned_by_hia=True,
        complete_status_publication_owned_by_hia=True,assembly_pmm_claim_calls=0,
        after_successful_memory_admission=True,before_paging_or_devices=True,
        native_closed_graph_objects=5,native_closed_graph_abi_records=10,native_closed_graph_calls=5,
        original_provider_objects_unchanged=True,physical_storage_relocated=False)


def pmm_binding(linked,boot,symbols):
    """Bind the original PMM owner through the checked native coordinator."""
    outer=memory_start_binding(linked,boot,symbols)
    assert symbols['__kernel_end']<0x5df000<0xc01000<0x4000000
    return dict(native_export=native.EXPORTS['pmm'],root_bytes=[16384,12288,4096],
        coordinator_export=outer['native_export'],counter_offset=0,status_offset=8,
        memory_guard_bytes_hex=outer['memory_guard_bytes_hex'],phase_bytes_hex=outer['phase_bytes_hex'],
        outer_argument_bytes_hex=outer['argument_bytes_hex'],outer_status_guard_bytes_hex=outer['status_guard_bytes_hex'],
        status_bits=64,after_successful_memory_admission=True,before_paging_or_devices=True,
        one_native_coordinator_provider_call=True,direct_assembly_call=False,
        allocation_window=[0xc01000,0x4000000],fixed_resources_excluded_by_prefix=[0,0xc01000],
        receipt_bytes=128,metadata_capacity=4096,first_consumer_follows_successful_publication=True)


def user_memory_claim_binding(linked,boot,symbols):
    """Bind the six original allocations and receipt through the same caller."""
    outer=memory_start_binding(linked,boot,symbols)
    assert symbols['user_memory_work']==symbols['paging_request']+64
    return dict(native_export=native.EXPORTS['user_memory_claim'],root_bytes=[12288,4096,12288],
        coordinator_export=outer['native_export'],counter_offset=16,status_offset=24,
        outer_argument_bytes_hex=outer['argument_bytes_hex'],outer_status_guard_bytes_hex=outer['status_guard_bytes_hex'],
        next_native_export=outer['next_native_export'],paging_count_owned_by_hia=outer['paging_count_owned_by_hia'],status_bits=64,
        one_native_coordinator_provider_call=True,direct_assembly_call=False,
        first_consumer=True,after_pmm_before_paging_or_devices=True,
        original_receipt_consumed_directly=True,claim_receipt_bytes=256,
        private_metadata_before_publication=True,claimed_page_bytes=4096,claimed_pages=6,
        page_order=['stack','code','data0','data1','data2','data3'],
        user_virtual_addresses=[0x40002000,0x40000000,0x40004000,0x40005000,0x40006000,0x40007000],
        allocation_window=[0xc01000,0x4000000],physical_contiguity_required=False,
        page_contents_written_by_claim_owner=False,claim_retained_until_boot_ends=True)


def loader_alias_retire_binding(linked,boot,symbols):
    """Bind four full-word arguments and refusal between ELF fill and anon init."""
    assert 'loader_alias_retire_count_site' not in symbols
    site=symbols['loader_alias_retire_arguments_site']
    assert site==symbols['elf_pages_guard_return']
    prior=symbols['pages_call_return']
    pages_guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(prior+9))
    assert prior+len(pages_guard)==site
    targets=['paging_request','pml4','loader_alias_retire_receipt','loader_alias_retire_state']
    opcodes=(b'\x48\x8d\x3d',b'\x48\x8d\x35',b'\x48\x8d\x15',b'\x48\x8d\x0d')
    arguments=bytearray()
    for opcode,target in zip(opcodes,targets,strict=True):
        arguments.extend(opcode+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
    call_site=symbols['loader_alias_retire_call_site'];returned=symbols['loader_alias_retire_call_return']
    assert len(arguments)==28 and site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['loader_alias_start']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['loader_alias_retire_guard_return']==symbols['anon_init_arguments_site']
    assert symbols['anon_init_guard_return']==symbols['stack_arguments_site']
    required=set(targets)|{'pages_call_return','elf_pages_guard_return','fatal_status',
        'loader_alias_retire_arguments_site','loader_alias_retire_call_site',
        'loader_alias_retire_call_return','loader_alias_retire_guard_return',
        'anon_init_arguments_site','anon_init_guard_return','stack_arguments_site',
        native.EXPORTS['loader_alias_start'],native.EXPORTS['loader_alias_retire']}
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes());section=parsed['sections']['.text']
        assert 'loader_alias_retire_count_site' not in parsed['symbols']
        assert required<=set(parsed['symbols'])
        assert all(parsed['symbols'][name]['value']==symbols[name] for name in required)
        for name in (native.EXPORTS['loader_alias_start'],native.EXPORTS['loader_alias_retire']):
            assert section['address']<=symbols[name]<section['address']+section['size']
        for address,wanted in ((prior,pages_guard),(site,bytes(arguments)),(call_site,call),(returned,guard)):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
    return dict(native_export=native.EXPORTS['loader_alias_start'],
        original_provider_export=native.EXPORTS['loader_alias_retire'],address_abi=True,
        root_bytes=[320,24576,64,16],argument_names=targets,
        argument_values=[symbols[name] for name in targets],
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),
        status_guard_bytes_hex=guard.hex(),preceding_pages_guard_bytes_hex=pages_guard.hex(),
        argument_bytes=28,call_bytes=5,status_guard_bytes=9,status_bits=64,
        state_fields=dict(calls=0,status=8),state_bytes=16,
        count_and_status_publication_owned_by_hia=True,counter_wrap_u64=True,
        full64_status_publication=True,assembly_count_and_status_writes=0,
        assembly_direct_provider_calls=0,one_coordinator_call_site=True,
        original_provider_arguments_preserved=True,complete_private_provider_body_retained=True,
        continuation_only_after_full64_success=True,stack_phase_owned_by_hia=True,
        original_claim_consumed_directly=True,after_successful_native_elf_fill=True,
        before_anon_initialization_stack_and_user_entry=True,
        before_stack_initialization_and_user_entry=True,loader_alias_base=0x610000,
        loader_alias_bytes=20480,cleared_table_entry_indices=list(range(1552,1557)),
        local_same_cr3_reload_owned_by_hia=True,user_mappings_preserved=True,
        all_six_allocated_frames_retained=True,physical_frames_released=False,
        smp_or_concurrent_retirement_claimed=False)


def anon_start_binding(linked,boot,symbols):
    """Bind two roots, the sole caller and full-u64 refusal guard."""
    assert 'anon_init_count_site' not in symbols
    site=symbols['anon_init_arguments_site']
    assert symbols['loader_alias_retire_guard_return']<=site
    arguments=bytearray()
    for prefix,target,immediate in (
            (b'\x48\x8d\x3d','system_context',b'\xbe'+struct.pack('<I',65600)),
            (b'\x48\x8d\x15','anon_init_state',b'\xb9'+struct.pack('<I',16))):
        arguments.extend(prefix+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
        arguments.extend(immediate)
    call_site=symbols['anon_init_call_site'];returned=symbols['anon_init_call_return']
    assert len(arguments)==24 and site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['anon_start']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['anon_init_guard_return']==symbols['stack_arguments_site']
    for path in (linked,boot):
        section=elf(Path(path).read_bytes())['sections']['.text']
        for address,wanted in ((site,bytes(arguments)),(call_site,call),(returned,guard)):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
    return dict(native_export=native.EXPORTS['anon_start'],provider_export=native.EXPORTS['anon_init'],
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),
        root_bytes=[65600,16],provider_root_bytes=[12288,12288,40960],
        pool_offset=40960,claim_offset=53312,context_offset=0,counter_offset=0,status_offset=8,
        provider_status_bits=64,coordinator_status_bits=64,complete_provider_object_retained=True,
        assembly_count_or_status_publications=False,privilege_effect_propagated=True,
        normal_retirement_adjacency_requires_separate_binding=True,
        stack_initialization_remains_after_success=True)

def anonymous_binding(linked,boot,symbols):
    """Bind initial resident bytes, post-retirement init and frame-view transport."""
    header=[int.from_bytes(b'HKVMC001','little'),1,symbols['__kernel_start'],symbols['__kernel_end'],
        symbols['pml4'],symbols['pdpt'],symbols['kernel_pd'],symbols['user_pd'],
        symbols['anon_context'],40960,symbols['anon_pt_a'],symbols['anon_pt_b'],
        0x40200000,64,0xc01000,0x4000000,symbols['pmm_work'],12288,
        symbols['user_memory_work'],12288,4096,544,4096]+[0]*9
    assert len(header)==32
    expected=bytearray(122880);expected[:256]=struct.pack('<32Q',*header)
    expected[53248:53312]=struct.pack('<8Q',3,symbols['__kernel_start'],symbols['__kernel_end'],
        symbols['pml4'],0,0,0,symbols['user_first'])
    namespace=struct.pack('<2Q',1,5)+b'alpha'+bytes(27)+struct.pack('<2Q',2,4)+b'beta'+bytes(28)
    assert len(namespace)==96;expected[65600:65696]=namespace
    coordinator=anon_start_binding(linked,boot,symbols)
    assert symbols['anon_init_arguments_site']==symbols['loader_alias_retire_guard_return']
    bridge_site=symbols['bridge_arguments_site']
    bridge=(b'\x48\x8b\x3d'+struct.pack('<i',symbols['captured_frame']-(bridge_site+7))+
        b'\xbe'+struct.pack('<I',160)+b'\xba'+struct.pack('<I',0x600000)+b'\xb9'+struct.pack('<I',4096))
    bridge+=b'\x4c\x8d\x05'+struct.pack('<i',symbols['system_context']-(bridge_site+len(bridge)+7))
    bridge+=b'\x41\xb9'+struct.pack('<I',122880)
    assert bridge_site+len(bridge)==symbols['bridge_call_site']
    checked=[]
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        assert native.disk.block.section_bytes_at(parsed,symbols['system_context'],122880)==expected
        for address,wanted in ((bridge_site,bridge),):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted
        checked.append(identity(path))
    return dict(initial_header_words=header,initial_complete_context_sha256=sha(expected),
        initial_complete_context_bytes=122880,initial_mutable_state_zero=True,
        initializer_export=native.EXPORTS['anon_init'],frame_export=native.EXPORTS['bridge'],
        coordinator_export=native.EXPORTS['anon_start'],coordinator_root_bytes=[65600,16],
        count_status_owned_by_hia=True,native_coordinator_binding=coordinator,
        after_native_loader_alias_retirement=True,before_stack_and_user_entry=True,
        initializer_failure_is_terminal=True,assembly_vm_policy_operations=0,
        frame_root_bytes=[160,4096,122880],initializer_root_bytes=[12288,12288,40960],
        all_call_arguments_and_initial_bytes_bound=True,images=checked,
        exclusive_bsp_required=True,other_pde1_writers_excluded=True,
        ordinary_vfs_provider_retained=True,full_linux_acceptance='HOLD')


def syscall_start_binding(linked,boot,symbols):
    """Bind five full machine arguments, the closed caller and its u64 guard."""
    forbidden={'gs_arguments_site','gs_call_site','gs_call_return','setup_call_site','setup_call_return'}
    assert not forbidden & set(symbols)
    site=symbols['syscall_start_arguments_site']
    assert site==symbols['user_context_guard_return']
    targets=['gs_descriptor','syscall_callback','syscall_top','gdt','native_syscall_capture']
    opcodes=(b'\x48\x8d\x3d',b'\x48\x8d\x35',b'\x48\x8d\x15',b'\x48\x8d\x0d',b'\x4c\x8d\x05')
    arguments=bytearray()
    for opcode,target in zip(opcodes,targets,strict=True):
        arguments.extend(opcode+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
    call_site=symbols['syscall_start_call_site'];returned=symbols['syscall_start_call_return']
    assert len(arguments)==35 and site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['syscall_start']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['syscall_start_guard_return']==symbols['timer_activate_arguments_site']
    assert symbols['gs_descriptor']==symbols['user_context']
    assert symbols['syscall_top']-symbols['syscall_stack']==262144
    assert symbols['gs_descriptor']%16==symbols['syscall_top']%16==0
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes());section=parsed['sections']['.text']
        for name in ('syscall_callback','native_syscall_capture',native.EXPORTS['syscall_start']):
            assert section['address']<=symbols[name]<section['address']+section['size']
        for address,wanted in ((site,bytes(arguments)),(call_site,call),(returned,guard)):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
    return dict(native_export=native.EXPORTS['syscall_start'],
        provider_exports=[native.EXPORTS['gs'],native.EXPORTS['setup']],
        argument_names=targets,argument_values=[symbols[name] for name in targets],
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),
        argument_bytes=35,call_bytes=5,status_guard_bytes=9,status_bits=64,
        descriptor_bytes=32,gdt_bytes=72,syscall_stack_bytes=262144,
        capture_high_alias=0xffff800000000000,setup_snapshot=[0,0,0,0xd00],
        gs_before_setup_owned_by_hia=True,setup_arguments_owned_by_hia=True,
        original_provider_bodies_retained=True,one_coordinator_call_site=True,
        assembly_direct_provider_calls=0,continuation_only_after_full64_success=True,
        context_success_immediately_before_arguments=True,timer_immediately_after_success=True)

def timer_binding(linked,boot,symbols):
    """Bind the five-word timer transport, full u64 refusal and continuation."""
    removed={'timer_start_count_site','timer_start_arguments_site','timer_start_call_site',
             'timer_start_call_return','timer_start_guard_return'}
    assert not removed & set(symbols)
    prior=symbols['syscall_start_call_return']
    setup_guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(prior+9))
    site=symbols['timer_activate_arguments_site']
    assert prior+len(setup_guard)==symbols['syscall_start_guard_return']==site
    arguments=bytearray(b'\x48\x8d\x3d'+struct.pack('<i',symbols['timer_start_state']-(site+7)))
    arguments.extend(b'\xbe'+struct.pack('<I',16))
    for opcode,target in ((b'\x48\x8d\x15','irq_state'),(b'\x48\x8d\x0d','gs_descriptor'),
                          (b'\x4c\x8d\x05','irq_top')):
        arguments.extend(opcode+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
    call_site=symbols['timer_activate_call_site'];returned=symbols['timer_activate_call_return']
    assert len(arguments)==33 and site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['timer_activate']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    continuation=symbols['timer_activate_guard_return']
    assert returned+len(guard)==continuation
    after=bytearray(b'\x48\xc7\x05'+struct.pack('<i',symbols['runtime_state']+16-(continuation+11))+
                    struct.pack('<I',11))
    after.extend(b'\x48\xff\x05'+struct.pack('<i',symbols['runtime_state']+13*8-(continuation+len(after)+7)))
    after.extend(b'\x48\x8d\x3d'+struct.pack('<i',symbols['initial_frame']-(continuation+len(after)+7)))
    assert len(after)==25 and continuation+len(after)==symbols['enter_call_site']
    assert symbols['irq_top']-symbols['irq_stack']==262144
    assert symbols['gs_descriptor']==symbols['user_context']
    assert symbols['irq_top']%16==symbols['gs_descriptor']%16==symbols['timer_start_state']%16==0
    required={'syscall_start_call_return','syscall_start_guard_return',
        'timer_activate_arguments_site','timer_activate_call_site','timer_activate_call_return',
        'timer_activate_guard_return','timer_start_state','irq_state','gs_descriptor','irq_top',
        'irq_stack','fatal_status','runtime_state','initial_frame','enter_call_site','user_context',
        native.EXPORTS['timer_activate'],native.EXPORTS['timer_start'],
        'native_disk_init_irq_user','native_disk_init_timer_irq'}
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes());section=parsed['sections']['.text']
        assert not removed & set(parsed['symbols'])
        assert required<=set(symbols) and required<=set(parsed['symbols'])
        assert all(parsed['symbols'][name]['value']==symbols[name] for name in required)
        for name in (native.EXPORTS['timer_activate'],native.EXPORTS['timer_start'],
                     'native_disk_init_irq_user','native_disk_init_timer_irq'):
            assert section['address']<=symbols[name]<section['address']+section['size']
        for address,wanted in ((prior,setup_guard),(site,bytes(arguments)),(call_site,call),
                               (returned,guard),(continuation,bytes(after))):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
    return dict(start_export=native.EXPORTS['timer_activate'],
        original_provider_export=native.EXPORTS['timer_start'],
        irq_export=native.EXPORTS['irq_entry'],callback_export=native.EXPORTS['timer_irq'],
        observation_bytes=16,observation_fields=dict(calls=0,status=8),
        argument_names=['observation','observation_bytes','state','descriptor','irq_top'],
        argument_values=[symbols['timer_start_state'],16,symbols['irq_state'],
                         symbols['gs_descriptor'],symbols['irq_top']],
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),
        status_guard_bytes_hex=guard.hex(),setup_guard_bytes_hex=setup_guard.hex(),
        success_continuation_bytes_hex=after.hex(),
        argument_bytes=33,call_bytes=5,status_guard_bytes=9,success_continuation_bytes=25,status_bits=64,
        state_bytes=256,descriptor_bytes=32,irq_stack_bytes=262144,raw_frame=symbols['irq_top']-160,
        observation_update_owned_by_hia=True,counter_wrap_u64=True,full64_status_publication=True,
        exactly_one_original_terminal_on_valid_shape=True,original_provider_body_unchanged=True,
        assembly_direct_provider_calls=0,assembly_count_and_status_writes=0,
        syscall_success_immediately_before_arguments=True,
        full64_refusal_before_phase11_and_user_entry=True,
        separate_irq_and_syscall_stacks=True,irq0_direct_native_idt_target=True,
        same_frame_return=True,continuous_rearm=True,scheduler_qualified=False)


def pages_start_binding(linked,boot,symbols):
    """Bind pages caller transport and sequencing in both ELF views."""
    assert 'elf_pages_phase_site' not in symbols and 'elf_pages_count_site' not in symbols
    site=symbols['elf_pages_arguments_site'];assert site==symbols['exec_start_guard_return']
    arguments=bytearray()
    for prefix,target,immediate in (
            (b'\x48\x8d\x3d','runtime_state',b'\xbe'+struct.pack('<I',512)),
            (b'\x48\x8d\x15','startup',b'\xb9'+struct.pack('<I',66792))):
        arguments.extend(prefix+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
        arguments.extend(immediate)
    arguments.extend(b'\x41\xb8'+struct.pack('<I',0x610000)+b'\x41\xb9'+struct.pack('<I',20480))
    call_site=symbols['pages_call_site'];returned=symbols['pages_call_return']
    assert len(arguments)==36 and site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['pages_start']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['elf_pages_guard_return']==symbols['loader_alias_retire_arguments_site']
    for path in (linked,boot):
        section=elf(Path(path).read_bytes())['sections']['.text']
        for address,wanted in ((site,bytes(arguments)),(call_site,call),(returned,guard)):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
    assert symbols['paging_cr3_reload_return']<symbols['snapshot_call_site']<symbols['exec_start_call_site']<site
    assert symbols['loader_alias_retire_guard_return']<symbols['stack_arguments_site']<symbols['enter_call_site']
    return dict(native_export=native.EXPORTS['pages_start'],provider_export=native.EXPORTS['pages'],
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),
        root_bytes=[512,66792,20480],provider_root_bytes=['40 + file_size',20480,488],
        envelope_offset=1216,work_offset=160,counter_offset=752,status_offset=760,
        phase_before_provider=8,file_size_offset=160,maximum_file_size=65536,
        summary_copies=[[624,80],[632,88],[616,208]],summary_publication_includes_refusal=True,
        provider_status_bits=32,coordinator_status_bits=64,original_provider_objects_retained=2,
        assembly_phase_count_status_or_summary_publications=False,
        loader_alias_lifetime_binding_required=True,
        final_alias_values_require_guest_observation=True)

def pages_start_alias_binding(linked,boot,symbols):
    """Require original alias publication/reload/retirement for a normal runtime.

    Controlled refusal variants use the narrower pages caller byte binder and
    their own explicit changed-boundary proof; they cannot obtain this normal
    runtime qualification for changed architectural arguments.
    """
    caller=pages_start_binding(linked,boot,symbols)
    publication=paging_binding(linked,boot,symbols)
    retirement=loader_alias_retire_binding(linked,boot,symbols)
    assert (publication['loader_alias'],publication['loader_alias_bytes'])==(0x610000,20480)
    assert publication['all_user_physical_pages_from_original_native_claim_receipt']
    assert publication['claim_receipt_address']==symbols['user_memory_work'] and publication['claim_receipt_bytes']==256
    assert (retirement['loader_alias_base'],retirement['loader_alias_bytes'])==(0x610000,20480)
    assert retirement['all_six_allocated_frames_retained'] and not retirement['physical_frames_released']
    return dict(native_export=caller['native_export'],loader_alias_virtual=0x610000,loader_alias_bytes=20480,
        loader_alias_publication=publication,loader_alias_retirement=retirement,
        strict_publication_reload_and_retirement_bytes_bound=True,
        loader_alias_reload_completed_before_use=True,loader_alias_retired_only_after_successful_pages=True,
        original_claim_receipt_consumed=True,physical_contiguity_required=False,
        final_alias_values_require_guest_observation=True)

def context_start_binding(linked,boot,symbols):
    """Bind two root arguments and the complete u64 guard before GS setup."""
    assert 'user_context_count_site' not in symbols
    site=symbols['user_context_arguments_site']
    assert site==symbols['stack_guard_return']
    arguments=bytearray()
    for prefix,target,immediate in (
            (b'\x48\x8d\x3d','user_context_request',b'\xbe'+struct.pack('<I',80)),
            (b'\x48\x8d\x15','user_context',b'\xb9'+struct.pack('<I',1280))):
        arguments.extend(prefix+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
        arguments.extend(immediate)
    call_site=symbols['user_context_call_site'];returned=symbols['user_context_call_return']
    assert site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['context_start']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['user_context_guard_return']==symbols['syscall_start_arguments_site']
    for path in (linked,boot):
        section=elf(Path(path).read_bytes())['sections']['.text']
        for address,wanted in ((site,bytes(arguments)),(call_site,call),(returned,guard)):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
    return dict(native_export=native.EXPORTS['context_start'],provider_export=native.EXPORTS['user_context'],
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),
        root_bytes=[80,1280],provider_root_bytes=[80,88,192],
        startup_offset=464,context_offset=0,counter_offset=1264,status_offset=1272,
        provider_status_bits=32,coordinator_status_bits=64,original_provider_retained=True,
        assembly_count_or_status_publications=False,privileged_activation_remains_after_success=True)

def stack_binding(linked,boot,symbols):
    """Bind the sole HIA coordinator call, original held page and u64 guard."""
    assert not {'stack_phase_site','stack_count_site'}&set(symbols)
    args_site=symbols['stack_arguments_site']
    assert args_site==symbols['anon_init_guard_return']
    arguments=bytearray()
    for prefix,target,offset,immediate in (
            (b'\x48\x8d\x3d','runtime_state',0,b'\xbe'+struct.pack('<I',512)),
            (b'\x48\x8d\x15','startup',0,b'\xb9'+struct.pack('<I',88)),
            (b'\x4c\x8b\x05','user_memory_work',128,b'\x41\xb9'+struct.pack('<I',4096))):
        arguments.extend(prefix+struct.pack('<i',symbols[target]+offset-(args_site+len(arguments)+7)))
        arguments.extend(immediate)
    call_site=symbols['stack_call_site'];returned=symbols['stack_call_return']
    assert args_site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['stack_start']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['stack_guard_return']==symbols['user_context_arguments_site']
    assert symbols['runtime_state']==symbols['exec_fetch_context']
    assert symbols['exec_fetch_context_end']==symbols['runtime_state']+512
    assert symbols['stack_request']==symbols['startup']+32
    assert symbols['stack_receipt']==symbols['startup']+72
    assert symbols['startup_end']==symbols['startup']+88
    roots=sorted(((symbols['runtime_state'],symbols['runtime_state']+512),
                  (symbols['startup'],symbols['startup']+88)))
    assert roots[0][1]<=roots[1][0]
    for name in ('boot','fault','syscall','irq'):
        first,last=symbols[name+'_stack'],symbols[name+'_top']
        assert all(end<=first or last<=start for start,end in roots)
    for path in (linked,boot):
        section=elf(Path(path).read_bytes())['sections']['.text']
        for address,wanted in ((args_site,bytes(arguments)),(call_site,call),(returned,guard)):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
    return dict(native_export=native.EXPORTS['stack_start'],provider_export=native.EXPORTS['stack'],
                argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),
                status_guard_bytes_hex=guard.hex(),root_bytes=[512,88,4096],provider_root_bytes=[40,4096,16],
                initialized_page_bytes=4096,initialization_after_admission=True,
                phase_and_counter_owned_by_hia=True,initial_rsp_published_by_hia=True,
                provider_status_bits=32,coordinator_status_bits=64,
                assembly_preclear=False,assembly_phase_or_count_or_rsp_publications=False,receipt_payload_bytes=192,
                stack_physical_from_original_claim_receipt=True,
                claim_receipt_address=symbols['user_memory_work'],claim_page_offset=128,
                fixed_stack_backing_present=False)


def verify_runtime(report_or_path):
    """Read-only exact verification; stable report symlinks resolve to a revision."""
    if isinstance(report_or_path,(str,Path)):
        path=Path(report_or_path).resolve();report=json.loads(path.read_bytes())
        assert path.parent==Path(report['output']).resolve()
    else:report=report_or_path
    boot_author.check(BOOT)
    assert report['schema']=='heptakernel.disk-init-runtime-build.v1'
    assert report['status'] in ('BUILDING','BUILT') and report['runtime_qualified'] is False
    native.verify_build(report['native'])
    assert report['resource_layout']==resource_layout.binding()
    assert report['native']['resource_profile']==resource_layout.terminal_binding(resource_layout.ARENA_PROFILE)
    assert report['native_linked_object_count']==report['native']['linked_object_count']==101
    assert report['closed_ordinary_graphs']==report['native']['ordinary_graph_sizes'], \
        'ordinary closed-graph inventory differs from verified native closures'
    assert report['init_fetch_and_elf_preparation_coordination_owned_by_hia'] is True and report['assembly_direct_fetch_prepare_calls']==0
    assert report['init_acquisition_owned_by_hia'] is True and report['assembly_parser_adapter_calls']==0
    assert report['elf_preparation_owned_by_hia'] is True and report['assembly_load_layout_calls']==0
    assert report['pmm_first_claim_coordination_owned_by_hia'] is True and report['assembly_pmm_claim_calls']==0
    assert report['initial_stack_coordination_owned_by_hia'] is True and report['assembly_stack_provider_calls']==0
    assert report['initial_context_coordination_owned_by_hia'] is True and report['assembly_context_provider_calls']==0
    assert report['initial_pages_coordination_owned_by_hia'] is True and report['assembly_pages_provider_calls']==0
    assert report['initial_anon_coordination_owned_by_hia'] is True and report['assembly_anon_provider_calls']==0
    assert report['initial_anon_coordinator_profile']=='hepta.hia.program.anoncall.v1'
    assert report['initial_paging_coordination_owned_by_hia'] is True and report['assembly_paging_provider_calls']==0
    assert report['fault_record_publication_owned_by_hia'] is True
    assert report['assembly_fault_record_publication'] is False
    assert report['fault_capture_and_control_reads_remain_in_assembly'] is True
    assert report['callback_observations_owned_by_hia'] is True
    assert report['callback_completion_owned_by_hia'] is True
    assert report['callback_dispatch_owned_by_hia'] is True
    assert report['assembly_bridge_classification'] is False
    assert report['assembly_callback_bridge_result_classification'] is False
    assert report['assembly_direct_callback_finish_calls']==0
    assert report['callback_dispatch_compiler_profile']=='hepta.hia.program.disjoint.v1'
    for name in ('callback_dispatch_owned_by_hia','assembly_callback_bridge_result_classification',
            'assembly_direct_callback_finish_calls','callback_dispatch_compiler_profile'):
        assert report[name]==report['native'][name]
    assert report['assembly_callback_completion_publications'] is False
    assert report['assembly_callback_observation_publications'] is False
    assert report['device_preparation_owned_by_hia'] is True
    assert report['assembly_device_context_zeroing'] is False
    assert report['assembly_device_prepare_publications'] is False
    assert report['device_prepare_compiler_profile']=='hepta.hia.program.disjoint.v1'
    assert report['import_preparation_owned_by_hia'] is True
    assert report['assembly_import_prepare_publications'] is False
    assert report['import_prepare_compiler_profile']=='hepta.hia.program.disjoint.v1'
    assert report['syscall_start_coordination_owned_by_hia'] is True
    assert report['assembly_direct_gs_setup_calls']==0
    assert report['assembly_syscall_setup_arguments'] is False
    assert report['syscall_start_compiler_profile']=='hepta.hia.program.kernel-tlb.v1'
    assert report['timer_activation_coordination_owned_by_hia'] is True
    assert report['assembly_direct_timer_start_calls']==0
    assert report['assembly_timer_activation_publications'] is False
    assert report['timer_activate_compiler_profile']=='hepta.hia.program.timercall.v1'
    assert report['loader_alias_retirement_coordination_owned_by_hia'] is True
    assert report['assembly_loader_alias_retirement_publications'] is False
    assert report['assembly_direct_loader_alias_retire_calls']==0
    assert report['loader_alias_start_compiler_profile']=='hepta.hia.program.kernel-tlb.v1'
    assert report['descriptor_observations_owned_by_hia'] is True
    assert report['assembly_descriptor_observation_publications'] is False
    assert report['assembly_descriptor_provider_calls']==0
    assert report['descriptor_start_compiler_profile']=='hepta.hia.program.disjoint.v1'
    assert report['descriptor_activation_coordination_owned_by_hia'] is True
    assert report['assembly_activation_observation_publications'] is False
    assert report['assembly_direct_activation_terminal_calls']==0
    assert report['activation_coordinator_profile']=='hepta.hia.program.bootcall.v1'
    assert report['paging_activation_coordination_owned_by_hia'] is True
    assert report['assembly_paging_activation_observation_publications'] is False
    assert report['assembly_direct_paging_activation_terminal_calls']==0
    assert report['paging_activation_coordinator_profile']=='hepta.hia.program.bootcall.v1'
    assert report['stop_coordination_owned_by_hia'] is True
    assert report['assembly_fatal_status_publications'] is False
    assert report['assembly_stop_report_observation_publications'] is False
    assert report['assembly_direct_stop_report_calls']==0
    assert report['stop_coordinator_profile']=='hepta.hia.program.bootcall.v1'
    assert report['fault_path_kind']=='hia-stop-start-v1'
    assert report['process_exit_publication_owned_by_hia'] is True
    assert report['assembly_process_exit_publication'] is False
    assert report['syscall_exit_stack_bytes']==262144 and report['syscall_exit_stack_proof_required'] is True
    assert report['fault_stack_bytes']==16384 and report['fault_stack_first_entry_bound_required'] is True
    assert report['owned_usercopy_syscalls']==[0,1,2,4,5,6,16,17,18,19,20,257,262,295,296,327,328] and report['owned_usercopy_compiler_profile']=='hepta.hia.program.userviews.v1'
    assert report['owned_usercopy_sequential_syscalls']==[0,1] and report['owned_usercopy_metadata_syscalls']==[4,5,6,262]
    contract=report['native']['usercopy_frame']['binding']['contract']
    assert report['owned_usercopy_vectored_syscalls']==contract['vectored_syscalls']==[19,20,295,296,327,328]
    assert report['owned_usercopy_sequential_vectored_syscalls']==contract['sequential_vectored_syscalls']==[19,20]
    assert report['owned_usercopy_positional_vectored_syscalls']==contract['positional_vectored_syscalls']==[295,296]
    assert report['owned_usercopy_vectored_contract']==contract['vectored']
    assert report['owned_usercopy_positional_vectored_contract']==contract['positional_vectored']
    assert report['owned_usercopy_rwf_vectored_syscalls']==contract['rwf_vectored_syscalls']==[327,328]
    assert report['owned_usercopy_rwf_vectored_contract']==contract['rwf_vectored']
    assert report['owned_usercopy_vectored_regions']=={name:row for name,row in contract['regions'].items() if name in native.frame_owner.author.iovec.REGIONS}
    assert report['owned_usercopy_outer_context_bytes']==contract['root_bytes'][2]==122880
    assert report['owned_usercopy_legacy_vm_prefix_bytes']==contract['vectored']['legacy_vm_prefix_bytes']==81920
    assert report['owned_usercopy_vectored_transport_qualified'] is False
    assert report['owned_ioctl_syscalls']==contract['owned_ioctl_syscalls']==[16]
    assert report['owned_ioctl_commands']==contract['owned_ioctl_commands']==[21531,21584,21585]
    assert report['owned_fionread_contract']==contract['fionread']
    assert report['owned_ioctl_cloexec_contract']==contract['descriptor_cloexec']
    assert report['owned_usercopy_metadata_syscalls']==contract['owned_metadata_syscalls']
    pathname=contract['pathname_metadata']
    assert report['owned_usercopy_path_metadata_syscalls']==pathname['syscalls']==[4,6,262]
    assert report['owned_usercopy_path_metadata_legacy_snapshot_bytes']==pathname['full_legacy_page_snapshot_bytes']==4096
    assert report['owned_usercopy_path_metadata_packet_restored']==pathname['complete_packet_restored_before_planner'] is True
    assert report['owned_usercopy_pathname_transport_qualified']==pathname['owned_pathname_copy_qualified'] is False
    path_input=contract['pathname_input']
    assert report['owned_usercopy_pathname_input_implemented'] is True
    assert report['owned_usercopy_pathname_input_syscalls']==path_input['syscalls']==[2,4,6,257,262]
    assert report['owned_usercopy_pathname_capture_bytes']==path_input['maximum_capture_bytes']==64
    assert report['owned_usercopy_pathname_owned_windows']==path_input['owned_start_windows']==[[0x40000000,0x40008000],[0x40200000,0x40240000]]
    assert path_input['direction']==0 and path_input['full_width_start_admission'] is True
    assert path_input['independent_input_request_and_plan'] and path_input['metadata_errors_retain_prior_output_plan']
    assert path_input['capture_before_packet_normalization'] and path_input['nul_scan_only_copied_prefix']
    assert path_input['planned_prefix_bound_checked_before_terminal'] and path_input['terminal_must_equal_planned_prefix']
    assert path_input['normalize_on_nul_in_prefix_or_full_64'] and path_input['incomplete_unterminated_prefix_retains_original_pathname']
    assert path_input['legacy_output_only_complete_record_copied'] and path_input['legacy_output_other_bytes_preserved']
    assert path_input['legacy_output_bounds_checked_after_metadata'] and path_input['source_output_alias_captured_before_metadata']
    assert path_input['additional_providers']==2
    opening=contract['owned_open']
    assert report['owned_usercopy_open_syscalls']==contract['owned_open_syscalls']==opening['syscalls']==[2,257]
    assert report['owned_usercopy_open_original_providers_unchanged']==opening['original_provider_bodies_unchanged'] is True
    assert report['owned_usercopy_open_packet_restored']==opening['private_number_and_path_restored'] is True
    assert report['owned_usercopy_open_errno_sign_extended']==opening['full_u32_errno_sign_extension'] is True
    assert opening['owned_start_required'] and opening['other_pathnames_delegate']
    assert opening['owner_controls_descriptor_allocation_and_error_order'] and opening['additional_unique_runtime_objects']==0
    assert report['owned_usercopy_positional_syscalls']==contract['positional_syscalls']==[17,18]
    assert report['owned_usercopy_positional_cursor_unchanged']==contract['positional']['shared_cursor_unchanged'] is True
    assert report['owned_usercopy_positional_offset_preserved']==contract['positional']['original_offset_preserved'] is True
    metadata=report['native']['usercopy_frame']['binding']['contract']['fstat']
    assert report['owned_usercopy_fstat_record_bytes']==metadata['record_bytes']==144
    assert report['owned_usercopy_fstat_complete_result']==metadata['full_copy_result']==0
    assert report['owned_usercopy_fstat_partial_or_zero_result']==metadata['partial_or_zero_copy_result']==-14
    assert report['owned_usercopy_fstat_no_vfs_commit']==metadata['no_vfs_commit'] is True
    assert report['owned_usercopy_frame_owned_by_hia'] and report['original_vm_frame_retained']
    assert not report['owned_usercopy_general_linux_semantics_qualified']
    # Native helpers also discover imported observer modules. A guest verifier
    # may import more observers than the build process; require this fixed
    # runtime/proof set without mistaking those later imports for build inputs.
    assert {str(path.relative_to(ROOT)) for path in runtime_source_paths()}<=set(report['source_inputs'])
    for name,row in report['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((Path(report['output'])/'inputs'/name).read_bytes())==row['sha256']
    for row in report['tools'].values():assert identity(row['path'])==row
    for key in ('linked','image','observer','linker'):
        row=report['executable'][key];assert identity(row['path'])==row
    linked,image=report['executable']['linked']['path'],report['executable']['image']['path']
    assert native.linked_binding(report['native'],linked,image)==report['executable']['executable_binding']
    assert physical_binding(linked)==report['physical_binding']
    assert call_binding(linked,image,report['physical_binding']['symbols'])==report['native_call_binding']
    assert fault_publish_binding(linked,image,report['physical_binding']['symbols'])==report['native_fault_publish_binding']
    assert exit_publish_binding(linked,image,report['physical_binding']['symbols'])==report['native_exit_publish_binding']
    assert callback_observe_binding(linked,image,report['physical_binding']['symbols'])==report['native_callback_observe_binding']
    assert callback_dispatch_binding(linked,image,report['physical_binding']['symbols'])==report['native_callback_dispatch_binding']
    assert exec_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_exec_start_binding']
    assert paging_binding(linked,image,report['physical_binding']['symbols'])==report['native_paging_binding']
    assert paging_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_paging_start_binding']
    assert pic_binding(linked,image,report['physical_binding']['symbols'])==report['native_pic_mask_binding']
    assert stop_report_binding(linked,image,report['physical_binding']['symbols'])==report['native_stop_report_binding']
    assert activation_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_activation_start_binding']
    assert paging_activate_binding(linked,image,report['physical_binding']['symbols'])==report['native_paging_activate_binding']
    assert descriptor_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_descriptor_start_binding']
    assert device_prepare_binding(linked,image,report['physical_binding']['symbols'])==report['native_device_prepare_binding']
    assert import_prepare_binding(linked,image,report['physical_binding']['symbols'])==report['native_import_prepare_binding']
    assert syscall_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_syscall_start_binding']
    assert boot_policy_binding(linked,image,report['physical_binding']['symbols'])==report['native_boot_policy_binding']
    assert stack_binding(linked,image,report['physical_binding']['symbols'])==report['native_stack_binding']
    assert context_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_context_start_binding']
    assert pages_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_pages_start_binding']
    assert pages_start_alias_binding(linked,image,report['physical_binding']['symbols'])==report['native_pages_start_alias_binding']
    assert timer_binding(linked,image,report['physical_binding']['symbols'])==report['native_timer_binding']
    assert memory_admit_binding(linked,image,report['physical_binding']['symbols'])==report['native_memory_admit_binding']
    assert memory_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_memory_start_binding']
    assert pmm_binding(linked,image,report['physical_binding']['symbols'])==report['native_pmm_binding']
    assert user_memory_claim_binding(linked,image,report['physical_binding']['symbols'])==report['native_user_memory_claim_binding']
    assert loader_alias_retire_binding(linked,image,report['physical_binding']['symbols'])==report['native_loader_alias_retire_binding']
    assert anonymous_binding(linked,image,report['physical_binding']['symbols'])==report['native_anonymous_binding']
    assert anon_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_anon_start_binding']
    assert report['boot_stack_bytes']==65536 and report['boot_stack_synchronous_bound_required'] is True
    assert boot_stack.prove(report['executable'],report['physical_binding']['symbols'])==report['boot_stack_proof']
    assert report['boot_stack_proof']['candidate_only'] is False
    assert fault_stack.prove(report['executable'],report['physical_binding'],
        expected_capture_kind='hia-fault-publish-v1')==report['fault_stack_proof']
    assert report['fault_stack_proof']['fatal_path_kind']==report['fault_path_kind']=='hia-stop-start-v1'
    assert syscall_exit_stack.prove(report['executable'],report['physical_binding'],
        expected_exit_kind='hia-exit-publish-v1',expected_callback_kind='hia-callback-observe-v1',expected_dispatch_kind='hia-callback-dispatch-v1')==report['syscall_exit_stack_proof']
    assert callback_finish_stack.prove(report['executable'],report['physical_binding'])==report['callback_finish_stack_proof']
    proof_file=Path(report['output'])/'callback_finish_stack_proof.json'
    assert identity(proof_file)==report['callback_finish_stack_proof_file']
    assert json.loads(proof_file.read_bytes())==report['callback_finish_stack_proof']
    if 'artifact_manifest' in report:
        manifest=Path(report['artifact_manifest']['path']);raw=manifest.read_bytes()
        assert sha(raw)==report['artifact_manifest']['sha256']
        rows=json.loads(raw);assert len(rows)==report['artifact_manifest']['files']
        for name,row in rows.items():
            data=(Path(report['output'])/name).read_bytes();assert row==dict(bytes=len(data),sha256=sha(data))
    return report

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-runtime-build.v1',status='BUILDING',output=str(output),
      runtime_qualified=False,full_linux_acceptance='HOLD',one_bsp_fixed_process=True,
      boot_stack_bytes=65536,boot_stack_synchronous_bound_required=True,
      fault_stack_bytes=16384,fault_stack_first_entry_bound_required=True,
      fault_record_publication_owned_by_hia=True,assembly_fault_record_publication=False,
      fault_capture_and_control_reads_remain_in_assembly=True,
      callback_observations_owned_by_hia=True,callback_completion_owned_by_hia=True,
      callback_dispatch_owned_by_hia=True,assembly_callback_bridge_result_classification=False,
      assembly_bridge_classification=False,
      assembly_direct_callback_finish_calls=0,callback_dispatch_compiler_profile='hepta.hia.program.disjoint.v1',
      assembly_callback_completion_publications=False,assembly_callback_observation_publications=False,
      process_exit_publication_owned_by_hia=True,assembly_process_exit_publication=False,
      syscall_exit_stack_bytes=262144,syscall_exit_stack_proof_required=True,
      default_kernel_replacement=False,user_program_embedded=False,syscall_call_limit=False,
      runtime_test_result_oracle=False,user_completion_gate=False,debug_exit_port=False,
      linux_exit_qualified=False,native_single_process_exit=True,execve_qualified=False,scheduling_qualified=False,
      unified_mixed_profile_gate_claimed=False,
      init_acquisition_owned_by_hia=True,assembly_parser_adapter_calls=0,
      init_fetch_and_elf_preparation_coordination_owned_by_hia=True,assembly_direct_fetch_prepare_calls=0,
      elf_preparation_owned_by_hia=True,assembly_load_layout_calls=0,
      fixed_page_placement_in_assembly=False,elf_layout_policy_owned_by_hia=True,
      descriptor_table_construction_owned_by_hia=True,descriptor_activation_in_assembly=False,
      device_preparation_owned_by_hia=True,assembly_device_context_zeroing=False,
      assembly_device_prepare_publications=False,device_prepare_compiler_profile='hepta.hia.program.disjoint.v1',
      import_preparation_owned_by_hia=True,assembly_import_prepare_publications=False,
      import_prepare_compiler_profile='hepta.hia.program.disjoint.v1',
      descriptor_observations_owned_by_hia=True,assembly_descriptor_observation_publications=False,
      assembly_descriptor_provider_calls=0,descriptor_start_compiler_profile='hepta.hia.program.disjoint.v1',
      descriptor_activation_owned_by_hia=True,user_context_owned_by_hia=True,
      descriptor_activation_coordination_owned_by_hia=True,assembly_activation_observation_publications=False,
      assembly_direct_activation_terminal_calls=0,activation_coordinator_profile='hepta.hia.program.bootcall.v1',
      initial_gs_and_frame_publication_in_assembly=False,
      syscall_start_coordination_owned_by_hia=True,assembly_direct_gs_setup_calls=0,
      assembly_syscall_setup_arguments=False,syscall_start_compiler_profile='hepta.hia.program.kernel-tlb.v1',
      elf_page_coordination_owned_by_hia=True,assembly_plan_fill_calls=0,
      page_table_policy_owned_by_hia=True,late_user_mapping_installation_in_assembly=False,
      late_cr3_reload_owned_by_hia=True,late_cr3_reload_in_assembly=False,
      pic_mask_owned_by_hia=True,pic_mask_in_assembly=False,
      paging_activation_coordination_owned_by_hia=True,assembly_paging_activation_observation_publications=False,
      assembly_direct_paging_activation_terminal_calls=0,paging_activation_coordinator_profile='hepta.hia.program.bootcall.v1',
      stop_report_owned_by_hia=True,stop_formatting_in_assembly=False,
      stop_coordination_owned_by_hia=True,assembly_fatal_status_publications=False,
      assembly_stop_report_observation_publications=False,assembly_direct_stop_report_calls=0,
      stop_coordinator_profile='hepta.hia.program.bootcall.v1',fault_path_kind='hia-stop-start-v1',
      native_at_phdr_and_stack_request=True,native_entry_and_stack_receipt_used=True,
      stack_page_initialization_owned_by_hia=True,stack_page_initialization_in_assembly=False,
      initial_stack_coordination_owned_by_hia=True,assembly_stack_provider_calls=0,
      initial_context_coordination_owned_by_hia=True,assembly_context_provider_calls=0,
      initial_pages_coordination_owned_by_hia=True,assembly_pages_provider_calls=0,
      initial_anon_coordination_owned_by_hia=True,assembly_anon_provider_calls=0,
      initial_anon_coordinator_profile='hepta.hia.program.anoncall.v1',
      initial_paging_coordination_owned_by_hia=True,assembly_paging_provider_calls=0,
      timer_irq_owned_by_hia=True,timer_setup_and_eoi_in_assembly=False,
      timer_activation_coordination_owned_by_hia=True,assembly_direct_timer_start_calls=0,
      assembly_timer_activation_publications=False,timer_activate_compiler_profile='hepta.hia.program.timercall.v1',
      pmm_initialization_owned_by_hia=True,runtime_objects_allocated_from_pmm=True,
      pmm_first_claim_coordination_owned_by_hia=True,assembly_pmm_claim_calls=0,
      pmm_consumers=['initial-user-stack','initial-user-code','initial-user-data0','initial-user-data1','initial-user-data2','initial-user-data3','bounded-anonymous-book'],pmm_claimed_pages=6,pmm_runtime_reclamation=True,
      user_memory_claim_owned_by_hia=True,static_user_stack_backing=False,static_user_code_or_data_backings=False,
      supervisor_elf_loader_alias=0x610000,physical_user_pages_may_be_noncontiguous=True,
      loader_alias_retirement_owned_by_hia=True,loader_alias_retirement_after_native_elf_fill=True,
      loader_alias_retirement_coordination_owned_by_hia=True,assembly_loader_alias_retirement_publications=False,
      assembly_direct_loader_alias_retire_calls=0,loader_alias_start_compiler_profile='hepta.hia.program.kernel-tlb.v1',
      frame_sequence_owned_by_hia=True,assembly_frame_adapter_calls=0,native_linked_object_count=101,
      owned_usercopy_syscalls=[0,1,2,4,5,6,16,17,18,19,20,257,262,295,296,327,328],owned_usercopy_compiler_profile='hepta.hia.program.userviews.v1',
      owned_usercopy_vectored_syscalls=[19,20,295,296,327,328],
      owned_usercopy_sequential_vectored_syscalls=[19,20],owned_usercopy_positional_vectored_syscalls=[295,296],
      owned_usercopy_vectored_contract=native.frame_owner.source_binding()['contract']['vectored'],
      owned_usercopy_positional_vectored_contract=native.frame_owner.source_binding()['contract']['positional_vectored'],
      owned_usercopy_rwf_vectored_syscalls=[327,328],
      owned_usercopy_rwf_vectored_contract=native.frame_owner.source_binding()['contract']['rwf_vectored'],
      owned_usercopy_vectored_regions=native.frame_owner.author.iovec.REGIONS,
      owned_usercopy_outer_context_bytes=122880,owned_usercopy_legacy_vm_prefix_bytes=81920,
      owned_usercopy_vectored_transport_qualified=False,
      owned_ioctl_syscalls=[16],owned_ioctl_commands=[21531,21584,21585],
      owned_fionread_contract=native.frame_owner.source_binding()['contract']['fionread'],
      owned_ioctl_cloexec_contract=native.frame_owner.source_binding()['contract']['descriptor_cloexec'],
      owned_usercopy_sequential_syscalls=[0,1],owned_usercopy_metadata_syscalls=[4,5,6,262],
      owned_usercopy_path_metadata_syscalls=[4,6,262],owned_usercopy_path_metadata_legacy_snapshot_bytes=4096,
      owned_usercopy_path_metadata_packet_restored=True,owned_usercopy_pathname_transport_qualified=False,
      owned_usercopy_pathname_input_implemented=True,owned_usercopy_pathname_input_syscalls=[2,4,6,257,262],
      owned_usercopy_open_syscalls=[2,257],owned_usercopy_open_original_providers_unchanged=True,
      owned_usercopy_open_packet_restored=True,owned_usercopy_open_errno_sign_extended=True,
      owned_usercopy_pathname_capture_bytes=64,
      owned_usercopy_pathname_owned_windows=[[0x40000000,0x40008000],[0x40200000,0x40240000]],
      owned_usercopy_positional_syscalls=[17,18],owned_usercopy_positional_cursor_unchanged=True,
      owned_usercopy_positional_offset_preserved=True,
      owned_usercopy_fstat_record_bytes=144,owned_usercopy_fstat_complete_result=0,
      owned_usercopy_fstat_partial_or_zero_result=-14,owned_usercopy_fstat_no_vfs_commit=True,
      owned_usercopy_frame_owned_by_hia=True,original_vm_frame_retained=True,
      owned_usercopy_legacy_window=[0x600000,0x601000],
      owned_usercopy_initial_window=[0x40000000,0x40008000],
      owned_usercopy_anonymous_window=[0x40200000,0x40240000],
      owned_usercopy_general_linux_semantics_qualified=False,
      anonymous_transactions_owned_by_hia=True,anonymous_syscall_numbers=[9,10,11],
      anonymous_virtual_window=[0x40200000,0x40240000],anonymous_slots=64,
      anonymous_compiler_profile='hepta.hia.program.vmviews.v1',
      anonymous_zero_before_publication=True,anonymous_release_after_tlb_retirement=True,
      anonymous_mprotect_protections=[0,1,2,3],anonymous_mprotect_all_nx=True,
      anonymous_mprotect_preserves_owners_and_free_count=True,
      anonymous_mprotect_positive_prefix_enomem_published=True,
      anonymous_mprotect_general_linux_semantics_qualified=False,
      pending_device_resources_retained_forever_on_fail_stop=True,
      preconditions=['trusted readable low Multiboot info/map metadata, disjoint from bootstrap PT_LOAD; native E820 admits separate extra metadata window before reading it',
        'bootloader has loaded the complete ELF image and established exclusive ownership of its PT_LOAD extent',
        'one BSP; no scheduling, nested callbacks or concurrent mutation of resident roots',
        'owned-usercopy transfer requires IF/DF clear, stable original owner generation, selected mappings and complete admitted plan; physical identity aliases retain surrounding word byte values',
        'all actors exclude modified low/high aliases throughout bytewise page publication and successful CR3 reload; active code, stack and roots use unaffected identity mappings below6MiB',
        'fixed two-segment ET_EXEC code4KiB/data16KiB and stack virtual addresses; six independently allocated physical frames remain owned for this boot and a supervisor-only contiguous loader alias exists before ELF fill',
        'native Multiboot/E820/reservation admission must succeed before all fixed device or DMA writes'])
    def save():write_json(output/'report.json',report)
    try:
        paths=source_paths();sources={str(p.relative_to(ROOT)):identity(p) for p in paths}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            data=(ROOT/name).read_bytes();assert sha(data)==row['sha256'];target.write_bytes(data)
        tools={name:identity(executable(name)) for name in ('cc','ld','nm','objcopy','objdump')}
        tools['python']=identity(Path(sys.executable).resolve())
        report.update(source_inputs=sources,tools=tools);save()
        built=native.build(output/'native',args)
        observer=output/'runtime.o';commands=[]
        command(output,'assemble',['cc','-m64','-c','-nostdlib','-fno-pie',BOOT,'-o',observer],commands)
        dis=command(output,'disassembly',['objdump','-dr',observer],commands).decode()
        undefined=command(output,'undefined',['nm','-u',observer],commands)
        wanted=set(CALLS.values())|{'native_syscall_capture','native_disk_init_irq_user','native_disk_init_timer_irq','__kernel_start','__kernel_end'}
        assert {line.split()[-1].decode() for line in undefined.splitlines()}==wanted
        check_assembly_disassembly(dis,observer)
        for target in CALLS.values():
            assert len(re.findall(r'\bR_X86_64_PLT32\s+'+re.escape(target)+r'-',dis))==1,target
        assert all(word not in BOOT.read_text() for word in ('SCENARIO','CALL_COUNT','isa-debug-exit','.incbin'))
        linked=native.link_native(output,observer,LINKER,built)
        physical=physical_binding(linked['linked']['path'])
        calls=call_binding(linked['linked']['path'],linked['image']['path'],physical['symbols'])
        assert len(built['object_paths'])==101 and len(calls)==25
        assert 'native_vfs_syscall_frame' not in dis and 'adapt_frame' not in BOOT.read_text()
        report.update(native=built,closed_ordinary_graphs=list(built['ordinary_graph_sizes']),
                      executable=linked,physical_binding=physical,native_call_binding=calls,
                      native_fault_publish_binding=fault_publish_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_exit_publish_binding=exit_publish_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_callback_observe_binding=callback_observe_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_callback_dispatch_binding=callback_dispatch_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_exec_start_binding=exec_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      resource_layout=resource_layout.binding(),
                      native_stop_report_binding=stop_report_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_activation_start_binding=activation_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_paging_activate_binding=paging_activate_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_descriptor_start_binding=descriptor_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_device_prepare_binding=device_prepare_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_import_prepare_binding=import_prepare_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_syscall_start_binding=syscall_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_pic_mask_binding=pic_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_paging_binding=paging_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_paging_start_binding=paging_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_boot_policy_binding=boot_policy_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_stack_binding=stack_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_context_start_binding=context_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_pages_start_binding=pages_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_pages_start_alias_binding=pages_start_alias_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_timer_binding=timer_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_memory_admit_binding=memory_admit_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_memory_start_binding=memory_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_pmm_binding=pmm_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_user_memory_claim_binding=user_memory_claim_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_loader_alias_retire_binding=loader_alias_retire_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_anonymous_binding=anonymous_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_anon_start_binding=anon_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      boot_stack_proof=boot_stack.prove(linked,physical['symbols']),
                      fault_stack_proof=fault_stack.prove(linked,physical,expected_capture_kind='hia-fault-publish-v1'),
                      syscall_exit_stack_proof=syscall_exit_stack.prove(linked,physical,expected_exit_kind='hia-exit-publish-v1',expected_callback_kind='hia-callback-observe-v1',expected_dispatch_kind='hia-callback-dispatch-v1'),
                      callback_finish_stack_proof=callback_finish_stack.prove(linked,physical),
                      assembly_commands=commands,image_frozen_monotonic_ns=time.monotonic_ns())
        proof_file=output/'callback_finish_stack_proof.json'
        write_json(proof_file,report['callback_finish_stack_proof'])
        report['callback_finish_stack_proof_file']=identity(proof_file)
        verify_runtime(report)
        report.update(status='BUILT',all_sources_and_tools_reread=True,artifact_manifest=artifact_manifest(output))
        verify_runtime(report)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:save()
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in COMPILERS:parser.add_argument('--'+name,type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-only',type=Path)
    args=parser.parse_args()
    if args.verify_only:
        report=verify_runtime(args.verify_only.resolve())
        print(json.dumps(dict(status='VERIFIED',runtime_qualified=False,image=report['executable']['image'])))
        return
    if not args.output or any(getattr(args,n.replace('-','_')) is None for n in COMPILERS):
        parser.error('building requires --output and all thirteen compiler arguments; existing reports use --verify-only')
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    report=build(args.output,args)
    print(json.dumps(dict(status=report['status'],runtime_qualified=False,image=report['executable']['image'])))
if __name__=='__main__':main()
