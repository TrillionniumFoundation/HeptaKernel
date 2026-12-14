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
import disk_init_callback_finish_runtime_build_support as native
import disk_init_callback_finish_binding as callback_completion
import check_disk_init_boot_stack as boot_stack
import check_disk_init_fault_stack as fault_stack
import check_disk_init_syscall_exit_stack as syscall_exit_stack
import disk_init_resource_layout as resource_layout
from test_x86_virtio_blk_legacy import artifact_manifest,command,executable
BOOT=ROOT/'arch/x86_64/disk_init_boot.S'
LINKER=ROOT/'arch/x86_64/disk_init_boot.ld'
WRAPPER=ROOT/'tools/ensure_disk_init_runtime.py'
sha,identity,elf=native.sha,native.identity,native.image_elf
COMPILERS=('core-compiler','kernel-compiler-dir','views-compiler-dir','subviews-compiler-dir','disjoint-compiler-dir','capture-compiler-dir','user-frame-compiler-dir','irq-compiler-dir','vm-views-compiler-dir','user-views-compiler-dir','anoncall-compiler-dir','bootcall-compiler-dir','compact-compiler-dir')
CALLS={name:symbol for name,symbol in native.EXPORTS.items() if name in ('descriptors','activation_start','memory','memory_start','paging','paging_activate','loader_alias_retire','anon_init','stop_report','snapshot','exec_start','pages','stack','user_context','timer_start','gs','setup','enter','bridge')}
CALLS['memory']=native.EXPORTS['memory_admit']
CALLS['stack']=native.EXPORTS['stack_start']
CALLS['user_context']=native.EXPORTS['context_start']
CALLS['pages']=native.EXPORTS['pages_start']
CALLS['anon_init']=native.EXPORTS['anon_start']
CALLS['paging']=native.EXPORTS['paging_start']
CALLS['import']=native.EXPORTS['import_start']
CALLS['descriptors']=native.EXPORTS['descriptor_start']
CALLS['device_prepare']=native.EXPORTS['device_prepare']
CALLS['stop_report']=native.EXPORTS['stop_start']
CALLS['exit_publish']=native.EXPORTS['exit_publish']
CALLS['callback_observe']=native.EXPORTS['callback_observe']
CALLS['nonblock_begin']=native.EXPORTS['nonblock_begin']
CALLS['nonblock_end']=native.EXPORTS['nonblock_end']
CALLS['fault_publish']=native.EXPORTS['fault_publish']
CALLS['callback_finish']=native.EXPORTS['callback_finish']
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

def runtime_source_paths():return set(boot_stack.source_paths())|fault_stack.source_paths()|syscall_exit_stack.source_paths()|resource_layout.source_paths()|{Path(__file__).resolve(),BOOT,LINKER,WRAPPER,ROOT/'tools/disk_init_runtime.mk',ROOT/'tests/test_disk_init_build_cache.py',ROOT/'tests/test_disk_init_runtime_disassembly.py',ROOT/'tests/test_disk_init_memory_start_runtime_binding.py',ROOT/'tests/test_disk_init_memory_admit_runtime_binding.py',ROOT/'tests/test_disk_init_exec_start_runtime_binding.py',ROOT/'tests/test_disk_init_stack_start_runtime_binding.py',ROOT/'tests/test_disk_init_context_start_runtime_binding.py',ROOT/'tests/test_disk_init_pages_start_runtime_binding.py',ROOT/'tests/test_disk_init_anon_start_runtime_binding.py',ROOT/'tests/test_disk_init_paging_start_runtime_binding.py',ROOT/'tests/test_disk_init_import_start_runtime_binding.py',ROOT/'tests/test_disk_init_descriptor_start_runtime_binding.py',ROOT/'tests/test_disk_init_device_prepare_runtime_binding.py',ROOT/'tests/test_disk_init_activation_start_runtime_binding.py',ROOT/'tests/test_disk_init_paging_activate_runtime_binding.py',ROOT/'tests/test_disk_init_stop_start_runtime_binding.py',ROOT/'tests/test_disk_init_exit_publish_runtime_binding.py',ROOT/'tests/test_disk_init_callback_observe_runtime_binding.py',ROOT/'tests/test_disk_init_nonblock_runtime_binding.py',ROOT/'tests/test_disk_init_fault_publish_runtime_binding.py',ROOT/'tests/test_disk_init_callback_finish_runtime_binding.py',ROOT/'tests/test_disk_init_bootcall_image_binding.py',ROOT/'tests/fixtures/disk_init_bootcall_composition_peer.hepta',ROOT/'tests/test_disk_init_resource_layout.py',ROOT/'tests/test_disk_init_arena_entry.py',ROOT/'tests/fixtures/disk_init_arena_entry.S',ROOT/'tests/fixtures/disk_init_arena_entry.ld',ROOT/'tests/test_x86_virtio_blk_legacy.py'}
def source_paths():return sorted(set(native.source_paths())|runtime_source_paths())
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
    return dict(views=views,late_regions=dict(startup=[0,152],preserved_gap=[152,1104],image=[1256,65536]),
        contained_resident_roots=contained,three_views_pairwise_disjoint=True,
        all_four_active_stacks_excluded=True,existing_resident_inventory_unchanged=True,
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
        stop_report_state=1184,descriptor_state=1200,elf_pages_state=1216,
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
        'descriptor_state','elf_pages_state','activation_state','user_context_state'}
    assert not any(row['name']=='context_start_late' for row in resident_roots)
    return dict(views=views,late_base=base,late_bytes=1280,region_offsets=offsets,
        provider_regions=dict(startup=[464,88],context=[0,192]),counter_fields=dict(calls=1264,status=1272),
        contained_resident_roots=contained,all_four_active_stacks_excluded=True,
        existing_resident_inventory_unchanged=True,request_relocation=False,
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
        copy_pt=139184,user_pd=143280,user_pt=147376,idt=151472,boot_work=167856,boot_stack=184240)
    assert all(symbols[name]==startup+offset for name,offset in offsets.items())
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
    assert {r['name'] for r in contained}=={'boot_request','exec_fetch_context','system_context','pml4','idt','user_first','boot_work'}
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
        existing_resident_inventory_unchanged=True,two_public_roots_pairwise_disjoint=True,
        provider_regions_pairwise_disjoint=True,all_four_active_stacks_excluded=True,
        startup_ends_at_boot_stack_exclusive_start=True,pt_load_permissions_unchanged=True,
        phase2_kept_before_memory_start=True,phase_offset_in_preserved_region=48,
        request_uses_original_adjacent_claim=True,request_relocation=False,new_resident_roots=0)

def import_start_physical_views(symbols,loads,resident_roots,reservations):
    """Bind the original snapshot, readonly request and pre-stack aggregate."""
    retained=paging_start_physical_views(symbols,loads,resident_roots)
    startup=symbols['boot_request'];end=symbols['boot_stack']
    assert end-startup==184240 and symbols['runtime_state']==startup+32
    assert symbols['runtime_state']+16==startup+48
    assert symbols['runtime_state']+7*8==startup+88
    state=symbols['state']
    assert state==startup+74128==symbols['bridge_context']+4512
    assert state+9024==symbols['bridge_context_end']
    assert symbols['system_context_end']==symbols['system_context']+122880
    assert symbols['system_context']<=state<state+9024<=symbols['system_context_end']<=end
    request=symbols['import_request'];request_end=symbols['import_request_end']
    assert request_end-request==107
    requests=[row for row in resident_roots if row['name']=='import_request']
    assert requests==[dict(name='import_request',start=request,end=request_end,bytes=107,kind='readonly')]
    snapshots=[row for row in reservations if row['name']=='snapshot']
    assert snapshots==[dict(name='snapshot',start=0x7ff000,end=0xc01000)]
    assert symbols['__kernel_end']<=0x5df000<snapshots[0]['start']<0x800000
    assert 0xc00000<snapshots[0]['end']
    views=[dict(name='image',address=0x800000,bytes=4194304,readonly=True),
        dict(name='request',address=request,bytes=107,readonly=True),dict(retained['views'][0])]
    intervals=sorted((row['address'],row['address']+row['bytes']) for row in views)
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[name+'_stack'],symbols[name+'_top'];assert last-first==size
        assert all(stop<=first or last<=start for start,stop in intervals)
    for view in views[1:]:
        first,last=view['address'],view['address']+view['bytes']
        owners=[p for p in loads if p['physical']<=first<last<=p['physical']+p['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==(5 if view['readonly'] else 6)
    assert not any(row['name']=='import_start_startup' for row in resident_roots)
    return dict(views=views,snapshot_reservation=snapshots[0],request_root=requests[0],
        contained_resident_roots=retained['contained_resident_roots'],
        provider_views=[dict(views[0]),dict(views[1]),dict(name='state',address=state,bytes=9024,readonly=False)],
        provider_regions=dict(state=[74128,9024]),phase_offset=48,phase=4,counter_offset=88,
        startup_preserved_regions=[[0,48],[56,32],[96,74032],[83152,101088]],
        all_four_active_stacks_excluded=True,three_public_roots_pairwise_disjoint=True,
        existing_resident_inventory_unchanged=True,startup_ends_at_boot_stack_exclusive_start=True,
        pt_load_permissions_unchanged=True,request_relocation=False,new_resident_roots=0,
        readonly_disk_borrow_is_not_hardware_write_protection=True,
        snapshot_success_and_argument_binding_required=True)

def descriptor_start_physical_views(symbols,loads,resident_roots):
    """Bind the original GDT-to-stack aggregate and distinct observation."""
    retained=paging_start_physical_views(symbols,loads,resident_roots)
    startup=symbols['gdt'];end=symbols['boot_stack']
    assert (startup,end)==(0x400000,0x42d000) and end-startup==184320
    assert symbols['boot_request']==startup+80
    assert symbols['idt']==startup+151552 and symbols['tss']==startup+155648
    assert symbols['tss']+104==startup+155752
    observation=symbols['descriptor_state']
    assert observation==symbols['stop_report_state']+16==symbols['user_context']+1200
    assert observation+16==symbols['elf_pages_state'] and observation%16==0
    request=symbols['descriptor_request'];assert symbols['trap_table']==request+80
    views=[dict(name='request',address=request,bytes=2128,readonly=True),
        dict(name='startup',address=startup,bytes=184320,readonly=False),
        dict(name='observation',address=observation,bytes=16,readonly=False)]
    intervals=sorted((r['address'],r['address']+r['bytes']) for r in views)
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[name+'_stack'],symbols[name+'_top'];assert last-first==size
        assert all(stop<=first or last<=start for start,stop in intervals)
    for view in views:
        first,last=view['address'],view['address']+view['bytes']
        owners=[p for p in loads if p['physical']<=first<last<=p['physical']+p['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==(5 if view['readonly'] else 6)
    request_roots=[r for r in resident_roots if r['start']<request+2128 and request<r['end']]
    assert request_roots==[dict(name='descriptor_request',start=request,end=request+2128,bytes=2128,kind='readonly')]
    observation_roots=[r for r in resident_roots if r['start']<observation+16 and observation<r['end']]
    assert observation_roots==[dict(name='descriptor_state',start=observation,end=observation+16,bytes=16,kind='mutable')]
    gdt_roots=[r for r in resident_roots if r['start']<startup+80 and startup<r['end']]
    assert gdt_roots==[dict(name='gdt',start=startup,end=startup+72,bytes=72,kind='mutable')]
    table_roots=[r for r in resident_roots if r['start']<symbols['tss']+104 and symbols['idt']<r['end']]
    assert table_roots==[dict(name='idt',start=symbols['idt'],end=symbols['tss']+104,bytes=4200,kind='descriptor-table')]
    contained=[]
    for root in resident_roots:
        if root['start']<end and startup<root['end']:
            assert startup<=root['start']<root['end']<=end and root['kind']!='stack'
            contained.append(dict(name=root['name'],offset=root['start']-startup,bytes=root['bytes']))
    assert {r['name'] for r in contained}=={'gdt','boot_request','exec_fetch_context','system_context','pml4','idt','user_first','boot_work'}
    assert not any(r['name']=='descriptor_start_startup' for r in resident_roots)
    provider_views=[dict(views[0]),dict(name='tables',address=symbols['idt'],bytes=4200,readonly=False),
        dict(name='gdt',address=startup,bytes=72,readonly=False)]
    provider_intervals=sorted((r['address'],r['address']+r['bytes']) for r in provider_views)
    assert all(a[1]<=b[0] for a,b in zip(provider_intervals,provider_intervals[1:]))
    return dict(views=views,provider_views=provider_views,provider_regions=dict(request=[0,2128],tables=[151552,4200],gdt=[0,72]),
        counter_fields=dict(calls=0,status=8),startup_preserved_regions=[[72,151480],[155752,28568]],
        contained_resident_roots=contained,observation_root=observation_roots[0],request_root=request_roots[0],
        all_four_active_stacks_excluded=True,three_public_roots_pairwise_disjoint=True,
        provider_regions_pairwise_disjoint=True,existing_resident_inventory_unchanged=True,
        startup_ends_at_boot_stack_exclusive_start=True,pt_load_permissions_unchanged=True,
        request_relocation=False,new_resident_roots=0,phase_publication_owned_by_caller=False,
        retained_boot_request_subaggregate_bytes=retained['views'][0]['bytes'])

def device_prepare_physical_views(symbols,loads,resident_roots,reservations):
    """Bind the resident observation and already admitted device context."""
    runtime=symbols['runtime_state'];end=symbols['exec_fetch_context_end']
    assert runtime==symbols['exec_fetch_context']==symbols['boot_request']+32==0x400070
    assert end==runtime+512
    runtime_roots=[r for r in resident_roots if r['start']<end and runtime<r['end']]
    assert runtime_roots==[dict(name='exec_fetch_context',start=runtime,end=end,bytes=512,kind='mutable')]
    context=0x5f0000;context_end=context+256
    devices=[r for r in reservations if r['name']=='device-context']
    assert devices==[dict(name='device-context',start=0x5ef000,end=0x5f1000)]
    assert symbols['__kernel_end']<=0x5df000<devices[0]['start']<context<context_end<devices[0]['end']
    assert context_end<=resource_layout.IDENTITY_LIMIT
    views=[dict(name='runtime',address=runtime,bytes=512,readonly=False),
        dict(name='context',address=context,bytes=256,readonly=False)]
    intervals=sorted((r['address'],r['address']+r['bytes']) for r in views)
    assert intervals[0][1]<=intervals[1][0]
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[name+'_stack'],symbols[name+'_top'];assert last-first==size
        assert all(stop<=first or last<=start for start,stop in intervals)
    owners=[p for p in loads if p['physical']<=runtime<end<=p['physical']+p['memory_bytes']]
    assert len(owners)==1 and owners[0]['flags']==6
    assert all(context_end<=p['physical'] or p['physical']+p['memory_bytes']<=context for p in loads)
    assert all(context_end<=r['start'] or r['end']<=context for r in resident_roots)
    assert not any(r['name'] in ('device_prepare_runtime','device_prepare_context') for r in resident_roots)
    return dict(views=views,runtime_root=runtime_roots[0],device_context_reservation=devices[0],
        runtime_fields=dict(phase=16,snapshot_calls=48,device_context_initialized=144),
        runtime_preserved_regions=[[0,16],[24,24],[56,88],[152,360]],
        device_context_initialized_bytes=256,two_public_roots_pairwise_disjoint=True,
        all_four_active_stacks_excluded=True,device_context_disjoint_from_all_resident_roots=True,
        device_context_disjoint_from_all_kernel_pt_loads=True,original_identity_window=True,
        runtime_pt_load_flags=6,existing_resident_inventory_unchanged=True,new_resident_roots=0,
        dynamic_memory_admission_and_preparation_guard_required=True,device_io_performed=False)

def activation_start_physical_views(symbols,loads,resident_roots):
    """Prove existing observation storage and the original IDTR scalar target."""
    observation=symbols['activation_state'];end=observation+32
    assert observation==symbols['user_context']+1232==symbols['elf_pages_state']+16
    assert end==symbols['user_context_state']
    assert symbols['user_context']==symbols['irq_top'] and observation%16==0
    roots=[r for r in resident_roots if r['start']<end and observation<r['end']]
    assert roots==[dict(name='activation_state',start=observation,end=end,bytes=32,kind='mutable')]
    idtr=symbols['idt_ptr'];idtr_end=idtr+10
    idtr_roots=[r for r in resident_roots if r['start']<idtr_end and idtr<r['end']]
    assert idtr_roots==[dict(name='idt_ptr',start=idtr,end=idtr_end,bytes=10,kind='readonly')]
    assert idtr%16==0 and idtr_end<=observation
    intervals=[(idtr,idtr_end),(observation,end)]
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[name+'_stack'],symbols[name+'_top'];assert last-first==size
        assert all(stop<=first or last<=start for start,stop in intervals)
    for first,last,flags in ((observation,end,6),(idtr,idtr_end,5)):
        owners=[p for p in loads if p['physical']<=first<last<=p['physical']+p['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==flags
    assert symbols['idt']%4096==0 and symbols['tss']==symbols['idt']+4096
    assert not any(r['name']=='activation_start_observation' for r in resident_roots)
    return dict(views=[dict(name='observation',address=observation,bytes=32,readonly=False)],
        observation_root=roots[0],idtr_scalar=dict(address=idtr,bytes=10,pt_load_flags=5),
        idtr_root=idtr_roots[0],selector=32,selector_bits=16,descriptor_table_bytes=4096,
        task_state_bytes=104,observation_fields=dict(idt_count=0,idt_status=8,tss_count=16,tss_status=24),
        observation_pt_load_flags=6,all_four_active_stacks_excluded=True,
        existing_resident_inventory_unchanged=True,new_resident_roots=0,
        observation_and_idtr_disjoint=True,original_descriptor_targets_preserved=True,
        compiler_proves_physical_authority=False)

def paging_activate_physical_views(symbols,loads,resident_roots):
    """Prove the original adjacent reload/PIC records and owned paging root."""
    observation=symbols['paging_reload_state'];end=observation+32
    assert observation==symbols['user_context']+1152==symbols['paging_receipt']+32
    assert symbols['pic_mask_state']==observation+16 and symbols['stop_report_state']==end
    assert symbols['user_context']==symbols['irq_top'] and observation%16==0
    roots=[r for r in resident_roots if r['start']<end and observation<r['end']]
    assert roots==[dict(name='paging_reload_state',start=observation,end=observation+16,bytes=16,kind='mutable'),
        dict(name='pic_mask_state',start=observation+16,end=end,bytes=16,kind='mutable')]
    root=symbols['pml4'];table_end=root+24576
    assert root==symbols['boot_request']+126896 and root%4096==0
    assert root<table_end<=symbols['boot_stack']<symbols['boot_top']<=observation
    assert table_end<resource_layout.IDENTITY_LIMIT and root<(1<<32)
    table_roots=[r for r in resident_roots if r['start']<table_end and root<r['end']]
    assert table_roots==[dict(name='pml4',start=root,end=table_end,bytes=24576,kind='page-tables')]
    intervals=[(root,table_end),(observation,end)]
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[name+'_stack'],symbols[name+'_top'];assert last-first==size
        assert all(stop<=first or last<=start for start,stop in intervals)
    for first,last in intervals:
        owners=[p for p in loads if p['physical']<=first<last<=p['physical']+p['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==6
    assert not any(r['name']=='paging_activate_observation' for r in resident_roots)
    return dict(views=[dict(name='observation',address=observation,bytes=32,readonly=False)],
        observation_roots=roots,paging_root=table_roots[0],
        scalar_arguments=dict(expected=root,candidate=root,physical_bits=32),
        observation_fields=dict(reload_count=0,reload_status=8,pic_count=16,pic_status=24),
        observation_pt_load_flags=6,paging_pt_load_flags=6,
        all_four_active_stacks_excluded=True,observation_and_page_tables_disjoint=True,
        existing_resident_inventory_unchanged=True,new_resident_roots=0,
        original_page_table_root_preserved=True,compiler_proves_physical_authority=False,
        live_cr3_and_interrupt_preconditions_require_original_terminal=True)

def stop_start_physical_views(symbols,loads,resident_roots):
    """Prove both original fail-stop roots independently of admission success."""
    runtime=symbols['runtime_state'];runtime_end=runtime+512
    assert runtime==symbols['exec_fetch_context']==symbols['boot_request']+32==0x400070
    assert symbols['exec_fetch_context_end']==runtime_end
    observation=symbols['stop_report_state'];end=observation+16
    assert observation==symbols['user_context']+1184==symbols['pic_mask_state']+16
    assert end==symbols['descriptor_state'] and symbols['user_context']==symbols['irq_top']
    assert runtime_end<=observation and observation%16==0
    runtime_roots=[r for r in resident_roots if r['start']<runtime_end and runtime<r['end']]
    observation_roots=[r for r in resident_roots if r['start']<end and observation<r['end']]
    assert runtime_roots==[dict(name='exec_fetch_context',start=runtime,end=runtime_end,bytes=512,kind='mutable')]
    assert observation_roots==[dict(name='stop_report_state',start=observation,end=end,bytes=16,kind='mutable')]
    intervals=[(runtime,runtime_end),(observation,end)]
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[name+'_stack'],symbols[name+'_top'];assert last-first==size
        assert all(stop<=first or last<=start for start,stop in intervals)
    for first,last in intervals:
        owners=[p for p in loads if p['physical']<=first<last<=p['physical']+p['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==6
    assert not any(r['name'] in ('stop_start_runtime','stop_start_observation') for r in resident_roots)
    return dict(views=[dict(name='runtime',address=runtime,bytes=512,readonly=False),
            dict(name='observation',address=observation,bytes=16,readonly=False)],
        runtime_root=runtime_roots[0],observation_root=observation_roots[0],
        runtime_fields=dict(phase_preserved=16,fatal_status=24,stopped=120),
        runtime_preserved_regions=[[0,24],[32,88],[128,384]],preserved_runtime_bytes=496,
        observation_fields=dict(report_count=0,report_status=8),pt_load_flags=6,
        all_four_active_stacks_excluded=True,roots_pairwise_disjoint=True,
        existing_resident_inventory_unchanged=True,new_resident_roots=0,
        existing_bootloader_owned_roots=True,requires_exclusive_fail_stop_execution=True,
        compiler_proves_physical_authority=False)

def exit_publish_physical_views(symbols,loads,resident_roots):
    """Bind the existing terminal record and runtime subroots, not new storage."""
    process=symbols['process_state'];process_end=process+32
    runtime=symbols['runtime_state'];runtime_end=runtime+512
    context=symbols['system_context'];context_end=symbols['system_context_end']
    assert runtime==symbols['exec_fetch_context']==symbols['boot_request']+32==0x400070
    assert symbols['exec_fetch_context_end']==runtime_end
    assert context==0x401000 and context_end-context==122880
    assert symbols['frame_bridge_context']==context+65600
    assert process==symbols['frame_bridge_context']+13680==context+79280
    assert process_end==symbols['frame_bridge_context_end']
    assert runtime_end<=context<process<process_end<=context_end
    parents=[r for r in resident_roots if r['start']<process_end and process<r['end']]
    runtime_roots=[r for r in resident_roots if r['start']<runtime_end and runtime<r['end']]
    assert parents==[dict(name='system_context',start=context,end=context_end,bytes=122880,kind='system-context')]
    assert runtime_roots==[dict(name='exec_fetch_context',start=runtime,end=runtime_end,bytes=512,kind='mutable')]
    intervals=[(runtime,runtime_end),(process,process_end)]
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[name+'_stack'],symbols[name+'_top'];assert last-first==size
        assert all(stop<=first or last<=start for start,stop in intervals)
    for first,last in intervals:
        owners=[p for p in loads if p['physical']<=first<last<=p['physical']+p['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==6
    assert not any(r['name'] in ('exit_publish_process','exit_publish_runtime') for r in resident_roots)
    return dict(views=[dict(name='process',address=process,bytes=32,readonly=True),
            dict(name='runtime',address=runtime,bytes=512,readonly=False)],
        process_parent=parents[0],runtime_root=runtime_roots[0],
        process_offset_in_system_context=79280,process_offset_in_frame_bridge=13680,
        process_fields=dict(state=0,exit_status=8,terminating_syscall=16,cleanup_status=24),
        runtime_fields=dict(phase=16,exit_status=216,terminating_syscall=224),
        runtime_preserved_regions=[[0,16],[24,192],[232,280]],preserved_runtime_bytes=488,
        process_root_readonly_to_caller=True,process_root_unchanged_by_publisher=True,
        original_process_record_owner_retained=True,pt_load_flags=6,
        all_four_active_stacks_excluded=True,roots_pairwise_disjoint=True,
        existing_resident_inventory_unchanged=True,new_resident_roots=0,
        requires_original_bridge_terminal_status16=True,
        compiler_proves_physical_authority=False)

def callback_observe_physical_views(symbols,loads,resident_roots):
    """Bind the existing observation roots and architectural scalar locations."""
    runtime=symbols['runtime_state'];runtime_end=runtime+512
    slot=symbols['captured_frame'];slot_end=slot+8
    assert runtime==symbols['exec_fetch_context']==symbols['boot_request']+32==0x400070
    assert symbols['exec_fetch_context_end']==runtime_end
    assert slot==symbols['user_context_end']==symbols['user_context']+192
    assert symbols['user_context']==symbols['irq_top'] and runtime_end<=slot
    runtime_roots=[r for r in resident_roots if r['start']<runtime_end and runtime<r['end']]
    slot_roots=[r for r in resident_roots if r['start']<slot_end and slot<r['end']]
    assert runtime_roots==[dict(name='exec_fetch_context',start=runtime,end=runtime_end,bytes=512,kind='mutable')]
    assert slot_roots==[dict(name='captured_frame',start=slot,end=slot_end,bytes=8,kind='mutable')]
    intervals=[(runtime,runtime_end),(slot,slot_end)]
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[name+'_stack'],symbols[name+'_top'];assert last-first==size
        assert all(stop<=first or last<=start for start,stop in intervals)
    for first,last in intervals:
        owners=[p for p in loads if p['physical']<=first<last<=p['physical']+p['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==6
    raw=symbols['syscall_top']-160;rsp=symbols['syscall_top']-224
    assert symbols['syscall_stack']<rsp<rsp+56<raw<symbols['syscall_top']
    assert rsp%16==raw%16==0
    assert not any(r['name'] in ('callback_observe_runtime','callback_observe_slot') for r in resident_roots)
    return dict(views=[dict(name='runtime',address=runtime,bytes=512,readonly=False),
            dict(name='captured_slot',address=slot,bytes=8,readonly=False)],
        runtime_root=runtime_roots[0],captured_slot_root=slot_roots[0],
        runtime_fields=dict(phase=16,callback_count=32,callback_rsp=184,frame=192),
        runtime_preserved_regions=[[0,16],[24,8],[40,144],[200,312]],preserved_runtime_bytes=480,
        captured_slot_fields=dict(frame=0),pt_load_flags=6,
        scalar_locations=dict(frame=raw,callback_rsp=rsp),
        scalar_locations_require_actual_native_capture_and_callback_proof=True,
        frame_root_is_not_dereferenced_by_observer=True,
        all_four_active_stacks_excluded=True,roots_pairwise_disjoint=True,
        existing_resident_inventory_unchanged=True,new_resident_roots=0,
        compiler_proves_physical_authority=False,ordinary_user_return_qualified=False)

def nonblock_physical_views(symbols,loads,resident_roots):
    """Bind the unchanged context and the live, intentionally stack-owned frame."""
    context=symbols['system_context'];context_end=symbols['system_context_end']
    assert context==0x401000 and context_end==context+122880
    roots={row['name']:row for row in resident_roots}
    assert roots['system_context']==dict(name='system_context',start=context,
        end=context_end,bytes=122880,kind='system-context')
    assert symbols['state']==context+70112 and symbols['saved']==context+79136
    assert symbols['adapter_request']==context+79264 and symbols['process_state']==context+79280
    assert symbols['captured_frame']==symbols['user_context_end']
    top=symbols['syscall_top'];raw=top-160;callback_rsp=top-224
    assert roots['syscall_stack']==dict(name='syscall_stack',start=symbols['syscall_stack'],
        end=top,bytes=262144,kind='stack')
    assert symbols['syscall_stack']<callback_rsp<callback_rsp+56<raw<top
    assert raw%16==callback_rsp%16==top%16==0
    assert context_end<=symbols['syscall_stack']
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=symbols[name+'_stack'],symbols[name+'_top'];assert last-first==size
        assert context_end<=first or last<=context
        if name!='syscall':assert top<=first or last<=raw
    for first,last in ((context,context_end),(raw,top)):
        owners=[p for p in loads if p['physical']<=first<last<=p['physical']+p['memory_bytes']]
        assert len(owners)==1 and owners[0]['flags']==6
    assert not any(row['name'].startswith('nonblock_') for row in resident_roots)
    return dict(views=[dict(name='raw',address=raw,bytes=160,readonly=False),
            dict(name='context',address=context,bytes=122880,readonly=False)],
        context_root=roots['system_context'],raw_parent=roots['syscall_stack'],
        raw_pointer_source='captured_frame',callback_rsp=callback_rsp,
        raw_is_inside_owned_capture_prefix=True,raw_excludes_callback_return_and_saved_registers=True,
        raw_excludes_all_native_call_frames=True,raw_excludes_boot_fault_irq_stacks=True,
        context_excludes_all_four_active_stacks=True,roots_pairwise_disjoint=True,
        sidecar=dict(address=context+119040,offset=119040,bytes=160,
            flags_bytes=64,transaction_offset=64,transaction_bytes=96),
        legacy_highest_context_end=119032,legacy_preserved_tail=[119040,122880],
        canonical_state=dict(address=context+70112,offset=70112,bytes=9024),
        canonical_ofd_flags_remain=[0,1024],new_resident_roots=0,pt_load_flags=6,
        captured_pointer_requires_original_entry_and_observer_proof=True,
        initial_sidecar_bytes_require_linked_image_check=True,
        provider_tail_preservation_requires_frozen_source_and_complete_object_custody=True,
        current_lifecycle_excludes_single_call_free_then_reallocate_same_live_slot=True,
        single_bsp_exclusive_transaction_required=True,compiler_proves_physical_authority=False)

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
    import_start_views=import_start_physical_views(symbols,loads,roots,ranges)
    descriptor_start_views=descriptor_start_physical_views(symbols,loads,roots)
    device_prepare_views=device_prepare_physical_views(symbols,loads,roots,ranges)
    activation_start_views=activation_start_physical_views(symbols,loads,roots)
    paging_activate_views=paging_activate_physical_views(symbols,loads,roots)
    stop_start_views=stop_start_physical_views(symbols,loads,roots)
    exit_publish_views=exit_publish_physical_views(symbols,loads,roots)
    callback_observe_views=callback_observe_physical_views(symbols,loads,roots)
    nonblock_views=nonblock_physical_views(symbols,loads,roots)
    fault_publish_views=fault_stack.publisher_physical_views(symbols,loads,roots)
    callback_finish_views=callback_completion.physical_views(symbols,loads,roots)
    return dict(symbols=symbols,ownership_reservations=ranges,resident_roots=roots,
      native_exec_start_views=exec_start_views['views'],native_exec_start_containment=exec_start_views,
      native_context_start_views=context_start_views['views'],native_context_start_containment=context_start_views,
      native_pages_start_views=pages_start_views['views'],native_pages_start_containment=pages_start_views,
      native_anon_start_views=anon_start_views['views'],native_anon_start_containment=anon_start_views,
      native_paging_start_views=paging_start_views['views'],native_paging_start_containment=paging_start_views,
      native_import_start_views=import_start_views['views'],native_import_start_containment=import_start_views,
      native_descriptor_start_views=descriptor_start_views['views'],native_descriptor_start_containment=descriptor_start_views,
      native_device_prepare_views=device_prepare_views['views'],native_device_prepare_containment=device_prepare_views,
      native_activation_start_views=activation_start_views['views'],native_activation_start_containment=activation_start_views,
      native_paging_activate_views=paging_activate_views['views'],native_paging_activate_containment=paging_activate_views,
      native_stop_start_views=stop_start_views['views'],native_stop_start_containment=stop_start_views,
      native_exit_publish_views=exit_publish_views['views'],native_exit_publish_containment=exit_publish_views,
      native_callback_observe_views=callback_observe_views['views'],native_callback_observe_containment=callback_observe_views,
      native_nonblock_views=nonblock_views['views'],native_nonblock_containment=nonblock_views,
      native_fault_publish_views=fault_publish_views['views'],native_fault_publish_containment=fault_publish_views,
      native_callback_finish_views=callback_finish_views['views'],native_callback_finish_containment=callback_finish_views,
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

def device_prepare_binding(linked,boot,symbols):
    """Bind only the ordinary two-root preparation transport and refusal guard."""
    assert not {'device_context_clear_site','device_context_initialized_store_site',
        'snapshot_phase_site','snapshot_count_site'} & set(symbols)
    site=symbols['device_prepare_arguments_site'];assert site==symbols['pic_mask_guard_return']
    arguments=(b'\x48\x8d\x3d'+struct.pack('<i',symbols['exec_fetch_context']-(site+7))+
        b'\xbe'+struct.pack('<I',512)+b'\xba'+struct.pack('<I',0x5f0000)+b'\xb9'+struct.pack('<I',256))
    call_site=symbols['device_prepare_call_site'];returned=symbols['device_prepare_call_return']
    assert len(arguments)==22 and site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['device_prepare']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['device_prepare_guard_return']==symbols['snapshot_arguments_site']
    assert symbols['snapshot_arguments_site']+23==symbols['snapshot_call_site']
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for address,wanted in ((site,arguments),(call_site,call),(returned,guard)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted,(path,address)
    return dict(native_export=native.EXPORTS['device_prepare'],
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),
        root_bytes=[512,256],context_address=0x5f0000,status_bits=64,
        runtime_fields=dict(phase=16,snapshot_calls=48,device_context_initialized=144),
        phase_before_snapshot=3,initialized_value=1,
        publication_order=['zero_context','mark_context_initialized','publish_phase3','increment_snapshot_calls'],
        assembly_context_clear_or_publications=False,external_provider_calls=0,device_io_performed=False,
        strict_memory_paging_pic_prerequisite_binding_required=True,
        snapshot_provider=native.EXPORTS['snapshot'],snapshot_arguments_unchanged_bytes=23)

def device_prepare_prerequisite_binding(linked,boot,symbols):
    """Require admission, paging and PIC success before any context writes."""
    preparation=device_prepare_binding(linked,boot,symbols)
    memory=memory_admit_binding(linked,boot,symbols)
    first_claim=memory_start_binding(linked,boot,symbols)
    paging=paging_binding(linked,boot,symbols)
    pic=pic_binding(linked,boot,symbols)
    names=('memory','memory_start','paging','paging_activate')
    assert (symbols['memory_call_return']<symbols['memory_start_call_return']<
        symbols['paging_call_return']<symbols['paging_activate_call_return']<
        symbols['device_prepare_arguments_site']<
        symbols['device_prepare_call_return']<symbols['snapshot_arguments_site'])
    calls={}
    for name in names:
        site=symbols[name+'_call_site'];returned=symbols[name+'_call_return']
        assert returned==site+5
        calls[name]=dict(address=site,target=CALLS[name],
            bytes=b'\xe8'+struct.pack('<i',symbols[CALLS[name]]-returned))
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for row in calls.values():
            assert native.disk.block.section_bytes_at(parsed,row['address'],5)==row['bytes'],(path,row['address'])
    return dict(preparation_export=preparation['native_export'],
        prerequisite_call_bytes={name:dict(address=row['address'],target=row['target'],bytes_hex=row['bytes'].hex()) for name,row in calls.items()},
        memory_admission_export=memory['native_export'],memory_start_export=first_claim['native_export'],
        paging_export=paging['coordinator_export'],pic_export=pic['native_export'],
        paging_activation_export=pic['coordinator_export'],
        prerequisite_native_terminal_order=[native.EXPORTS['paging_reload'],native.EXPORTS['pic_mask']],
        admission_claim_paging_cr3_and_pic_guards_verified=True,
        context_writes_after_successful_memory_paging_and_pic=True,
        memory_reservations_still_require_actual_native_admission=True,
        narrow_transport_alone_is_not_normal_runtime_qualification=True)

def import_start_binding(linked,boot,symbols):
    """Bind snapshot success and the caller without fixing snapshot operands."""
    assert not {'import_phase_site','import_count_site'} & set(symbols)
    previous=symbols['snapshot_call_return'];site=symbols['import_arguments_site']
    snapshot_guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(previous+9))
    assert previous+len(snapshot_guard)==site
    arguments=bytearray(b'\xbf'+struct.pack('<I',0x800000)+b'\xbe'+struct.pack('<I',4194304))
    for prefix,target,immediate in (
            (b'\x48\x8d\x15','import_request',b'\xb9'+struct.pack('<I',107)),
            (b'\x4c\x8d\x05','boot_request',b'\x41\xb9'+struct.pack('<I',184240))):
        arguments.extend(prefix+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
        arguments.extend(immediate)
    call_site=symbols['import_call_site'];returned=symbols['import_call_return']
    assert len(arguments)==35 and site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['import_start']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['import_guard_return']==symbols['exec_start_arguments_site']
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for address,wanted in ((previous,snapshot_guard),(site,bytes(arguments)),(call_site,call),(returned,guard)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted,(path,address)
    return dict(native_export=native.EXPORTS['import_start'],provider_export='ext2_vfs_import',
        snapshot_status_guard_bytes_hex=snapshot_guard.hex(),argument_bytes_hex=arguments.hex(),
        call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),
        root_bytes=[4194304,107,184240],provider_root_bytes=[4194304,107,9024],
        phase_offset=48,phase=4,counter_offset=88,state_offset=74128,state_bytes=9024,
        provider_status_bits=64,coordinator_status_bits=64,original_provider_retained=True,
        assembly_phase_count_or_status_publications=False,new_status_field=False,
        next_native_export=native.EXPORTS['exec_start'],snapshot_success_precedes_import=True,
        strict_snapshot_argument_binding_required=True)

def import_start_snapshot_binding(linked,boot,symbols):
    """Require the normal image to import the exact admitted 4 MiB snapshot."""
    coordinator=import_start_binding(linked,boot,symbols)
    preparation=device_prepare_prerequisite_binding(linked,boot,symbols)
    call_site=symbols['snapshot_call_site'];returned=symbols['snapshot_call_return']
    arguments=(b'\xbf'+struct.pack('<I',0x800000)+b'\xbe'+struct.pack('<I',4194304)+
        b'\x31\xd2\xb9'+struct.pack('<I',8192)+b'\x41\xb8'+struct.pack('<I',1000000))
    assert len(arguments)==23 and returned==call_site+5
    site=call_site-len(arguments)
    assert site==symbols['snapshot_arguments_site']==symbols['device_prepare_guard_return']
    assert (symbols['memory_call_return']<symbols['memory_start_call_return']<
        symbols['paging_activate_guard_return']==symbols['paging_cr3_reload_return']==symbols['pic_mask_guard_return']<
        symbols['device_prepare_call_return']<site<returned<symbols['import_call_site'])
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['snapshot']]-returned)
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for address,wanted in ((site,arguments),(call_site,call)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted,(path,address)
    return dict(coordinator_export=coordinator['native_export'],snapshot_export=native.EXPORTS['snapshot'],
        snapshot_argument_site=site,argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),
        snapshot_status_guard_bytes_hex=coordinator['snapshot_status_guard_bytes_hex'],
        image_address=0x800000,image_bytes=4194304,first_sector=0,sectors=8192,poll_budget=1000000,
        memory_admission_and_paging_precede_snapshot=True,snapshot_success_precedes_import=True,
        device_preparation_export=preparation['preparation_export'],device_preparation_guard_before_snapshot=True,
        actual_snapshot_contents_require_guest_observation=True,
        narrow_transport_alone_is_not_normal_runtime_qualification=True)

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
    """Bind the normal image's exact CR3/PIC coordinator arguments and guard."""
    assert not {name+suffix for name in ('paging_reload','pic_mask')
        for suffix in ('_arguments_site','_call_site','_call_return','_count_site')} & set(symbols)
    site=symbols['paging_activate_arguments_site'];assert site==symbols['paging_cr3_reload_site']
    arguments=(b'\x48\x8d\x3d'+struct.pack('<i',symbols['paging_reload_state']-(site+7))+
        b'\xbe'+struct.pack('<I',32)+
        b'\x48\x8d\x15'+struct.pack('<i',symbols['pml4']-(site+19))+
        b'\x48\x8d\x0d'+struct.pack('<i',symbols['pml4']-(site+26))+
        b'\x41\xb8'+struct.pack('<I',32))
    call_site=symbols['paging_activate_call_site'];returned=symbols['paging_activate_call_return']
    assert len(arguments)==32 and site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['paging_activate']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['paging_activate_guard_return']==symbols['paging_cr3_reload_return']==symbols['pic_mask_guard_return']==symbols['device_prepare_arguments_site']
    before=symbols['paging_call_return']
    before_guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(before+9))
    assert before+len(before_guard)==site
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for address,wanted in ((before,before_guard),(site,arguments),(call_site,call),(returned,guard)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted,(path,address)
    return dict(native_export=native.EXPORTS['paging_activate'],root_bytes=[32],
        scalar_arguments=dict(expected=symbols['pml4'],candidate=symbols['pml4'],physical_bits=32),
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),
        preceding_paging_guard_bytes_hex=before_guard.hex(),status_bits=64,counter_bits=64,
        observation_fields=dict(reload_count=0,reload_status=8,pic_count=16,pic_status=24),
        provider_order=[native.EXPORTS['paging_reload'],native.EXPORTS['pic_mask']],
        short_circuit_on_reload_refusal=True,counters_and_full_status_owned_by_hia=True,
        assembly_paging_activation_terminal_calls=0,source_profile='hepta.hia.program.bootcall.v1',
        caller_contract=6,original_terminal_native_abi_metadata_present=False,
        paging_success_precedes_activation=True,both_terminal_successes_precede_device_preparation=True,
        physical_authority_requires_separate_image_proof=True,
        changed_scalar_refusal_variants_require_separate_binding=True)

def paging_binding(linked,boot,symbols):
    """Bind fixed paging header, native claim storage and native CR3 reload.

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
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for section_name,address,wanted in (
                ('.data',symbols['paging_request'],composite),
                ('.text',argument_site,bytes(arguments)),
                ('.text',returned,guard)):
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
                paging_activation_export=activation['native_export'],
                paging_activation_argument_bytes_hex=activation['argument_bytes_hex'],
                paging_activation_status_guard_bytes_hex=activation['status_guard_bytes_hex'],
                cr3_to_pic_coordination_owned_by_hia=True,cr3_reload_result_bits=64,
                cr3_reload_native_export=native.EXPORTS['paging_reload'],cr3_reload_owned_by_hia=True,
                cr3_reload_expected=symbols['pml4'],cr3_reload_candidate=symbols['pml4'],
                cr3_reload_physical_bits=32,reload_required_before_alias_use=True,
                fixed_header_matches_actual_physical_roots=True,
                all_user_physical_pages_from_original_native_claim_receipt=True,
                loader_alias=0x610000,loader_alias_bytes=20480,published_entries=17,
                atomic_live_mapping_update_claimed=False,smp_tlb_shootdown_claimed=False)

def pic_binding(linked,boot,symbols):
    """Require the HIA owner to short-circuit reload refusal before PIC."""
    activation=paging_activate_binding(linked,boot,symbols)
    return dict(native_export=native.EXPORTS['pic_mask'],coordinator_export=activation['native_export'],
        status_guard_bytes_hex=activation['status_guard_bytes_hex'],status_bits=64,
        counter_offset=16,status_offset=24,count_and_status_owned_by_hia=True,
        outer_guard_covers_full_cr3_and_pic_results=True,
        after_successful_cr3_reload=True,before_device_context_initialization=True,
        assembly_pic_port_writes=False,assembly_pic_calls=0)

def stop_start_binding(linked,boot,symbols):
    """Bind full-RAX transport, the original stack envelope and unconditional halt."""
    assert not {'stop_report_count_site','stop_status_store_site','stop_stopped_store_site'} & set(symbols)
    fatal=symbols['fatal_status'];stack_site=symbols['stop_report_arguments_site']
    assert stack_site==fatal+1
    disable=b'\xfa';alignment=b'\x41\x54\x49\x89\xe4\x48\x83\xe4\xf0'
    site=symbols['stop_start_arguments_site'];assert stack_site+len(alignment)==site
    arguments=(b'\x49\x89\xc0'+
        b'\x48\x8d\x3d'+struct.pack('<i',symbols['exec_fetch_context']-(site+10))+
        b'\xbe'+struct.pack('<I',512)+
        b'\x48\x8d\x15'+struct.pack('<i',symbols['stop_report_state']-(site+22))+
        b'\xb9'+struct.pack('<I',16))
    call_site=symbols['stop_report_call_site'];returned=symbols['stop_report_call_return']
    assert len(arguments)==27 and site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['stop_start']]-returned)
    restore=b'\x4c\x89\xe4\x41\x5c';halt=b'\xfa\xf4\xeb\xfc'
    assert returned+len(restore)==symbols['stop_report_restore_return']==symbols['halt_forever']
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for address,wanted in ((fatal,disable),(stack_site,alignment),(site,arguments),
                (call_site,call),(returned,restore),(symbols['halt_forever'],halt)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted,(path,address)
    return dict(native_export=native.EXPORTS['stop_start'],provider_export=native.EXPORTS['stop_report'],
        root_bytes=[512,16],interrupt_disable_bytes_hex=disable.hex(),
        stack_alignment_bytes_hex=alignment.hex(),argument_bytes_hex=arguments.hex(),
        call_bytes_hex=call.hex(),restore_bytes_hex=restore.hex(),halt_bytes_hex=halt.hex(),
        phase_bits=64,status_bits=64,native_result_bits=64,status_argument_register='r8',
        runtime_fields=dict(phase_preserved=16,fatal_status=24,stopped=120),
        observation_fields=dict(report_count=0,report_status=8),
        publication_order=['original_fatal_status','stopped_one','report_count','read_phase','original_stop_report','full_report_status'],
        original_status_preserved_before_call=True,provider_result_kept_separate_from_original_status=True,
        interrupts_disabled_before_call=True,call_stack_alignment=16,original_rsp_and_r12_restored=True,
        every_native_result_leads_to_halt=True,assembly_debug_port_writes=False,
        diagnostic_publications_owned_by_hia=True,assembly_fatal_diagnostic_publications=False,
        assembly_stop_report_calls=0,source_profile='hepta.hia.program.bootcall.v1',caller_contract=6,
        original_terminal_native_abi_metadata_present=False,
        boot_and_fault_stack_proofs_required=True,physical_authority_requires_separate_image_proof=True)

def exit_publish_binding(linked,boot,symbols):
    """Bind terminal selection and ordinary root transport before unchanged halt."""
    site=symbols['exit_publish_arguments_site'];assert site==symbols['process_exit']
    arguments=bytearray()
    def rip(opcode,target):
        at=site+len(arguments);arguments.extend(opcode+struct.pack('<i',target-at-7))
    rip(b'\x48\x8d\x3d',symbols['process_state'])
    arguments.extend(b'\xbe'+struct.pack('<I',32))
    rip(b'\x48\x8d\x15',symbols['exec_fetch_context'])
    arguments.extend(b'\xb9'+struct.pack('<I',512))
    assert len(arguments)==24 and site+24==symbols['exit_publish_call_site']
    returned=symbols['exit_publish_call_return']
    assert returned==symbols['exit_publish_call_site']+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['exit_publish']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-returned-9)
    assert symbols['exit_publish_guard_return']==returned+9
    assert symbols['process_halt']==symbols['exit_publish_guard_return']+1
    halt=b'\xfa\xf4\xeb\xfd'
    assert symbols['process_halt']+3==symbols['trap_0']
    selector_site=symbols['nonblock_end_call_return']
    selector=b'\x48\x83\xf8\x10'
    short_delta=site-selector_site-6
    if -128<=short_delta<=127:
        selector+=b'\x74'+struct.pack('<b',short_delta)
    else:
        selector+=b'\x0f\x84'+struct.pack('<i',site-selector_site-10)
    selector+=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-selector_site-len(selector)-9)
    for path in (linked,boot):
        image=elf(Path(path).read_bytes());section=image['sections']['.text']
        assert all(image['symbols'][name]['value']==symbols[name] for name in (
            'process_state','exec_fetch_context','process_exit','exit_publish_arguments_site',
            'exit_publish_call_site','exit_publish_call_return','exit_publish_guard_return',
            'nonblock_end_call_return','fatal_status','process_halt','trap_0',native.EXPORTS['exit_publish']))
        for address,wanted in ((site,arguments),(symbols['exit_publish_call_site'],call),
                (returned,guard),(symbols['exit_publish_guard_return'],halt),(selector_site,selector)):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
    return dict(native_export=native.EXPORTS['exit_publish'],root_bytes=[32,512],
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),
        status_guard_bytes_hex=guard.hex(),terminal_selector_bytes_hex=selector.hex(),
        terminal_selector_u64=16,terminal_status_bits=64,copy_bits=64,
        publication_order=['copy_full_exit_status','copy_full_terminating_syscall','publish_phase16'],
        terminal_exit_publication_owned_by_hia=True,
        assembly_exit_record_copy=False,assembly_terminal_phase_publication=False,
        original_descriptor_cleanup_and_process_record_owner_unchanged=True,
        original_CLI_HLT_loop_retained=True,no_user_return_after_terminal_status=True,
        shape_refusal_routes_to_original_fail_stop=True,
        syscall_exit_stack_proof_required=True,all_native_provider_objects_unchanged=True,
        linux_exit_qualified=False,physical_authority_requires_separate_image_proof=True)

def callback_observe_binding(linked,boot,symbols):
    """Bind exact RDI/RSP capture before the six-word HIA observation call."""
    start=symbols['syscall_callback'];site=symbols['callback_observe_arguments_site']
    prefix=bytes.fromhex('53 55 41 54 41 55 41 56 41 57 48 83 ec 08 fc')
    assert start+len(prefix)==site
    arguments=bytearray.fromhex('49 89 f8 49 89 e1')
    def rip(opcode,target):
        at=site+len(arguments);arguments.extend(opcode+struct.pack('<i',target-at-7))
    rip(b'\x48\x8d\x3d',symbols['exec_fetch_context'])
    arguments.extend(b'\xbe'+struct.pack('<I',512))
    rip(b'\x48\x8d\x15',symbols['captured_frame'])
    arguments.extend(b'\xb9'+struct.pack('<I',8))
    assert len(arguments)==30 and site+30==symbols['callback_observe_call_site']
    returned=symbols['callback_observe_call_return']
    assert returned==symbols['callback_observe_call_site']+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['callback_observe']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-returned-9)
    assert symbols['callback_observe_guard_return']==returned+9==symbols['nonblock_begin_arguments_site']
    bridge=bytearray()
    def bridge_rip(opcode,target):
        at=symbols['bridge_arguments_site']+len(bridge);bridge.extend(opcode+struct.pack('<i',target-at-7))
    bridge_rip(b'\x48\x8b\x3d',symbols['captured_frame'])
    bridge.extend(b'\xbe'+struct.pack('<I',160)+b'\xba'+struct.pack('<I',0x600000)+b'\xb9'+struct.pack('<I',4096))
    bridge_rip(b'\x4c\x8d\x05',symbols['system_context'])
    bridge.extend(b'\x41\xb9'+struct.pack('<I',122880))
    assert symbols['bridge_arguments_site']+len(bridge)==symbols['bridge_call_site']
    for path in (linked,boot):
        image=elf(Path(path).read_bytes());section=image['sections']['.text']
        assert all(image['symbols'][name]['value']==symbols[name] for name in (
            'syscall_callback','captured_frame','exec_fetch_context','callback_observe_arguments_site',
            'callback_observe_call_site','callback_observe_call_return','callback_observe_guard_return',
            'bridge_arguments_site','bridge_call_site','nonblock_begin_arguments_site','fatal_status',native.EXPORTS['callback_observe']))
        for address,wanted in ((start,prefix),(site,arguments),(symbols['callback_observe_call_site'],call),
                (returned,guard),(symbols['bridge_arguments_site'],bridge)):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
    return dict(native_export=native.EXPORTS['callback_observe'],root_bytes=[512,8],machine_argument_words=6,
        preserved_prefix_bytes_hex=prefix.hex(),argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),
        status_guard_bytes_hex=guard.hex(),original_bridge_arguments_hex=bridge.hex(),
        scalar_registers=dict(frame='r8',callback_rsp='r9'),scalar_bits=64,status_bits=64,
        scalar_sources=dict(frame='incoming callback RDI',callback_rsp='RSP after original saved-register prologue'),
        callback_rsp_from_before_observer_call=True,
        publication_order=['captured_slot_frame','runtime_frame','runtime_callback_rsp','wrapped_callback_count','publish_phase12'],
        callback_observations_owned_by_hia=True,assembly_callback_observation_publications=False,
        assembly_callback_count_and_phase_publications=False,original_register_save_and_alignment_retained=True,
        original_frame_bridge_arguments_retained=True,full_width_refusal_before_bridge=True,
        syscall_exit_stack_proof_required=True,observer_call_peak_must_be_included=True,
        architecture_entry_qualified=False,ordinary_user_return_qualified=False,
        physical_authority_requires_separate_image_proof=True)

def nonblock_binding(linked,boot,symbols):
    """Bind one begin/original-frame/end interval before any status selection."""
    begin=symbols['nonblock_begin_arguments_site'];end=symbols['nonblock_end_arguments_site']
    assert begin==symbols['callback_observe_guard_return']
    def arguments(site,status=False):
        code=bytearray.fromhex('41 89 c0') if status else bytearray()
        def rip(opcode,target):
            at=site+len(code);code.extend(opcode+struct.pack('<i',target-at-7))
        rip(b'\x48\x8b\x3d',symbols['captured_frame'])
        code.extend(b'\xbe'+struct.pack('<I',160))
        rip(b'\x48\x8d\x15',symbols['system_context'])
        code.extend(b'\xb9'+struct.pack('<I',122880))
        return bytes(code)
    begin_args=arguments(begin);end_args=arguments(end,True)
    assert len(begin_args)==24 and begin+24==symbols['nonblock_begin_call_site']
    assert len(end_args)==27 and end+27==symbols['nonblock_end_call_site']
    begin_return=symbols['nonblock_begin_call_return'];end_return=symbols['nonblock_end_call_return']
    assert begin_return==symbols['nonblock_begin_call_site']+5
    assert end_return==symbols['nonblock_end_call_site']+5
    begin_call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['nonblock_begin']]-begin_return)
    end_call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['nonblock_end']]-end_return)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-begin_return-9)
    assert symbols['nonblock_begin_guard_return']==begin_return+9==symbols['bridge_arguments_site']
    assert end==symbols['bridge_call_return']==symbols['bridge_call_site']+5
    bridge=bytearray()
    def bridge_rip(opcode,target):
        at=symbols['bridge_arguments_site']+len(bridge)
        bridge.extend(opcode+struct.pack('<i',target-at-7))
    bridge_rip(b'\x48\x8b\x3d',symbols['captured_frame'])
    bridge.extend(b'\xbe'+struct.pack('<I',160)+b'\xba'+struct.pack('<I',0x600000)+b'\xb9'+struct.pack('<I',4096))
    bridge_rip(b'\x4c\x8d\x05',symbols['system_context'])
    bridge.extend(b'\x41\xb9'+struct.pack('<I',122880))
    assert len(bridge)==35 and symbols['bridge_arguments_site']+35==symbols['bridge_call_site']
    bridge_call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['bridge']]-end)
    selector=b'\x48\x83\xf8\x10';short_delta=symbols['process_exit']-end_return-6
    if -128<=short_delta<=127:
        selector+=b'\x74'+struct.pack('<b',short_delta)
    else:
        selector+=b'\x0f\x84'+struct.pack('<i',symbols['process_exit']-end_return-10)
    selector+=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',
        symbols['fatal_status']-end_return-len(selector)-9)
    names=('captured_frame','system_context','system_context_end','callback_observe_guard_return',
        'nonblock_begin_arguments_site','nonblock_begin_call_site','nonblock_begin_call_return',
        'nonblock_begin_guard_return','bridge_arguments_site','bridge_call_site','bridge_call_return',
        'nonblock_end_arguments_site','nonblock_end_call_site','nonblock_end_call_return',
        'process_exit','fatal_status',native.EXPORTS['nonblock_begin'],
        native.EXPORTS['nonblock_end'],native.EXPORTS['bridge'])
    for path in (linked,boot):
        image=elf(Path(path).read_bytes())
        assert all(image['symbols'][name]['value']==symbols[name] for name in names)
        for address,wanted in ((begin,begin_args),(symbols['nonblock_begin_call_site'],begin_call),
                (begin_return,guard),(symbols['bridge_arguments_site'],bytes(bridge)),
                (symbols['bridge_call_site'],bridge_call),(end,end_args),
                (symbols['nonblock_end_call_site'],end_call),(end_return,selector)):
            assert native.disk.block.section_bytes_at(image,address,len(wanted))==wanted,(path,address)
        assert native.disk.block.section_bytes_at(image,symbols['system_context']+119040,160)==bytes(160)
    return dict(native_exports=[native.EXPORTS['nonblock_begin'],native.EXPORTS['nonblock_end']],
        root_bytes=[160,122880],begin_argument_words=4,end_argument_words=5,
        begin_argument_bytes_hex=begin_args.hex(),begin_call_bytes_hex=begin_call.hex(),
        begin_guard_bytes_hex=guard.hex(),original_bridge_argument_bytes_hex=bridge.hex(),
        original_bridge_call_bytes_hex=bridge_call.hex(),end_argument_bytes_hex=end_args.hex(),
        end_call_bytes_hex=end_call.hex(),end_selector_bytes_hex=selector.hex(),
        bridge_status_argument_bits=32,bridge_status_register='r8d',end_result_bits=64,
        terminal_selector_u64=16,nonzero_other_status_routes_to_original_fail_stop=True,
        all_original_frame_returns_pass_through_end=True,status_selection_after_end=True,
        transaction_before_original_provider=True,exactly_one_top_level_frame_interval=True,
        begin_refusal_skips_provider=True,original_provider_arguments_unchanged=True,
        original_provider_bytes_require_separate_whole_object_binding=True,
        same_whole_ordinary_object_has_two_exports=True,initial_sidecar_bytes_zero=True,
        sidecar_offset=119040,sidecar_bytes=160,transaction_bytes=96,
        syscall_stack_proof_requires_both_entry_peaks=True,assembly_sidecar_publications=False,
        privileged_host_executions=0,guest_executions=0,runtime_qualified=False,
        scope='bounded regular-file shared OFD flags',full_linux_acceptance='HOLD')

def callback_finish_binding(linked,boot,symbols):
    """Bind status admission, the actual frame scalar and the architectural RET."""
    images=[elf(Path(path).read_bytes()) for path in (linked,boot)]
    bound=callback_completion.bind_transport(images,symbols,
        expected_kind=callback_completion.KINDS[1])
    assert bound['call']['target_name']==native.EXPORTS['callback_finish']
    return dict(bound,native_export=native.EXPORTS['callback_finish'],
        root_bytes=[160,512],machine_argument_words=5,
        normal_completion_owned_by_hia=True,assembly_completion_publications=False,
        assembly_completed_return_count_and_phase_publications=False,
        original_bridge_and_sidecar_success_required=True,
        original_register_restore_and_callback_ret_retained=True,
        full_width_status_guard_before_unwind=True,captured_pointer_reload_after_success=True,
        ordinary_closed_graph_objects=1,external_provider_count=0,
        syscall_stack_peak_must_include_complete_finish_object=True,
        standalone_stack_bound_reused=False,physical_authority_requires_separate_image_proof=True,
        runtime_qualified=False,privileged_host_executions=0)

def fault_publish_binding(linked,boot,symbols):
    """Bind the whole entry prefix; the return is a diagnostic, never a guard status."""
    fault_stack.load_publication_policy()
    prefix=fault_stack.fatal_prefix(symbols,expected_publication_kind=fault_stack.PUBLICATION_KINDS[1])
    images=[elf(Path(path).read_bytes()) for path in (linked,boot)]
    wanted=bytes.fromhex(prefix['hex'])
    for parsed in images:
        assert fault_stack.section_bytes(parsed,prefix['site'],prefix['bytes'])==wanted
        for name in ('fatal_trap','fault_publish_capture_site','fault_publish_arguments_site',
                     'fault_publish_call_site','fault_publish_call_return','fault_publish_release_return','fatal_status'):
            assert parsed['symbols'][name]['value']==symbols[name]
            assert parsed['symbols'][name]['section']==parsed['sections']['.text']['index']
    stop=fault_stack.bind_publisher_stop(images,symbols)
    assert symbols['fault_publish_release_return']==symbols['fatal_status']
    return dict(native_export=native.EXPORTS['fault_publish'],root_bytes=[208,256,512],
        machine_argument_words=6,original_saved_frame_bytes=176,temporary_control_bytes=32,
        before_call_stack_bytes=208,call_return_bytes=8,release_before_fatal_status_bytes=32,
        capture_register='rdi',capture_address_source='fault_top - 208',
        capture_read_order=['cr2','cr3','cr0','cr4'],capture_push_order=['r11','r10','r9','r8'],
        prefix=prefix,stop_transport=stop,diagnostic_bits=64,normal_result_is_diagnostic=True,
        zero_and_negative22_diagnostics_forwarded=True,status_guard=False,
        diagnostic_unchanged_to_original_stop_start=True,original_fatal_status_entry_debt_restored=True,
        record_and_phase_publication_owned_by_hia=True,assembly_record_copy=False,
        assembly_phase15_publication=False,assembly_diagnostic_computation=False,
        original_stop_source_and_objects_unchanged=True,closed_ordinary_graph_objects=1,
        original_physical_authority_and_full_fault_stack_proof_required=True,
        actual_fault_execution_observed=False,intermediate_publication_order_observed=False)

def stop_report_binding(linked,boot,symbols):
    """Retain the historical receipt role with the new exact HIA caller proof."""
    return stop_start_binding(linked,boot,symbols)

def descriptor_start_binding(linked,boot,symbols):
    """Bind the ordinary caller while leaving activation operands separate."""
    assert not {'descriptor_count_site','descriptors_count_site'} & set(symbols)
    stack_site=symbols['descriptor_stack_site'];site=symbols['descriptor_arguments_site']
    stack_load=b'\x48\x8d\x25'+struct.pack('<i',symbols['boot_top']-(stack_site+7))
    assert symbols['long64']<stack_site and stack_site+len(stack_load)==site
    arguments=bytearray()
    for prefix,target,immediate in (
            (b'\x48\x8d\x3d','descriptor_request',b'\xbe'+struct.pack('<I',2128)),
            (b'\x48\x8d\x15','gdt',b'\xb9'+struct.pack('<I',184320)),
            (b'\x4c\x8d\x05','descriptor_state',b'\x41\xb9'+struct.pack('<I',16))):
        arguments.extend(prefix+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
        arguments.extend(immediate)
    call_site=symbols['descriptors_call_site'];returned=symbols['descriptors_call_return']
    assert len(arguments)==37 and site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['descriptor_start']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['descriptor_guard_return']==symbols['descriptor_activate_site']
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for address,wanted in ((stack_site,stack_load),(site,bytes(arguments)),(call_site,call),(returned,guard)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted,(path,address)
    return dict(native_export=native.EXPORTS['descriptor_start'],provider_export=native.EXPORTS['descriptors'],
        stack_argument_bytes_hex=stack_load.hex(),argument_bytes_hex=arguments.hex(),
        call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),
        root_bytes=[2128,184320,16],provider_root_bytes=[2128,4200,72],
        tables_offset=151552,gdt_offset=0,counter_offset=0,status_offset=8,
        provider_status_bits=32,coordinator_status_bits=64,original_provider_retained=True,
        assembly_count_or_status_publications=False,phase_publication_owned_by_caller=False,
        idt_tss_activation_after_success=True,strict_descriptor_request_and_activation_binding_required=True)

def activation_start_binding(linked,boot,symbols):
    """Bind one privileged coordinator call, not an arbitrary terminal pointer."""
    assert not {name+suffix for name in ('idt_activate','tss_activate')
        for suffix in ('_arguments_site','_call_site','_call_return','_guard_return','_count_site')} & set(symbols)
    site=symbols['activation_arguments_site']
    assert site==symbols['descriptor_activate_site']==symbols['descriptor_guard_return']
    arguments=(b'\x48\x8d\x3d'+struct.pack('<i',symbols['activation_state']-(site+7))+
        b'\xbe'+struct.pack('<I',32)+
        b'\x48\x8d\x15'+struct.pack('<i',symbols['idt_ptr']-(site+19))+
        b'\xb9'+struct.pack('<I',32))
    call_site=symbols['activation_start_call_site'];returned=symbols['activation_start_call_return']
    assert len(arguments)==24 and site+len(arguments)==call_site and returned==call_site+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['activation_start']]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['activation_start_guard_return']==symbols['descriptor_activate_return']==symbols['memory_rsp_capture_site']
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for address,wanted in ((site,arguments),(call_site,call),(returned,guard)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted,(path,address)
    return dict(native_export=native.EXPORTS['activation_start'],root_bytes=[32],idtr_symbol='idt_ptr',
        selector=32,selector_bits=16,argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),
        status_guard_bytes_hex=guard.hex(),status_bits=64,counter_bits=64,
        observation_fields=dict(idt_count=0,idt_status=8,tss_count=16,tss_status=24),
        provider_order=[native.EXPORTS['idt_activate'],native.EXPORTS['tss_activate']],
        short_circuit_on_idt_refusal=True,counters_and_full_status_owned_by_hia=True,
        assembly_activation_terminal_calls=0,source_profile='hepta.hia.program.bootcall.v1',
        caller_contract=6,original_terminal_native_abi_metadata_present=False,
        before_memory_rsp_observation=True,descriptor_success_guard_preserved=True,
        physical_authority_requires_separate_image_proof=True)

def descriptor_start_activation_binding(linked,boot,symbols):
    """Require the original descriptor request, bootstrap GDT and activation."""
    coordinator=descriptor_start_binding(linked,boot,symbols)
    request=struct.pack('<266Q',2,symbols['__kernel_start'],symbols['__kernel_end'],
        symbols['gdt'],symbols['idt'],symbols['tss'],symbols['fault_stack'],symbols['fault_top'],
        symbols['irq_stack'],symbols['irq_top'],
        *(symbols['native_disk_init_irq_user'] if i==32 else symbols['trap_'+str(i)] for i in range(256)))
    bootstrap_gdt=struct.pack('<9Q',0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff,
        0,0,0,0x00cff2000000ffff,0x00affa000000ffff)
    activation=activation_start_binding(linked,boot,symbols)
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes());text=parsed['sections']['.text']
        for i in range(256):
            target=symbols['native_disk_init_irq_user'] if i==32 else symbols['trap_'+str(i)]
            assert text['address']<=target<text['address']+text['size']
        for section_name,address,wanted in (
                ('.rodata',symbols['descriptor_request'],request),
                ('.rodata',symbols['idt_ptr'],struct.pack('<HQ',4095,symbols['idt'])),
                ('.rodata',symbols['gdt_ptr'],struct.pack('<HQ',71,symbols['gdt'])),
                ('.data',symbols['gdt'],bootstrap_gdt)):
            section=parsed['sections'][section_name];offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,section_name,address)
    return dict(request_sha256=sha(request),request_bytes=2128,
        all256_targets_bound_to_executable_labels=True,
        argument_bytes_hex=coordinator['argument_bytes_hex'],
        status_guard_bytes_hex=coordinator['status_guard_bytes_hex'],
        coordinator_export=coordinator['native_export'],invocation_count_and_status_owned_by_hia=True,
        provider_result_bits=32,coordinator_result_bits=64,
        bootstrap_gdt_sha256=sha(bootstrap_gdt),bootstrap_gdt_bytes=72,
        original_bootstrap_gdt_and_idtr_pointer_bound=True,
        activation_only_after_success=True,activation_owned_by_native_hia=True,
        activation_export=activation['native_export'],
        activation_argument_bytes_hex=activation['argument_bytes_hex'],
        activation_call_bytes_hex=activation['call_bytes_hex'],
        activation_status_guard_bytes_hex=activation['status_guard_bytes_hex'],
        activation_provider_order=activation['provider_order'],
        activation_counters_and_status_owned_by_hia=True,assembly_activation_terminal_calls=0,
        original_activation_terminal_native_abi_metadata_present=False,
        activation_result_bits=64,activation_in_assembly=False,
        narrow_transport_alone_is_not_normal_runtime_qualification=True,atomic_live_update_claimed=False)

def boot_policy_binding(linked,boot,symbols):
    """Bind actual descriptor activation and the one-call ELF page boundary."""
    descriptors=descriptor_start_activation_binding(linked,boot,symbols)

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
    gs_site=symbols['gs_arguments_site'];gs_args=bytearray()
    assert context_return+len(context_guard)==symbols['user_context_guard_return']==gs_site
    for opcode,target in ((b'\x48\x8d\x3d','gs_descriptor'),(b'\x48\x8d\x35','syscall_callback'),(b'\x48\x8d\x15','syscall_top')):
        rip(gs_args,gs_site,opcode,target)
    assert gs_site+len(gs_args)==symbols['gs_call_site']

    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes());text=parsed['sections']['.text']
        assert text['address']<=symbols['syscall_callback']<text['address']+text['size']
        for section_name,address,wanted in (
                ('.text',pages_site,bytes(pages_args)),('.text',pages_return,bytes(pages_guard)),
                ('.rodata',symbols['user_context_request'],context_request),
                ('.text',context_site,bytes(context_args)),
                ('.text',context_return,context_guard),('.text',gs_site,bytes(gs_args))):
            section=parsed['sections'][section_name];offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,section_name,address)
    return dict(descriptors=descriptors,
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
            startup_uses_original_adjacent_native_outputs=True,gs_arguments_reloaded_bytes_hex=gs_args.hex(),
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
    """Bind retirement between successful ELF fill and native stack initialization."""
    site=symbols['loader_alias_retire_count_site']
    assert site==symbols['elf_pages_guard_return']
    count=b'\x48\xff\x05'+struct.pack('<i',symbols['loader_alias_retire_state']-(site+7))
    args_site=symbols['loader_alias_retire_arguments_site'];assert site+len(count)==args_site
    arguments=bytearray()
    for opcode,target in ((b'\x48\x8d\x3d','paging_request'),
                          (b'\x48\x8d\x35','pml4'),
                          (b'\x48\x8d\x15','loader_alias_retire_receipt')):
        arguments.extend(opcode+struct.pack('<i',symbols[target]-(args_site+len(arguments)+7)))
    assert args_site+len(arguments)==symbols['loader_alias_retire_call_site']
    returned=symbols['loader_alias_retire_call_return']
    guard=(b'\x48\x89\x05'+struct.pack('<i',symbols['loader_alias_retire_state']+8-(returned+7))+
           b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+16)))
    assert returned+len(guard)==symbols['loader_alias_retire_guard_return']==symbols['anon_init_arguments_site']
    assert symbols['anon_init_guard_return']==symbols['stack_arguments_site']
    for path in (linked,boot):
        section=elf(Path(path).read_bytes())['sections']['.text']
        for address,wanted in ((site,count),(args_site,bytes(arguments)),(returned,guard)):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
    return dict(native_export=native.EXPORTS['loader_alias_retire'],address_abi=True,
                root_bytes=[320,24576,64],count_bytes_hex=count.hex(),argument_bytes_hex=arguments.hex(),
                status_guard_bytes_hex=guard.hex(),stack_phase_owned_by_hia=True,status_bits=64,
                original_claim_consumed_directly=True,after_successful_native_elf_fill=True,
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


def timer_binding(linked,boot,symbols):
    """Bind the qualified IRQ target, callback, startup arguments and guard."""
    prior=symbols['setup_call_return']
    setup_guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(prior+9))
    site=symbols['timer_start_count_site']
    assert prior+len(setup_guard)==site
    count=b'\x48\xff\x05'+struct.pack('<i',symbols['timer_start_state']-(site+7))
    args_site=symbols['timer_start_arguments_site'];assert site+len(count)==args_site
    arguments=bytearray()
    for opcode,target in ((b'\x48\x8d\x3d','irq_state'),(b'\x48\x8d\x35','gs_descriptor'),(b'\x48\x8d\x15','irq_top')):
        arguments.extend(opcode+struct.pack('<i',symbols[target]-(args_site+len(arguments)+7)))
    assert args_site+len(arguments)==symbols['timer_start_call_site']
    returned=symbols['timer_start_call_return']
    guard=(b'\x48\x89\x05'+struct.pack('<i',symbols['timer_start_state']+8-(returned+7))+
           b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+16)))
    assert returned+len(guard)==symbols['timer_start_guard_return']
    for path in (linked,boot):
        section=elf(Path(path).read_bytes())['sections']['.text']
        for name in ('native_disk_init_irq_user','native_disk_init_timer_irq'):
            assert section['address']<=symbols[name]<section['address']+section['size']
        for address,wanted in ((prior,setup_guard),(site,count),(args_site,bytes(arguments)),(returned,guard)):
            offset=address-section['address']
            assert offset>=0 and section['data'][offset:offset+len(wanted)]==wanted,(path,address)
    return dict(start_export=native.EXPORTS['timer_start'],irq_export=native.EXPORTS['irq_entry'],
                callback_export=native.EXPORTS['timer_irq'],state_bytes=256,descriptor_bytes=32,
                irq_stack_bytes=262144,raw_frame=symbols['irq_top']-160,
                count_bytes_hex=count.hex(),argument_bytes_hex=arguments.hex(),
                status_guard_bytes_hex=guard.hex(),setup_guard_bytes_hex=setup_guard.hex(),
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
    assert returned+len(guard)==symbols['elf_pages_guard_return']==symbols['loader_alias_retire_count_site']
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
    assert returned+len(guard)==symbols['user_context_guard_return']==symbols['gs_arguments_site']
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
    assert report['schema']=='heptakernel.disk-init-runtime-build.v1'
    assert report['status'] in ('BUILDING','BUILT') and report['runtime_qualified'] is False
    # Reject malformed mandatory proof metadata before rereading the native graph.
    assert {str(path.relative_to(ROOT)) for path in (
        boot_stack.POLICY,fault_stack.POLICY,fault_stack.PUBLICATION_POLICY,
        syscall_exit_stack.POLICY,callback_completion.POLICY)} <= set(report['source_inputs'])
    assert report['boot_stack_bytes']==65536 and report['boot_stack_synchronous_bound_required'] is True
    assert report['boot_stack_proof']['candidate_only'] is False
    assert report['fault_stack_bytes']==16384 and report['fault_stack_synchronous_bound_required'] is True
    assert report['fault_stack_proof']['fatal_path_kind']=='hia-stop-start-v1'
    fault=report['fault_stack_proof']
    assert fault['schema']=='heptakernel.disk-init-fault-stack-proof.v2'
    assert fault['expected_publication_kind']==fault['actual_publication_kind']=='hia-fault-publish-v1'
    assert fault['initial_stack_bytes']==176 and fault['capture_stack_bytes']==208 and fault['temporary_control_bytes']==32
    assert fault['publisher_transitive_bound_bytes']>0 and fault['stop_start_transitive_bound_bytes']>0
    assert fault['fatal_transitive_bound_bytes']==24+fault['stop_start_transitive_bound_bytes']
    assert fault['component_bounds']==dict(captured_entry=208,
        publisher_call=216+fault['publisher_transitive_bound_bytes'],
        restored_fail_stop=200+fault['stop_start_transitive_bound_bytes'])
    assert fault['maximum_stack_bytes']==max(fault['component_bounds'].values())
    assert fault['required_stack_bytes']==3*fault['maximum_stack_bytes']+4096<=16384
    assert fault['capture_physical_binding']==report['physical_binding']['native_fault_publish_containment']
    assert fault['sequential_native_call_peaks_combined_by_maximum'] is True and fault['standalone_bound_reused'] is False
    assert fault['full_diagnostic_not_zero_status_guard'] is True
    assert report['fault_stack_proof']['native_regions']==report['native_linked_object_count']
    assert report['syscall_stack_bytes']==262144 and report['syscall_exit_stack_bound_required'] is True
    assert report['syscall_exit_stack_proof']['actual_exit_kind']=='hia-exit-publish-v1'
    assert report['syscall_exit_stack_proof']['schema']=='heptakernel.disk-init-syscall-exit-stack-proof.v4'
    assert report['syscall_exit_stack_proof']['actual_callback_kind']=='hia-callback-observe-v1'
    assert report['syscall_exit_stack_proof']['observer_transitive_bound_bytes']>0
    assert report['syscall_exit_stack_proof']['component_bounds']['callback_observation']==224+8+report['syscall_exit_stack_proof']['observer_transitive_bound_bytes']
    assert report['syscall_exit_stack_proof']['actual_nonblock_kind']=='hia-nonblock-bracket-v1'
    for entry in ('begin','end'):
        bound=report['syscall_exit_stack_proof']['nonblock_'+entry+'_transitive_bound_bytes']
        assert bound>0 and report['syscall_exit_stack_proof']['component_bounds']['nonblock_'+entry]==224+8+bound
    finish=report['syscall_exit_stack_proof']
    assert finish['expected_completion_kind']==finish['actual_completion_kind']=='hia-callback-finish-v1'
    assert finish['completion_transitive_bound_bytes']>0
    assert finish['component_bounds']['normal_completion']==224+8+finish['completion_transitive_bound_bytes']
    assert finish['completion_physical_binding']==report['physical_binding']['native_callback_finish_containment']
    assert finish['completion_whole_native_object']['object']['sha256']==report['native']['callback_finish']['caller']['object_sha256']
    assert finish['completion_binding']['callback_return_target']==finish['entry']['callback_return']
    assert finish['completion_binding']['derived_before_ret_bytes']==168
    assert finish['completion_binding']['derived_after_ret_bytes']==160
    assert finish['normal_callback_ret_bound'] is True and finish['completion_standalone_bound_reused'] is False
    assert finish['normal_callback_status_is_not_architectural_return'] is True
    assert finish['post_callback_architectural_return_qualified'] is False
    assert report['syscall_exit_stack_proof']['initial_stack_bytes']==224
    assert report['syscall_exit_stack_proof']['native_regions']==report['native_linked_object_count']
    native.verify_build(report['native'])
    assert report['resource_layout']==resource_layout.binding()
    assert report['native']['resource_profile']==resource_layout.terminal_binding(resource_layout.ARENA_PROFILE)
    assert report['native_linked_object_count']==report['native']['linked_object_count']==98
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
    assert report['initial_import_coordination_owned_by_hia'] is True and report['assembly_import_provider_calls']==0
    assert report['initial_descriptor_coordination_owned_by_hia'] is True and report['assembly_descriptor_provider_calls']==0
    assert report['device_preparation_owned_by_hia'] is True
    assert report['activation_coordination_owned_by_hia'] is True and report['assembly_activation_terminal_calls']==0
    assert report['activation_start_ordinary_graphs_added']==0 and report['original_activation_terminal_native_metadata_present'] is False
    assert report['paging_activation_coordination_owned_by_hia'] is True and report['assembly_paging_activation_terminal_calls']==0
    assert report['paging_activate_ordinary_graphs_added']==0 and report['original_paging_activation_terminal_native_metadata_present'] is False
    assert report['stop_coordination_owned_by_hia'] is True and report['assembly_stop_report_calls']==0
    assert report['assembly_fatal_diagnostic_publications'] is False
    assert report['stop_start_ordinary_graphs_added']==0 and report['original_stop_terminal_native_metadata_present'] is False
    assert report['terminal_exit_publication_owned_by_hia'] is True
    assert report['assembly_exit_record_copy'] is False and report['assembly_terminal_phase_publication'] is False
    assert report['exit_publish_ordinary_graphs_added']==1 and report['exit_publish_external_providers']==0
    assert report['callback_observations_owned_by_hia'] is True
    assert report['assembly_callback_observation_publications'] is False and report['assembly_callback_count_and_phase_publications'] is False
    assert report['callback_observe_ordinary_graphs_added']==1 and report['callback_observe_external_providers']==0
    assert report['nonblock_ordinary_graphs_added']==1 and report['nonblock_external_providers']==0
    assert report['nonblock_frame_transaction_owned_by_hia'] is True
    assert report['nonblock_begin_and_end_bracket_every_top_level_frame_call'] is True
    assert report['nonblock_canonical_flags_preserved']==[0,1024]
    assert report['nonblock_runtime_qualified'] is False and report['assembly_nonblock_publications'] is False
    assert report['fault_publication_owned_by_hia'] is True
    assert report['fault_publish_ordinary_graphs_added']==1 and report['fault_publish_external_providers']==0
    assert report['assembly_fault_record_copy'] is False and report['assembly_fault_phase15_publication'] is False
    assert report['assembly_fault_diagnostic_computation'] is False and report['fault_publish_status_guard'] is False
    assert report['fault_publish_result_is_full_u64_diagnostic'] is True
    assert report['fault_publish_previous_native_objects_preserved']==96
    assert report['fault_publish_runtime_qualified'] is False and report['actual_fault_execution_observed'] is False
    assert report['normal_callback_completion_owned_by_hia'] is True
    assert report['callback_finish_ordinary_graphs_added']==1 and report['callback_finish_external_providers']==0
    assert report['assembly_callback_completion_publications'] is False
    assert report['callback_finish_full_status_guard_before_unwind'] is True
    assert report['callback_finish_captured_pointer_reload_after_success'] is True
    assert report['callback_finish_previous_native_objects_preserved']==97
    assert report['callback_finish_runtime_qualified'] is False and report['architectural_user_return_added_qualification'] is False
    assert report['assembly_device_context_initialization'] is False and report['assembly_snapshot_phase_and_count_publications'] is False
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
    assert exec_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_exec_start_binding']
    assert import_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_import_start_binding']
    assert import_start_snapshot_binding(linked,image,report['physical_binding']['symbols'])==report['native_import_start_snapshot_binding']
    assert paging_binding(linked,image,report['physical_binding']['symbols'])==report['native_paging_binding']
    assert paging_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_paging_start_binding']
    assert pic_binding(linked,image,report['physical_binding']['symbols'])==report['native_pic_mask_binding']
    assert device_prepare_binding(linked,image,report['physical_binding']['symbols'])==report['native_device_prepare_binding']
    assert activation_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_activation_start_binding']
    assert paging_activate_binding(linked,image,report['physical_binding']['symbols'])==report['native_paging_activate_binding']
    assert device_prepare_prerequisite_binding(linked,image,report['physical_binding']['symbols'])==report['native_device_prepare_prerequisite_binding']
    assert stop_report_binding(linked,image,report['physical_binding']['symbols'])==report['native_stop_report_binding']
    assert stop_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_stop_start_binding']==report['native_stop_report_binding']
    assert exit_publish_binding(linked,image,report['physical_binding']['symbols'])==report['native_exit_publish_binding']
    assert callback_observe_binding(linked,image,report['physical_binding']['symbols'])==report['native_callback_observe_binding']
    assert nonblock_binding(linked,image,report['physical_binding']['symbols'])==report['native_nonblock_binding']
    assert fault_publish_binding(linked,image,report['physical_binding']['symbols'])==report['native_fault_publish_binding']
    assert callback_finish_binding(linked,image,report['physical_binding']['symbols'])==report['native_callback_finish_binding']
    assert boot_policy_binding(linked,image,report['physical_binding']['symbols'])==report['native_boot_policy_binding']
    assert descriptor_start_binding(linked,image,report['physical_binding']['symbols'])==report['native_descriptor_start_binding']
    assert descriptor_start_activation_binding(linked,image,report['physical_binding']['symbols'])==report['native_descriptor_start_activation_binding']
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
    assert boot_stack.prove(report['executable'],report['physical_binding']['symbols'])==report['boot_stack_proof']
    assert fault_stack.prove(report['executable'],report['physical_binding'])==report['fault_stack_proof']
    assert syscall_exit_stack.prove(report['executable'],report['physical_binding'])==report['syscall_exit_stack_proof']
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
      fault_stack_bytes=16384,fault_stack_synchronous_bound_required=True,
      syscall_stack_bytes=262144,syscall_exit_stack_bound_required=True,
      default_kernel_replacement=False,user_program_embedded=False,syscall_call_limit=False,
      runtime_test_result_oracle=False,user_completion_gate=False,debug_exit_port=False,
      linux_exit_qualified=False,native_single_process_exit=True,execve_qualified=False,scheduling_qualified=False,
      unified_mixed_profile_gate_claimed=False,
      init_acquisition_owned_by_hia=True,assembly_parser_adapter_calls=0,
      init_fetch_and_elf_preparation_coordination_owned_by_hia=True,assembly_direct_fetch_prepare_calls=0,
      elf_preparation_owned_by_hia=True,assembly_load_layout_calls=0,
      fixed_page_placement_in_assembly=False,elf_layout_policy_owned_by_hia=True,
      descriptor_table_construction_owned_by_hia=True,descriptor_activation_in_assembly=False,
      descriptor_activation_owned_by_hia=True,user_context_owned_by_hia=True,
      initial_gs_and_frame_publication_in_assembly=False,
      elf_page_coordination_owned_by_hia=True,assembly_plan_fill_calls=0,
      page_table_policy_owned_by_hia=True,late_user_mapping_installation_in_assembly=False,
      late_cr3_reload_owned_by_hia=True,late_cr3_reload_in_assembly=False,
      pic_mask_owned_by_hia=True,pic_mask_in_assembly=False,
      stop_report_owned_by_hia=True,stop_formatting_in_assembly=False,
      native_at_phdr_and_stack_request=True,native_entry_and_stack_receipt_used=True,
      stack_page_initialization_owned_by_hia=True,stack_page_initialization_in_assembly=False,
      initial_stack_coordination_owned_by_hia=True,assembly_stack_provider_calls=0,
      initial_context_coordination_owned_by_hia=True,assembly_context_provider_calls=0,
      initial_pages_coordination_owned_by_hia=True,assembly_pages_provider_calls=0,
      initial_anon_coordination_owned_by_hia=True,assembly_anon_provider_calls=0,
      initial_anon_coordinator_profile='hepta.hia.program.anoncall.v1',
      initial_paging_coordination_owned_by_hia=True,assembly_paging_provider_calls=0,
      initial_import_coordination_owned_by_hia=True,assembly_import_provider_calls=0,
      initial_descriptor_coordination_owned_by_hia=True,assembly_descriptor_provider_calls=0,
      device_preparation_owned_by_hia=True,assembly_device_context_initialization=False,
      assembly_snapshot_phase_and_count_publications=False,
      activation_coordination_owned_by_hia=True,assembly_activation_terminal_calls=0,
      activation_start_ordinary_graphs_added=0,original_activation_terminal_native_metadata_present=False,
      paging_activation_coordination_owned_by_hia=True,assembly_paging_activation_terminal_calls=0,
      paging_activate_ordinary_graphs_added=0,original_paging_activation_terminal_native_metadata_present=False,
      stop_coordination_owned_by_hia=True,assembly_stop_report_calls=0,assembly_fatal_diagnostic_publications=False,
      stop_start_ordinary_graphs_added=0,original_stop_terminal_native_metadata_present=False,
      terminal_exit_publication_owned_by_hia=True,assembly_exit_record_copy=False,
      assembly_terminal_phase_publication=False,exit_publish_ordinary_graphs_added=1,exit_publish_external_providers=0,
      callback_observations_owned_by_hia=True,assembly_callback_observation_publications=False,
      assembly_callback_count_and_phase_publications=False,callback_observe_ordinary_graphs_added=1,callback_observe_external_providers=0,
      nonblock_ordinary_graphs_added=1,nonblock_external_providers=0,nonblock_frame_transaction_owned_by_hia=True,
      nonblock_begin_and_end_bracket_every_top_level_frame_call=True,nonblock_canonical_flags_preserved=[0,1024],
      nonblock_runtime_qualified=False,assembly_nonblock_publications=False,
      fault_publication_owned_by_hia=True,fault_publish_ordinary_graphs_added=1,fault_publish_external_providers=0,
      assembly_fault_record_copy=False,assembly_fault_phase15_publication=False,assembly_fault_diagnostic_computation=False,
      fault_publish_status_guard=False,fault_publish_result_is_full_u64_diagnostic=True,
      fault_publish_previous_native_objects_preserved=96,fault_publish_runtime_qualified=False,actual_fault_execution_observed=False,
      normal_callback_completion_owned_by_hia=True,callback_finish_ordinary_graphs_added=1,callback_finish_external_providers=0,
      assembly_callback_completion_publications=False,callback_finish_full_status_guard_before_unwind=True,
      callback_finish_captured_pointer_reload_after_success=True,callback_finish_previous_native_objects_preserved=97,
      callback_finish_runtime_qualified=False,architectural_user_return_added_qualification=False,
      timer_irq_owned_by_hia=True,timer_setup_and_eoi_in_assembly=False,
      pmm_initialization_owned_by_hia=True,runtime_objects_allocated_from_pmm=True,
      pmm_first_claim_coordination_owned_by_hia=True,assembly_pmm_claim_calls=0,
      pmm_consumers=['initial-user-stack','initial-user-code','initial-user-data0','initial-user-data1','initial-user-data2','initial-user-data3','bounded-anonymous-book'],pmm_claimed_pages=6,pmm_runtime_reclamation=True,
      user_memory_claim_owned_by_hia=True,static_user_stack_backing=False,static_user_code_or_data_backings=False,
      supervisor_elf_loader_alias=0x610000,physical_user_pages_may_be_noncontiguous=True,
      loader_alias_retirement_owned_by_hia=True,loader_alias_retirement_after_native_elf_fill=True,
      frame_sequence_owned_by_hia=True,assembly_frame_adapter_calls=0,native_linked_object_count=98,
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
        assert len(built['object_paths'])==98 and len(calls)==27
        assert 'native_vfs_syscall_frame' not in dis and 'adapt_frame' not in BOOT.read_text()
        report.update(native=built,closed_ordinary_graphs=list(built['ordinary_graph_sizes']),
                      executable=linked,physical_binding=physical,native_call_binding=calls,
                      native_exec_start_binding=exec_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_import_start_binding=import_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_import_start_snapshot_binding=import_start_snapshot_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      resource_layout=resource_layout.binding(),
                      native_stop_report_binding=stop_report_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_stop_start_binding=stop_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_exit_publish_binding=exit_publish_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_callback_observe_binding=callback_observe_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_nonblock_binding=nonblock_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_fault_publish_binding=fault_publish_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_callback_finish_binding=callback_finish_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_pic_mask_binding=pic_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_device_prepare_binding=device_prepare_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_activation_start_binding=activation_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_paging_activate_binding=paging_activate_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_device_prepare_prerequisite_binding=device_prepare_prerequisite_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_paging_binding=paging_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_paging_start_binding=paging_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_boot_policy_binding=boot_policy_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_descriptor_start_binding=descriptor_start_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
                      native_descriptor_start_activation_binding=descriptor_start_activation_binding(linked['linked']['path'],linked['image']['path'],physical['symbols']),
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
                      fault_stack_proof=fault_stack.prove(linked,physical),
                      syscall_exit_stack_proof=syscall_exit_stack.prove(linked,physical),
                      assembly_commands=commands,image_frozen_monotonic_ns=time.monotonic_ns())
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
