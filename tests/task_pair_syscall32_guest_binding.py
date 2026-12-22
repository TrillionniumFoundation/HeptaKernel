#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static whole-object, physical-root and transport binding; no guest execution."""
from __future__ import annotations
import json,struct
from pathlib import Path
import task_pair_syscall32_guest_build_support as build
sha,identity=build.sha,build.identity
SCHEMA='heptakernel.task-pair-syscall32-guest-binding.v1'

def relocation_value(kind,value,addend,place):
    if kind==1:return struct.pack('<Q',(value+addend)&((1<<64)-1))
    if kind in (2,4):
        distance=value+addend-place;assert -(1<<31)<=distance<(1<<31);return struct.pack('<i',distance)
    if kind==10:
        total=value+addend;assert 0<=total<(1<<32);return struct.pack('<I',total)
    if kind==11:
        total=value+addend;assert -(1<<31)<=total<(1<<31);return struct.pack('<i',total)
    raise AssertionError(('unsupported boot relocation',kind))

def bind_boot_object(path,parsed):
    raw=Path(path).read_bytes();obj=build.native.elf(raw)
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    anchors={'.text.boot':'_start','.rodata.boot':'gdt','.bss.boot':'pml4'}
    bases={name:parsed['symbols'][anchor]['value']-obj['symbols'][anchor]['value'] for name,anchor in anchors.items()}
    bases['.multiboot']=parsed['sections']['.multiboot']['address']
    allocated={name:row for name,row in obj['sections'].items() if row['size'] and row['flags']&2}
    assert set(allocated)==set(bases)
    indexes={r['index']:name for name,r in obj['sections'].items()}
    def value(symbol):
        if symbol['section']==0:
            assert symbol['name'] in parsed['symbols'];return parsed['symbols'][symbol['name']]['value']
        if symbol['section']==0xfff1:return symbol['value']
        name=indexes[symbol['section']];assert name in bases;return bases[name]+symbol['value']
    for symbol in obj['records']:
        if symbol['name'] and symbol['section'] and symbol['info']&15!=4:
            final=parsed['symbols'][symbol['name']]
            assert final['value']==value(symbol) and final['size']==symbol['size']
    sections=[];used=[]
    for name,section in allocated.items():
        original=b'' if section['type']==8 else section['data'];expected=bytearray(original);relocations=[]
        for relocation in obj['sections'].values():
            if relocation['type']!=4 or relocation['info']!=section['index']:continue
            assert relocation['stride']==24;used.append(relocation['name'])
            for at in range(0,relocation['size'],24):
                offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
                target=obj['records'][info>>32];kind=info&0xffffffff
                encoded=relocation_value(kind,value(target),addend,bases[name]+offset)
                assert 0<=offset and offset+len(encoded)<=len(expected)
                expected[offset:offset+len(encoded)]=encoded
                relocations.append(dict(offset=offset,kind=kind,target=target['name'],
                    symbol_section=target['section'],addend=addend,value=value(target),bytes=encoded.hex()))
        if section['type']==8:
            assert not original and not relocations
            matches=[r for r in parsed['segments'] if r['type']==1 and r['flags']==6 and
                r['address']+r['file_bytes']<=bases[name] and bases[name]+section['size']<=r['address']+r['memory_bytes']]
            assert len(matches)==1
        else:assert build.section_bytes_at(parsed,bases[name],len(expected))==expected
        sections.append(dict(name=name,base=bases[name],bytes=section['size'],type=section['type'],
            original_sha256=sha(original),loaded_sha256=sha(expected),relocations=relocations))
    assert {r['name'] for r in obj['sections'].values() if r['type'] in (4,9) and r['size']}==set(used)
    return dict(object=identity(path),sections=sections,all_allocated_sections_bound=True,
        every_retained_symbol_and_relocation_bound=True,only_known_relocations=[1,2,4,10,11])

def disjoint(regions):
    ordered=sorted((row['address'],row['address']+row['bytes'],row['name']) for row in regions)
    assert all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:])),ordered

def physical(parsed,case):
    s={n:r['value'] for n,r in parsed['symbols'].items()};loads=[r for r in parsed['segments'] if r['type']==1]
    assert len(loads)==2 and [r['flags'] for r in loads]==[5,6]
    assert all(r['address']==r['physical'] for r in loads)
    assert 0x100000==s['__kernel_start']<s['__kernel_end']<=0x400000
    def root(name,address,size,flags):
        matches=[r for r in loads if r['flags']==flags and r['address']<=address and
            address+size<=r['address']+r['memory_bytes']]
        assert len(matches)==1
        return dict(name=name,address=address,bytes=size,load_flags=flags,kernel_supervisor_identity_mapping=True)
    roots=[root('authority',s['task_pair_authority'],1280,6),root('trace',s['task_pair_trace'],11136*16,6),
        root('config',s['task_pair_config'],128,5),root('initial_frames',s['task_pair_initial_frames'],320,5),
        root('GDT',s['gdt'],s['gdt_end']-s['gdt'],5),root('TSS',s['tss64'],104,6),root('IDT',s['idt64'],4096,6),
        root('boot_guard',s['task_pair_boot_guard'],16,6),
        root('control_observations',s['task_pair_user_rsp'],s['task_pair_trace']-s['task_pair_user_rsp'],6)]
    for name in ('pml4','pdpt','page_directory','page_table_4m','pit_cpl3_b_root','pit_cpl3_b_pdpt','pit_cpl3_b_pd'):
        assert s[name]%4096==0;roots.append(root(name,s[name],4096,6))
    stacks=[]
    for name,size in [('boot',65536),('fault',16384),('syscall',262144),('irq',262144)]:
        low,high=s['task_pair_'+name+'_bottom'],s['task_pair_'+name+'_top']
        assert low%16==high%16==0 and high-low==size
        stacks.append(root(name+'_stack',low,size,6))
    assert s['task_pair_boot_guard']+16==s['task_pair_boot_bottom']
    assert s['task_pair_authority_end']-s['task_pair_authority']==1280
    assert s['task_pair_trace_end']-s['task_pair_trace']==11136*16
    assert s['task_pair_config_end']-s['task_pair_config']==128
    assert s['task_pair_initial_frames_end']-s['task_pair_initial_frames']==320
    for name,target in build.load_contract()['bootstrap_aliases'].items():assert s[name]==s[target]
    disjoint(roots+stacks)
    config=[0x3130435054414948,1,1,1,2,1,s['pml4'],s['pit_cpl3_b_root'],0x602000,0x603000,
        0x400000,0x400000+s['pit_cpl3_user_b']-s['pit_cpl3_user_a'],0x600000,0x600100,0x400000,0x600000]
    assert build.section_bytes_at(parsed,s['task_pair_config'],128)==struct.pack('<16Q',*config)
    frames=bytes(120)+struct.pack('<5Q',config[10],0x33,0x202,0x602000,0x3b)
    frames+=bytes(120)+struct.pack('<5Q',config[11],0x33,0x202,0x603000,0x3b)
    assert build.section_bytes_at(parsed,s['task_pair_initial_frames'],320)==frames
    assert 0<s['pit_cpl3_user_end']-s['pit_cpl3_user_a']<=4096
    return dict(roots=roots,stacks=stacks,all_named_regions_disjoint=True,
        parent_user_backing=dict(address=0x600000,bytes=0x200000),child_user_backing=dict(address=0x800000,bytes=0x200000),
        user_RX=dict(address=0x400000,bytes=0x200000),all_kernel_roots_below_user_regions=True,
        parent_alias=dict(virtual=0xa00000,physical=0x600000,bytes=0x200000,PDE_index=5,PDE_value=0x8000000000600083,
            supervisor_only=True,writable=True,nonexecutable=True,both_roots_required=True,live_page_tables_not_observed_here=True),
        exact_status_view=dict(alias=0xa00000,bytes=4096,write_offset=256,write_bytes=4,user_address=0x600100),
        kernel_private_does_not_claim_hardware_readonly=True,active_mapping_qualified=False)

PUSHES=bytes.fromhex('5051525355565741504151415241534154415541564157')
POPS=bytes.fromhex('415f415e415d415c415b415a415941585f5e5d5b5a5958')

def transport(parsed):
    s={n:r['value'] for n,r in parsed['symbols'].items()}
    take=lambda at,n:build.section_bytes_at(parsed,at,n)
    def sequence(start,pieces):
        result=bytearray()
        for prefix,target in pieces:
            raw=bytes.fromhex(prefix)
            if target is None:result+=raw
            else:
                address=s[target] if isinstance(target,str) else target
                displacement=address-(start+len(result)+len(raw)+4)
                assert -(1<<31)<=displacement<(1<<31)
                result+=raw+struct.pack('<i',displacement)
        assert take(start,len(result))==result
        return dict(address=start,bytes=len(result),sha256=sha(result),hex=result.hex())
    entry=sequence(s['task_pair_syscall_entry64'],[
        ('488925','task_pair_user_rsp'),('488d25','task_pair_syscall_top'),('6a3b',None),
        ('ff35','task_pair_user_rsp'),('41536a3351'+PUSHES.hex(),None)])
    assert entry['address']+entry['bytes']==s['task_pair_syscall_captured'] and entry['bytes']==50
    assert take(s['task_pair_irq_entry64'],23)==PUSHES
    assert s['task_pair_irq_entry64']+23==s['task_pair_irq_captured']
    native_calls={}
    descriptions=(
        ('init',37,[('488d3d','task_pair_config'),('be80000000',None),('488d15','task_pair_initial_frames'),
                    ('b940010000',None),('4c8d05','task_pair_authority'),('41b900050000',None)]),
        ('syscall',32,[('4c89e7bea0000000',None),('488d15','task_pair_authority'),
                    ('b90005000041b80000a00041b900100000',None)]),
        ('pit',20,[('4c89e7bea0000000',None),('488d15','task_pair_authority'),('b900050000',None)]))
    exports={'init':'native_task_pair_init','syscall':'native_task_pair_syscall','pit':'native_task_pair_pit_capture'}
    for role,length,pieces in descriptions:
        site=s['task_pair_'+role+'_call'];args=sequence(site-length,pieces)
        assert args['bytes']==length
        call=sequence(site,[('e8',exports[role])]);assert site+5==s['task_pair_'+role+'_return']
        native_calls[role]=dict(arguments=args,call=call,export=exports[role])
    init_guard=sequence(s['task_pair_init_return'],[('4885c00f85','task_pair_failed64')])
    syscall_guard=sequence(s['task_pair_syscall_return'],[
        ('4989c548ff05','task_pair_syscall_calls'),('e8','task_pair_trace_end64'),
        ('4983fd020f87','task_pair_failed64'),('0f84','task_pair_normal_done64')])
    pit_guard=sequence(s['task_pair_pit_return'],[('4989c5e8','task_pair_trace_end64'),
        ('4983fd010f85','task_pair_failed64'),('4c89e8e9','task_pair_restore64')])
    timer_number=sequence(s['task_pair_timer_number_guard'],[('41837c24703d',None)])
    timer_call=sequence(s['task_pair_timer_arm_call'],[('e8','task_pair_arm64')])
    assert timer_number['address']+timer_number['bytes']<timer_call['address']
    tail=s['task_pair_iret']-(7+3+3+5+3+len(POPS))
    restored=sequence(tail,[('488d25',s['task_pair_irq_top']-160),
        ('4889e74c89e6b914000000f348a5'+POPS.hex()+'48cf',None)])
    assert restored['address']+restored['bytes']==s['task_pair_iret']+2
    assert take(s['task_pair_halt64'],2)==bytes.fromhex('faf4')
    return dict(syscall_prefix=entry,IRQ_saved_register_bytes=PUSHES.hex(),IRQ_hardware_frame_bytes=40,
        syscall_synthesized_frame_bytes=40,raw_frame_bytes=160,native_calls=native_calls,
        full_width_action_guards=dict(init=init_guard,syscall=syscall_guard,pit=pit_guard),
        pit_arming_number_guard=dict(number=61,compare_bits=32,raw_saved_rax_bits=64,
            raw_saved_rax_modified=False,number_test=timer_number,normal_arm_call=timer_call),
        protected_index_restore=restored,assembly_native_sites=3,call_before_kernel_stack_switch=False,
        arbitrary_user_return_pointer=False,guest_execution_observed=False)

def prove(image,core_rows,ordinary_rows):
    assert build.verify_prepared(image['prepared'])
    assert identity(image['boot_object']['path'])==image['boot_object']
    assert identity(image['boot_second_object']['path'])==image['boot_second_object']
    assert Path(image['boot_object']['path']).read_bytes()==Path(image['boot_second_object']['path']).read_bytes()
    assert identity(image['preprocessed']['path'])==image['preprocessed']
    expected=build.bind_images(image['executable_binding']['linked']['path'],image['executable_binding']['image']['path'],
        core_rows,ordinary_rows)
    assert expected==image['executable_binding']
    values=[]
    for key in ('linked','image'):
        identity_row=expected[key];parsed=build.image_elf(Path(identity_row['path']).read_bytes())
        assert identity(identity_row['path'])==identity_row
        values.append(dict(bits=parsed['bits'],boot=bind_boot_object(image['boot_object']['path'],parsed),
            physical=physical(parsed,image['case']),transport=transport(parsed)))
    assert {k:v for k,v in values[0].items() if k!='bits'}=={k:v for k,v in values[1].items() if k!='bits'}
    return dict(schema=SCHEMA,status='STATIC_BOUND',images=values,native_objects=19,
        ordinary_prelink=dict(objects=3,records=12,relocations=4,capacity=24),
        all_original_objects_and_complete_boot_sections_bound=True,
        live_hardware_mapping_observed=False,actual_task_entries=0,guest_executions=0,
        runtime_qualified=False,default_wait4_qualified=False)
