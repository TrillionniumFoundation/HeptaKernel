#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The original full image stack proof with mapped-status physical binding."""
from __future__ import annotations
from check_task_pair_normal_stacks import *

def prove(image,core_rows,ordinary_rows):
    import task_pair_mapped_status_guest_binding as binding
    inputs=source_binding();bound=binding.prove(image,core_rows,ordinary_rows)
    executable=image['executable_binding'];path=Path(executable['linked']['path']);before=stack.identity(path)
    parsed=elf(path.read_bytes());s={n:r['value'] for n,r in parsed['symbols'].items()}
    rows=executable['images'][0]['core']+executable['images'][0]['ordinary']['objects']
    spans=[(row['base'],row['base']+row['bytes']) for row in rows]
    require(len(spans)==19,'incomplete original native inventory')
    lo,hi=min(a for a,b in spans),max(b for a,b in spans)
    objdump=Path(shutil.which('objdump')).resolve();decoder=stack.identity(objdump)
    instructions=stack.decode(section_bytes_at(parsed,lo,hi-lo),lo,objdump)
    disassembly=image['native_disassembly'];require(stack.identity(disassembly['path'])==disassembly,'native disassembly changed')
    cursor=lo
    for line in Path(disassembly['path']).read_text().splitlines():
        match=re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$',line)
        if not match:continue
        address=int(match[1],16);raw=bytes.fromhex(match[2])
        require(address==cursor and address in instructions and raw==instructions[address].raw,'native disassembly coverage differs')
        cursor+=len(raw)
    require(cursor==hi,'native disassembly omits complete object bytes')
    native=NativeAnalyzer(instructions,spans,s,-1,262144)
    roots={row['name']:s[row['name']] for row in executable['images'][0]['core']}
    for row in executable['images'][0]['ordinary']['objects']:roots.update(row['exports'])
    measured={name:native.function(address) for name,address in roots.items()}
    not_sites=[dict(address=i.address,bytes=i.raw.hex(),operands=i.operands) for i in instructions.values() if i.operation=='not']
    require(len(not_sites)==3 and all(row['bytes']=='48f7d0' and row['operands']=='rax' for row in not_sites),
        'Core-v8 NOT inventory changed')
    banks={name:(s['task_pair_'+name+'_bottom'],s['task_pair_'+name+'_top']) for name in ('boot','fault','syscall','irq')}
    policy=json.loads(POLICY.read_bytes())
    for name,(bottom,top) in banks.items():
        require(top-bottom==policy['budgets'][name] and bottom%16==top%16==0,'actual physical stack extent changed')
    raw32=section_bytes_at(parsed,s['_start'],s['long_entry']-s['_start'])
    raw64=section_bytes_at(parsed,s['long_entry'],lo-s['long_entry'])
    asm32=decode32(raw32,s['_start'],objdump);asm64=stack.decode(raw64,s['long_entry'],objdump)
    paths={}
    paths['bootstrap32']=AssemblyAnalyzer(asm32,32,s,banks,native,set(roots.values())).run(
        s['_start'],'uninitialized',0,far_exit=s['long_entry'])
    for name,start,bank,debt in [('bootstrap64','long_entry','boot',0),
        ('syscall','task_pair_syscall_entry64','uninitialized',0),
        ('IRQ0','task_pair_irq_entry64','irq',40),
        ('fault-error','task_pair_unexpected64','fault',48),
        ('fault-no-error','task_pair_unexpected64','fault',40)]:
        paths[name]=AssemblyAnalyzer(asm64,64,s,banks,native,set(roots.values())).run(s[start],bank,debt)
    reached=set().union(*(set(row['instruction_addresses']) for row in paths.values()))
    require(not any(s['pit_cpl3_user_a']<=address<s['pit_cpl3_user_end'] for address in reached),
        'kernel CFG enters user instruction bytes without IRET')
    require(not any(i.operation in ('ud2','int3','int1','int') for i in asm64.values()),
        'legacy deliberate exception instruction selected in assembly')
    excluded=('pt_nx_page_fault64','cow_pte_page_fault64','pde_2m_unmap_fault_load64',
        'pdpt_1g_unmap_fault_load64','us_page_fault64','pt_protect_page_fault64','pt_revoke_page_fault64')
    require(not any(name in s for name in excluded),'legacy fault-probe feature selected')
    require(s.get('rsp0_ring3_fault64',-1) not in reached,'legacy UD completion handler reachable')
    peaks={name:max(row['maximum'][name] for row in paths.values()) for name in banks}
    requirements={name:dict(maximum_stack_bytes=peaks[name],required_stack_bytes=3*peaks[name]+4096,
        reservation_bytes=policy['budgets'][name],margin_bytes=policy['budgets'][name]-3*peaks[name]-4096) for name in banks}
    require(all(row['margin_bytes']>=0 for row in requirements.values()),'unchanged four-stack margin exhausted')
    syscall=[row for row in paths['syscall']['native_calls'] if row['target']==s['native_task_pair_syscall']]
    irq=[row for row in paths['IRQ0']['native_calls'] if row['target']==s['native_task_pair_pit_capture']]
    require(len(syscall)==len(irq)==1,'actual caller sites missing or duplicated')
    require(syscall[0]['caller_debt']==irq[0]['caller_debt']==160,'actual raw-frame call debt changed')
    require(syscall[0]['peak']==168+measured['native_task_pair_syscall']['bytes'],'syscall peak composition mismatch')
    require(irq[0]['peak']==168+measured['native_task_pair_pit_capture']['bytes'],'IRQ peak composition mismatch')
    require(stack.identity(path)==before and stack.identity(objdump)==decoder,'image or decoder changed')
    return dict(schema=SCHEMA,status='STATIC_PROVED',inputs=inputs,image=before,decoder=decoder,binding=bound,
        native_objects=19,ordinary_graph=dict(objects=3,records=12,relocations=4,capacity=24),
        all_native_export_bounds=measured,original_native_checker_copy=True,exact_added_not_rax_sites=not_sites,
        native_disassembly=disassembly,native_instruction_inventory=dict(collections.Counter(i.operation for i in instructions.values())),
        native_decoded_instructions=len(instructions),assembly32_decoded_instructions=len(asm32),assembly64_decoded_instructions=len(asm64),
        roots=paths,stacks=requirements,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        positive_boot_features=sorted(image['prepared']['defines']),excluded_legacy_fault_entry_symbols=list(excluded),
        assembly_deliberate_exception_opcodes=0,legacy_UD_completion_reachable=False,
        syscall_peak=syscall[0]['peak'],IRQ_peak=irq[0]['peak'],standalone_stack_bound_reused=False,
        complete_final_image_call_graph_remeasured=True,actual_subject_entries=0,guest_executions=0,
        hardware_entry_runtime_observed=False,full_linux_acceptance='HOLD')

