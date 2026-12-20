#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact, counted derivation of an opt-in resource-accounting normal guest.

Verification reconstructs every derived file from its byte-pinned original.
No native subject, compiler, QEMU instance or original-file edit occurs here.
"""
from __future__ import annotations
import argparse, ast, hashlib, json, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
MANIFEST=ROOT/'compatibility/task-pair-rusage-guest-derivation.json'
PARENT=(1,12,7000000001,8000000002,41,17,3,19,23,29,31)
CHILD=(1,12,2345678901,1000002999,37,13,2,5,7,11,17)
RUSAGE=(2,345678,1,2,148,0,0,0,13,2,0,5,7,0,0,0,11,17)
SENTINEL=0x5a5a5a5a5a5a5a5a
PAIRS=(
 ('tests/fixtures/task_pair_normal.inc.S','tests/fixtures/task_pair_rusage_normal.inc.S'),
 ('tests/task_pair_normal_guest_build_support.py','tests/task_pair_rusage_normal_guest_build_support.py'),
 ('tests/task_pair_normal_guest_binding.py','tests/task_pair_rusage_normal_guest_binding.py'),
 ('tools/check_task_pair_normal_stacks.py','tools/check_task_pair_rusage_normal_stacks.py'),
 ('tests/task_pair_normal_oracle.py','tests/task_pair_rusage_normal_oracle.py'),
 ('tests/test_task_pair_normal_guest.py','tests/test_task_pair_rusage_normal_guest.py'),
)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def edit(text,before,after,count=1):
    assert before!=after and text.count(before)==count,(before[:160],text.count(before),count)
    return text.replace(before,after)
def function(text,name,replacement):
    node=next(n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef) and n.name==name)
    old=''.join(text.splitlines(keepends=True)[node.lineno-1:node.end_lineno])
    return edit(text,old,replacement.rstrip()+'\n')
def checked_usage(expected):
    return ''.join(f'    movabsq ${value:#x},%rax\n    cmpq %rax,TP_RUSAGE+{8*i}\n    jne task_pair_user_fail\n'
        for i,value in enumerate(expected))
def fixture(text):
    text=edit(text,'#ifndef TP_WAIT_BEFORE_EXIT',
        '#ifndef TP_RUSAGE_PRESENT\n#define TP_RUSAGE_PRESENT 1\n#endif\n'
        '#if (TP_RUSAGE_PRESENT != 0) && (TP_RUSAGE_PRESENT != 1)\n'
        '#error "Only NULL or the reviewed mapped rusage view is admitted"\n#endif\n#ifndef TP_WAIT_BEFORE_EXIT')
    text=edit(text,'.set TP_STATUS,0x600100','.set TP_STATUS,0x600100\n.set TP_RUSAGE,0x600200')
    text=edit(text,'.set TP_TRACE_BYTES,11136','.set TP_TRACE_BYTES,25840')
    text=edit(text,'    movl $0xdeadbeef,TP_STATUS',
        '    movl $TP_RUSAGE,%edi\n    movabsq $0x5a5a5a5a5a5a5a5a,%rax\n'
        '    movl $18,%ecx\n    rep stosq\n    movl $0xdeadbeef,TP_STATUS')
    text=edit(text,'    movl $128,%esi\n    leaq task_pair_initial_frames',
        '    movl $304,%esi\n    leaq task_pair_initial_frames')
    text=edit(text,'    movl $1280,%r9d','    movl $8632,%r9d')
    text=edit(text,'    movl $1280,%ecx','    movl $8632,%ecx',2)
    for old,new in [('native_task_pair_init','native_task_pair_rusage_init'),
        ('native_task_pair_syscall','native_task_pair_rusage_syscall'),
        ('native_task_pair_pit_capture','native_task_pair_rusage_pit_capture')]:text=edit(text,old,new)
    text=edit(text,'    movl $160,%ecx\n    rep movsq','    movl $1079,%ecx\n    rep movsq',2)
    for old,new in [(1504,8856),(5600,12952),(5760,13112),(7040,21744)]:
        text=edit(text,f'    leaq {old}(%r9),%rdi',f'    leaq {new}(%r9),%rdi')
    text=edit(text,'    xorq %r10,%r10',
        '#if TP_RUSAGE_PRESENT\n    movl $TP_RUSAGE,%r10d\n#else\n    xorq %r10,%r10\n#endif',3)
    unchanged=checked_usage((SENTINEL,)*18)
    returned='#if TP_RUSAGE_PRESENT\n'+checked_usage(RUSAGE)+'#else\n'+unchanged+'#endif\n'
    text=edit(text,'    cmpl $0xdeadbeef,TP_STATUS\n    jne task_pair_user_fail\n',
        '    cmpl $0xdeadbeef,TP_STATUS\n    jne task_pair_user_fail\n'+unchanged)
    text=edit(text,'    movl TP_STATUS,%r14d',returned+'    movl TP_STATUS,%r14d')
    text=edit(text,'    movq $1,TP_PARENT_DONE',returned+'    movq $1,TP_PARENT_DONE')
    text=edit(text,'task_pair_config_end:',
        '    /* Supplied coherent aggregates; these are not measured scheduler samples. */\n'
        '    .quad '+','.join(map(str,PARENT))+'\n    .quad '+','.join(map(str,CHILD))+'\ntask_pair_config_end:')
    text=edit(text,'task_pair_authority: .skip 1280','task_pair_authority: .skip 8632')
    text=edit(text,'HIA TASK PAIR NORMAL EXIT WAIT PASS','HIA TASK PAIR RUSAGE NORMAL EXIT WAIT PASS')
    text=edit(text,'HIA TASK PAIR NORMAL EXIT WAIT FAIL','HIA TASK PAIR RUSAGE NORMAL EXIT WAIT FAIL')
    return text
def namespaces(text):
    for old,new in [('task_pair_normal_guest','task_pair_rusage_normal_guest'),
        ('task_pair_normal_oracle','task_pair_rusage_normal_oracle'),
        ('check_task_pair_normal_stacks','check_task_pair_rusage_normal_stacks'),
        ('task-pair-normal-guest','task-pair-rusage-normal-guest'),
        ('task-pair-normal-stack','task-pair-rusage-normal-stack')]:text=text.replace(old,new)
    return text
def builder(text):
    text=namespaces(text)
    text=edit(text,'import task_pair_authority_build_support as native','import task_pair_rusage_build_support as native\nimport derive_task_pair_rusage_guest as derivation')
    text=edit(text,'tests/fixtures/task_pair_normal.inc.S','tests/fixtures/task_pair_rusage_normal.inc.S')
    text=edit(text,'task-pair-normal.inc.S','task-pair-rusage-normal.inc.S',3)
    text=edit(text,'    contract=json.loads(ABI.read_bytes())','    derivation.verify()\n    contract=json.loads(ABI.read_bytes())')
    text=edit(text,"dict(objects=3,records=12,relocations=4,capacity=24,\n        link_order=['caller','raw_wait','terminal'],metadata_bytes=3936)",
        "dict(objects=6,records=28,relocations=13,capacity=24,\n        link_order=['adapter','original','step','planner','owner','rusage'],metadata_bytes=9152)")
    text=edit(text,"contract['native_graph']['total_native_objects']==19","contract['native_graph']['total_native_objects']==22")
    text=function(text,'cases','''def cases():
    result=[];codes=(0x100000000,0x10000002a,0xffffffffffffffff,0x8000000000000080)
    high=(0,0x100000000,0x8000000000000000,0xffffffff00000000)
    for pending in (0,1):
        for exact in (0,1):
            for kind in (60,231):
                index=len(result)//2
                for present in (0,1):
                    result.append(dict(name=f'p{pending}-s{exact}-e{kind}-r{present}',wait_before_exit=pending,
                        exact_pid=exact,exit_kind=kind,exit_code=codes[index%4],options_high=high[(index+pending)%4],
                        rusage_present=present))
    assert len(result)==16
    return result''')
    text=edit(text,'{ABI,TEMPLATE,DOC,Path(__file__).resolve(),',
        "{ABI,TEMPLATE,DOC,Path(__file__).resolve(),*derivation.source_paths(),ROOT/'tools/run_task_pair_rusage_normal_pipeline.py',\n        ROOT/'tests/test_task_pair_rusage_stack_arithmetic.py',")
    text=edit(text,"TP_EXIT_KIND=case['exit_kind'],TP_EXIT_CODE=case['exit_code'],TP_OPTIONS_HIGH=case['options_high'])",
        "TP_EXIT_KIND=case['exit_kind'],TP_EXIT_CODE=case['exit_code'],TP_OPTIONS_HIGH=case['options_high'],\n        TP_RUSAGE_PRESENT=case['rusage_present'])",2)
    text=edit(text,'task_pair_authority_build_support','task_pair_rusage_build_support',2)
    text=edit(text,'inspections=[native.inspect_caller(rows[0]),native.raw_wait.inspect_caller(rows[1]),native.owner.inspect_object(rows[2])]',
        "inspected=native.inspect_rows(dict(zip(native.LINK_ORDER,rows,strict=True)))\n    inspections=[inspected[role] for role in native.LINK_ORDER]")
    text=edit(text,'(set(native.IMPORTS),{native.raw_wait.PROVIDER},set()),strict=True):',
        '(set(native.ALLOWED[role]) for role in native.LINK_ORDER),strict=True):')
    text=edit(text,'(1,0,8,3936)','(1,0,8,9152)')
    text=edit(text,"""    assert values[1]['object_sha256']==native.RAW_OBJECT_SHA256
    assert values[2]['object_sha256']==native.raw_wait.PROVIDER_OBJECT_SHA256
    assert values[2]['original_text_sha256']==values[2]['loaded_text_sha256']==native.raw_wait.PROVIDER_TEXT_SHA256
""","    assert [row['role'] for row in values]==list(native.LINK_ORDER)\n    assert sum(len(row['relocations']) for row in values)==13\n")
    text=edit(text,'metadata_bytes=3936','metadata_bytes=9152')
    text=edit(text,'all_five_original_exports_preserved=True','all_fifteen_original_and_new_exports_preserved=True')
    text=edit(text,'len(intervals)==19','len(intervals)==22')
    text=edit(text,'native_objects=19','native_objects=22')
    text=edit(text,'dict(objects=3,records=12,relocations=4,capacity=24)',
        'dict(objects=6,records=28,relocations=13,capacity=24)',3)
    text=edit(text,'native_object_count=19','native_object_count=22')
    text=edit(text,'original_ordinary_objects_reused_without_recompiling=3','original_ordinary_objects_reused_without_recompiling=6')
    text=edit(text,"len(result['ordinary_objects'])==3","len(result['ordinary_objects'])==6")
    text=edit(text,"result['native_object_count']==19","result['native_object_count']==22")
    text=edit(text,"result['original_ordinary_objects_reused_without_recompiling']==3","result['original_ordinary_objects_reused_without_recompiling']==6")
    text=edit(text,'original[role]',"original['objects'][role]",3)
    text=edit(text,"assert result['schema']==native.SCHEMA and result['status']=='COMPILED'",
        "assert result['schema']==native.SCHEMA and result['status']=='COMPILED'\n    assert result['control'] is None")
    return text.replace('three-object ordinary graph','six-object ordinary graph').replace('unchanged three objects','six complete objects')
def binding(text):
    text=namespaces(text)
    text=edit(text,"root('authority',s['task_pair_authority'],1280,6)","root('authority',s['task_pair_authority'],8632,6)")
    text=edit(text,'11136*16','25840*16',2)
    text=edit(text,"root('config',s['task_pair_config'],128,5)","root('config',s['task_pair_config'],304,5)")
    text=edit(text,"s['task_pair_authority_end']-s['task_pair_authority']==1280","s['task_pair_authority_end']-s['task_pair_authority']==8632")
    text=edit(text,"s['task_pair_config_end']-s['task_pair_config']==128","s['task_pair_config_end']-s['task_pair_config']==304")
    text=edit(text,"assert build.section_bytes_at(parsed,s['task_pair_config'],128)==struct.pack('<16Q',*config)",
        "config_bytes=struct.pack('<16Q',*config)+struct.pack('<22Q',*build.derivation.PARENT,*build.derivation.CHILD)\n    assert build.section_bytes_at(parsed,s['task_pair_config'],304)==config_bytes")
    for old,new in [('be80000000','be30010000'),('41b900050000','41b9b8210000'),('b900050000','b9b8210000')]:
        text=edit(text,old,new,2 if old=='b900050000' else 1)
    for old,new in [('native_task_pair_init','native_task_pair_rusage_init'),('native_task_pair_syscall','native_task_pair_rusage_syscall'),('native_task_pair_pit_capture','native_task_pair_rusage_pit_capture')]:text=edit(text,old,new)
    text=edit(text,'native_objects=19','native_objects=22')
    text=edit(text,'dict(objects=3,records=12,relocations=4,capacity=24)','dict(objects=6,records=28,relocations=13,capacity=24)')
    text=edit(text,'kernel_private_does_not_claim_hardware_readonly=True,active_mapping_qualified=False)',
        'exact_rusage_view=dict(alias=0xa00000,bytes=4096,write_offset=512,write_bytes=144,user_address=0x600200),\n        kernel_private_does_not_claim_hardware_readonly=True,active_mapping_qualified=False)')
    return text
def stack_checker(text):
    text=namespaces(text)
    text=edit(text,'native analyzer adds only the stack-neutral Core-v8 instruction NOT RAX.',
        'native analyzer adds the exact stack-neutral Core-v8 NOT RAX and DIV RCX rules.')
    text=edit(text,'class NativeAnalyzer(stack.Analyzer):\n',
        'class NativeAnalyzer(stack.Analyzer):\n'
        '    def __init__(self,*args,**kwargs):\n'
        '        super().__init__(*args,**kwargs)\n'
        '        self.arithmetic_trap_sites=set()\n')
    div_rule=('            elif op == "div":\n'
        '                require(mode == "native" and instruction.raw == bytes.fromhex("48f7f1") and args == "rcx",\n'
        '                        "unsupported unsigned division encoding or operand")\n'
        '                self.arithmetic_trap_sites.add(address)\n')
    text=edit(text,'            elif op in ORDINARY:\n',div_rule+'            elif op in ORDINARY:\n')
    # Keep the whole old method equality, adding only this exact stack-neutral
    # rule. DIV can trap; the independent fail-stop IST proof remains required.
    text=edit(text,"    require(old.count(anchor)==1 and new==old.replace(anchor,added+anchor),'native analyzer differs beyond exact NOT RAX rule')",
        '    division='+repr(div_rule)+'\n'
        "    require(old.count(anchor)==1 and new==old.replace(anchor,added+division+anchor),'native analyzer differs beyond exact NOT RAX and DIV RCX rules')\n"
        "    unsigned=ROOT/policy['unsigned_checker']\n"
        "    require(stack.sha(unsigned.read_bytes())==policy['unsigned_checker_sha256'],'unsigned checker changed')\n"
        "    require(policy['added_unsigned_division']==dict(bytes='48f7f1',operation='div',operands='rcx',stack_delta=0,\n"
        "        memory_access=False,SP_BP_R12_untouched=True,may_trap=True),'division instruction contract changed')")
    text=edit(text,'exact_native_copy_with_one_stack_neutral_rule=True,old_checker_or_policy_modified=False)',
        'exact_native_copy_with_two_stack_neutral_rules=True,unsigned_checker=stack.identity(unsigned),old_checker_or_policy_modified=False)')
    text=edit(text,'len(spans)==19','len(spans)==22')
    # Original bootstrap inventory plus the three frozen rusage instructions.
    text=edit(text,'len(not_sites)==3','len(not_sites)==6')
    for old,new in [('native_task_pair_syscall','native_task_pair_rusage_syscall'),('native_task_pair_pit_capture','native_task_pair_rusage_pit_capture')]:
        text=edit(text,old,new,2)
    text=edit(text,'native_objects=19','native_objects=22')
    text=edit(text,'dict(objects=3,records=12,relocations=4,capacity=24)','dict(objects=6,records=28,relocations=13,capacity=24)')
    text=edit(text,'native_disassembly=disassembly,native_instruction_inventory=',
        'unsigned_division_trap_sites=sorted(native.arithmetic_trap_sites),\n        native_disassembly=disassembly,native_instruction_inventory=')
    return text
def oracle(text):
    text=edit(text,'import check_disk_init_boot_stack as decode_engine',
        'import check_disk_init_boot_stack as decode_engine\nimport task_pair_rusage_oracle as resource_model\nimport derive_task_pair_rusage_guest as derivation')
    text=edit(text,'TRACE_BYTES=11136','TRACE_BYTES=25840')
    text=function(text,'initial_authority', '''def initial_authority(config,frames):
    assert len(config)==304 and len(frames)==320
    return resource_model.initial_authority(config,frames)''')
    for name in ('canonical_wait','planned','selected','apply_wait'):
        node=next(n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef) and n.name==name)
        old=''.join(text.splitlines(keepends=True)[node.lineno-1:node.end_lineno]);text=edit(text,old,'')
    text=function(text,'transition', '''def transition(kind,raw,authority,page):
    assert kind in (0,1) and len(raw)==160 and len(authority)==8632 and len(page)==4096
    return resource_model.transition(kind,raw,authority,page)''')
    text=edit(text,'    put(parent,0x1ff8,0x41414141);put(child,0x2ff8,0x42424242)',
        '    parent[512:656]=words(*([derivation.SENTINEL]*18))\n    put(parent,0x1ff8,0x41414141);put(child,0x2ff8,0x42424242)')
    text=edit(text,"    assert section_bytes_at(parsed,symbols['task_pair_config'],128)==c",
        "    c+=words(*derivation.PARENT,*derivation.CHILD)\n    assert section_bytes_at(parsed,symbols['task_pair_config'],304)==c")
    text=edit(text,'    return dict(config=c,initial_frames=frames,authority=authority,parent=bytes(pages[0]),',
        "    expected_usage=words(*(derivation.RUSAGE if case['rusage_present'] else [derivation.SENTINEL]*18))\n"
        '    assert bytes(pages[0][512:656])==expected_usage\n'
        '    return dict(config=c,initial_frames=frames,authority=authority,parent=bytes(pages[0]),')
    text=edit(text,"read(s['task_pair_authority'],1280)","read(s['task_pair_authority'],8632)")
    text=edit(text,"read(s['task_pair_config'],128)","read(s['task_pair_config'],304)")
    text=edit(text,'complete_final_authority_bytes_compared=1280','complete_final_authority_bytes_compared=8632')
    text=edit(text,'whole_native_objects_bound=19','whole_native_objects_bound=22')
    text=edit(text,'fixed_mapped_page_status_copyout_bytes=4,retained_resource_slots=2,',
        "fixed_mapped_page_status_copyout_bytes=4,fixed_mapped_page_rusage_copyout_bytes=144*case['rusage_present'],\n"
        '        supplied_resource_values_bound_to_actual_exit=True,scheduler_resource_sampling_qualified=False,\n'
        '        complete_private_staging_bytes_compared=True,retained_resource_slots=2,')
    return text
def observer(text):
    text=namespaces(text)
    text=edit(text,'HIA TASK PAIR NORMAL EXIT WAIT PASS','HIA TASK PAIR RUSAGE NORMAL EXIT WAIT PASS')
    text=edit(text,'images=8','images=16')
    text=edit(text,"'complete_parent_and_child_bytes_compared','fixed_mapped_page_status_copyout_bytes')",
        "'complete_parent_and_child_bytes_compared','fixed_mapped_page_status_copyout_bytes','fixed_mapped_page_rusage_copyout_bytes')")
    text=edit(text,'model_cases=8,modeled_owner_entries=60','model_cases=16,modeled_owner_entries=120',2)
    text=edit(text,'cases=8,boots=16,owner_entries=120','cases=16,boots=32,owner_entries=240',2)
    text=edit(text,"len(report['models'])==report['model_cases']==8","len(report['models'])==report['model_cases']==16")
    text=edit(text,"entries==report['modeled_owner_entries']==60","entries==report['modeled_owner_entries']==120")
    text=edit(text,'len(chosen)!=8','len(chosen)!=16')
    start=text.index('            assert totals==dict(owner_entry_calls=120,')
    end=text.index("        result.update(status='SMOKE'",start)
    text=edit(text,text[start:end],'''            expected_imports={}
            for image in built['images']:
                predicted=oracle.history(parsed_image(image),image['case'],built['tools']['objdump']['path'])
                for name,count in predicted['imports'].items():expected_imports[name]=expected_imports.get(name,0)+2*count
            assert totals==dict(owner_entry_calls=240,init_entries=32,pit_entries=32,syscall_entries=176,
                completed_syscall_returns=112,complete_trace_rows=208,complete_trace_bytes_compared=13230080,
                complete_final_authority_bytes_compared=276224,complete_parent_and_child_bytes_compared=786432,
                fixed_mapped_page_status_copyout_bytes=128,fixed_mapped_page_rusage_copyout_bytes=2304,
                original_imports_in_bound_control_flow=expected_imports,
                blocked_parent_continuations_restored=16,bounded_children_terminated=32)
''')
    return text
TRANSFORMS=(fixture,builder,binding,stack_checker,oracle,observer)
def expected_files():
    manifest=json.loads(MANIFEST.read_bytes());assert manifest['schema']=='heptakernel.task-pair-rusage-guest-derivation.v1'
    assert [r['path'] for r in manifest['originals']]==[a for a,b in PAIRS]+[
        'compatibility/task-pair-normal-guest-abi.json','compatibility/task-pair-normal-stack-abi.json']
    for row in manifest['originals']:
        raw=(ROOT/row['path']).read_bytes()
        assert (len(raw),sha(raw))==(row['bytes'],row['sha256']),row['path']
    result={new:transform((ROOT/old).read_text()).encode() for (old,new),transform in zip(PAIRS,TRANSFORMS,strict=True)}
    c=json.loads((ROOT/'compatibility/task-pair-normal-guest-abi.json').read_bytes())
    c['schema']='heptakernel.task-pair-rusage-normal-guest-abi.v1'
    c['native_graph']['ordinary']=dict(objects=6,records=28,relocations=13,capacity=24,
        link_order=['adapter','original','step','planner','owner','rusage'],metadata_bytes=9152)
    c['native_graph']['total_native_objects']=22
    c['template']=dict(path=PAIRS[0][1],bytes=len(result[PAIRS[0][1]]),sha256=sha(result[PAIRS[0][1]]))
    c['physical'].update(authority_bytes=8632,config_bytes=304,rusage_bytes=144,rusage_parent_page_offset=512,rusage_user_address=0x600200)
    c['trace'].update(row_bytes=25840,before=dict(raw=[64,160],authority=[224,8632],parent_page=[8856,4096]),
        after=dict(raw=[12952,160],authority=[13112,8632],parent_page=[21744,4096]))
    c['scope'].update(supplied_resource_aggregates=True,scheduler_resource_sampling=False,
        rusage_copyout='NULL or exact mapped parent page offset 512, 144 bytes',
        parent_reaped_resource_accumulation=True,private_staging_observed_in_full=True)
    c['original_guest_source_commit']=c.pop('source_commit')
    c['source_main']='63a0859c37fa9f463363284a5dfbea86e35cdbe0'
    c['normal_cases']=16;c['boards']=['pc','q35'];c['normal_guests']=32
    c['supplied_values']=dict(parent=list(PARENT),child=list(CHILD),child_linux_rusage=list(RUSAGE),sentinel=SENTINEL)
    result['compatibility/task-pair-rusage-normal-guest-abi.json']=(json.dumps(c,sort_keys=True,indent=2)+'\n').encode()
    p=json.loads((ROOT/'compatibility/task-pair-normal-stack-abi.json').read_bytes())
    p['schema']='heptakernel.task-pair-rusage-normal-stack-abi.v1'
    text=result['tools/check_task_pair_rusage_normal_stacks.py'].decode();lines=text.splitlines(keepends=True)
    cls=next(n for n in ast.parse(text).body if isinstance(n,ast.ClassDef) and n.name=='NativeAnalyzer')
    fn=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='function')
    p['copied_native_function_sha256']=sha(''.join(lines[fn.lineno-1:fn.end_lineno]).encode())
    p['unsigned_checker']='tools/check_stack_unsigned_core_arithmetic.py'
    p['unsigned_checker_sha256']=sha((ROOT/p['unsigned_checker']).read_bytes())
    p['added_unsigned_division']=dict(bytes='48f7f1',operation='div',operands='rcx',stack_delta=0,
        memory_access=False,SP_BP_R12_untouched=True,may_trap=True)
    result['compatibility/task-pair-rusage-normal-stack-abi.json']=(json.dumps(p,sort_keys=True,indent=2)+'\n').encode()
    return result
def source_paths():
    return [Path(__file__).resolve(),MANIFEST,*[ROOT/r['path'] for r in json.loads(MANIFEST.read_bytes())['originals']]]
def verify():
    files=expected_files()
    for name,raw in files.items():assert (ROOT/name).read_bytes()==raw,('derived file differs',name)
    return dict(status='PASS',complete_generated_files=len(files),originals_modified=False,native_entries=0,guest_executions=0)
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--write',action='store_true');args=parser.parse_args()
    if args.write:
        for name,raw in expected_files().items():
            path=ROOT/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    print(json.dumps(verify(),sort_keys=True))
if __name__=='__main__':main()
