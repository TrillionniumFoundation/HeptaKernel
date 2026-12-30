#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Construct the isolated normal task-pair image without executing a guest.

The already qualified three-object ordinary graph is copied and reread.  The
old bootstrap providers retain their complete native text under symbol-only
renames; they are not added to the ordinary graph's admission claim.
"""
from __future__ import annotations
import argparse, hashlib, json, re, shutil, struct, subprocess, sys, tempfile
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_pair_wait4_options_v2_native as native
import task_pair_syscall32_guest_build_support as prior
from virtio_blk_legacy_support import elf as image_elf, section_bytes_at
sha,identity=native.sha,native.identity
ABI=ROOT/'compatibility/task-pair-wait4-options-v2-guest-abi.json'
TEMPLATE=ROOT/'tests/fixtures/task_pair_wait4_options_v2.inc.S'
DOC=ROOT/'docs/native-task-pair-wait4-options-v2.md'
SCHEMA='heptakernel.task-pair-wait4-options-guest-image.v2'
FLAGS=('HEPTAKERNEL_TEST_RSP0_RING3','HEPTAKERNEL_TEST_PIT_CPL3','HEPTAKERNEL_TEST_PIT_CR3')
MARKER='/* TASK_PAIR_FROZEN_ROOT_HELPERS */'
BOOT_PATCHES=(
 ('#include "guest_pit_cpl3.inc"','#include "task-pair-wait4-options-v2.inc.S"'),
 ('ist_stack_base:   .skip 8192\nist_stack_top:',
  '.set ist_stack_base,task_pair_fault_bottom\n.set ist_stack_top,task_pair_fault_top'),
 ('stack_guard:      .skip 16\nstack_bottom:     .skip 262144\nstack_top:',
  '.set stack_guard,task_pair_boot_guard\n.set stack_bottom,task_pair_boot_bottom\n.set stack_top,task_pair_boot_top'),
 ('emergency_stack:  .skip 4096\nemergency_stack_top:',
  '.set emergency_stack,task_pair_fault_bottom\n.set emergency_stack_top,task_pair_fault_top'),
 ('    movq $0, idt_gate_request+32(%rip) /* default IST0 */',
  '    movq $1, idt_gate_request+32(%rip) /* isolated nonreturning fault IST1 */\n'
  '    cmpq $32, %r12\n    jne .Ltask_pair_boot_ist_selected\n'
  '    movq $0, idt_gate_request+32(%rip) /* actual CPL3 IRQ0 uses RSP0 */\n'
  '.Ltask_pair_boot_ist_selected:'),
 ('    movq idt64+104(%rip), %rax\n    movq $0, idt_gate_request+32(%rip)',
  '    movq idt64+104(%rip), %rax\n    movq $1, idt_gate_request+32(%rip)'),
 ('    cmpb $0, idt64+100(%rip)',
  '    cmpb $1, idt64+100(%rip) /* isolated #UD is only fail-stop on IST1 */'),
 ('reservation_admit64:\n',
  'reservation_admit64:\n    subq $8, %rsp /* align unchanged native provider CALL */\n'),
 ('    cmpq %r10, reservation_unused+8(%rip)\n    jne fail64\n    ret',
  '    cmpq %r10, reservation_unused+8(%rip)\n    jne fail64\n    addq $8, %rsp\n    ret'),
 ('rsp0_ring3_exercise64:\n',
  'rsp0_ring3_exercise64:\n    subq $8, %rsp /* this fixture hands off without RET */\n'))

def write_json(path,value):
    path.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')

def run(directory,label,arguments,*,data=None,environment=None,timeout=60):
    arguments=list(map(str,arguments));directory.mkdir(parents=True,exist_ok=True)
    result=subprocess.run(arguments,input=data,capture_output=True,env=environment,timeout=timeout)
    (directory/(label+'.stdout')).write_bytes(result.stdout)
    (directory/(label+'.stderr')).write_bytes(result.stderr)
    write_json(directory/(label+'.command.json'),dict(arguments=arguments,returncode=result.returncode,
        input_sha256=None if data is None else sha(data),empty_PATH=environment=={'PATH':''}))
    assert result.returncode==0,(label,result.returncode,result.stderr[-32768:])
    return result.stdout

def load_contract():
    prior.load_contract()
    contract=json.loads(ABI.read_bytes())
    assert contract['schema']=='heptakernel.task-pair-wait4-options-guest-abi.v2' and contract['version']==2
    assert contract['candidate_only'] is True and contract['runtime_qualified'] is False
    rows=contract['original_inputs']+contract['core_providers']+[contract['template']]
    for row in rows:
        raw=(ROOT/row['path']).read_bytes()
        assert (len(raw),sha(raw))==(row['bytes'],row['sha256']),row['path']
    assert contract['template']['path']==str(TEMPLATE.relative_to(ROOT))
    assert contract['wait4_options_cases']=={'total_cases': 72, 'total_boots': 144, 'waitable_option_cases': 64, 'blocked_option_cases': 8, 'allowed_mask': '0xe000000b', 'machines': ['pc', 'q35'], 'dispatch_number_bits': 32, 'captured_rax_bits': 64, 'default_authority_switched': False}
    assert len(contract['core_providers'])==16
    assert len({row['linked_export'] for row in contract['core_providers']})==16
    assert contract['native_graph']['ordinary']==dict(objects=3,records=12,relocations=4,capacity=24,
        link_order=['caller','raw_wait','terminal'],metadata_bytes=3936)
    assert contract['native_graph']['total_native_objects']==19
    assert contract['native_graph']['core_objects_are_not_claimed_as_contract1_graph'] is True
    policy=contract['stack_policy']
    assert tuple(policy[k] for k in ('boot','fault','syscall','irq'))==(65536,16384,262144,262144)
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    assert policy['old_APIC_task_windows_reused'] is False
    return contract

def cases():
    flags=[sum(bit for i,bit in enumerate((1,2,8,0x20000000,0x40000000,0x80000000)) if code&(1<<i)) for code in range(64)]
    extra=[0,2,8,10,0x20000000,0x40000000,0xc0000000,0xe000000a]
    high=(0,0x100000000,0x8000000000000000,0xffffffff00000000)
    numbers=(0,0x100000000,0x8000000000000000,0xffffffff00000000)
    codes=(0x100000000,0x10000002a,0xffffffffffffffff,0x8000000000000080)
    out=[]
    for pending,options in [(0,n) for n in flags]+[(1,n) for n in extra]:
        index=len(out)
        assert not pending or not(options&1 or options&0x80000000 and not options&0x40000000)
        out.append(dict(name=f'p{pending}-o{options:08x}',wait_before_exit=pending,
            exact_pid=index%2,exit_kind=60 if index%2==0 else 231,exit_code=codes[index%4],
            options_high=high[(index//2)%4],syscall_number_high=numbers[(index//4)%4],wait_options=options))
    assert len(out)==72 and len({r['name'] for r in out})==72
    assert {r['wait_options'] for r in out if not r['wait_before_exit']}==set(flags)
    return out

def source_paths():
    contract=load_contract()
    return sorted(set(native.source_paths())|set(prior.source_paths())|{ABI,TEMPLATE,DOC,Path(__file__).resolve(),
        ROOT/'tests/task_pair_wait4_options_v2_binding.py',ROOT/'tools/check_task_pair_wait4_options_v2_stacks.py'}|
        {ROOT/row['path'] for row in contract['original_inputs']+contract['core_providers']})

def verify_prepared(prepared):
    assert prepared['case'] in cases() and prepared['original_files_modified'] is False
    assert prepared['component_entry_calls']==prepared['guest_executions']==0 and prepared['runtime_qualified'] is False
    contract=load_contract();boot=(ROOT/'arch/x86_64/boot.S').read_text();changes=[]
    for before,after in BOOT_PATCHES:
        assert boot.count(before)==1;boot=boot.replace(before,after);changes.append(dict(before=before,after=after))
    before='.incbin "build/boot-cases.bin"';after='.incbin '+json.dumps(prepared['fixtures']['path'])
    assert boot.count(before)==1;boot=boot.replace(before,after);changes.append(dict(before=before,after=after))
    old=(ROOT/'arch/x86_64/guest_pit_cpl3.inc').read_text()
    start=old.index('#ifdef HEPTAKERNEL_TEST_PIT_CR3\n/* Duplicate kernel mappings')
    end=old.index('/* Position-independent benign user continuations',start);fragment=old[start:end]
    template=TEMPLATE.read_text();assert template.count(MARKER)==1
    expected={'boot':boot.encode(),'include':template.replace(MARKER,fragment).encode(),
        'linker':(ROOT/'arch/x86_64/linker.ld').read_bytes()}
    fixture=json.loads((ROOT/'tests/boot-cases.json').read_bytes())
    expected['fixtures']=b''.join(struct.pack('<6Q',*row['request'],*row['expected']) for row in fixture['cases'])
    for name,raw in expected.items():
        assert identity(prepared[name]['path'])==prepared[name] and Path(prepared[name]['path']).read_bytes()==raw
    assert prepared['exact_boot_replacements']==changes and prepared['original_root_fragment']==contract['root_helper']
    case=prepared['case'];defines={name:1 for name in FLAGS}
    defines.update(TP_WAIT_BEFORE_EXIT=case['wait_before_exit'],TP_WAIT_EXACT_PID=case['exact_pid'],
        TP_EXIT_KIND=case['exit_kind'],TP_EXIT_CODE=case['exit_code'],TP_OPTIONS_HIGH=case['options_high'],
        TP_SYSCALL_NUMBER_HIGH=case['syscall_number_high'],TP_WAIT_OPTIONS=case['wait_options'])
    assert prepared['defines']==defines
    return True

def construct(directory,case):
    """Generate normal source and fixtures only; no subject entries or boot."""
    assert case in cases();contract=load_contract();directory.mkdir(parents=True,exist_ok=False)
    boot=(ROOT/'arch/x86_64/boot.S').read_text()
    changes=[]
    for before,after in BOOT_PATCHES:
        assert boot.count(before)==1;boot=boot.replace(before,after)
        changes.append(dict(before=before,after=after))
    packed=directory/'boot-cases.bin'
    run(directory/'commands','pack-boot-cases',[sys.executable,'-I','-S','-B',ROOT/'tools/pack_boot_cases.py',
        ROOT/'tests/boot-cases.json',packed])
    fixtures=json.loads((ROOT/'tests/boot-cases.json').read_bytes())
    expected=b''.join(struct.pack('<6Q',*row['request'],*row['expected']) for row in fixtures['cases'])
    assert packed.read_bytes()==expected
    before='.incbin "build/boot-cases.bin"';after='.incbin '+json.dumps(str(packed))
    assert boot.count(before)==1;boot=boot.replace(before,after);changes.append(dict(before=before,after=after))
    old=(ROOT/'arch/x86_64/guest_pit_cpl3.inc').read_text()
    start=old.index('#ifdef HEPTAKERNEL_TEST_PIT_CR3\n/* Duplicate kernel mappings')
    end=old.index('/* Position-independent benign user continuations',start)
    fragment=old[start:end]
    assert (len(fragment.encode()),sha(fragment.encode()))==(contract['root_helper']['bytes'],contract['root_helper']['sha256'])
    template=TEMPLATE.read_text();assert template.count(MARKER)==1
    include=template.replace(MARKER,fragment)
    # No legacy negative/fault variant is selectable in this constructor.
    defines={name:1 for name in FLAGS}
    defines.update(TP_WAIT_BEFORE_EXIT=case['wait_before_exit'],TP_WAIT_EXACT_PID=case['exact_pid'],
        TP_EXIT_KIND=case['exit_kind'],TP_EXIT_CODE=case['exit_code'],TP_OPTIONS_HIGH=case['options_high'],
        TP_SYSCALL_NUMBER_HIGH=case['syscall_number_high'],TP_WAIT_OPTIONS=case['wait_options'])
    (directory/'boot.S').write_text(boot);(directory/'task-pair-wait4-options-v2.inc.S').write_text(include)
    (directory/'linker.ld').write_bytes((ROOT/'arch/x86_64/linker.ld').read_bytes())
    result=dict(case=case,defines=defines,boot=identity(directory/'boot.S'),include=identity(directory/'task-pair-wait4-options-v2.inc.S'),
        linker=identity(directory/'linker.ld'),fixtures=identity(packed),exact_boot_replacements=changes,
        original_root_fragment=contract['root_helper'],original_files_modified=False,
        component_entry_calls=0,guest_executions=0,runtime_qualified=False)
    write_json(directory/'prepared.json',result);return result

def validate_native_report(path,directory):
    """Run the unchanged original verifier in its exact producer source root.

    Absolute paths are part of the original receipt.  We neither rewrite them
    nor weaken its equality checks when this new consumer uses another tree.
    Every producer source is first compared with this consumer's same file.
    """
    path=Path(path).resolve();original=path.read_bytes();result=json.loads(original)
    assert result['schema']==native.SCHEMA and result['status']=='COMPILED'
    expected={str(p.relative_to(ROOT)) for p in native.source_paths()}
    assert set(result['source_inputs'])==expected
    verifier='tests/task_pair_wait4_options_v2_native.py'
    producer=Path(result['source_inputs'][verifier]['path']).resolve().parents[1]
    for name,row in result['source_inputs'].items():
        assert Path(row['path']).resolve()==producer/name
        raw=(producer/name).read_bytes()
        assert raw==(ROOT/name).read_bytes() and (len(raw),sha(raw))==(row['bytes'],row['sha256'])
    code=('import json,sys;from pathlib import Path;sys.path[:0]=[str(Path(sys.argv[1])/"tests")];'
          'import task_pair_wait4_options_v2_native as n;'
          'assert n.ROOT==Path(sys.argv[1]);r=json.loads(Path(sys.argv[2]).read_bytes());n.verify(r);'
          'print(json.dumps({"status":"PASS","native_entries":0,"guest_executions":0}))')
    answer=run(directory,'original-native-verify',[sys.executable,'-I','-S','-B','-c',code,producer,path],timeout=120)
    assert json.loads(answer)==dict(status='PASS',native_entries=0,guest_executions=0)
    assert path.read_bytes()==original
    for name,row in result['source_inputs'].items():
        assert (producer/name).read_bytes()==(ROOT/name).read_bytes()
    return result

def core_object_binding(raw,named,old,new):
    original=native.elf(raw);renamed=native.elf(named)
    assert raw[:6]==named[:6]==b'\x7fELF\x02\x01'
    assert struct.unpack_from('<HHI',raw,16)==struct.unpack_from('<HHI',named,16)==(1,62,1)
    for parsed in (original,renamed):
        assert all(not row['name'] or row['section']!=0 for row in parsed['records'])
        assert all(not row['size'] for row in parsed['sections'].values() if row['type'] in (4,9))
        assert [(n,s['type'],s['flags']) for n,s in parsed['sections'].items() if s['size'] and s['flags']&2]==[('.text',1,6)]
    assert {r['name'] for r in original['records'] if r['info']>>4==1}=={old}
    assert {r['name'] for r in renamed['records'] if r['info']>>4==1}=={new}
    # GNU objcopy may omit an empty relocation section. No nonempty section,
    # relocation, symbol or native byte can be removed by this rule.
    def sections(p):
        return {n:(r['type'],r['flags'],r['address'],r['size'],r['alignment'],r['stride'],r['data'])
            for n,r in p['sections'].items() if n not in ('','.symtab','.strtab','.shstrtab') and not(r['type'] in (4,9) and r['size']==0)}
    assert sections(original)==sections(renamed)
    def symbols(p,change):
        indices={r['index']:n for n,r in p['sections'].items()}
        return [(new if change and r['name']==old else r['name'],r['info'],r['other'],
            indices.get(r['section'],r['section']),r['value'],r['size']) for r in p['records']]
    assert symbols(original,True)==symbols(renamed,False)
    text=original['sections']['.text'];entry=renamed['symbols'][new]
    assert entry['info']==18 and entry['section']==renamed['sections']['.text']['index']
    assert 0<=entry['value']<entry['value']+entry['size']<=text['size']
    return dict(original_export=old,linked_export=new,entry_offset=entry['value'],entry_bytes=entry['size'],
        text_bytes=text['size'],text_sha256=sha(text['data']),raw_object_sha256=sha(raw),object_sha256=sha(named),
        complete_original_text=True,only_symbol_rename=True,external_relocations=0)

def compile_core(output,compiler):
    contract=load_contract();compiler=Path(compiler).resolve()
    lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert sha(compiler.read_bytes())==lock['compiler_sha256']
    before=identity(compiler);rows=[]
    for row in contract['core_providers']:
        directory=output/Path(row['path']).stem;directory.mkdir(parents=True,exist_ok=False)
        source=(ROOT/row['path']).read_bytes();(directory/'source.hepta').write_bytes(source)
        raw=run(directory,'compile-0',[compiler],data=source,environment={'PATH':''})
        assert raw==run(directory,'compile-1',[compiler],data=source,environment={'PATH':''})
        original=directory/'original.o';named=directory/'named.o';original.write_bytes(raw)
        old,new=row['original_export'],row['linked_export']
        if old==new:named.write_bytes(raw)
        else:run(directory,'symbol-rename',[shutil.which('objcopy'),'--redefine-sym',old+'='+new,original,named])
        binding=core_object_binding(raw,named.read_bytes(),old,new)
        assert original.read_bytes()==raw and source==(ROOT/row['path']).read_bytes()
        rows.append(dict(source=identity(ROOT/row['path']),compiler=before,raw_object=identity(original),
            object=identity(named),empty_PATH_identical_compiles=2,binding=binding))
    assert identity(compiler)==before
    return rows

def ordinary_bindings(rows,parsed):
    """Bind the unchanged three objects to either final ELF encoding."""
    inspections=[native.inspect_caller(rows[0]),native.raw_wait.inspect_caller(rows[1]),native.owner.inspect_object(rows[2])]
    values=[];metadata=[]
    for role,row,inspection,wanted in zip(native.LINK_ORDER,rows,inspections,
        (set(native.IMPORTS),{native.raw_wait.PROVIDER},set()),strict=True):
        raw,original,exports,records=inspection;text=original['sections']['.text']
        bases={parsed['symbols'][name]['value']-symbol['value'] for name,symbol in exports.items()}
        assert len(bases)==1;base=bases.pop();loaded=bytearray(text['data']);calls=[]
        reloc=original['sections'].get('.rela.text',dict(size=0,data=b''))
        for at in range(0,reloc['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',reloc['data'],at)
            target=original['records'][info>>32]['name']
            assert info&0xffffffff==4 and addend==-4 and target in wanted
            assert 0<offset and offset+4<=len(loaded) and loaded[offset-1]==0xe8 and loaded[offset:offset+4]==bytes(4)
            address=parsed['symbols'][target]['value'];distance=address+addend-base-offset
            assert -(1<<31)<=distance<(1<<31);struct.pack_into('<i',loaded,offset,distance)
            calls.append(dict(offset=offset,target=target,address=address,displacement=distance))
        assert {r['target'] for r in calls}==wanted and len(calls)==len(wanted)
        assert section_bytes_at(parsed,base,len(loaded))==loaded
        for name,symbol in exports.items():
            linked=parsed['symbols'][name]
            assert linked['info']==18 and linked['size']==symbol['size']
        metadata.append(original['sections']['.hia.abi']['data'])
        values.append(dict(role=role,object_sha256=sha(raw),base=base,bytes=len(loaded),
            original_text_sha256=sha(text['data']),loaded_text_sha256=sha(loaded),
            exports={name:parsed['symbols'][name]['value'] for name in exports},relocations=calls))
    meta=parsed['sections']['.hia.abi']
    assert (meta['type'],meta['flags'],meta['alignment'],meta['size'])==(1,0,8,3936)
    assert meta['data']==b''.join(metadata)
    assert values[1]['object_sha256']==native.RAW_OBJECT_SHA256
    assert values[2]['object_sha256']==native.raw_wait.PROVIDER_OBJECT_SHA256
    assert values[2]['original_text_sha256']==values[2]['loaded_text_sha256']==native.raw_wait.PROVIDER_TEXT_SHA256
    return dict(objects=values,metadata_sha256=sha(meta['data']),metadata_bytes=3936,
        complete_original_sections_in_order=True,all_five_original_exports_preserved=True)

def bind_images(linked,image,core_rows,ordinary_rows):
    parsed=[image_elf(Path(p).read_bytes()) for p in (linked,image)]
    assert [(p['bits'],p['kind']) for p in parsed]==[(64,2),(32,2)]
    assert parsed[0]['entry']==parsed[1]['entry']==parsed[0]['symbols']['_start']['value']
    assert parsed[0]['sections']['.text']['data']==parsed[1]['sections']['.text']['data']
    images=[]
    for p in parsed:
        bound=ordinary_bindings(ordinary_rows,p);core=[]
        for row in core_rows:
            binding=row['binding'];name=binding['linked_export'];object_path=Path(row['object']['path'])
            assert identity(object_path)==row['object']
            raw=Path(row['raw_object']['path']).read_bytes()
            assert core_object_binding(raw,object_path.read_bytes(),binding['original_export'],name)==binding
            symbol=p['symbols'][name];base=symbol['value']-binding['entry_offset']
            assert symbol['info']==18 and symbol['size']==binding['entry_bytes']
            actual=section_bytes_at(p,base,binding['text_bytes'])
            assert sha(actual)==binding['text_sha256']
            core.append(dict(name=name,base=base,bytes=len(actual),text_sha256=sha(actual),
                object_sha256=row['object']['sha256'],raw_object_sha256=row['raw_object']['sha256']))
        intervals=sorted((r['base'],r['base']+r['bytes']) for r in core+bound['objects'])
        assert len(intervals)==19 and all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
        assert all(not r['name'] or r['section']!=0 for r in p['symbols'].values())
        images.append(dict(bits=p['bits'],ordinary=bound,core=core,nonoverlapping_complete_texts=True))
    assert images[0]['ordinary']==images[1]['ordinary'] and images[0]['core']==images[1]['core']
    return dict(images=images,linked=identity(linked),image=identity(image),native_objects=19,
        ordinary_graph=dict(objects=3,records=12,relocations=4,capacity=24),
        original_core_boot_objects=16,ordinary_mixed_prelink_claim=False,
        both_ELF_encodings_bound=True)

def build_image(directory,case,core_rows,ordinary_rows):
    prepared=construct(directory/'prepared',case)
    commands=directory/'commands';boot=directory/'boot.o';linked=directory/'kernel.elf';image=directory/'multiboot.elf'
    flags=['-D'+name+'='+str(value) for name,value in prepared['defines'].items()]
    expanded=run(commands,'preprocess',[shutil.which('cc'),'-E','-P',*flags,prepared['boot']['path']])
    preprocessed=directory/'preprocessed.S';preprocessed.write_bytes(expanded)
    assert not re.search(rb'^\s*(?:ud2|int3|int1|int\s)',expanded,re.M)
    run(commands,'assemble',[shutil.which('cc'),'-c','-m64','-nostdlib','-fno-pie',*flags,
        '-o',boot,prepared['boot']['path']])
    second=directory/'boot-second.o'
    run(commands,'assemble-second',[shutil.which('cc'),'-c','-m64','-nostdlib','-fno-pie',*flags,
        '-o',second,prepared['boot']['path']])
    assert second.read_bytes()==boot.read_bytes()
    run(commands,'link',[shutil.which('ld'),'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000',
        '-T',prepared['linker']['path'],'-o',linked,boot,
        *[row['object']['path'] for row in core_rows],*[row['path'] for row in ordinary_rows]])
    assert run(commands,'undefined',[shutil.which('nm'),'-u',linked])==b''
    run(commands,'elf32',[shutil.which('objcopy'),'-O','elf32-i386',linked,image])
    binding=bind_images(linked,image,core_rows,ordinary_rows)
    spans=binding['images'][0]['core']+binding['images'][0]['ordinary']['objects']
    low=min(row['base'] for row in spans);high=max(row['base']+row['bytes'] for row in spans)
    run(commands,'whole-native-disassembly',[shutil.which('objdump'),'-D','-w','-z','-M','intel','--insn-width=16',
        '--start-address='+str(low),'--stop-address='+str(high),linked])
    result=dict(case=case,prepared=prepared,boot_object=identity(boot),boot_second_object=identity(second),
        preprocessed=identity(preprocessed),native_disassembly=identity(commands/'whole-native-disassembly.stdout'),executable_binding=binding,
        status='IMAGE_BUILT_STACK_PENDING',full_image_stack_qualified=False,
        component_entry_calls=0,guest_executions=0,runtime_qualified=False,
        default_wait4_qualified=False,physical_termination_qualified=False)
    import check_task_pair_wait4_options_v2_stacks as proof
    result['static_stack_proof']=proof.prove(result,core_rows,ordinary_rows)
    result.update(status='STATIC_PROVED',full_image_stack_qualified=True)
    write_json(directory/'image.json',result)
    return result

def build(output,*,native_report,selected_cases=None):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),component_entry_calls=0,guest_executions=0,
        runtime_qualified=False,default_wait4_qualified=False,physical_termination_qualified=False,
        deliberately_executed_faults=0,protected_memory_probes=0,modified_machine_code_executions=0)
    try:
        contract=load_contract();inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        tool_before={name:identity(Path(shutil.which(name)).resolve()) for name in ('cc','as','ld','objcopy','nm','objdump')}
        for name,row in inputs.items():
            destination=output/'inputs'/name;destination.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];destination.write_bytes(raw)
        original=validate_native_report(native_report,output/'original-validation')
        (output/'original-native-report.json').write_bytes(Path(native_report).read_bytes())
        objects=output/'original-ordinary';objects.mkdir();ordinary_rows=[]
        for role in native.LINK_ORDER:
            row=original[role];raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
            path=objects/(role+'.o');path.write_bytes(raw);ordinary_rows.append({**row,'path':str(path)})
        core=compile_core(output/'core',original['compilers']['core']['path'])
        wanted=cases() if selected_cases is None else selected_cases
        assert wanted and all(row in cases() for row in wanted) and len({row['name'] for row in wanted})==len(wanted)
        images=[build_image(output/row['name'],row,core,ordinary_rows) for row in wanted]
        for name,row in inputs.items():
            assert identity(ROOT/name)==row and (output/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
        tools={name:identity(Path(shutil.which(name)).resolve()) for name in ('cc','as','ld','objcopy','nm','objdump')}
        assert tools==tool_before
        result.update(status='STATIC_PROVED',source_inputs=inputs,contract=contract,
            original_native_report=identity(native_report),ordinary_objects=ordinary_rows,core_objects=core,
            images=images,tools=tools,native_object_count=19,ordinary_graph=dict(objects=3,records=12,relocations=4,capacity=24),
            original_ordinary_objects_reused_without_recompiling=3,core_identical_native_compiles=32,
            full_image_stack_qualified=True,development_filtered=wanted!=cases(),full_linux_acceptance='HOLD')
        result['output_files']={str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path!=output/'report.json'}
        # Verify the exact persisted JSON structure, including dictionary order.
        # Do not normalize either proof at comparison time.
        verify(json.loads(json.dumps(result,sort_keys=True)))
    except BaseException as error:
        result['error']=repr(error);raise
    finally:write_json(output/'report.json',result)
    return result

def proof_differences(expected,actual,*,limit=32):
    """Describe failed exact readback; never normalize or accept a difference."""
    differences=[]
    def visit(left,right,path):
        if len(differences)>=limit or left==right:return
        if type(left) is not type(right):
            differences.append(dict(path=path,expected_type=type(left).__name__,
                actual_type=type(right).__name__,expected=repr(left)[:512],actual=repr(right)[:512]))
        elif isinstance(left,dict):
            if set(left)!=set(right):
                differences.append(dict(path=path,expected_keys=sorted(map(repr,left)),
                    actual_keys=sorted(map(repr,right))))
            for key in sorted(set(left)&set(right),key=repr):visit(left[key],right[key],path+'/'+str(key))
        elif isinstance(left,(list,tuple)):
            if len(left)!=len(right):
                differences.append(dict(path=path,expected_length=len(left),actual_length=len(right)))
            for index,(a,b) in enumerate(zip(left,right)):visit(a,b,path+'/'+str(index))
        else:differences.append(dict(path=path,expected=repr(left)[:512],actual=repr(right)[:512]))
    visit(expected,actual,'')
    return differences

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='STATIC_PROVED'
    assert result['contract']==load_contract()
    assert set(result['source_inputs'])=={str(p.relative_to(ROOT)) for p in source_paths()}
    output=Path(result['output'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row and (output/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
    actual={str(p.relative_to(output)) for p in output.rglob('*') if p.is_file() and p!=output/'report.json'}
    assert set(result['output_files'])==actual
    for name,row in result['output_files'].items():assert identity(output/name)==row
    for name,row in result['tools'].items():
        assert Path(shutil.which(name)).resolve()==Path(row['path']) and identity(row['path'])==row
    assert identity(result['original_native_report']['path'])==result['original_native_report']
    assert (output/'original-native-report.json').read_bytes()==Path(result['original_native_report']['path']).read_bytes()
    with tempfile.TemporaryDirectory(prefix='hepta-task-pair-native-readback-') as tmp:
        original=validate_native_report(result['original_native_report']['path'],Path(tmp))
    assert len(result['ordinary_objects'])==3 and len(result['core_objects'])==16
    for role,row in zip(native.LINK_ORDER,result['ordinary_objects'],strict=True):
        expected={**original[role],'path':row['path']};assert row==expected
        assert Path(row['path']).read_bytes()==Path(original[role]['path']).read_bytes()
    for source,row in zip(load_contract()['core_providers'],result['core_objects'],strict=True):
        assert row['source']==identity(ROOT/source['path']) and row['compiler']==original['compilers']['core']
        assert row['empty_PATH_identical_compiles']==2
        assert identity(row['raw_object']['path'])==row['raw_object'] and identity(row['object']['path'])==row['object']
        raw=Path(row['raw_object']['path']).read_bytes();named=Path(row['object']['path']).read_bytes()
        assert core_object_binding(raw,named,source['original_export'],source['linked_export'])==row['binding']
        directory=Path(row['raw_object']['path']).parent
        assert (directory/'source.hepta').read_bytes()==(ROOT/source['path']).read_bytes()
        for generation in range(2):
            assert (directory/f'compile-{generation}.stdout').read_bytes()==raw
            assert (directory/f'compile-{generation}.stderr').read_bytes()==b''
            command=json.loads((directory/f'compile-{generation}.command.json').read_bytes())
            assert command==dict(arguments=[row['compiler']['path']],returncode=0,
                input_sha256=row['source']['sha256'],empty_PATH=True)

    import check_task_pair_wait4_options_v2_stacks as proof
    chosen=[row['case'] for row in result['images']]
    assert chosen and all(row in cases() for row in chosen) and len({r['name'] for r in chosen})==len(chosen)
    assert result['development_filtered']==(chosen!=cases())
    for image in result['images']:
        assert image['status']=='STATIC_PROVED' and image['full_image_stack_qualified'] is True
        assert verify_prepared(image['prepared']) and image['case']==image['prepared']['case']
        recomputed_proof=proof.prove(image,result['core_objects'],result['ordinary_objects'])
        assert image['static_stack_proof']==recomputed_proof, (image['case']['name'],
            proof_differences(image['static_stack_proof'],recomputed_proof))
        assert image['component_entry_calls']==image['guest_executions']==0
        assert image['runtime_qualified'] is image['default_wait4_qualified'] is image['physical_termination_qualified'] is False
        commands=Path(image['boot_object']['path']).parent/'commands'
        assert Path(image['preprocessed']['path']).read_bytes()==(commands/'preprocess.stdout').read_bytes()
        assert not re.search(rb'^\s*(?:ud2|int3|int1|int\s)',Path(image['preprocessed']['path']).read_bytes(),re.M)
        for label in ('assemble','assemble-second','link','undefined','elf32','preprocess','whole-native-disassembly'):
            assert json.loads((commands/(label+'.command.json')).read_bytes())['returncode']==0
    assert result['native_object_count']==19
    assert result['ordinary_graph']==dict(objects=3,records=12,relocations=4,capacity=24)
    assert result['original_ordinary_objects_reused_without_recompiling']==3 and result['core_identical_native_compiles']==32
    assert result['full_image_stack_qualified'] is True
    for name in ('component_entry_calls','guest_executions','deliberately_executed_faults','protected_memory_probes','modified_machine_code_executions'):
        assert result[name]==0
    assert result['runtime_qualified'] is result['default_wait4_qualified'] is result['physical_termination_qualified'] is False
    assert result['full_linux_acceptance']=='HOLD'
    return dict(status='PASS',component_entry_calls=0,guest_executions=0,images=len(chosen))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--native-report',type=Path)
    parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--case',choices=[row['name'] for row in cases()])
    args=parser.parse_args();chosen=[row for row in cases() if args.case in (None,row['name'])]
    if args.prepare_only:
        assert args.native_report is None
        output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
        result=dict(schema='heptakernel.task-pair-syscall32-guest-prepared.v1',status='PREPARED',
            cases=[construct(output/row['name'],row) for row in chosen],
            component_entry_calls=0,native_object_compiles=0,guest_executions=0,runtime_qualified=False)
        write_json(output/'report.json',result)
    else:
        assert args.native_report is not None
        result=build(args.output,native_report=args.native_report,selected_cases=chosen)
    print(json.dumps({k:result[k] for k in ('schema','status','component_entry_calls','guest_executions','runtime_qualified')}))

if __name__=='__main__':main()
