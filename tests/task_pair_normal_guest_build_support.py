#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Construct the isolated normal task-pair image without executing a guest.

The already qualified three-object ordinary graph is copied and reread.  The
old bootstrap providers retain their complete native text under symbol-only
renames; they are not added to the ordinary graph's admission claim.
"""
from __future__ import annotations
import argparse, hashlib, json, re, shutil, struct, subprocess, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_pair_authority_build_support as native
from virtio_blk_legacy_support import elf as image_elf, section_bytes_at
sha,identity=native.sha,native.identity
ABI=ROOT/'compatibility/task-pair-normal-guest-abi.json'
TEMPLATE=ROOT/'tests/fixtures/task_pair_normal.inc.S'
DOC=ROOT/'docs/native-task-pair-normal-guest.md'
SCHEMA='heptakernel.task-pair-normal-guest-image.v1'
FLAGS=('HEPTAKERNEL_TEST_RSP0_RING3','HEPTAKERNEL_TEST_PIT_CPL3','HEPTAKERNEL_TEST_PIT_CR3')
MARKER='/* TASK_PAIR_FROZEN_ROOT_HELPERS */'
BOOT_PATCHES=(
 ('#include "guest_pit_cpl3.inc"','#include "task-pair-normal.inc.S"'),
 ('ist_stack_base:   .skip 8192\nist_stack_top:',
  '.set ist_stack_base,task_pair_fault_bottom\n.set ist_stack_top,task_pair_fault_top'),
 ('stack_guard:      .skip 16\nstack_bottom:     .skip 262144\nstack_top:',
  '.set stack_guard,task_pair_boot_guard\n.set stack_bottom,task_pair_boot_bottom\n.set stack_top,task_pair_boot_top'),
 ('emergency_stack:  .skip 4096\nemergency_stack_top:',
  '.set emergency_stack,task_pair_fault_bottom\n.set emergency_stack_top,task_pair_fault_top'))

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
    contract=json.loads(ABI.read_bytes())
    assert contract['schema']=='heptakernel.task-pair-normal-guest-abi.v1' and contract['version']==1
    assert contract['candidate_only'] is True and contract['runtime_qualified'] is False
    rows=contract['original_inputs']+contract['core_providers']+[contract['template']]
    for row in rows:
        raw=(ROOT/row['path']).read_bytes()
        assert (len(raw),sha(raw))==(row['bytes'],row['sha256']),row['path']
    assert contract['template']['path']==str(TEMPLATE.relative_to(ROOT))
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
    result=[];codes=(0x100000000,0x10000002a,0xffffffffffffffff,0x8000000000000080)
    high=(0,0x100000000,0x8000000000000000,0xffffffff00000000)
    for pending in (0,1):
        for exact in (0,1):
            for kind in (60,231):
                index=len(result);result.append(dict(name=f'p{pending}-s{exact}-e{kind}',wait_before_exit=pending,
                    exact_pid=exact,exit_kind=kind,exit_code=codes[index%4],options_high=high[(index+pending)%4]))
    assert len(result)==8
    return result

def source_paths():
    contract=load_contract()
    return sorted(set(native.source_paths())|{ABI,TEMPLATE,DOC,Path(__file__).resolve()}|
        {ROOT/row['path'] for row in contract['original_inputs']+contract['core_providers']})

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
        TP_EXIT_KIND=case['exit_kind'],TP_EXIT_CODE=case['exit_code'],TP_OPTIONS_HIGH=case['options_high'])
    (directory/'boot.S').write_text(boot);(directory/'task-pair-normal.inc.S').write_text(include)
    (directory/'linker.ld').write_bytes((ROOT/'arch/x86_64/linker.ld').read_bytes())
    result=dict(case=case,defines=defines,boot=identity(directory/'boot.S'),include=identity(directory/'task-pair-normal.inc.S'),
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
    verifier='tests/task_pair_authority_build_support.py'
    producer=Path(result['source_inputs'][verifier]['path']).resolve().parents[1]
    for name,row in result['source_inputs'].items():
        assert Path(row['path']).resolve()==producer/name
        raw=(producer/name).read_bytes()
        assert raw==(ROOT/name).read_bytes() and (len(raw),sha(raw))==(row['bytes'],row['sha256'])
    code=('import json,sys;from pathlib import Path;sys.path[:0]=[str(Path(sys.argv[1])/"tests")];'
          'import task_pair_authority_build_support as n;'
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
    run(commands,'assemble',[shutil.which('cc'),'-c','-m64','-nostdlib','-fno-pie',*flags,
        '-o',boot,prepared['boot']['path']])
    run(commands,'link',[shutil.which('ld'),'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000',
        '-T',prepared['linker']['path'],'-o',linked,boot,
        *[row['object']['path'] for row in core_rows],*[row['path'] for row in ordinary_rows]])
    assert run(commands,'undefined',[shutil.which('nm'),'-u',linked])==b''
    run(commands,'elf32',[shutil.which('objcopy'),'-O','elf32-i386',linked,image])
    binding=bind_images(linked,image,core_rows,ordinary_rows)
    # This intermediate receipt intentionally grants no boot/stack qualification.
    # The independent final-image proof is required before any guest launcher.
    return dict(case=case,prepared=prepared,boot_object=identity(boot),executable_binding=binding,
        status='IMAGE_BUILT_STACK_PENDING',full_image_stack_qualified=False,
        component_entry_calls=0,guest_executions=0,runtime_qualified=False,
        default_wait4_qualified=False,physical_termination_qualified=False)

def build(output,*,native_report,selected_cases=None):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),component_entry_calls=0,guest_executions=0,
        runtime_qualified=False,default_wait4_qualified=False,physical_termination_qualified=False,
        deliberately_executed_faults=0,protected_memory_probes=0,modified_machine_code_executions=0)
    try:
        contract=load_contract();inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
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
        result.update(status='IMAGE_BUILT_STACK_PENDING',source_inputs=inputs,contract=contract,
            original_native_report=identity(native_report),ordinary_objects=ordinary_rows,core_objects=core,
            images=images,tools=tools,native_object_count=19,ordinary_graph=dict(objects=3,records=12,relocations=4,capacity=24),
            original_ordinary_objects_reused_without_recompiling=3,core_identical_native_compiles=32,
            full_image_stack_qualified=False,full_linux_acceptance='HOLD')
    except BaseException as error:
        result['error']=repr(error);raise
    finally:write_json(output/'report.json',result)
    return result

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
        result=dict(schema='heptakernel.task-pair-normal-guest-prepared.v1',status='PREPARED',
            cases=[construct(output/row['name'],row) for row in chosen],
            component_entry_calls=0,native_object_compiles=0,guest_executions=0,runtime_qualified=False)
        write_json(output/'report.json',result)
    else:
        assert args.native_report is not None
        result=build(args.output,native_report=args.native_report,selected_cases=chosen)
    print(json.dumps({k:result[k] for k in ('schema','status','component_entry_calls','guest_executions','runtime_qualified')}))

if __name__=='__main__':main()
