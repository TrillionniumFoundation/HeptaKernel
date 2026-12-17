#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and bind the HIA active-GS leaf; privileged subject execution is zero."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS active-GS binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import bootstrap_hia_kernel as producer
import check_disk_init_boot_stack as stack
from virtio_blk_legacy_support import elf
SOURCE=ROOT/'src/disk_init_tls_active_gs.hepta'
ABI=ROOT/'compatibility/disk-init-tls-active-gs-abi.json'
EXPORT='native_disk_init_tls_active_gs'
SCHEMA='heptakernel.disk-init-tls-active-gs-native.v1'
SOURCE_SHA='1ed4b748aabbfa8fb7279ceae668ee55c5b3953dec9e64946bfb3504fe779f89'
ORIGINAL_OBJECT_SHA='ff6cd85746304058e5d604d654ab46e70e720c46f7c730426160e316c14e9070'
sha=lambda raw:hashlib.sha256(raw).hexdigest()


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))


def write_json(path,value):
    Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')


def source_paths():
    return {Path(__file__).resolve(),SOURCE,ABI,producer.LOCK,Path(producer.__file__).resolve(),
        ROOT/'tests/virtio_blk_legacy_support.py',ROOT/'tests/hia_link_scalar_support.py',
        *stack.source_paths()}


def source_binding():
    raw=SOURCE.read_bytes();spec=json.loads(ABI.read_bytes())
    assert len(raw)==258 and sha(raw)==SOURCE_SHA
    assert spec['schema']=='heptakernel.disk-init-tls-active-gs-abi.v1'
    assert spec['source']==dict(path=str(SOURCE.relative_to(ROOT)),bytes=len(raw),sha256=SOURCE_SHA)
    assert spec['profile']=='hepta.hia.program.kernel-tlb.v1'
    assert spec['source_export']=='f0' and spec['native_export']==EXPORT
    assert spec['parameters']==[] and spec['register_words']==0 and spec['result']=='u64'
    assert spec['effect_bits']==24 and spec['operation']['index_u32']==0xc0000101
    assert spec['operation']['result_bits']==64
    assert raw.count(b'x86.msr.read(')==1
    assert all(token not in raw for token in (b'x86.msr.write',b'swapgs',b'import ',b'buffer.',b'x86.mmio.'))
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=spec)


def rename_binding(original_raw,renamed_raw):
    assert len(original_raw)==776 and sha(original_raw)==ORIGINAL_OBJECT_SHA
    before,after=elf(original_raw),elf(renamed_raw)
    assert before['bits']==after['bits']==64 and before['kind']==after['kind']==1
    assert before['machine']==after['machine']==62
    assert set(before['sections'])=={'','.text','.symtab','.strtab','.shstrtab','.note.GNU-stack','.rela.text'}
    # GNU objcopy drops this producer's empty relocation section during the
    # symbol-only rewrite. No nonempty section or relocation may disappear.
    assert set(after['sections'])==set(before['sections'])-{'.rela.text'}
    assert before['sections']['.rela.text']['type']==4
    assert before['sections']['.rela.text']['size']==0
    assert before['sections']['.rela.text']['data']==b''
    assert not any(name.startswith('.hia.') for name in before['sections'])
    assert all(not row['size'] for parsed in (before,after) for row in parsed['sections'].values() if row['type'] in (4,9))
    for name,row in before['sections'].items():
        if name=='.rela.text':continue
        other=after['sections'][name]
        assert (row['type'],row['flags'],row['alignment'],row['stride'])==(other['type'],other['flags'],other['alignment'],other['stride'])
        if name not in ('.symtab','.strtab','.shstrtab'):
            assert row['data']==other['data']
    assert set(before['symbols'])=={'f0'} and set(after['symbols'])=={EXPORT}
    a,b=before['symbols']['f0'],after['symbols'][EXPORT]
    assert a['info']==b['info']==18 and a['other']==b['other']==0
    assert a['section']==before['sections']['.text']['index']
    assert b['section']==after['sections']['.text']['index']
    assert (a['value'],a['size'])==(b['value'],b['size'])==(85,39)
    text=before['sections']['.text']['data']
    assert len(text)==124 and after['sections']['.text']['data']==text
    return dict(object_sha256=sha(renamed_raw),original_object_sha256=sha(original_raw),
        text_sha256=sha(text),text_bytes=len(text),native_export=EXPORT,
        only_public_symbol_renamed=True,complete_original_instruction_bytes_preserved=True,
        empty_relocation_section_removed=True,
        typed_metadata_present=False,imports=[],external_relocations=0)


def text_binding(result,final):
    original=Path(result['original_object']['path']).read_bytes()
    renamed=Path(result['object']['path']).read_bytes()
    assert identity(result['original_object']['path'])==result['original_object']
    assert identity(result['object']['path'])==result['object']
    inspected=rename_binding(original,renamed);parsed=elf(renamed)
    if isinstance(final,(str,Path)):final=elf(Path(final).read_bytes())
    elif isinstance(final,bytes):final=elf(final)
    after=final['symbols'][EXPORT];before=parsed['symbols'][EXPORT]
    assert (after['info'],after['other'],after['size'])==(before['info'],before['other'],before['size'])
    section=final['sections']['.text']
    assert after['section']==section['index']
    base=after['value']-before['value'];start=base-section['address']
    text=parsed['sections']['.text']['data']
    assert start>=0 and section['data'][start:start+len(text)]==text
    return dict(path=result['object']['path'],object_sha256=sha(renamed),text_base=base,text_bytes=len(text),
        original_text_sha256=sha(text),loaded_text_sha256=sha(text),
        exports={EXPORT:after['value']},relocations=[])


def measure_stack(result,linked,decoder):
    raw=Path(linked).read_bytes();final=elf(raw);row=text_binding(result,final)
    section=final['sections']['.text'];symbols={n:s['value'] for n,s in final['symbols'].items()}
    instructions=stack.decode(section['data'],section['address'],decoder)
    analyzer=stack.Analyzer(instructions,[(row['text_base'],row['text_base']+row['text_bytes'])],
        symbols,-1,65536)
    measured=analyzer.function(symbols[EXPORT])
    assert measured['return_sites']>0 and not analyzer.handoff_sites
    reached=[instructions[a] for a in analyzer.decoded_reachable]
    assert sum(i.operation=='rdmsr' for i in reached)==1
    assert all(i.operation not in ('wrmsr','swapgs','syscall','sysret','sysretq','iret','iretq') for i in reached)
    required=(measured['bytes']+8)*3+4096
    assert required<=65536 and Path(linked).read_bytes()==raw
    return dict(export=EXPORT,export_stack_bytes=measured['bytes'],with_one_call_return_bytes=measured['bytes']+8,
        required_stack_bytes=required,fixed_stack_bytes=65536,minimum_capacity_multiple=3,
        additional_reserve_bytes=4096,reachable_functions=len(analyzer.functions),
        reachable_instructions=len(analyzer.decoded_reachable),
        functions=[dict(row) for _,row in sorted(analyzer.functions.items())],
        exactly_one_reachable_RDMSR=True,hardware_writes=0,selector_writes=0,swapgs=0,
        linked=identity(linked),decoder=identity(decoder),standalone_only=True,
        actual_runtime_stack_qualified=False)


def build(output,*,kernel_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    directory=Path(kernel_compiler_dir).resolve();compiler=directory/'compiler'
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),
        privileged_subject_calls=0,guest_executions=0,source_execution_in_host=False,
        runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        result['source_binding']=source_binding()
        result['compiler_qualification']=producer.validate_compiler(directory)
        result['compiler']=identity(compiler)
        assert result['compiler']['sha256']=='b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78'
        result['source_inputs']={}
        for path in sorted(source_paths()):
            name=str(path.relative_to(ROOT));raw=path.read_bytes()
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
            result['source_inputs'][name]=identity(path)
        tools={name:Path(shutil.which(name) or '').resolve() for name in ('objcopy','ld','objdump')}
        assert all(p.is_file() for p in tools.values())
        result['tools']={name:identity(path) for name,path in tools.items()}
        runs=[]
        for i in range(2):
            proc=subprocess.run([str(compiler)],input=SOURCE.read_bytes(),capture_output=True,
                env={'PATH':'','LC_ALL':'C'},timeout=120)
            for stream in ('stdout','stderr'):(output/f'compile-{i}.{stream}').write_bytes(getattr(proc,stream))
            runs.append(dict(argv=[str(compiler)],returncode=proc.returncode,
                stdout=identity(output/f'compile-{i}.stdout'),stderr=identity(output/f'compile-{i}.stderr')))
            assert proc.returncode==0 and not proc.stderr and sha(proc.stdout)==ORIGINAL_OBJECT_SHA
        assert runs[0]['stdout']['sha256']==runs[1]['stdout']['sha256']
        original=output/'active-gs-original.o';original.write_bytes((output/'compile-0.stdout').read_bytes())
        renamed=output/'active-gs.o'
        command=[str(tools['objcopy']),'--redefine-sym','f0='+EXPORT,str(original),str(renamed)]
        proc=subprocess.run(command,capture_output=True,timeout=30)
        (output/'rename.stdout').write_bytes(proc.stdout);(output/'rename.stderr').write_bytes(proc.stderr)
        assert proc.returncode==0 and not proc.stdout and not proc.stderr
        result.update(native_compiles=runs,original_object=identity(original),object=identity(renamed),
            rename_command=command,contract=rename_binding(original.read_bytes(),renamed.read_bytes()))
        linked=output/'active-gs-static-only.so'
        command=[str(tools['ld']),'-shared','--no-undefined','-Bsymbolic','-z','noexecstack','-o',str(linked),str(renamed)]
        proc=subprocess.run(command,capture_output=True,timeout=30)
        (output/'link.stdout').write_bytes(proc.stdout);(output/'link.stderr').write_bytes(proc.stderr)
        assert proc.returncode==0 and not proc.stderr
        result['linked_image']=identity(linked);result['linked_binding']=text_binding(result,linked)
        result['stack']=measure_stack(result,linked,tools['objdump'])
        assert producer.validate_compiler(directory)==result['compiler_qualification']
        assert identity(compiler)==result['compiler']
        assert {str(p.relative_to(ROOT)) for p in source_paths()}==set(result['source_inputs'])
        for name,row in result['source_inputs'].items():
            assert identity(ROOT/name)==row and sha((output/'inputs'/name).read_bytes())==row['sha256']
        result['status']='COMPILED';verify(result)
    except BaseException as error:
        result['status']='FAIL';result['error']=repr(error);raise
    finally:
        write_json(output/'report.json',result)
    return result


def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['source_binding']==source_binding()
    assert result['contract']==rename_binding(Path(result['original_object']['path']).read_bytes(),Path(result['object']['path']).read_bytes())
    assert result['linked_binding']==text_binding(result,result['linked_image']['path'])
    assert result['stack']==measure_stack(result,result['linked_image']['path'],Path(result['tools']['objdump']['path']))
    assert identity(result['compiler']['path'])==result['compiler']
    assert producer.validate_compiler(Path(result['compiler']['path']).parent)==result['compiler_qualification']
    assert {str(p.relative_to(ROOT)) for p in source_paths()}==set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((Path(result['output'])/'inputs'/name).read_bytes())==row['sha256']
    assert result['privileged_subject_calls']==result['guest_executions']==0
    assert result['source_execution_in_host'] is False and result['runtime_qualified'] is False
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,required=True);p.add_argument('--kernel-compiler-dir',type=Path,required=True)
    a=p.parse_args();r=build(a.output,kernel_compiler_dir=a.kernel_compiler_dir)
    print(json.dumps(dict(status=r['status'],object=r['object'],stack=r['stack'])))
if __name__=='__main__':main()

