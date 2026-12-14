#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the ordinary ordinary FS/GS planner and read-only validator with an exact one-object graph."""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Arch-prctl-plan qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_exec_start_build_support as prior
from hia_link_views_support import abi_records
disjoint,stack=prior.disjoint,prior.stack
sha,identity,elf=prior.sha,prior.identity,prior.elf
unified,write_json=prior.unified,prior.write_json
SOURCE=ROOT/'src/disk_init_arch_prctl_plan.hepta'
ABI=ROOT/'compatibility/disk-init-arch-prctl-plan-abi.json'
import author_disk_init_arch_prctl_plan as author
EXPORT=author.PLAN
EXPORTS=author.EXPORTS
AUTHOR=Path(author.__file__).resolve()
SCHEMA='heptakernel.disk-init-arch-prctl-plan-native.v1'

def own_source_paths():
    return {SOURCE,ABI,AUTHOR,author.HELPERS,*(author.REFERENCE_ROOT / row['path'] for row in author.PRIMARY),
        Path(__file__).resolve(),
        ROOT/'compatibility/hia-toolchain-lock.json',*stack.source_paths()}

def source_paths():
    paths=own_source_paths()|set(disjoint.input_paths())|set(unified.prelink_input_paths())
    pending=[Path(__file__).resolve()];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted(paths|seen)

def source_binding():
    raw,c=author.compose()
    assert SOURCE.read_bytes()==raw
    assert ABI.read_bytes()==(json.dumps(c,indent=2,sort_keys=True)+'\n').encode()
    assert c['exact_root_bytes']==[16,32,160] and c['public_register_words']==6
    assert c['closed_graph']==dict(objects=1,abi_records=2,rel32_calls=0,native_gate_capacity=24)
    assert c['task_size_max']==0x7ffffffff000
    assert c['inactive_user_gs_msr']==0xc0000102 and c['fs_msr']==0xc0000100
    assert c['get_copy_bytes']==8 and c['option_low32'] is True
    assert c['get_planned_zero_requires_successful_copyout'] is True
    assert c['runtime_qualified'] is False and c['full_linux_acceptance']=='HOLD'
    assert raw.startswith(('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(EXPORTS)+')\n').encode())
    assert not re.findall(rb'^import ',raw,re.M)
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address'))
    return dict(source=identity(SOURCE),abi=identity(ABI),author=identity(AUTHOR),contract=c,
        recomposed_source_and_abi_identical=True,all_pinned_linux_source_bytes_reread=True)

def text_bindings(row,library):
    final=elf(Path(library).read_bytes())
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    parsed=elf(raw);section=parsed['sections']['.text']
    exports={n:v for n,v in parsed['symbols'].items() if v['info']==18 and v['section']==section['index']}
    assert set(exports)==set(EXPORTS)
    bases={final['symbols'][name]['value']-symbol['value'] for name,symbol in exports.items()}
    assert len(bases)==1
    address=bases.pop()
    assert all(not item['size'] for item in parsed['sections'].values() if item['type'] in (4,9))
    assert not any(item['size'] for item in final['sections'].values() if item['type'] in (4,9))
    assert prior.fetch.disk.block.section_bytes_at(final,address,section['size'])==section['data']
    metadata=parsed['sections']['.hia.abi']['data']
    assert final['sections']['.hia.abi']['data']==metadata
    return dict(object_sha256=sha(raw),text_base=address,text_bytes=section['size'],
        exports={name:final['symbols'][name]['value'] for name in EXPORTS},
        original_text_sha256=sha(section['data']),loaded_text_sha256=sha(section['data']),
        complete_abi_bytes=len(metadata),complete_abi_sha256=sha(metadata),relocations=[],
        complete_original_object_and_metadata_bound=True)

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text'];symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder)
    instructions=stack.decode(section['data'],section['address'],decoder)
    analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
    bounds={name:analyzer.function(symbols[name]) for name in EXPORTS};measured=max(bounds.values(),key=lambda row:row['bytes']);policy=stack.load_policy()
    standalone=measured['bytes']+8
    required=standalone*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
        export_stack_bytes=measured['bytes'],export_stack_bounds={name:row['bytes'] for name,row in bounds.items()},with_one_call_return_bytes=standalone,
        required_stack_bytes=required,fixed_stack_bytes=65536,standalone_only=True,
        full_runtime_stack_proof_required=True,hardware_apply_qualified=False,
        actual_syscall_stack_not_proved_here=True,
        reachable_functions=len(analyzer.functions),critical_chain=measured['chain'])


def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        guest_executions=0,full_linux_acceptance='HOLD')
    try:
        binding=source_binding()
        tools={'python':identity(Path(sys.executable).resolve())}
        for name in ('ld','nm','objdump'):
            located=shutil.which(name);assert located,name
            tools[name]=identity(Path(located).resolve())
        result['tools']=tools
        inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        core=Path(core_compiler).resolve()
        lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(core.read_bytes())==lock['compiler_sha256']
        dd=Path(disjoint_compiler_dir).resolve()
        qualification=disjoint.validate_compiler(dd)
        compilers=dict(core=identity(core),disjoint=identity(dd/'compiler-rebuilt-2'))
        objects=output/'objects';objects.mkdir()
        caller=unified.strict.compile_twice(dd/'compiler-rebuilt-2',objects,'arch-prctl-plan',SOURCE.read_bytes())
        paths=[caller['path']];hashes=[caller['object_sha256']]
        admission=output/'admission';admission.mkdir()
        graph=unified.admit_and_link(core,admission,list(map(Path,paths)),exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,caller=caller,
            compilers=compilers,compiler_qualification=qualification,
            graph=dict(object_paths=paths,object_sha256=hashes,**graph),native_object_count=1,
            external_provider_count=0,shared_library=identity(graph['linked']['path']),
            gate_files={n:identity(admission/n) for n in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            native_text_binding=text_bindings(caller,graph['linked']['path']),
            stack=measure_stack(graph['linked']['path']))
        verify(result)
    except BaseException as error:result.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert set(result['tools'])=={'python','ld','nm','objdump'}
    for row in result['tools'].values():assert identity(row['path'])==row
    assert result['binding']==source_binding()
    assert {str(p.relative_to(ROOT)) for p in source_paths()}==set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((Path(result['output'])/'inputs'/name).read_bytes())==row['sha256']
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert result['compilers']['core']['sha256']==lock['compiler_sha256']
    assert result['compiler_qualification']==disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    caller,graph=result['caller'],result['graph']
    raw=Path(caller['path']).read_bytes();assert sha(raw)==caller['object_sha256']
    assert caller['empty_PATH_identical_compiles']==2
    text=elf(raw)['sections']['.text']['data']
    assert (len(text),sha(text))==(caller['text_bytes'],caller['text_sha256'])
    assert abi_records(Path(caller['path']))==caller['abi']
    records=caller['abi'];assert len(records)==2 and {row['name'] for row in records}==set(EXPORTS)
    for record in records:
        planner=record['name']==EXPORT
        expected=dict(kind=2,name=record['name'],parameters=[6,6,7] if planner else [6,6,6],
            result=1,effects=14 if planner else 10,register_words=6,calls=0,contract=1)
        assert {key:record[key] for key in expected}==expected
    assert caller['source_sha256']==sha(SOURCE.read_bytes())
    assert Path(caller['path']).with_suffix('.hepta').read_bytes()==SOURCE.read_bytes()
    assert caller['compiler_sha256']==result['compilers']['disjoint']['sha256']
    for generation in range(2):
        stdout=result['compile_files'][f'arch-prctl-plan.compile-{generation}.stdout']
        stderr=result['compile_files'][f'arch-prctl-plan.compile-{generation}.stderr']
        assert Path(stdout['path']).read_bytes()==raw and stderr['bytes']==0
    assert graph['object_paths']==[caller['path']] and graph['object_sha256']==[caller['object_sha256']]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,2,0,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    for row in result['compile_files'].values():assert identity(row['path'])==row
    assert result['shared_library']==identity(graph['linked']['path'])
    assert result['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert result['native_text_binding']==text_bindings(caller,graph['linked']['path'])
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
    assert result['native_object_count']==1 and result['external_provider_count']==0
    assert result['runtime_qualified'] is False and result['guest_executions']==0 and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],objects=result['native_object_count'],
        caller_text_bytes=result['caller']['text_bytes'],standalone_required_stack_bytes=result['stack']['required_stack_bytes'])))
if __name__=='__main__':main()
