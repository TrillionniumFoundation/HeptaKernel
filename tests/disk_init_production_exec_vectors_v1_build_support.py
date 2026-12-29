#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and bind the ordinary default-layout argv/envp stack prerequisite."""
from __future__ import annotations
import argparse,json,shutil,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Exec vector checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_exec_fd_plan_build_support as base
import author_disk_init_production_exec_vectors_v1 as author
from hia_link_views_support import abi_records
SOURCE=author.SOURCE
EXPORT='native_disk_init_production_exec_vectors_v1'
SCHEMA='heptakernel.disk-init-production-exec-vectors-native.v1'
sha,identity,elf,stack=base.sha,base.identity,base.elf,base.stack
write_json,compile_source=base.write_json,base.compile_source

def source_paths():
    return set(base.source_paths())|{SOURCE,author.ORIGINAL,Path(author.__file__).resolve(),
        Path(__file__).resolve(),ROOT/'tests/test_disk_init_production_exec_vectors_v1.py',
        ROOT/'docs/disk-init-production-exec-vectors-v1.md'}

def inspect_object(row):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (len(section['data']),sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items()
        if value['info']==18 and value['section']==section['index']}
    assert set(exports)=={EXPORT}
    records=abi_records(Path(row['path']))
    expected=[(EXPORT,2,[6,7],1,14,4,0,1)]
    assert [(r['name'],r['kind'],r['parameters'],r['result'],r['effects'],r['register_words'],r['calls'],r['contract'])
        for r in records]==expected
    assert row['abi']==records
    assert all(not r['size'] for r in parsed['sections'].values() if r['type'] in (4,9))
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,352)
    assert metadata['data'][:8]==b'HIALVW01'
    return raw,parsed,exports,records

def text_binding(row,library):
    raw,original,exports,records=inspect_object(row)
    linked=elf(Path(library).read_bytes());section=original['sections']['.text']
    source_symbol=exports[EXPORT];symbol=linked['symbols'][EXPORT]
    destination=linked['sections']['.text'];base_address=symbol['value']-source_symbol['value']
    assert symbol['info']==18 and symbol['other']==0 and symbol['section']==destination['index']
    assert symbol['size']==source_symbol['size']
    assert base.prior.fetch.disk.block.section_bytes_at(linked,base_address,len(section['data']))==section['data']
    before=original['sections']['.hia.abi'];after=linked['sections']['.hia.abi']
    assert (after['type'],after['flags'],after['alignment'],after['data'])==(1,0,8,before['data'])
    return dict(object_sha256=sha(raw),text_base=base_address,text_bytes=len(section['data']),
        original_text_sha256=sha(section['data']),loaded_text_sha256=sha(section['data']),
        complete_object_text_bound=True,metadata_bytes=352,metadata_sha256=sha(before['data']),
        exports=[EXPORT],external_relocations=0,imports=0)

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text'];symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy()
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    instructions=stack.decode(section['data'],section['address'],decoder)
    analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
    bound=analyzer.function(symbols[EXPORT]);assert bound['return_sites']>0 and not analyzer.handoff_sites
    required=3*(bound['bytes']+8)+4096;assert required<=65536
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),
        decoder=decoder_id,export=EXPORT,export_stack_bytes=bound['bytes'],
        required_stack_bytes=required,fixed_stack_bytes=65536,critical_chain=bound['chain'],
        reachable_functions=len(analyzer.functions),complete_transitive_call_graph=True,
        standalone_only=True,actual_runtime_callback_stack_proved=False)

def build(output,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),component_calls=0,guest_executions=0,
        actual_image_replacements=0,default_runtime_adopted=False,full_linux_acceptance='HOLD')
    try:
        binding=author.check()
        sources={str(path.relative_to(ROOT)):identity(path) for path in sorted(source_paths())}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        qualification=base.disjoint.validate_compiler(directory)
        lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(core.read_bytes())==lock['compiler_sha256']
        compiler=directory/'compiler-rebuilt-2'
        obj=compile_source(output,compiler,SOURCE.read_bytes(),name='production-exec-vectors-v1')
        inspect_object(obj)
        gate=output/'admission';gate.mkdir()
        graph=base.unified.admit_and_link(core,gate,[Path(obj['path'])],exported=EXPORT,
            expected_object_sha256=[obj['object_sha256']])
        library=graph['linked']['path']
        files={p.name:identity(p) for p in sorted(output.glob('production-exec-vectors-v1.*')) if p.is_file()}
        report.update(status='COMPILED',binding=binding,source_inputs=sources,
            compiler=identity(compiler),core_compiler=identity(core),compiler_qualification=qualification,
            object=obj,graph=graph,shared_library=identity(library),native_text_binding=text_binding(obj,library),
            stack=measure_stack(library),compile_files=files,
            gate_files={name:identity(gate/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')})
        verify(report)
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    print(json.dumps(dict(status=report['status'],object_sha256=report['object']['object_sha256'],
        required_stack_bytes=report['stack']['required_stack_bytes'],component_calls=0,
        default_runtime_adopted=False)))
    return report

def verify(report):
    assert report['schema']==SCHEMA and report['status']=='COMPILED'
    assert report['binding']==author.check()
    assert set(report['source_inputs'])=={str(path.relative_to(ROOT)) for path in source_paths()}
    for name,row in report['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((Path(report['output'])/'inputs'/name).read_bytes())==row['sha256']
    for row in (report['compiler'],report['core_compiler'],report['shared_library']):
        assert identity(row['path'])==row
    assert report['compiler_qualification']==base.disjoint.validate_compiler(Path(report['compiler']['path']).parent)
    lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert report['core_compiler']['sha256']==lock['compiler_sha256']
    obj=report['object'];raw,_,_,_=inspect_object(obj)
    assert obj['source_sha256']==report['binding']['source_sha256'] and obj['compiler_sha256']==report['compiler']['sha256']
    assert obj['empty_PATH_identical_compiles']==2
    object_path=Path(obj['path'])
    assert object_path.with_suffix('.hepta').read_bytes()==SOURCE.read_bytes()
    for generation in range(2):
        assert object_path.with_name(object_path.stem+f'.compile-{generation}.stdout').read_bytes()==raw
        assert object_path.with_name(object_path.stem+f'.compile-{generation}.stderr').read_bytes()==b''
    for row in report['compile_files'].values():assert identity(row['path'])==row
    graph=report['graph'];gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
    assert gate['admitted_object_sha256']==[obj['object_sha256']]
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15 and graph['linked']['admitted_objects_match_linked_objects'] is True
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=report['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    assert report['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert report['native_text_binding']==text_binding(obj,report['shared_library']['path'])
    assert report['stack']==measure_stack(report['shared_library']['path'])
    assert report['component_calls']==report['guest_executions']==report['actual_image_replacements']==0
    assert report['default_runtime_adopted'] is False and report['full_linux_acceptance']=='HOLD'
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output'):p.add_argument('--'+name,required=True,type=Path)
    args=p.parse_args();build(args.output,args.core_compiler,args.disjoint_compiler_dir)
if __name__=='__main__':main()
