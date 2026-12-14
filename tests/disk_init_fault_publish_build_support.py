#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build an ordinary supplied-byte fault publisher; no architecture entry is executed."""
from __future__ import annotations
import argparse,ast,json,re,shutil,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Fault-publication qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_exec_start_build_support as prior
from hia_link_views_support import abi_records
disjoint,stack=prior.disjoint,prior.stack
sha,identity,elf=prior.sha,prior.identity,prior.elf
unified,write_json=prior.unified,prior.write_json
SOURCE=ROOT/'src/disk_init_fault_publish.hepta'
ABI=ROOT/'compatibility/disk-init-fault-publish-abi.json'
EXPORT='native_disk_init_fault_publish'
SCHEMA='heptakernel.disk-init-fault-publish-native.v1'
SOURCE_SHA256='b8c099fd510fde33218c5dba184433af61a3a3b4043d53e83a663f4253ab7d79'
ABI_SHA256='447b93692ad8cad886750a276e1e244a1165d2d64fb90595f6213c7e3a232010'
FUNCTIONS=[EXPORT,'fault_publish_copy_frame','fault_publish_copy_controls','fault_publish_read_record','fault_publish_write_word']

def own_source_paths():
    return {SOURCE,ABI,Path(__file__).resolve(),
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
    raw=SOURCE.read_bytes();abi=ABI.read_bytes();c=json.loads(abi)
    assert sha(raw)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    assert c['schema']=='heptakernel.disk-init-fault-publish-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_sha256']==SOURCE_SHA256
    assert c['profile']=='hepta.hia.program.disjoint.v1' and c['export']==EXPORT
    assert c['parameters']==['readbuf','mutbuf','mutbuf'] and c['result']=='u64'
    assert c['effects']==['read','write','trap'] and c['exact_root_bytes']==[208,256,512]
    assert c['machine_argument_words']==6 and c['copy_regions']==[[32,0,176],[0,176,32]]
    assert c['record']['control_fields']==dict(cr2=176,cr3=184,cr0=192,cr4=200)
    assert c['record']['preserved_regions']==[[208,48]] and c['record']['preserved_bytes']==48
    assert c['runtime']['preserved_regions']==[[0,16],[24,488]] and c['runtime']['preserved_bytes']==504
    assert c['runtime']['phase_offset']==16 and c['runtime']['phase_value']==15
    assert c['capture']['vector_offset']==152 and c['capture']['error_offset']==160
    assert c['diagnostic']['normal_result_is_diagnostic_not_success_status'] is True
    assert c['diagnostic']['word_bits']==64 and c['diagnostic']['vector_shift_bits']==32
    assert c['shape_refusal']==-22 and c['shape_refusal_before_any_payload_read_or_write'] is True
    assert c['closed_graph']==dict(objects=1,abi_records=1,rel32_calls=0,native_gate_capacity=24)
    assert c['publication_order']==['copy_original_frame','copy_control_words','publish_phase15','form_full_u64_diagnostic']
    assert not c['imports'] and not c['privileged_operations'] and not c['address_extraction']
    assert c['prospective_runtime']['implemented'] is False
    assert (c['prospective_runtime']['fault_stack_bytes'],c['prospective_runtime']['minimum_capacity_multiple'],
            c['prospective_runtime']['additional_reserve_bytes'])==(16384,3,4096)
    for name in ('runtime_qualified','fault_stack_qualified','architecture_entry_qualified'):
        assert c[name] is False
    assert c['guest_executions']==0 and c['full_linux_acceptance']=='HOLD'
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n')
    assert re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M)==[name.encode() for name in FUNCTIONS]
    assert not re.findall(rb'^import ',raw,re.M)
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address'))
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=c)

def inspect_caller(row):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    parsed=elf(raw);section=parsed['sections']['.text']
    exports={name:r for name,r in parsed['symbols'].items() if r['info']==18 and r['section']==section['index']}
    assert set(exports)=={EXPORT}
    symbol=exports[EXPORT];assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    assert all(not r['size'] for r in parsed['sections'].values() if r['type'] in (4,9))
    records=abi_records(Path(row['path']))
    assert len(records)==1
    record=records[0]
    assert (record['name'],record['kind'],record['parameters'],record['result'],record['effects'],
            record['register_words'],record['calls'],record['contract'])==(EXPORT,2,[6,7,7],1,14,6,0,1)
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,352)
    return raw,parsed,exports,records

def text_binding(caller,library):
    raw,parsed,exports,records=inspect_caller(caller);final=elf(Path(library).read_bytes())
    section=parsed['sections']['.text'];symbol=exports[EXPORT]
    address=final['symbols'][EXPORT]['value']-symbol['value']
    assert prior.fetch.disk.block.section_bytes_at(final,address,section['size'])==section['data']
    return dict(object_sha256=sha(raw),text_base=address,text_bytes=section['size'],
        original_text_sha256=sha(section['data']),loaded_text_sha256=sha(section['data']),
        relocations=[],exports={EXPORT:dict(address=final['symbols'][EXPORT]['value'],
            object_offset=symbol['value'],bytes=symbol['size'])},abi_records=records)

def text_bindings(rows,library):
    assert set(rows)=={EXPORT}
    return {EXPORT:text_binding(rows[EXPORT],library)}

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text'];symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder)
    instructions=stack.decode(section['data'],section['address'],decoder)
    analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
    measured=analyzer.function(symbols[EXPORT]);policy=stack.load_policy()
    assert measured['return_sites']>0 and not analyzer.handoff_sites
    standalone=measured['bytes']+8
    required=standalone*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
        export_stack_bytes=measured['bytes'],with_one_call_return_bytes=standalone,
        required_stack_bytes=required,fixed_stack_bytes=65536,standalone_only=True,
        full_runtime_stack_proof_required=True,fault_entry_proof_required=True,
        actual_fault_stack_not_proved_here=True,hardware_entry_bytes_not_assumed=True,
        reachable_functions=len(analyzer.functions),critical_chain=measured['chain'])


def compile_source(output,compiler,source,*,name='fault-publish'):
    """Compile production or bounded normal-return source controls twice."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    compiler=Path(compiler).resolve()
    assert isinstance(source,bytes) and re.fullmatch(r'[a-z0-9][a-z0-9-]*',name)
    return unified.strict.compile_twice(compiler,output,name,source)

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        fault_stack_qualified=False,architecture_entry_qualified=False,privileged_operations_executed=0,
        guest_executions=0,full_linux_acceptance='HOLD')
    try:
        binding=source_binding()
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
        caller=compile_source(objects,dd/'compiler-rebuilt-2',SOURCE.read_bytes())
        paths=[caller['path']];hashes=[caller['object_sha256']]
        admission=output/'admission';admission.mkdir()
        graph=unified.admit_and_link(core,admission,list(map(Path,paths)),exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,caller=caller,
            compilers=compilers,compiler_qualification=qualification,
            graph=dict(object_paths=paths,object_sha256=hashes,**graph),native_object_count=1,
            external_provider_count=0,shared_library=identity(graph['linked']['path']),
            gate_files={n:identity(admission/n) for n in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            native_text_binding=text_bindings({EXPORT:caller},graph['linked']['path']),
            stack=measure_stack(graph['linked']['path']))
        verify(result)
    except BaseException as error:result.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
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
    assert caller['source_sha256']==sha(SOURCE.read_bytes())
    assert Path(caller['path']).with_suffix('.hepta').read_bytes()==SOURCE.read_bytes()
    assert caller['compiler_sha256']==result['compilers']['disjoint']['sha256']
    for generation in range(2):
        stdout=result['compile_files'][f'fault-publish.compile-{generation}.stdout']
        stderr=result['compile_files'][f'fault-publish.compile-{generation}.stderr']
        assert Path(stdout['path']).read_bytes()==raw and stderr['bytes']==0
    assert graph['object_paths']==[caller['path']] and graph['object_sha256']==[caller['object_sha256']]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    for row in result['compile_files'].values():assert identity(row['path'])==row
    assert result['shared_library']==identity(graph['linked']['path'])
    assert result['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert result['native_text_binding']==text_bindings({EXPORT:caller},graph['linked']['path'])
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
    assert result['native_object_count']==1 and result['external_provider_count']==0
    assert result['runtime_qualified'] is False and result['guest_executions']==0 and result['full_linux_acceptance']=='HOLD'
    assert result['fault_stack_qualified'] is False and result['architecture_entry_qualified'] is False
    assert result['privileged_operations_executed']==0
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
