#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the import-start coordinator with the complete unchanged ext2 import owner."""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_exec_start_build_support as prior
import bootstrap_hia_link_subviews as subviews
import bootstrap_hia_compact as compact
from hia_link_views_support import abi_records
disjoint,stack=prior.disjoint,prior.stack
sha,identity,elf=prior.sha,prior.identity,prior.elf
unified,write_json=prior.unified,prior.write_json
SOURCE=ROOT/'src/disk_init_import_start.hepta'
ABI=ROOT/'compatibility/disk-init-import-start-abi.json'
PROVIDER_SOURCE=ROOT/'src/ext2_vfs_import.hepta'
EXPORT='native_disk_init_import_start'
PROVIDER='ext2_vfs_import'
PROVIDERS=(PROVIDER,)
CALL_TARGETS={EXPORT:[PROVIDER],PROVIDER:[]}
SCHEMA='heptakernel.disk-init-import-start-native.v1'

def own_source_paths():
    return {SOURCE,ABI,PROVIDER_SOURCE,ROOT/'compatibility/ext2-vfs-import-abi.json',
        Path(__file__).resolve(),ROOT/'compatibility/hia-toolchain-lock.json',compact.LOCK,*stack.source_paths()}

def source_paths():
    paths=own_source_paths()|set(compact.input_paths())|set(subviews.input_paths())|set(unified.prelink_input_paths())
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
    raw=SOURCE.read_bytes();c=json.loads(ABI.read_bytes())
    assert c['schema']=='heptakernel.disk-init-import-start-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_sha256']==sha(raw)
    assert c['profile']=='hepta.hia.program.compact.v1' and c['export']==EXPORT
    assert c['parameters']==['readbuf','readbuf','mutbuf'] and c['result']=='u64'
    assert c['effects']==['read','write','trap'] and c['exact_root_bytes']==[4194304,107,184240]
    assert c['startup_region']==dict(base='boot_request',end='boot_stack',bytes=184240)
    assert c['startup_fields']==dict(phase=48,import_calls=88)
    assert c['provider_state_view']==dict(offset=74128,bytes=9024)
    assert c['provider']==PROVIDER and c['provider_source']==str(PROVIDER_SOURCE.relative_to(ROOT))
    assert c['provider_source_sha256']==sha(PROVIDER_SOURCE.read_bytes())=='63811423240006faa71a8116b81e0e918575970f61d03e4e7f01300de1e71ea7'
    assert c['provider_parameters']==['readbuf','readbuf','mutbuf']
    assert c['provider_result']=='full u64 preserved without truncation or remapping'
    assert c['phase_before_provider']==4 and c['counter_increment']=='u64 wrap immediately before provider'
    assert c['shape_refusal']==-22 and c['fixed_boot_request_bytes']==107
    assert c['closed_graph']==dict(objects=2,abi_records=3,rel32_calls=1,native_gate_capacity=24)
    assert c['caller_compact_stack_profile']==dict(private_parameter_limit=4,
        block_parameter_limit=4,call_argument_limit=4,private_result_limit=1,
        private_results='scalar only',call_scratch_bytes=80,export_result_scratch_bytes=16,
        original_provider_compiler_unchanged=True)
    for name in ('general_import_request_contract_unchanged','shape_refusal_before_any_write',
        'image_unchanged','request_unchanged','startup_outside_state_phase_and_count_unchanged',
        'provider_effects_preserved_on_refusal','no_outer_zeroing_or_rollback','original_provider_body_unchanged'):
        assert c[name] is True
    assert c['root_contains_active_stack'] is False and c['privileged_operations'] is False
    assert c['runtime_qualified'] is False and c['guest_executions']==0 and c['full_linux_acceptance']=='HOLD'
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.compact.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n')
    assert re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M)==[EXPORT.encode(),b'import_start_admit_and_publish',b'import_start_read_word',b'import_start_write_word']
    assert re.findall(rb'^import ([A-Za-z_0-9]+)\(',raw,re.M)==[PROVIDER.encode()]
    assert raw.count(b'"function":"'+PROVIDER.encode()+b'"')==1
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address'))
    original=PROVIDER_SOURCE.read_bytes()
    assert original.startswith(b'hia-asm.v1 hepta.hia.program.subviews.v1 selfhost_elf\nexports(ext2_vfs_import)\n')
    assert not re.findall(rb'^import ',original,re.M)
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=c,provider_source=identity(PROVIDER_SOURCE))

def text_bindings(rows,library):
    final=elf(Path(library).read_bytes());result={};intervals=[]
    for name,row in rows.items():
        raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
        parsed=elf(raw);section=parsed['sections']['.text']
        exports={n:v for n,v in parsed['symbols'].items() if v['info']==18 and v['section']==section['index']}
        assert set(exports)=={name}
        address=final['symbols'][name]['value']-exports[name]['value']
        wanted=bytearray(section['data']);calls=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
        assert relocation['size']==24*len(CALL_TARGETS[name])
        assert all(not v['size'] or n=='.rela.text' for n,v in parsed['sections'].items() if v['type'] in (4,9))
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(wanted)
            assert wanted[offset-1]==0xe8 and wanted[offset:offset+4]==bytes(4)
            target=parsed['records'][info>>32]['name'];assert target in CALL_TARGETS[name]
            destination=final['symbols'][target]['value'];displacement=destination+addend-address-offset
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',wanted,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=destination,displacement=displacement))
        assert [row['target'] for row in calls]==CALL_TARGETS[name]
        assert prior.fetch.disk.block.section_bytes_at(final,address,len(wanted))==wanted
        intervals.append((address,address+len(wanted)))
        result[name]=dict(object_sha256=sha(raw),text_base=address,text_bytes=len(wanted),
            original_text_sha256=sha(section['data']),loaded_text_sha256=sha(wanted),relocations=calls)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    return result


def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text'];symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder)
    instructions=stack.decode(section['data'],section['address'],decoder)
    analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
    measured=analyzer.function(symbols[EXPORT]);policy=stack.load_policy()
    boot=measured['bytes']+8
    required=boot*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
        export_stack_bytes=measured['bytes'],with_one_boot_call_return_bytes=boot,
        required_stack_bytes=required,fixed_stack_bytes=65536,full_runtime_stack_proof_required=True,
        reachable_functions=len(analyzer.functions),critical_chain=measured['chain'],
        function_bounds=[analyzer.functions[key] for key in sorted(analyzer.functions)])


def build(output,*,core_compiler,subviews_compiler_dir,compact_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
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
        vd,dd=Path(subviews_compiler_dir).resolve(),Path(compact_compiler_dir).resolve()
        qualifications=dict(subviews=subviews.validate_compiler(vd),compact=compact.validate_compiler(dd))
        compilers=dict(core=identity(core),subviews=identity(vd/'compiler-rebuilt-2'),compact=identity(dd/'compiler-rebuilt-2'))
        objects=output/'objects';objects.mkdir()
        caller=unified.strict.compile_twice(dd/'compiler-rebuilt-2',objects,'import-start',SOURCE.read_bytes())
        provider=unified.strict.compile_twice(vd/'compiler-rebuilt-2',objects,PROVIDER,PROVIDER_SOURCE.read_bytes())
        rows=[caller,provider];paths=[r['path'] for r in rows];hashes=[r['object_sha256'] for r in rows]
        admission=output/'admission';admission.mkdir()
        graph=unified.admit_and_link(core,admission,list(map(Path,paths)),exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,caller=caller,providers={PROVIDER:provider},
            compilers=compilers,compiler_qualifications=qualifications,
            graph=dict(object_paths=paths,object_sha256=hashes,**graph),
            native_object_count=2,original_provider_count=1,
            shared_library=identity(graph['linked']['path']),
            gate_files={n:identity(admission/n) for n in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            native_text_binding=text_bindings({EXPORT:caller,PROVIDER:provider},graph['linked']['path']),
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
    assert set(result['compilers'])=={'core','subviews','compact'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert result['compilers']['core']['sha256']==lock['compiler_sha256']
    assert result['compiler_qualifications']==dict(
        subviews=subviews.validate_compiler(Path(result['compilers']['subviews']['path']).parent),
        compact=compact.validate_compiler(Path(result['compilers']['compact']['path']).parent))
    caller,graph=result['caller'],result['graph'];provider=result['providers'][PROVIDER]
    assert set(result['providers'])=={PROVIDER}
    for name,row,source,profile in (('import-start',caller,SOURCE,'compact'),(PROVIDER,provider,PROVIDER_SOURCE,'subviews')):
        raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
        assert row['empty_PATH_identical_compiles']==2
        text=elf(raw)['sections']['.text']['data']
        assert (len(text),sha(text))==(row['text_bytes'],row['text_sha256'])
        assert abi_records(Path(row['path']))==row['abi']
        assert row['source_sha256']==sha(source.read_bytes())
        assert Path(row['path']).with_suffix('.hepta').read_bytes()==source.read_bytes()
        assert row['compiler_sha256']==result['compilers'][profile]['sha256']
        for generation in range(2):
            stdout=result['compile_files'][f'{name}.compile-{generation}.stdout']
            stderr=result['compile_files'][f'{name}.compile-{generation}.stderr']
            assert Path(stdout['path']).read_bytes()==raw and stderr['bytes']==0
    rows=[caller,provider]
    assert graph['object_paths']==[r['path'] for r in rows] and graph['object_sha256']==[r['object_sha256'] for r in rows]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,3,1,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    for row in result['compile_files'].values():assert identity(row['path'])==row
    assert result['shared_library']==identity(graph['linked']['path'])
    assert result['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert result['native_text_binding']==text_bindings({EXPORT:caller,PROVIDER:provider},graph['linked']['path'])
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536, result['stack']
    assert result['native_object_count']==2 and result['original_provider_count']==1
    assert result['runtime_qualified'] is False and result['guest_executions']==0 and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','subviews-compiler-dir','compact-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    result=build(args.output,core_compiler=args.core_compiler,subviews_compiler_dir=args.subviews_compiler_dir,
        compact_compiler_dir=args.compact_compiler_dir)
    print(json.dumps(dict(status=result['status'],objects=result['native_object_count'],
        caller_text_bytes=result['caller']['text_bytes'],standalone_required_stack_bytes=result['stack']['required_stack_bytes'])))
if __name__=='__main__':main()
