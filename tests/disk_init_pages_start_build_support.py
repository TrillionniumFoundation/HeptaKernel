#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the pages-start coordinator with the complete unchanged ELF-pages and fill owners."""
from __future__ import annotations
import argparse,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Pages-start qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_exec_start_build_support as prior
import disk_init_elf_pages_support as elf_pages
from hia_link_views_support import abi_records
views,disjoint,stack=prior.views,prior.disjoint,prior.stack
sha,identity,elf=prior.sha,prior.identity,prior.elf
unified,write_json=prior.unified,prior.write_json
SOURCE=ROOT/'src/disk_init_pages_start.hepta'
ABI=ROOT/'compatibility/disk-init-pages-start-abi.json'
PROVIDER_SOURCE=elf_pages.SOURCE
FILL_SOURCE=elf_pages.FILL_SOURCE
EXPORT='native_disk_init_pages_start'
PROVIDER=elf_pages.EXPORT
PLAN=elf_pages.PLAN_EXPORT
FILL=elf_pages.FILL_EXPORT
PROVIDERS=(PROVIDER,FILL)
OBJECT_EXPORTS={EXPORT:[EXPORT],PROVIDER:[PLAN,PROVIDER],FILL:[FILL]}
CALL_TARGETS={EXPORT:[PROVIDER],PROVIDER:[FILL]*5,FILL:[]}
SCHEMA='heptakernel.disk-init-pages-start-native.v1'

def provider_source(name):
    assert name in PROVIDERS
    return PROVIDER_SOURCE.read_bytes() if name==PROVIDER else elf_pages.baseline.adapted_source('fill',FILL_SOURCE.read_bytes())

def own_source_paths():
    return {SOURCE,ABI,Path(__file__).resolve(),ROOT/'compatibility/hia-toolchain-lock.json',
        *elf_pages.source_paths(),*stack.source_paths()}

def source_paths():
    paths=own_source_paths()|set(disjoint.input_paths())|set(views.input_paths())|set(unified.prelink_input_paths())
    for module in tuple(sys.modules.values()):
        name=getattr(module,'__file__',None)
        if name:
            path=Path(name).resolve()
            if path.is_relative_to(ROOT) and path.is_file():paths.add(path)
    return sorted(paths)

def source_binding():
    raw=SOURCE.read_bytes();c=json.loads(ABI.read_bytes())
    assert c['schema']=='heptakernel.disk-init-pages-start-abi.v1'
    assert c['source']==str(SOURCE.relative_to(ROOT)) and c['source_sha256']==sha(raw)
    assert c['profile']=='hepta.hia.program.disjoint.v1' and c['export']==EXPORT
    assert c['parameters']==['mutbuf','mutbuf','mutbuf'] and c['result']=='u64'
    assert c['effects']==['read','write','trap'] and c['exact_root_bytes']==[512,66792,20480]
    assert c['late_regions']==dict(work=[160,488],elf_pages_state=[752,16],envelope=[1216,65576],file=[1256,65536])
    assert c['runtime_fields']==dict(phase=16,plan_calls=80,fill_calls=88,file_size=160,page_index=208)
    assert c['counter_fields']==dict(calls=752,status=760)
    assert c['summary_copies']==[[624,80],[632,88],[616,208]]
    assert c['phase_before_provider']==8 and c['provider']==PROVIDER
    assert c['provider_root_bytes']==['40 + file_size',20480,488]
    assert c['provider_result']=='u32 zero-extended to u64 without remapping'
    assert (c['maximum_file_size'],c['envelope_header_bytes'],c['shape_refusal'],c['oversized_file_refusal'])==(65536,40,-22,-22)
    assert c['counter_increment']=='u64 wrap immediately before provider'
    assert c['closed_graph']==dict(objects=3,abi_records=6,rel32_calls=6,native_gate_capacity=24)
    expected_providers={
        PROVIDER:dict(source=str(PROVIDER_SOURCE.relative_to(ROOT)),source_sha256=sha(PROVIDER_SOURCE.read_bytes()),
            profile='hepta.hia.program.disjoint.v1',exports=[PLAN,PROVIDER]),
        FILL:dict(source=str(FILL_SOURCE.relative_to(ROOT)),source_sha256=sha(FILL_SOURCE.read_bytes()),
            adapted_source_sha256=sha(provider_source(FILL)),profile='hepta.hia.program.link-views.v1',exports=[FILL])}
    assert c['providers']==expected_providers
    assert expected_providers[PROVIDER]['source_sha256']=='1dedd05b6d9c6d1cf7521f8f307ff9453361073baad97902c7dcbae1eeec6ea0'
    assert expected_providers[FILL]['adapted_source_sha256']=='97499a1f3e5797552f4c839bc134e2131d41c6b58fd25367f2a7a7c76b939eb0'
    for name in ('shape_and_oversized_file_refusal_before_any_write',
                 'oversized_file_is_outside_admitted_exec_start_contract','bounded_short_files_reach_original_provider',
                 'summary_published_on_all_provider_returns','previous_status_preserved_until_provider_returns',
                 'no_outer_zeroing_or_rollback','original_provider_objects_unchanged','loader_alias_ownership_bound_by_runtime'):
        assert c[name] is True
    assert c['root_contains_active_stack'] is False and c['privileged_operations'] is False
    assert c['runtime_qualified'] is False and c['guest_executions']==0 and c['full_linux_acceptance']=='HOLD'
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n')
    assert re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M)==[EXPORT.encode(),b'pages_start_shape',
        b'pages_start_prefix',b'pages_start_finish',b'pages_start_read_word',b'pages_start_write_word']
    assert re.findall(rb'^import ([A-Za-z_0-9]+)\(',raw,re.M)==[PROVIDER.encode()]
    assert raw.count(b'"function":"'+PROVIDER.encode()+b'"')==1
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address'))
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=c,original_pages=elf_pages.binding(),
        provider_sources=expected_providers)

def text_bindings(rows,library):
    final=elf(Path(library).read_bytes());result={};intervals=[]
    for name,row in rows.items():
        raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
        parsed=elf(raw);section=parsed['sections']['.text']
        exports={n:v for n,v in parsed['symbols'].items() if v['info']==18 and v['section']==section['index']}
        assert set(exports)==set(OBJECT_EXPORTS[name])
        address=final['symbols'][name]['value']-exports[name]['value']
        assert all(final['symbols'][symbol]['value']==address+row['value'] for symbol,row in exports.items())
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
            exports={symbol:final['symbols'][symbol]['value'] for symbol in OBJECT_EXPORTS[name]},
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
        reachable_functions=len(analyzer.functions),critical_chain=measured['chain'])


def build(output,*,core_compiler,views_compiler_dir,disjoint_compiler_dir):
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
        vd,dd=Path(views_compiler_dir).resolve(),Path(disjoint_compiler_dir).resolve()
        qualifications=dict(views=views.validate_compiler(vd),disjoint=disjoint.validate_compiler(dd))
        compilers=dict(core=identity(core),views=identity(vd/'compiler-rebuilt-2'),disjoint=identity(dd/'compiler-rebuilt-2'))
        objects=output/'objects';objects.mkdir()
        caller=unified.strict.compile_twice(dd/'compiler-rebuilt-2',objects,'pages-start',SOURCE.read_bytes())
        providers={name:unified.strict.compile_twice((dd if name==PROVIDER else vd)/'compiler-rebuilt-2',
            objects,name,provider_source(name)) for name in PROVIDERS}
        rows=[caller,*providers.values()];paths=[r['path'] for r in rows];hashes=[r['object_sha256'] for r in rows]
        admission=output/'admission';admission.mkdir()
        graph=unified.admit_and_link(core,admission,list(map(Path,paths)),exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,caller=caller,providers=providers,
            compilers=compilers,compiler_qualifications=qualifications,
            graph=dict(object_paths=paths,object_sha256=hashes,**graph),
            native_object_count=3,original_provider_count=2,
            shared_library=identity(graph['linked']['path']),
            gate_files={n:identity(admission/n) for n in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            native_text_binding=text_bindings({EXPORT:caller,**providers},graph['linked']['path']),
            stack=measure_stack(graph['linked']['path']))
        verify(result)
    except BaseException as error:result.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    assert {str(p.relative_to(ROOT)) for p in own_source_paths()}<=set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((Path(result['output'])/'inputs'/name).read_bytes())==row['sha256']
    for row in result['compilers'].values():assert identity(row['path'])==row
    lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert result['compilers']['core']['sha256']==lock['compiler_sha256']
    assert result['compiler_qualifications']==dict(
        views=views.validate_compiler(Path(result['compilers']['views']['path']).parent),
        disjoint=disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent))
    caller,graph,providers=result['caller'],result['graph'],result['providers']
    assert set(providers)==set(PROVIDERS)
    native_rows=[('pages-start',caller,SOURCE.read_bytes(),'disjoint')]+[
        (name,providers[name],provider_source(name),'disjoint' if name==PROVIDER else 'views') for name in PROVIDERS]
    for name,row,source,profile in native_rows:
        raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
        assert row['empty_PATH_identical_compiles']==2
        text=elf(raw)['sections']['.text']['data']
        assert (len(text),sha(text))==(row['text_bytes'],row['text_sha256'])
        assert abi_records(Path(row['path']))==row['abi']
        assert row['source_sha256']==sha(source)
        assert Path(row['path']).with_suffix('.hepta').read_bytes()==source
        assert row['compiler_sha256']==result['compilers'][profile]['sha256']
        for generation in range(2):
            stdout=result['compile_files'][f'{name}.compile-{generation}.stdout']
            stderr=result['compile_files'][f'{name}.compile-{generation}.stderr']
            assert Path(stdout['path']).read_bytes()==raw and stderr['bytes']==0
    rows=[caller,*[providers[name] for name in PROVIDERS]]
    assert graph['object_paths']==[r['path'] for r in rows] and graph['object_sha256']==[r['object_sha256'] for r in rows]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(3,6,6,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    for row in result['compile_files'].values():assert identity(row['path'])==row
    assert result['shared_library']==identity(graph['linked']['path'])
    assert result['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert result['native_text_binding']==text_bindings({EXPORT:caller,**providers},graph['linked']['path'])
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
    assert result['native_object_count']==3 and result['original_provider_count']==2
    assert result['runtime_qualified'] is False and result['guest_executions']==0 and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','views-compiler-dir','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    result=build(args.output,core_compiler=args.core_compiler,views_compiler_dir=args.views_compiler_dir,
        disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],objects=result['native_object_count'],
        caller_text_bytes=result['caller']['text_bytes'],standalone_required_stack_bytes=result['stack']['required_stack_bytes'])))
if __name__=='__main__':main()
