#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the six-object exec-start graph without a whole runtime report."""
from __future__ import annotations
import argparse,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Exec-start qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import bootstrap_hia_link_disjoint as disjoint
import bootstrap_hia_link_views as views
import disk_init_exec_fetch_build_support as fetch
import disk_init_exec_prepare_build_support as prepare
import check_disk_init_boot_stack as stack
from hia_link_views_support import abi_records
SOURCE=ROOT/'src/disk_init_exec_start.hepta'
ABI=ROOT/'compatibility/disk-init-exec-start-abi.json'
EXPORT='native_disk_init_exec_start'
PROVIDERS=(fetch.EXPORT,fetch.PARSER_EXPORT,prepare.EXPORT,*prepare.PROVIDERS)
SCHEMA='heptakernel.disk-init-exec-start-native.v1'
sha,identity,elf=fetch.sha,fetch.identity,fetch.object_elf
unified,write_json=fetch.unified,fetch.write_json
sealed_objects,verify_originals=fetch.sealed_objects,fetch.verify_originals
RETAINED_SHA256=(
 'c27b350cdd6e091556b1eddfc8bb6058ec4c258d7ccff62b4de4d436a41a274c',
 '5bb70ffee6607afa4d79c54e7fe7a347e86dfd8e36c2ce2d14bac08567100823',
 '1caa13778f93c4356212cc9a5f6f6ae56901fc787982ca1de9804a82e24c0e0e',
 'f60b9da5ce77ed2ab1ad5166ac6bc28f60fe7e77b7653006ed90becf82424113',
 '029b291ed2df971abb56e1e045a98201b01c43902851008c21b29fccdfe843ee')
CALL_TARGETS={EXPORT:[PROVIDERS[0],PROVIDERS[2]],
 PROVIDERS[0]:[PROVIDERS[1],PROVIDERS[1]],PROVIDERS[1]:[],
 PROVIDERS[2]:list(PROVIDERS[3:]),PROVIDERS[3]:[],PROVIDERS[4]:[]}

def expected_sources():
    return {PROVIDERS[0]:fetch.SOURCE.read_bytes(),
        PROVIDERS[1]:fetch.disk_exec.adapted_source('parser',fetch.PARSER.read_bytes()),
        PROVIDERS[2]:prepare.SOURCE.read_bytes(),
        PROVIDERS[3]:fetch.disk_exec.adapted_source('load',(ROOT/'src/elf64_load_metadata.hepta').read_bytes()),
        PROVIDERS[4]:(ROOT/'src/disk_init_elf_layout.hepta').read_bytes()}

def own_source_paths():
    return {SOURCE,ABI,Path(__file__).resolve(),*fetch.own_source_paths(),*prepare.own_source_paths(),
        Path(fetch.disk_exec.__file__).resolve(),ROOT/'compatibility/hia-toolchain-lock.json',*stack.source_paths()}

def source_paths():
    paths=own_source_paths()|set(disjoint.input_paths())|set(views.input_paths())|set(unified.prelink_input_paths())
    for module in tuple(sys.modules.values()):
        filename=getattr(module,'__file__',None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():paths.add(path)
    return sorted(paths)

def source_binding():
    raw=SOURCE.read_bytes();contract=json.loads(ABI.read_bytes())
    assert contract['schema']=='heptakernel.disk-init-exec-start-abi.v1'
    assert contract['source']==str(SOURCE.relative_to(ROOT)) and contract['source_sha256']==sha(raw)
    assert contract['profile']=='hepta.hia.program.disjoint.v1' and contract['export']==EXPORT
    assert contract['parameters']==['readbuf','mutbuf','mutbuf'] and contract['result']=='u32'
    assert contract['effects']==['read','write','trap'] and contract['exact_root_bytes']==[4194304,512,66792]
    assert contract['late_regions']==dict(startup=[0,152],preserved_gap=[152,1104],image=[1256,65536])
    assert contract['startup_regions']==dict(metadata=[0,32],stack_request=[32,40],stack_receipt=[72,16],load_scratch=[88,64])
    assert contract['runtime_fields']==dict(phase=16,failure=24,parser_count=64,load_count=72,image_size=160,
        entry=168,fetch_work=256,fetch_diagnostic=304)
    assert contract['call_order']==CALL_TARGETS[EXPORT] and contract['import_call_sites']==2
    assert contract['status']==dict(success=0,shape_refusal=1,fetch_refusal=2,prepare_refusal=3)
    assert contract['derived_image_prefix_max_bytes']==65536 and contract['preserved_gap_bytes']==1104
    for name in ('root_contains_active_stack','request_relocation','pt_load_permission_change',
                 'privileged_operations','failure_rollback'):
        assert contract[name] is False
    for name in ('readonly_disk','outer_shape_checks_before_calls_or_writes',
                 'zero_fetch_diagnostic_still_refuses','original_provider_objects_required_byte_identical'):
        assert contract[name] is True
    assert contract['scope']==dict(ordinary_component=True,actual_runtime_stack_proof_required=True,
        standalone_stack_measurement_is_not_runtime_qualification=True,guest_executions=0,
        full_linux_acceptance='HOLD',execve_qualified=False)
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n')
    functions=re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M)
    assert len(functions)==len(set(functions))==8
    assert set(functions)=={name.encode() for name in (EXPORT,'exec_start_shape','exec_start_fetch_failure',
        'exec_start_prepare','exec_start_prepare_prefix','exec_start_finish','exec_start_read_word','exec_start_write_word')}
    assert re.findall(rb'^import ([A-Za-z_0-9]+)\(',raw,re.M)==[n.encode() for n in CALL_TARGETS[EXPORT]]
    assert raw.count(b'"function":"'+PROVIDERS[0].encode()+b'"')==1
    assert raw.count(b'"function":"'+PROVIDERS[2].encode()+b'"')==1
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=contract)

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
        assert fetch.disk.block.section_bytes_at(final,address,len(wanted))==wanted
        intervals.append((address,address+len(wanted)))
        result[name]=dict(object_sha256=sha(raw),text_base=address,text_bytes=len(wanted),
            original_text_sha256=sha(section['data']),loaded_text_sha256=sha(wanted),relocations=calls)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    return result

def retained_components(fetch_report,prepare_report):
    receipts=[];providers={};wanted=expected_sources()
    expected=(('heptakernel.disk-init-exec-fetch-native.v1',(2,3,2),PROVIDERS[:2]),
              ('heptakernel.disk-init-exec-prepare-runtime-caller.v1',(3,5,2),PROVIDERS[2:]))
    for path,(schema,counts,names) in zip((fetch_report,prepare_report),expected,strict=True):
        path=Path(path).resolve();report=json.loads(path.read_bytes())
        assert report['schema']==schema and report['status']=='COMPILED'
        graph=report['graph'];gate=graph['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(*counts,24,0)
        assert gate['admitted_object_sha256']==graph['object_sha256']
        assert len(graph['object_paths'])==len(graph['object_sha256'])==counts[0]
        for filename,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
            row=report['gate_files'][filename];assert identity(row['path'])==row and row['sha256']==gate[field]
        assert identity(report['shared_library']['path'])==report['shared_library']
        assert report['shared_library']['sha256']==graph['linked']['shared_sha256']
        selected={}
        for object_path,digest in zip(graph['object_paths'],graph['object_sha256'],strict=True):
            object_path=Path(object_path);raw=object_path.read_bytes();assert sha(raw)==digest
            records=abi_records(object_path);exports=[r['name'] for r in records if r['kind']==2]
            assert len(exports)==1 and exports[0] in names
            name=exports[0];assert name not in providers and name not in selected
            source=object_path.with_suffix('.hepta');assert source.read_bytes()==wanted[name]
            assert digest==RETAINED_SHA256[PROVIDERS.index(name)]
            selected[name]=dict(path=str(object_path),object_sha256=digest)
            providers[name]=dict(object=identity(object_path),source=identity(source),records=records)
        assert set(selected)==set(names)
        text_bindings(selected,report['shared_library']['path'])
        receipts.append(identity(path))
    assert set(providers)==set(PROVIDERS)
    return dict(component_reports=receipts,providers=providers,complete_provider_objects_preserved=True)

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

def build(output,*,fetch_report,prepare_report,core_compiler,views_compiler_dir,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        guest_executions=0,full_linux_acceptance='HOLD')
    try:
        binding=source_binding();retained=retained_components(fetch_report,prepare_report)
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
        caller=unified.strict.compile_twice(dd/'compiler-rebuilt-2',objects,'exec-start',SOURCE.read_bytes())
        providers={}
        for name in PROVIDERS:
            old=retained['providers'][name];profile='disjoint' if name in (PROVIDERS[0],PROVIDERS[2]) else 'views'
            row=unified.strict.compile_twice(Path(compilers[profile]['path']),objects,name,Path(old['source']['path']).read_bytes())
            assert Path(row['path']).read_bytes()==Path(old['object']['path']).read_bytes()
            providers[name]=row
        rows=[caller]+[providers[n] for n in PROVIDERS]
        paths=[r['path'] for r in rows];hashes=[r['object_sha256'] for r in rows]
        admission=output/'admission';admission.mkdir()
        graph=unified.admit_and_link(core,admission,list(map(Path,paths)),exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',binding=binding,retained=retained,source_inputs=inputs,caller=caller,providers=providers,
            compilers=compilers,compiler_qualifications=qualifications,
            graph=dict(object_paths=paths,object_sha256=hashes,**graph),
            native_object_count=6,retained_provider_count=5,original_provider_objects_byte_identical=True,
            shared_library=identity(graph['linked']['path']),
            gate_files={n:identity(admission/n) for n in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            native_text_binding=text_bindings({EXPORT:caller,**providers},graph['linked']['path']),
            stack=measure_stack(graph['linked']['path']))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    old=result['retained'];assert old==retained_components(*(r['path'] for r in old['component_reports']))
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
    caller,graph=result['caller'],result['graph']
    rows={'exec-start':caller,**result['providers']};wanted=expected_sources()
    for name,row in rows.items():
        raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
        assert row['empty_PATH_identical_compiles']==2
        text=elf(raw)['sections']['.text']['data']
        assert (len(text),sha(text))==(row['text_bytes'],row['text_sha256'])
        assert abi_records(Path(row['path']))==row['abi']
        expected=SOURCE.read_bytes() if name=='exec-start' else wanted[name]
        assert row['source_sha256']==sha(expected)
        assert Path(row['path']).with_suffix('.hepta').read_bytes()==expected
        profile='disjoint' if name in ('exec-start',PROVIDERS[0],PROVIDERS[2]) else 'views'
        assert row['compiler_sha256']==result['compilers'][profile]['sha256']
        if name!='exec-start':
            assert raw==Path(old['providers'][name]['object']['path']).read_bytes()
        for generation in range(2):
            stdout=result['compile_files'][f'{name}.compile-{generation}.stdout']
            stderr=result['compile_files'][f'{name}.compile-{generation}.stderr']
            assert Path(stdout['path']).read_bytes()==raw and stderr['bytes']==0
    expected_rows=[caller]+[result['providers'][n] for n in PROVIDERS]
    assert graph['object_paths']==[r['path'] for r in expected_rows]
    assert graph['object_sha256']==[r['object_sha256'] for r in expected_rows]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(6,11,6,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    for row in result['compile_files'].values():assert identity(row['path'])==row
    assert result['shared_library']==identity(graph['linked']['path'])
    assert result['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert result['native_text_binding']==text_bindings({EXPORT:caller,**result['providers']},graph['linked']['path'])
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
    assert result['native_object_count']==6 and result['retained_provider_count']==5
    assert result['original_provider_objects_byte_identical'] is True
    assert result['runtime_qualified'] is False and result['guest_executions']==0 and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('fetch-report','prepare-report','core-compiler','views-compiler-dir','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    result=build(args.output,fetch_report=args.fetch_report,prepare_report=args.prepare_report,
        core_compiler=args.core_compiler,views_compiler_dir=args.views_compiler_dir,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],objects=result['native_object_count'],
        caller_text_bytes=result['caller']['text_bytes'],standalone_required_stack_bytes=result['stack']['required_stack_bytes'])))

if __name__=='__main__':main()
