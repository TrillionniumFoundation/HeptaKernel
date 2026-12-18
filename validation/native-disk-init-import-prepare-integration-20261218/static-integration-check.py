#!/usr/bin/env python3
"""Static ten-object integration; this script never executes a linked image."""
from __future__ import annotations
import argparse,hashlib,json,shutil,subprocess,sys
from pathlib import Path
ROOT=Path.cwd().resolve();sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_import_prepare_runtime_build_support as owner
import disk_init_import_prepare_build_support as component
import disk_init_bootcall_runtime_binding as bootcall
import test_disk_init_import_prepare_runtime_binding as binding_test

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--component-report',type=Path,required=True)
parser.add_argument('--component-sha256',required=True)
parser.add_argument('--source-manifest',type=Path,required=True)
parser.add_argument('--source-manifest-sha256',required=True)
parser.add_argument('--completed96-static-report',type=Path,required=True)
parser.add_argument('--output',type=Path,required=True)
args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
sha=lambda raw:hashlib.sha256(raw).hexdigest()
report=dict(schema='heptakernel.disk-init-import-prepare-static-integration.v1',status='FAIL',
    native_executions=0,guest_executions=0,privileged_executions=0,changed_image_executions=0,
    changed_images_created=0,new_static_images_created=0,full_runtime_build=False,
    qualified_predecessor_inventory_tested=False,full97_inventory_tested=False,
    runtime_qualified=False,full_linux_acceptance='HOLD')
commands=[];tools={name:Path(shutil.which(name) or '').resolve() for name in ('as','ld','nm','objcopy')}
assert all(path.is_file() for path in tools.values())
tool_ids={name:owner.identity(path) for name,path in tools.items()}

def save():
    (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')

def run(label,argv,*,pass_fds=()):
    assert argv[0] in tools,('unexpected executable',argv[0])
    command=[str(tools[argv[0]]),*[str(value) for value in argv[1:]]]
    result=subprocess.run(command,cwd=ROOT,capture_output=True,check=False,pass_fds=pass_fds)
    (output/(label+'.stdout')).write_bytes(result.stdout)
    (output/(label+'.stderr')).write_bytes(result.stderr)
    commands.append(dict(label=label,args=command,returncode=result.returncode))
    assert result.returncode==0,(label,result.stderr.decode(errors='replace'))
    return result.stdout

def plain_terminal_text(path,digest,final,expected_names):
    raw=Path(path).read_bytes();assert sha(raw)==digest;parsed=owner.object_elf(raw)
    section=parsed['sections']['.text'];assert '.hia.babi' not in parsed['sections']
    assert all(not row['size'] for row in parsed['sections'].values() if row['type'] in (4,9))
    exports={name:row for name,row in parsed['symbols'].items()
        if row['info']==18 and row['section']==section['index']}
    assert len(exports)==1 and set(exports)<=expected_names
    bases=set()
    for name,row in exports.items():
        after=final['symbols'][name]
        assert (after['info'],after['other'],after['size'])==(row['info'],row['other'],row['size'])
        assert after['section']==final['sections']['.text']['index']
        bases.add(after['value']-row['value'])
    assert len(bases)==1;address=bases.pop()
    assert owner.disk.block.section_bytes_at(final,address,section['size'])==section['data']
    return dict(path=path,object_sha256=digest,text_base=address,text_bytes=section['size'],
        original_text_sha256=sha(section['data']),loaded_text_sha256=sha(section['data']),
        exports={name:final['symbols'][name]['value'] for name in exports},relocations=[])

try:
    component_path=args.component_report.resolve();part_raw=component_path.read_bytes()
    assert sha(part_raw)==args.component_sha256
    part=json.loads(part_raw);component.verify(part)
    assert part['native_object_count']==1 and part['external_provider_count']==0
    metadata_path=args.source_manifest.resolve();metadata_raw=metadata_path.read_bytes()
    assert sha(metadata_raw)==args.source_manifest_sha256
    metadata=json.loads(metadata_raw);assert metadata['source_base_commit']=='f0665c86b066403a75f33e584107eb8c087aa03b'
    assert len(metadata['files'])==31
    source_receipts={}
    for entry in metadata['files']:
        path=ROOT/entry['path'];raw=path.read_bytes();assert len(raw)==entry['bytes'] and sha(raw)==entry['sha256']
        source_receipts[entry['path']]=owner.identity(path)
        target=output/'captured-sources'/entry['path'];target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
    assert not set(source_receipts)&set(part['source_inputs'])
    assembly=ROOT/'arch/x86_64/disk_init_boot.S';linker=ROOT/'arch/x86_64/disk_init_boot.ld'
    assert sha(assembly.read_bytes())=='f6b7ed3d7cfb9de52354be979fbdbe641915420b65049f3eab8c6f4a57de6e99'
    old_path=args.completed96_static_report.resolve();old_raw=old_path.read_bytes()
    assert sha(old_raw)=='7bb7af1bf2b5b540bcb0d62d6ed1bc8b495e0bd4e076ca904c2dd06027f94faf'
    old=json.loads(old_raw);assert old['status']=='PASS'
    assert old['original_component_objects_linked']==9 and old['native_executions']==old['guest_executions']==0
    prior_inputs=old['original_objects'];bootcall.validate_inputs(prior_inputs)
    assert len(prior_inputs['object_paths'])==9 and len(prior_inputs['callers'])==3
    assert old['bootcall_aggregate']['metadata_sha256']=='30d78508f0262a36ec4ff446ba28df564d2f1d676256573a21588a0a44fb9f06'
    device_receipt=old['component_report'];device_raw=Path(device_receipt['path']).read_bytes()
    assert len(device_raw)==device_receipt['bytes'] and sha(device_raw)==device_receipt['sha256']
    device=json.loads(device_raw);assert device['status']=='COMPILED'
    assert prior_inputs['object_paths'][-1]==device['caller']['path']
    assert prior_inputs['object_sha256'][-1]==device['caller']['object_sha256']
    paths=prior_inputs['object_paths']+[part['caller']['path']]
    hashes=prior_inputs['object_sha256']+[part['caller']['object_sha256']]
    inputs=bootcall.make_inputs(paths,hashes,prior_inputs['callers'])
    bootcall.require_extension(prior_inputs,inputs)
    assert len(paths)==len(set(paths))==10
    assert len(hashes)==10 and [row['path'] for row in inputs['callers']]==paths[5:8]
    for index,(path,digest) in enumerate(zip(paths,hashes,strict=True)):
        raw=Path(path).read_bytes();assert sha(raw)==digest
        target=output/'captured-objects'/f'{index:02d}.o';target.parent.mkdir(exist_ok=True);target.write_bytes(raw)
    frozen={str(path):owner.identity(path) for path in (assembly,linker,component_path,metadata_path,old_path,Path(__file__).resolve())}
    observer=output/'observer.o';stubs=output/'unexecuted-stubs.S';stub_object=output/'unexecuted-stubs.o'
    run('assemble-production',['as','--64','-o',observer,assembly])
    defined=set();undefined=set()
    for path in [str(observer),*paths]:
        text=run('symbols-'+str(len(commands)),['nm','-g',path]).decode()
        for line in text.splitlines():
            fields=line.split()
            if len(fields)==2 and fields[0]=='U':undefined.add(fields[1])
            elif len(fields)==3:defined.add(fields[2])
    linker_defined={'__kernel_start','__kernel_end'}
    assert all((name+' = .;') in linker.read_text() for name in linker_defined)
    missing=sorted((undefined-defined)-linker_defined)
    assert missing and set(missing)<=set(runtime.native.EXPORTS.values())
    source=['.section .text,"ax",@progbits']
    for name in missing:
        source+=['.global '+name,'.type '+name+',@function',name+':','    ud2','.size '+name+',.-'+name]
    source+=['.section .note.GNU-stack,"",@progbits',''];stubs.write_text('\n'.join(source))
    run('assemble-unexecuted-stubs',['as','--64','-o',stub_object,stubs])
    linked,image=output/'kernel.elf',output/'boot.elf'
    with owner.sealed_objects(paths,hashes) as sealed:
        run('link-static',['ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000',
            '-T',linker,'-o',linked,observer,stub_object,*sealed['paths']],pass_fds=sealed['descriptors'])
        owner.verify_originals(paths,sealed['payloads'])
        sealing=dict(objects=10,object_sha256=sealed['sha256'],seals=sealed['seals'])
    assert not run('undefined-final',['nm','-u',linked]).strip()
    run('convert-static',['objcopy','-O','elf32-i386',linked,image])
    physical=runtime.physical_binding(linked);physical32=runtime.physical_binding(image)
    symbols=physical['symbols'];other=physical32['symbols'];assert set(symbols)==set(other)
    assert (symbols['HIGH_ALIAS'],other['HIGH_ALIAS'])==(0xffff800000000000,0)
    assert {n:v for n,v in symbols.items() if n!='HIGH_ALIAS'}=={n:v for n,v in other.items() if n!='HIGH_ALIAS'}
    assert {n:v for n,v in physical.items() if n!='symbols'}=={n:v for n,v in physical32.items() if n!='symbols'}
    transport=runtime.import_prepare_binding(linked,image,symbols)
    assert [len(bytes.fromhex(transport[name])) for name in ('argument_bytes_hex','call_bytes_hex','status_guard_bytes_hex')]==[12,5,9]
    assert [len(bytes.fromhex(transport[name])) for name in ('snapshot_argument_bytes_hex','snapshot_call_bytes_hex','snapshot_status_guard_bytes_hex')]==[23,5,9]
    assert [len(bytes.fromhex(transport[name])) for name in ('import_argument_bytes_hex','import_call_bytes_hex','import_status_guard_bytes_hex')]==[35,5,9]
    assert len(runtime.call_binding(linked,image,symbols))==26
    images=[];aggregates=[];new_rows=[];device_rows=[]
    terminal_names={name for row in inputs['callers'] for name in row['imports']};assert len(terminal_names)==5
    for path in (linked,image):
        final=runtime.elf(path.read_bytes());assert final['symbols']['HIGH_ALIAS']['section']==0xfff1
        aggregate=bootcall.bind_image(inputs,final)
        assert (aggregate['object_inventory_count'],aggregate['contributing_objects'],aggregate['metadata_bytes'],
            aggregate['metadata_records'],aggregate['external_call_sites'])==(10,3,2656,8,5)
        assert [row['object_index'] for row in aggregate['metadata_blocks']]==[5,6,7]
        assert [row['offset'] for row in aggregate['metadata_blocks']]==[0,672,1664]
        assert aggregate['metadata_sha256']==old['bootcall_aggregate']['metadata_sha256']
        terminals=[plain_terminal_text(p,h,final,terminal_names) for p,h in zip(paths[:5],hashes[:5],strict=True)]
        assert {name for row in terminals for name in row['exports']}==terminal_names
        device_text=owner.base.device_prepare_text_binding({'device_prepare':device},final)
        new_text=owner.import_prepare_text_binding({'import_prepare':part},final)
        rows=[*terminals,*aggregate['callers'],device_text,new_text]
        assert [row['path'] for row in rows]==paths
        ranges=sorted((row['text_base'],row['text_base']+row['text_bytes']) for row in rows)
        assert all(left[1]<=right[0] for left,right in zip(ranges,ranges[1:]))
        images.append(dict(image=owner.identity(path),bits=final['bits'],native=rows,executed=False))
        aggregates.append(aggregate);new_rows.append(new_text);device_rows.append(device_text)
    assert [row['bits'] for row in images]==[64,32]
    assert images[0]['native']==images[1]['native'] and aggregates[0]==aggregates[1]
    assert new_rows[0]==new_rows[1] and device_rows[0]==device_rows[1]
    physical_controls=binding_test.physical_contract_controls(physical)
    # This authenticated envelope tests the reader only. It never supplies
    # qualification credit for the complete 96-object predecessor inventory.
    predecessor=old['frozen95_build_reference'];prior_raw=Path(predecessor['path']).read_bytes()
    assert len(prior_raw)==predecessor['bytes'] and sha(prior_raw)==predecessor['sha256']
    prior=json.loads(prior_raw)['native'];assert prior['linked_object_count']==95
    fixture=output/'synthetic-receipt-envelope-only';target=fixture/'device-prepare-runtime/report.json'
    target.parent.mkdir(parents=True)
    synthetic=dict(schema=owner.base.SCHEMA,status='COMPILED',output=str(target.parent),
        linked_object_count=96,object_paths=prior['object_paths']+[device['caller']['path']],
        object_sha256=prior['object_sha256']+[device['caller']['object_sha256']],fixture_only=True,
        not_a_qualified_predecessor_report=True,source_inventory_reference=predecessor)
    target.write_text(json.dumps(synthetic,sort_keys=True)+'\n')
    envelope=dict(output=str(fixture),import_prepare_predecessor_storage='sha256-bound-json-report',
        preserved_device_prepare_runtime_report=owner.identity(target))
    assert owner.read_preserved_runtime(envelope)==synthetic
    custody_controls=binding_test.custody_controls(envelope,output)
    controls=custody_controls+physical_controls;assert len(controls)==18
    assert all(row['status']=='REJECT' and row['executed'] is False for row in controls)
    component.verify(part)
    for path,row in frozen.items():assert owner.identity(path)==row
    for rel,row in source_receipts.items():assert owner.identity(ROOT/rel)==row
    for name,row in tool_ids.items():assert owner.identity(tools[name])==row
    for path,digest in zip(paths,hashes,strict=True):assert sha(Path(path).read_bytes())==digest
    (output/'captured-import-component-report.json').write_bytes(part_raw)
    (output/'captured-device-component-report.json').write_bytes(device_raw)
    (output/'captured-completed96-static-report.json').write_bytes(old_raw)
    (output/'captured-source-manifest.json').write_bytes(metadata_raw)
    report.update(status='PASS',component_report=owner.identity(component_path),
        completed96_static_reference=owner.identity(old_path),frozen95_build_reference=predecessor,
        original_component_objects_linked=10,retained_fixture_objects=9,bootcall_component_objects=8,
        device_prepare_objects=1,import_prepare_objects=1,production_assembly=owner.identity(assembly),
        unexecuted_stub_symbols=missing,unexecuted_stub_source=owner.identity(stubs),
        linked=owner.identity(linked),image=owner.identity(image),new_static_images_created=2,
        original_objects=inputs,sealed_component_inputs=sealing,complete_new_text=new_rows[0],
        complete_retained_device_text=device_rows[0],all_ten_native_texts_bound=True,
        bootcall_aggregate=aggregates[0],static_assembly_call_sites=26,transport=transport,
        physical=physical['native_import_prepare_containment'],physical_both_encodings_agree=True,
        high_alias_absolute_symbol_encoding_only_difference=True,
        synthetic_receipt_fixture_only=True,predecessor_receipt_reader_only=True,
        rejected_controls=len(controls),control_groups=dict(custody=6,physical=12),controls=controls,
        image_consistency_checks=2,image_checks=images,component_stack=part['stack'],
        source_manifest=owner.identity(metadata_path),frozen_backend_sources=source_receipts,
        frozen_backend_component_source_overlap=[],all_original_inputs_reread=True,tools=tool_ids,commands=commands)
except BaseException as error:
    report.update(error=repr(error),commands=commands);raise
finally:save()
print(json.dumps({key:report[key] for key in ('status','original_component_objects_linked',
    'rejected_controls','image_consistency_checks','native_executions','guest_executions','runtime_qualified')}))
