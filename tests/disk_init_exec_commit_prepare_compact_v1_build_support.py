#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict separate compact ordinary preparation graph; frozen parent retained."""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_exec_commit_prepare_v1_build_support as frozen
import author_disk_init_exec_commit_prepare_compact_v1 as author
from hia_link_views_support import abi_records
prior=frozen.prior
fd,sha,identity,elf,stack=frozen.fd,frozen.sha,frozen.identity,frozen.elf,frozen.stack
write_json,compile_source,unified=frozen.write_json,frozen.compile_source,frozen.unified
SOURCE=ROOT/'src/disk_init_exec_commit_prepare_compact_v1.hepta'
ABI=ROOT/'compatibility/disk-init-exec-commit-prepare-compact-v1-abi.json'
DOC=ROOT/'docs/disk-init-exec-commit-prepare-compact-v1.md'
FRAME,NONBLOCK=frozen.FRAME,frozen.NONBLOCK
EXPORT=author.EXPORT;EXPORTS=(EXPORT,)
SCHEMA='heptakernel.disk-init-exec-commit-prepare-compact-native.v1'
ROLES=frozen.ROLES
RECORDS=json.loads(json.dumps(frozen.RECORDS))
assert RECORDS['caller'][0][0]==frozen.EXPORT
RECORDS['caller'][0][0]=EXPORT
NEW_FILES=(SOURCE,ABI,DOC,Path(__file__).resolve(),Path(author.__file__).resolve())
def source_paths():
    paths=set(frozen.source_paths())|set(NEW_FILES)
    pending=list(p for p in paths if p.suffix=='.py');seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file();seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[x.name for x in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:names=[node.module]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted(paths|seen)
def source_binding():
    raw=SOURCE.read_bytes();contract=json.loads(ABI.read_bytes())
    assert raw==author.generate().encode() and contract==author.contract(raw)
    parent=frozen.source_binding();original=frozen.SOURCE.read_bytes()
    functions=lambda b:re.findall(rb'(?m)^fn [\s\S]*?^end$',b)
    assert len(functions(raw))==27 and functions(raw)[5:]==functions(original)[1:]
    assert sha(original)==author.FROZEN
    assert contract['parameters']==['readbuf','readbuf','mutbuf']
    assert contract['machine_argument_words']==6 and contract['exact_root_bytes']==[160,122880,390704]
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address',b'mmio.',b'atomic.'))
    expected=[r[0] for r in RECORDS['caller'] if r[1]==1]
    assert re.findall(rb'^import ([A-Za-z_0-9]+)\(',raw,re.M)==[n.encode() for n in expected]
    assert all(raw.count(('"function":"'+name+'"').encode())==1 for name in expected)
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=contract,
      frozen_parent=parent,unchanged_parent_helper_functions=22)

def inspect_object(row,role):
    """Inspect ordinary original objects and separately compiled normal-return controls."""
    assert role in ROLES
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items()
        if value['info']==18 and value['section']==section['index']}
    assert set(exports)=={r[0] for r in RECORDS[role] if r[1]==2}
    for symbol in exports.values():
        assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    records=abi_records(Path(row['path']));assert records==row['abi']
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],
        r['register_words'],r['calls'],r['contract']] for r in records]==RECORDS[role]
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,32+320*len(records))
    assert metadata['data'][:8]==b'HIALVW01'
    imports={r['name']:r['calls'] for r in records if r['kind']==1};counts=dict.fromkeys(imports,0)
    relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
    assert relocation['size']==24*sum(imports.values())
    assert all(not value['size'] or name=='.rela.text'
        for name,value in parsed['sections'].items() if value['type'] in (4,9))
    for at in range(0,relocation['size'],24):
        offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
        assert info&0xffffffff==4 and addend==-4
        target=parsed['records'][info>>32]['name'];assert target in imports
        assert 1<=offset and offset+4<=section['size']
        assert section['data'][offset-1:offset+4]==b'\xe8'+bytes(4)
        counts[target]+=1
    assert counts==imports
    return raw,parsed,exports,records


def text_bindings(objects,library):
    assert set(objects)==set(ROLES)
    final=elf(Path(library).read_bytes());result={};intervals=[];metadata=bytearray()
    for role in ROLES:
        row=objects[role]
        raw,parsed,exports,records=inspect_object(row,role)
        section=parsed['sections']['.text']
        bases={final['symbols'][name]['value']-symbol['value'] for name,symbol in exports.items()}
        assert len(bases)==1
        base=bases.pop();wanted=bytearray(section['data']);calls=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            target=parsed['records'][info>>32]['name'];address=final['symbols'][target]['value']
            displacement=address+addend-base-offset
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',wanted,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=address,displacement=displacement))
        assert fd.prior.fetch.disk.block.section_bytes_at(final,base,len(wanted))==wanted
        intervals.append((base,base+len(wanted)))
        result[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(wanted),
            original_text_sha256=sha(section['data']),loaded_text_sha256=sha(wanted),relocations=calls,
            exports={name:dict(address=final['symbols'][name]['value'],object_offset=symbol['value'],
                bytes=symbol['size']) for name,symbol in exports.items()},abi_records=records)
        original_metadata=parsed['sections']['.hia.abi']
        metadata.extend(bytes((-len(metadata))%original_metadata['alignment']))
        metadata.extend(original_metadata['data'])
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    final_metadata=final['sections']['.hia.abi']
    assert (final_metadata['type'],final_metadata['flags'],final_metadata['alignment'])==(1,0,8)
    assert final_metadata['data']==metadata and len(metadata)==9984
    return dict(objects=result,complete_text_intervals_disjoint=True,
        complete_packet_export_bound_to_whole_caller=True,complete_supplied_provider_texts_bound=True,
        metadata=dict(bytes=len(metadata),sha256=sha(metadata),object_order=list(ROLES),
            alignment=8,exact_complete_sections_concatenated=True),
        all_seventeen_native_import_relocations_bound=True,mixed_privileged_prelink_claim=False)


def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text'];symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy()
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    instructions=stack.decode(section['data'],section['address'],decoder);measured={}
    for name in EXPORTS:
        analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
        bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
        complete=bound['bytes']+8;required=3*complete+4096
        assert required<=65536
        measured[name]=dict(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
            required_stack_bytes=required,reachable_functions=len(analyzer.functions),critical_chain=bound['chain'])
    worst=max(EXPORTS,key=lambda name:measured[name]['required_stack_bytes'])
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
        exports=measured,maximum_export=worst,required_stack_bytes=measured[worst]['required_stack_bytes'],
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        standalone_only=True,complete_transitive_providers_analyzed=True,
        private_combined_validation_and_nonblock_included=True,full_runtime_callback_stack_proof_required=True,
        actual_syscall_stack_not_proved_here=True)


def copied_object(row,directory):
    directory.mkdir(parents=True,exist_ok=False);source=Path(row['path'])
    for path in source.parent.glob(source.stem+'.*'):
        if path.is_file():shutil.copyfile(path,directory/path.name)
    return dict(row,path=str(directory/source.name))


def build(output,prepare_report,reuse_compiled=None):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),component_calls=0,guest_executions=0,
      actual_image_replacements=0,default_runtime_adopted=False,full_linux_acceptance='HOLD')
    try:
        binding=source_binding();inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        prepare_report=Path(prepare_report).resolve();pb=frozen.verify(json.loads(prepare_report.read_bytes()))
        compiler=Path(pb['compilers']['disjoint']['path']);core=Path(pb['compilers']['core']['path'])
        objects={};directory=output/'objects';directory.mkdir()
        if reuse_compiled:
            reused=json.loads(Path(reuse_compiled).read_bytes());row=reused['objects']['prepare']
            assert row['source_sha256']==sha(SOURCE.read_bytes())
            assert row['compiler_sha256']==identity(compiler)['sha256'] and row['empty_PATH_identical_compiles']==2
            objects['caller']=copied_object(row,directory/'caller')
        else:objects['caller']=compile_source(directory/'caller',compiler,SOURCE.read_bytes(),name='exec-commit-prepare-compact-v1')
        for role in ROLES[1:]:objects[role]=copied_object(pb['objects'][role],directory/role)
        for role,row in objects.items():inspect_object(row,role)
        gate=output/'admission';gate.mkdir()
        graph=unified.admit_and_link(core,gate,[Path(objects[r]['path']) for r in ROLES],
          exported=EXPORT,expected_object_sha256=[objects[r]['object_sha256'] for r in ROLES])
        library=graph['linked']['path']
        report.update(status='COMPILED',binding=binding,source_inputs=inputs,objects=objects,
          object_order=list(ROLES),prepare_report=identity(prepare_report),compilers=pb['compilers'],
          graph=graph,shared_library=identity(library),native_text_binding=text_bindings(objects,library),
          stack=measure_stack(library),compile_files={
            role:{p.name:identity(p) for p in sorted(Path(row['path']).parent.glob(Path(row['path']).stem+'.*')) if p.is_file()}
            for role,row in objects.items()},
          gate_files={name:identity(gate/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')})
        verify(report)
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    print(json.dumps(dict(status=report['status'],objects=12,records=30,relocations=17,
      required_stack_bytes=report['stack']['required_stack_bytes'],actual_image_publication=False)))
    return report
def verify(report):
    assert report['schema']==SCHEMA and report['status']=='COMPILED' and report['binding']==source_binding()
    assert set(report['source_inputs'])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in report['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((Path(report['output'])/'inputs'/name).read_bytes())==row['sha256']
    for key in ('prepare_report','shared_library'):assert identity(report[key]['path'])==report[key]
    pb=frozen.verify(json.loads(Path(report['prepare_report']['path']).read_bytes()))
    assert report['compilers']==pb['compilers']
    for row in report['compilers'].values():assert identity(row['path'])==row
    objects=report['objects'];assert set(objects)==set(ROLES) and report['object_order']==list(ROLES)
    for role,row in objects.items():
        raw,_,_,_=inspect_object(row,role)
        if role=='caller':
            assert row['source_sha256']==sha(SOURCE.read_bytes())
            assert row['compiler_sha256']==report['compilers']['disjoint']['sha256']
        else:
            original=pb['objects'][role]
            assert {k:v for k,v in row.items() if k!='path'}=={k:v for k,v in original.items() if k!='path'}
        obj=Path(row['path']);assert sha(obj.with_suffix('.hepta').read_bytes())==row['source_sha256']
        assert row['empty_PATH_identical_compiles']==2
        for generation in range(2):
            assert obj.with_name(obj.stem+f'.compile-{generation}.stdout').read_bytes()==raw
            assert obj.with_name(obj.stem+f'.compile-{generation}.stderr').read_bytes()==b''
        assert set(report['compile_files'][role])=={p.name for p in obj.parent.glob(obj.stem+'.*') if p.is_file()}
        for item in report['compile_files'][role].values():assert identity(item['path'])==item
    graph=report['graph'];gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(12,30,17,24,0)
    assert gate['admitted_object_sha256']==[objects[r]['object_sha256'] for r in ROLES]
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15 and graph['linked']['admitted_objects_match_linked_objects'] is True
    assert report['shared_library']['sha256']==graph['linked']['shared_sha256']
    for name,field in [('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')]:
        row=report['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    assert report['native_text_binding']==text_bindings(objects,report['shared_library']['path'])
    assert report['stack']==measure_stack(report['shared_library']['path'])
    assert report['component_calls']==report['guest_executions']==report['actual_image_replacements']==0
    assert report['default_runtime_adopted'] is False and report['full_linux_acceptance']=='HOLD'
    return report
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--prepare-report',type=Path,required=True)
    p.add_argument('--reuse-compiled',type=Path);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();build(a.output,a.prepare_report,a.reuse_compiled)
if __name__=='__main__':main()
