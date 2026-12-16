#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and bind a shared-VM caller without executing its entrypoints.

The actual publisher/zero objects are neither compiled nor loaded here. This
module exposes no terminal-double or host-variant link helpers. Contract three
remains a structural VM-view observation, separate from the unchanged ordinary
native prelink gate and any future runtime qualification. The ordinary gate's
admission observation is retained; it invokes no coordinator/provider entry.
"""
from __future__ import annotations
import argparse, ast, json, re, shutil, sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('shared-VM binding requires Python assertions')

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import bootstrap_hia_vm_views as vm_compiler
import vm_views_contract as vm_contract
import disk_init_anon_coordinator_build_support as prior
import disk_init_pmm_build_support as pmm_support
import disk_init_anon_model_build_support as model_support
import disk_init_combined_ownership_build_support as ownership_support
import disk_init_brk_init_build_support as init_support
import disk_init_brk_plan_build_support as plan_support
import disk_init_brk_shadow_build_support as shadow_support
import ext2_vfs_syscall_build_support as standalone
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records

sha,identity,write_json=model_support.sha,model_support.identity,model_support.write_json
linked_object_bindings=prior.linked_object_bindings
SOURCE=ROOT/'src/disk_init_shared_vm_coordinator.hepta'
ABI=ROOT/'compatibility/disk-init-shared-vm-coordinator-abi.json'
AUTHOR=ROOT/'tools/author_disk_init_shared_vm_coordinator.py'
CONTRACT=ROOT/'compatibility/disk-init-shared-vm-coordinator-contract.json'
SHARED=ROOT/'compatibility/disk-init-shared-vm-v2.json'
SCHEMA='heptakernel.disk-init-shared-vm-coordinator-build.v1'
EXPORTS=dict(init='native_disk_init_shared_anon_init',
    anonymous_syscall='native_disk_init_shared_anon_syscall',brk_syscall='native_disk_init_brk_syscall')
EXPORT_SIGNATURES={name:([6,6,7],1,30,0) for name in EXPORTS.values()}
ORDINARY_SIGNATURES={
    'native_disk_init_combined_ownership':([6,6,6],1,10),
    'native_disk_init_pmm_pages':([6,7,7],3,14),
    'native_disk_init_anon_map':([6,7,7],3,14),
    'native_disk_init_anon_shadow':([6,7,7],3,14),
    'native_disk_init_brk_init':([6,7,1],1,14),
    'native_disk_init_brk_plan':([6,7,1],1,14),
    'native_disk_init_brk_finish':([7,6,1],1,14),
    'native_disk_init_brk_shadow':([6,7,7],1,14),
}
TERMINAL_SIGNATURES={name:tuple(spec) for name,spec in vm_contract.TERMINALS.items()}
PROVIDERS=dict(pmm=pmm_support,models=model_support,ownership=ownership_support,
    brk_init=init_support,brk_plan=plan_support,brk_shadow=shadow_support)
PROVIDER_COUNTS=dict(pmm=3,models=2,ownership=1,brk_init=1,brk_plan=1,brk_shadow=1)


def source_paths():
    """Include explicit data and every repository Python import used by them."""
    paths={SOURCE,ABI,AUTHOR,CONTRACT,SHARED,Path(__file__).resolve(),
        ROOT/'docs/native-disk-init-shared-vm-coordinator.md',
        ROOT/'src/disk_init_anon_coordinator.hepta',
        ROOT/'compatibility/disk-init-anon-coordinator-abi.json',
        vm_compiler.LOCK,standalone.kernel.LOCK,*vm_compiler.input_paths()}
    for module in PROVIDERS.values():paths.update(module.source_paths())
    pending=[Path(p).resolve() for p in paths if Path(p).suffix=='.py'];seen=set()
    while pending:
        path=pending.pop()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file(),path
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():pending.append(candidate.resolve())
    result={Path(p).resolve() for p in paths}|seen
    assert all(p.is_relative_to(ROOT) and p.is_file() for p in result)
    return sorted(result)


def import_signatures(source=None):
    """Expected machine signatures come from this observer, counts from HIA."""
    raw=SOURCE.read_bytes() if source is None else bytes(source)
    specifications={**ORDINARY_SIGNATURES,**TERMINAL_SIGNATURES}
    declarations={name.decode() for name in re.findall(rb'^import (\w+)\(',raw,re.M)}
    assert declarations==set(specifications)
    result={}
    for name,(parameters,result_type,effects) in specifications.items():
        count=len(re.findall(rb'"function"\s*:\s*"'+name.encode()+rb'"',raw))
        assert count>0,(name,'missing source call site')
        result[name]=(parameters,result_type,effects,count)
    return result


def _metadata(signatures):
    return {name:dict(parameters=spec[0],result=spec[1],effects=spec[2],call_sites=spec[3])
        for name,spec in signatures.items()}


def binding():
    import author_disk_init_shared_vm_coordinator as author
    source,abi=SOURCE.read_bytes(),ABI.read_bytes();wire=json.loads(CONTRACT.read_bytes())
    declaration=json.loads(abi)
    assert author.compose()==(source,abi)
    assert declaration['schema']=='heptakernel.disk-init-shared-vm-coordinator-abi.v1'
    assert declaration['profile']==vm_contract.PROFILE
    assert declaration['source']==str(SOURCE.relative_to(ROOT))
    assert declaration['source_sha256']==sha(source)
    assert declaration['exports']==EXPORTS
    assert declaration['parameters']==['readbuf','readbuf','mutbuf']
    assert declaration['root_bytes']==[12288,12288,40960]
    assert declaration['result']=='u64' and declaration['machine_argument_words']==6
    assert declaration['effects']==['privilege','read','write','trap']
    header=('hia-asm.v1 '+vm_contract.PROFILE+' selfhost_elf\nexports('+','.join(EXPORTS.values())+')\n').encode()
    assert source.startswith(header)
    assert all(token not in source for token in (b'x86.',b'buffer.address',b'borrow.address'))
    imports=import_signatures(source)
    metadata=declaration['metadata']
    assert metadata['imports']==_metadata(imports)
    assert metadata['exports']==_metadata(EXPORT_SIGNATURES)
    assert (metadata['section'],metadata['magic'],metadata['contract'],metadata['record_bytes'],
        metadata['records'],metadata['external_calls'])==('.hia.vabi','HIAVMW01',3,320,13,sum(x[3] for x in imports.values()))
    assert wire['schema']=='heptakernel.disk-init-shared-vm-coordinator-contract.v1'
    assert wire['exports']==EXPORTS and wire['parameters']==declaration['parameters']
    assert wire['root_bytes']==[12288,12288,40960] and wire['result']=='u64'
    assert wire['effects']==declaration['effects'] and wire['machine_argument_words']==6
    types={1:'u64',3:'u32',6:'readbuf',7:'mutbuf'}
    effect_names={10:['read','trap'],14:['read','write','trap'],30:['privilege','read','write','trap']}
    for key,group in (('ordinary_imports',ORDINARY_SIGNATURES),('privileged_imports',TERMINAL_SIGNATURES)):
        assert wire[key]=={name:dict(parameters=[types[t] for t in row[0]],result=types[row[1]],effects=effect_names[row[2]]) for name,row in group.items()}
    context=wire['context']
    for name,expected in dict(official_combined_owner=[4096,5184],staged_combined_owner=[12288,5184],
        heap_book=[8736,544],staged_heap_book=[16928,544],brk_state=[752,64],
        heap_publish_request=[2048,1536],anonymous_shadow_request=[24576,5216],
        brk_receipt=[976,192],accepted_load_ranges=[1168,32],staged_initial_brk_state=[1216,64]).items():
        assert context[name]==expected,(name,context[name],expected)
    assert context['configuration_magic']=='HKVMC002' and context['publication_magic']=='HKVMR002'
    assert context['version']==2 and context['global_epoch']==360 and context['heap_live']==368
    assert wire['host_scope']['candidate_privileged_objects_loaded'] is False
    assert wire['host_scope']['runtime_route_installed'] is False
    assert wire['host_scope']['full_linux_acceptance']=='HOLD'
    return dict(source=identity(SOURCE),abi=identity(ABI),author=identity(AUTHOR),
        wire_contract=identity(CONTRACT),shared_contract=identity(SHARED),contract=declaration,
        import_signatures=_metadata(imports),source_and_abi_reproduced=True,
        ordinary_provider_sources_use_existing_build_support=True,
        original_coordinator_object_would_be_replaced_if_integrated=True,
        source_contract_alone_qualifies_runtime=False)


def _providers(output,args,reused=None):
    if reused is not None:
        assert set(reused)==set(PROVIDERS)
        result=reused
    else:
        result={}
        for name,module in PROVIDERS.items():
            if name.startswith('brk_'):
                result[name]=module.build(output/name,core_compiler=args.core_compiler,
                    disjoint_compiler_dir=args.disjoint_compiler_dir)
            else:result[name]=module.build(output/name,args)
    for name,module in PROVIDERS.items():module.verify(result[name])
    return result


def provider_objects(providers):
    paths=[];hashes=[]
    assert set(providers)==set(PROVIDERS)
    for name in PROVIDERS:
        graph=providers[name]['graph']
        assert len(graph['object_paths'])==len(graph['object_sha256'])==PROVIDER_COUNTS[name]
        paths.extend(graph['object_paths']);hashes.extend(graph['object_sha256'])
    assert len(paths)==len(set(paths))==len(hashes)==9
    assert [identity(path)['sha256'] for path in paths]==hashes
    return paths,hashes


def ordinary_objects(providers):
    """Select only exact ordinary objects that directly supply caller imports."""
    paths,hashes=provider_objects(providers);selected=[];identities=[];exports=[]
    expected=set(ORDINARY_SIGNATURES)
    for path,digest in zip(paths,hashes):
        records=abi_records(Path(path));names={r['name'] for r in records if r['kind']==2}
        if not names&expected:continue
        assert names<=expected
        assert all(r['kind']==2 and r['contract']==1 and r['calls']==0 and not r['effects']&16 for r in records)
        parsed=elf(Path(path).read_bytes())
        assert all(not row['size'] for row in parsed['sections'].values() if row['type'] in (4,9))
        selected.append(path);identities.append(digest);exports.extend(names)
    assert len(selected)==7 and len(exports)==len(set(exports))==8 and set(exports)==expected
    return selected,identities


def build(output,args,*,providers=None):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='COMPILING',output=str(output),exports=EXPORTS,
        subject_native_calls=0,privileged_executions=0,guest_executions=0,
        runtime_qualified=False,runtime_route_installed=False,
        real_privileged_objects_compiled=False,real_privileged_objects_loaded=False,
        full_runtime_stack_proved=False,unified_mixed_profile_native_gate=False,
        physical_zeroing_qualified=False,physical_publication_qualified=False,
        full_linux_acceptance='HOLD')
    try:
        result['binding']=binding()
        inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        result['source_inputs']=inputs
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        vm_dir=Path(args.vm_views_compiler_dir).resolve()
        kernel_dir=Path(args.kernel_compiler_dir).resolve()
        result['compiler_qualification']=vm_compiler.validate_compiler(vm_dir)
        result['kernel_compiler_qualification']=standalone.kernel.validate_compiler(kernel_dir)
        result['compiler']=identity(vm_dir/'compiler-rebuilt-2')
        result['kernel_compiler']=identity(kernel_dir/'compiler-rebuilt-2')
        result['core_compiler']=identity(args.core_compiler)
        lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert result['core_compiler']['sha256']==lock['compiler_sha256']
        tools={name:Path(shutil.which(name) or '').resolve() for name in ('ld','nm','objcopy','objdump')}
        assert all(path.is_file() for path in tools.values())
        result['tools']={name:identity(path) for name,path in tools.items()}
        result['providers']=_providers(output/'providers',args,providers)
        all_paths,all_hashes=provider_objects(result['providers'])
        ordinary,hashes=ordinary_objects(result['providers'])
        result.update(provider_object_paths=all_paths,provider_object_sha256=all_hashes,
            ordinary_object_paths=ordinary,ordinary_object_sha256=hashes,
            provider_native_object_count=9,ordinary_native_object_count=7,
            ordinary_import_export_count=8,provider_graph_sizes=PROVIDER_COUNTS)
        admission=output/'ordinary-admission';admission.mkdir()
        gate=model_support.unified.admit_and_link(result['core_compiler']['path'],admission,
            list(map(Path,ordinary)),exported='native_disk_init_combined_ownership',expected_object_sha256=hashes)
        result['ordinary_gate']=gate
        assert (gate['prelink']['code'],gate['prelink']['objects'],gate['prelink']['records'],gate['prelink']['relocations'])==(0,7,8,0)
        assert not gate['linked']['native_observations']
        imports=import_signatures()
        row=prior.compile_source(output/'coordinator',vm_dir/'compiler-rebuilt-2',SOURCE.read_bytes(),
            imports=imports,exports=EXPORT_SIGNATURES,name='shared-vm-coordinator')
        result['coordinator']=row
        result['import_signatures']=_metadata(imports)
        result['export_signatures']=_metadata(EXPORT_SIGNATURES)
        records=[record for path in ordinary for record in abi_records(Path(path))]
        result['ordinary_import_bindings']=vm_contract.bind_ordinary_providers(row['contract'],records)
        assert len(result['ordinary_import_bindings'])==8
        result.update(vm_caller_records=13,vm_caller_objects=1,
            selected_ordinary_prelink_gate_calls=1,native_caller_calls_during_build=0)
        result['artifacts']={str(path.relative_to(output)):identity(path)
            for path in sorted(output.rglob('*')) if path.is_file() and path!=output/'report.json'}
        verify(result)
        result.update(status='COMPILED',every_source_and_tool_reread=True,
            ordinary_native_prelink_pass=True,complete_vm_object_bound=True)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',result)
    return result


def verify(built):
    assert built['schema']==SCHEMA and built['status'] in ('COMPILING','COMPILED')
    assert built['exports']==EXPORTS and built['binding']==binding()
    output=Path(built['output'])
    assert set(built['source_inputs'])=={str(path.relative_to(ROOT)) for path in source_paths()}
    for name,row in built['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert (output/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
    for key in ('compiler','kernel_compiler','core_compiler'):
        assert identity(built[key]['path'])==built[key]
    assert vm_compiler.validate_compiler(Path(built['compiler']['path']).parent)==built['compiler_qualification']
    assert standalone.kernel.validate_compiler(Path(built['kernel_compiler']['path']).parent)==built['kernel_compiler_qualification']
    lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert built['core_compiler']['sha256']==lock['compiler_sha256']
    for row in built['tools'].values():assert identity(row['path'])==row
    for name,module in PROVIDERS.items():module.verify(built['providers'][name])
    all_paths,all_hashes=provider_objects(built['providers'])
    ordinary,hashes=ordinary_objects(built['providers'])
    assert (built['provider_object_paths'],built['provider_object_sha256'])==(all_paths,all_hashes)
    assert (built['ordinary_object_paths'],built['ordinary_object_sha256'])==(ordinary,hashes)
    assert built['provider_graph_sizes']==PROVIDER_COUNTS
    assert (built['provider_native_object_count'],built['ordinary_native_object_count'],built['ordinary_import_export_count'])==(9,7,8)
    imports=import_signatures();row=built['coordinator'];raw=Path(row['path']).read_bytes()
    assert row['source']==identity(row['source']['path'])
    assert Path(row['source']['path']).read_bytes()==SOURCE.read_bytes()
    assert row['source_sha256']==sha(SOURCE.read_bytes()) and row['object_sha256']==sha(raw)
    assert row['compiler']==built['compiler'] and row['empty_PATH_identical_compiles']==2
    assert row['actual_privileged_executions']==0
    assert row['contract']==vm_contract.inspect_object(raw,imports=imports,exports=EXPORT_SIGNATURES)
    assert row['text_bytes']==row['contract']['text_bytes']
    for index in range(2):
        assert (Path(row['path']).parent/f'compile-{index}.stdout').read_bytes()==raw
        assert not (Path(row['path']).parent/f'compile-{index}.stderr').read_bytes()
    assert built['import_signatures']==_metadata(imports)
    assert built['export_signatures']==_metadata(EXPORT_SIGNATURES)
    records=[record for path in ordinary for record in abi_records(Path(path))]
    assert built['ordinary_import_bindings']==vm_contract.bind_ordinary_providers(row['contract'],records)
    gate=built['ordinary_gate'];prelink=gate['prelink'];admission=output/'ordinary-admission'
    assert (prelink['code'],prelink['objects'],prelink['records'],prelink['relocations'])==(0,7,8,0)
    assert prelink['admitted_object_sha256']==hashes and not gate['linked']['native_observations']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        assert sha((admission/name).read_bytes())==prelink[field]
    assert sha(Path(gate['linked']['path']).read_bytes())==gate['linked']['shared_sha256']
    linked_object_bindings([Path(path).read_bytes() for path in ordinary],gate['linked']['path'])
    actual={str(path.relative_to(output)) for path in output.rglob('*') if path.is_file() and path!=output/'report.json'}
    assert actual==set(built['artifacts'])
    for name,row in built['artifacts'].items():
        assert Path(row['path'])==output/name and identity(output/name)==row
    assert (built['vm_caller_records'],built['vm_caller_objects'],built['selected_ordinary_prelink_gate_calls'])==(13,1,1)
    for key in ('subject_native_calls','privileged_executions','guest_executions','native_caller_calls_during_build'):
        assert built[key]==0
    for key in ('runtime_qualified','runtime_route_installed','real_privileged_objects_compiled',
        'real_privileged_objects_loaded','full_runtime_stack_proved','unified_mixed_profile_native_gate',
        'physical_zeroing_qualified','physical_publication_qualified'):
        assert built[key] is False
    assert built['full_linux_acceptance']=='HOLD'
    return built


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--core-compiler',type=Path,required=True)
    parser.add_argument('--views-compiler-dir',type=Path,required=True)
    parser.add_argument('--disjoint-compiler-dir',type=Path,required=True)
    parser.add_argument('--kernel-compiler-dir',type=Path,required=True)
    parser.add_argument('--vm-views-compiler-dir',type=Path,required=True)
    args=parser.parse_args();result=build(args.output,args)
    print(json.dumps(dict(status=result['status'],output=result['output'],
        ordinary_native_objects=result['ordinary_native_object_count'],
        vm_caller_objects=result['vm_caller_objects'],subject_native_calls=0,
        privileged_executions=0,runtime_route_installed=False),sort_keys=True))


if __name__=='__main__':main()
