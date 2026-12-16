#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and inspect inactive shared user-copy; never call its native entry."""
from __future__ import annotations
import argparse,ast,json,re,shutil,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('shared transfer binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_shared_usercopy_transfer as author
import ext2_vfs_syscall_build_support as native
import check_disk_init_boot_stack as stack
from hia_link_scalar_support import elf
sha,identity,write_json=native.sha,native.identity,native.write_json
SOURCE=ROOT/'src/disk_init_shared_usercopy_transfer.hepta'
ABI=ROOT/'compatibility/disk-init-shared-usercopy-transfer-abi.json'
EXPORT='native_disk_init_usercopy'
SCHEMA='heptakernel.disk-init-shared-usercopy-transfer-native.v2'
SOURCE_SHA256='77e6828a99ef052b560fe746ed076ad2bc283ac4235e53e7172a0a7ff9432aad'
ABI_SHA256='170c3f1b96c84a5ebb9afe0edeb7257411b844778dffc83ac06b5277067e88ea'

def own_source_paths():
    return {Path(__file__).resolve(),SOURCE,ABI,Path(author.__file__).resolve(),
        author.LEGACY,author.LEGACY_ABI,author.PREDECESSOR_AUTHOR,author.predecessor.ORIGINAL,
        author.predecessor.PLANNER,author.PLANNER,author.PLANNER_ABI,author.SHARED,
        ROOT/'docs/native-disk-init-shared-usercopy-transfer.md',
        Path(native.__file__).resolve(),Path(native.kernel.__file__).resolve(),
        native.kernel.LOCK,*stack.source_paths()}

def source_paths():
    paths={p.resolve() for p in own_source_paths()};pending=[p for p in paths if p.suffix=='.py'];seen=set()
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
    raw,abi=SOURCE.read_bytes(),ABI.read_bytes();contract=json.loads(abi)
    assert sha(raw)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    generated,generated_abi=author.compose()
    assert generated==raw and (json.dumps(generated_abi,indent=2,sort_keys=True)+'\n').encode()==abi
    expected_inputs={str(p.relative_to(ROOT)) for p in (author.LEGACY,author.LEGACY_ABI,
        author.PREDECESSOR_AUTHOR,author.predecessor.ORIGINAL,author.predecessor.PLANNER,
        author.PLANNER,author.PLANNER_ABI,author.SHARED)}
    assert set(contract['authoring']['input_identities'])==expected_inputs
    for name,row in contract['authoring']['input_identities'].items():
        data=(ROOT/name).read_bytes()
        assert row==dict(bytes=len(data),sha256=sha(data))
    assert contract['schema']=='heptakernel.disk-init-shared-usercopy-transfer-abi.v2'
    assert contract['source_sha256']==SOURCE_SHA256 and contract['linked_export']==EXPORT
    assert contract['profile']=='hepta.hia.program.kernel-tlb.v1'
    assert contract['root_bytes']==[192,65600,4096] and contract['root_alignments']==[8,4096,4]
    assert contract['plan_magic_ascii']=='HKUCP002' and contract['plan_version']==2
    assert contract['owner_kinds']==dict(initial_claim=0,anonymous_book=1,heap_book=2)
    assert contract['generation_offsets']['publication']==360
    assert contract['epoch']['checked_again_before_first_store'] is True
    assert contract['heap']['selected_actual_pt0_leaf_rechecked'] is True
    assert contract['transport']['all_segments_checked_before_first_write'] is True
    assert contract['full_pmm_graph_revalidation'] is False
    assert raw.startswith(author.HEADER) and b'\nimport ' not in raw
    original=author.functions(author.LEGACY.read_bytes());functions=author.functions(raw)
    assert len(functions)==17 and len(author.RETAINED)==12
    assert all(functions[name]==original[name] for name in author.RETAINED)
    assert all(functions[name].count(b'x86.mmio.write32(')==(1 if name=='ut_store_byte' else 0)
               for name in functions)
    assert b'x86.cr3.write(' not in raw
    assert raw.count(b'"function":"ut_store_byte"')==1
    assert b'"function":"ut_store_byte"' in functions['ut_copy_bytes']
    for name in ('ut_plan','ut_epoch','ut_context','ut_segment','ut_identity','ut_initial_index'):
        assert b'write,trap' not in functions[name]
    entry=functions['f0']
    assert entry.index(b'"function":"ut_context"')<entry.index(b'"function":"ut_segment"')
    assert entry.index(b'"function":"ut_segment"')<entry.index(b'"function":"ut_epoch"')<entry.index(b'"function":"ut_copy"')
    assert {name.decode() for name in re.findall(rb'"function":"([^"]+)"',raw)}<=set(functions)
    scope=contract['scope'];assert scope['draft_only'] and scope['full_linux_acceptance']=='HOLD'
    for key in ('runtime_route_installed','runtime_qualified','physical_transfer_qualified',
                'privileged_consumer_qualified','full_runtime_stack_proved','previous_native_object_identity_claimed'):
        assert scope[key] is False
    for key in ('subject_native_calls','privileged_executions','guest_executions'):assert scope[key]==0
    assert scope['previous_transfer_object_replaced_if_integrated'] is True
    return dict(source_sha256=sha(raw),abi_sha256=sha(abi),contract=contract,
        source_and_abi_reproduced=True,native_execution_qualified=False,
        retained_predecessor_functions_bound=True,previous_transfer_object_replaced_if_integrated=True)

def text_binding(caller,library):
    named=Path(caller['path']).read_bytes();source=elf(named);linked=elf(Path(library).read_bytes())
    original=source['sections']['.text'];final=linked['sections']['.text']
    object_export=source['symbols'][EXPORT];linked_export=linked['symbols'][EXPORT]
    text_base=linked_export['value']-object_export['value']
    offset=text_base-final['address']
    assert offset>=0 and offset+original['size']<=len(final['data'])
    observed=final['data'][offset:offset+original['size']]
    assert observed==original['data'] and sha(named)==caller['object_sha256']
    return dict(object_sha256=sha(named),text_base=text_base,text_bytes=original['size'],
        original_text_sha256=sha(original['data']),linked_text_sha256=sha(observed),
        export_address=linked_export['value'],object_export_offset=object_export['value'],
        whole_current_object_text_bound=True,previous_native_object_identity_claimed=False)

def measure_stack(library):
    path=Path(library).resolve();before=identity(path);parsed=elf(path.read_bytes())
    section=parsed['sections']['.text'];symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder);instructions=stack.decode(section['data'],section['address'],decoder)
    analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
    measured=analyzer.function(symbols[EXPORT]);policy=stack.load_policy()
    with_call=measured['bytes']+8
    required=with_call*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    assert identity(path)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),
        decoder=decoder_id,export=EXPORT,export_stack_bytes=measured['bytes'],
        with_one_call_return_bytes=with_call,required_stack_bytes=required,fixed_stack_bytes=65536,
        critical_chain=measured['chain'],reachable_functions=len(analyzer.functions),
        reachable_instructions=len(analyzer.decoded_reachable),
        standalone_only=True,full_runtime_stack_proof_required=True,
        actual_syscall_stack_not_proved_here=True,usercopy_coordinator_stack_not_proved_here=True)


def build(output,*,kernel_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        subject_native_calls=0,privileged_executions=0,guest_executions=0,
        physical_transfer_qualified=False,full_runtime_stack_proved=False,
        runtime_route_installed=False,previous_transfer_object_replaced_if_integrated=True,
        previous_native_object_identity_claimed=False,predecessor_runtime_qualification_reused=False,
        full_linux_acceptance='HOLD')
    try:
        binding=source_binding()
        inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        compiler_dir=Path(kernel_compiler_dir).resolve();compiler=compiler_dir/'compiler-rebuilt-2'
        qualification=native.kernel.validate_compiler(compiler_dir)
        compiler_id=identity(compiler)
        tools={name:Path(shutil.which(name) or '').resolve() for name in ('ld','nm','objcopy','objdump')}
        assert all(path.is_file() for path in tools.values())
        tool_ids={name:identity(path) for name,path in tools.items()}
        result.update(binding=binding,source_inputs=inputs,compiler=compiler_id,
            compiler_qualification=qualification,tools=tool_ids)
        caller=native._compile_standalone(output/'transfer',SOURCE.read_bytes(),compiler,EXPORT,tools)
        library=output/'transfer.so'
        with native.sealed_objects([caller['path']],[caller['object_sha256']]) as snapshot:
            assert snapshot['sha256']==[caller['object_sha256']]
            assert [path.read_bytes() for path in snapshot['paths']]==snapshot['payloads']
            native._run(output,'link',[tools['ld'],'-shared','-z','noexecstack','--build-id=none',
                '-o',library,*snapshot['paths']],pass_fds=snapshot['descriptors'])
            native.verify_originals([caller['path']],snapshot['payloads'])
            seal=dict(object_sha256=snapshot['sha256'],seal_mask=snapshot['seals'],
                immutable_memfd_readback_verified=True,linker_consumed_same_sealed_objects=True)
        result.update(status='COMPILED',caller=caller,native_object_count=1,sealed_snapshot=seal,
            shared_library=identity(library),native_text_binding=text_binding(caller,library),
            stack=measure_stack(library))
        assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
        result['artifacts']={str(path.relative_to(output)):identity(path)
            for path in sorted(output.rglob('*')) if path.is_file() and path.name!='report.json'}
        verify(result)
        result.update(complete_source_and_native_text_bound=True,every_source_and_tool_reread=True)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error))
        raise
    finally:write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    output=Path(result['output'])
    assert {str(path.relative_to(ROOT)) for path in source_paths()}==set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert sha((output/'inputs'/name).read_bytes())==row['sha256']
    assert identity(result['compiler']['path'])==result['compiler']
    directory=Path(result['compiler']['path']).parent
    assert native.kernel.validate_compiler(directory)==result['compiler_qualification']
    for row in result['tools'].values():assert identity(row['path'])==row
    caller=result['caller']
    assert caller['export']==EXPORT and caller['compiler']==result['compiler']
    assert caller['source']==identity(caller['source']['path'])
    assert Path(caller['source']['path']).read_bytes()==SOURCE.read_bytes()
    assert caller['native']==identity(caller['native']['path'])
    raw=Path(caller['native']['path']).read_bytes();named=Path(caller['path']).read_bytes()
    assert sha(named)==caller['object_sha256']
    assert caller['empty_path_identical_compiles']==2
    assert caller['adaptation']=='public ELF symbol name only'
    assert native.disk.native_binding(raw,named,EXPORT)==caller['native_binding']
    for ordinal in range(2):
        assert (Path(caller['path']).parent/f'compile-{ordinal}.stdout').read_bytes()==raw
        assert not (Path(caller['path']).parent/f'compile-{ordinal}.stderr').read_bytes()
    assert not (Path(caller['path']).parent/'undefined.stdout').read_bytes().strip()
    library=result['shared_library']['path']
    assert identity(library)==result['shared_library']
    assert text_binding(caller,library)==result['native_text_binding']
    assert measure_stack(library)==result['stack']
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
    assert result['native_object_count']==1
    with native.sealed_objects([caller['path']],[caller['object_sha256']]) as snapshot:
        assert result['sealed_snapshot']['object_sha256']==snapshot['sha256']
        assert result['sealed_snapshot']['seal_mask']==snapshot['seals']
        assert result['sealed_snapshot']['immutable_memfd_readback_verified'] is True
        assert result['sealed_snapshot']['linker_consumed_same_sealed_objects'] is True
        native.verify_originals([caller['path']],snapshot['payloads'])
    actual={str(path.relative_to(output)) for path in output.rglob('*')
        if path.is_file() and path.name!='report.json'}
    assert actual==set(result['artifacts'])
    for name,row in result['artifacts'].items():assert identity(output/name)==row
    for key in ('runtime_qualified','physical_transfer_qualified','full_runtime_stack_proved',
        'runtime_route_installed','previous_native_object_identity_claimed','predecessor_runtime_qualification_reused'):
        assert result[key] is False
    for key in ('subject_native_calls','privileged_executions','guest_executions'):assert result[key]==0
    assert result['previous_transfer_object_replaced_if_integrated'] is True
    assert result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel-compiler-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    result=build(args.output,kernel_compiler_dir=args.kernel_compiler_dir)
    print(json.dumps(dict(status=result['status'],native_object_count=result['native_object_count'],
        source_sha256=SOURCE_SHA256,native_text_bytes=result['native_text_binding']['text_bytes'],
        standalone_required_stack_bytes=result['stack']['required_stack_bytes'],
        subject_native_calls=0,privileged_executions=0,runtime_route_installed=False)))
if __name__=='__main__':main()
