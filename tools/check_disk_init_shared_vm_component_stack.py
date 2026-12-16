#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Statically bind and measure the shared-VM component's real call graph.

This reads verified build receipts, compiles only the unchanged zero owner,
and links immutable object snapshots for disassembly. It never loads a native
library, invokes a subject entry, boots a guest, or changes a runtime image.
Component entry bounds do not prove the surrounding boot/syscall caller.
"""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Component stack analysis requires Python assertions')

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import check_disk_init_boot_stack as stack
import disk_init_shared_vm_coordinator_build_support as coordinator
import disk_init_brk_publish_build_support as publisher
import disk_init_anon_privileged_build_support as privileged
import ext2_vfs_syscall_build_support as native
import vm_views_contract as vm_contract
from hia_link_scalar_support import elf
from hia_object_snapshot import sealed_objects, verify_originals

SCHEMA='heptakernel.disk-init-shared-vm-component-stack.v1'
DOC=ROOT/'docs/native-disk-init-shared-vm-component-stack.md'
BOOT_BYTES=65536
SYSCALL_BYTES=262144
ENTRY_STACKS=dict(init='boot',anonymous_syscall='syscall',brk_syscall='syscall')
ZERO_SOURCE=ROOT/'src/disk_init_arena_anon_zero.hepta'
ZERO_EXPORT='native_disk_init_anon_zero'
sha,identity,require=stack.sha,stack.identity,stack.require


def source_paths():
    """Static source closure; no transaction-call harness is a dependency."""
    paths={Path(__file__).resolve(),DOC,ZERO_SOURCE,
        *coordinator.source_paths(),*publisher.source_paths(),
        *privileged.source_paths(),*stack.source_paths(),
        Path(vm_contract.__file__).resolve(),ROOT/'tools/hia_object_snapshot.py'}
    pending=[Path(p).resolve() for p in paths if Path(p).suffix=='.py'];seen=set()
    while pending:
        path=pending.pop()
        if path in seen:continue
        require(path.is_relative_to(ROOT) and path.is_file(),'missing source input: '+str(path))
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
    paths={Path(p).resolve() for p in paths}|seen
    require(all(p.is_relative_to(ROOT) and p.is_file() for p in paths),'invalid source closure')
    return sorted(paths)


def read_receipt(path):
    path=Path(path).resolve();raw=path.read_bytes();data=json.loads(raw)
    require(path==Path(data['output']).resolve()/'report.json','use the original complete build receipt')
    return path,raw,data


def verify_inputs(caller,publication):
    require(caller['status']=='COMPILED','coordinator build is not complete')
    require(publication['status']=='COMPILED','publisher build is not complete')
    coordinator.verify(caller);publisher.verify(publication)
    require(caller['kernel_compiler']==publication['compiler'],'kernel compiler identities differ')
    require(caller['kernel_compiler_qualification']==publication['compiler_qualification'],
        'kernel qualifications differ')
    for name in ('ld','nm','objcopy','objdump'):
        require(caller['tools'][name]==publication['tools'][name],'tool identity differs: '+name)
        require(identity(caller['tools'][name]['path'])==caller['tools'][name],'tool changed: '+name)
    require(coordinator.EXPORTS==dict(init='native_disk_init_shared_anon_init',
        anonymous_syscall='native_disk_init_shared_anon_syscall',
        brk_syscall='native_disk_init_brk_syscall'),'coordinator exports changed')
    ordinary,hashes=coordinator.ordinary_objects(caller['providers'])
    require(ordinary==caller['ordinary_object_paths'] and hashes==caller['ordinary_object_sha256'],
        'ordinary provider selection changed')
    require(len(ordinary)==7 and caller['ordinary_import_export_count']==8,'wrong ordinary graph')
    contract=privileged.source_binding()
    readers=privileged.zero_reader_binding(ZERO_SOURCE.read_bytes())
    require(contract['zero_readers']==readers,'zero reader binding differs')
    require(privileged.ENTRIES['zero'][0]==str(ZERO_SOURCE.relative_to(ROOT)) and
        privileged.ENTRIES['zero'][1]==ZERO_EXPORT,'zero source/export changed')
    require(contract['sources']['zero']==identity(ZERO_SOURCE),'zero source identity changed')
    borrowed=publication['binding']['contract']['borrowed_signature']
    require(borrowed['named_terminal']==publisher.EXPORT and
        borrowed['parameters']==['readbuf','mutbuf','readbuf'] and
        borrowed['machine_argument_words']==6,'publisher transport changed')
    require(vm_contract.TERMINALS=={
        publisher.EXPORT:([6,7,6],1,30),ZERO_EXPORT:([6,6,6],1,30)},
        'VM terminal signatures changed')
    return contract,readers


def verify_zero(row,caller):
    require(row['export']==ZERO_EXPORT and row['compiler']==caller['kernel_compiler'],
        'zero compiler or symbol changed')
    require(row['original_source']==identity(ZERO_SOURCE) and row['source_body_unchanged'] is True,
        'zero source lineage changed')
    for key in ('source','native','compiler'):
        require(identity(row[key]['path'])==row[key],'zero artifact changed: '+key)
    require(Path(row['source']['path']).read_bytes()==ZERO_SOURCE.read_bytes(),'zero source was adapted')
    original=Path(row['native']['path']).read_bytes();named=Path(row['path']).read_bytes()
    require(sha(named)==row['object_sha256'],'zero object hash differs')
    require(row['empty_path_identical_compiles']==2 and
        row['adaptation']=='public ELF symbol name only','zero compilation contract differs')
    require(native.disk.native_binding(original,named,ZERO_EXPORT)==row['native_binding'],
        'zero complete native binding differs')
    directory=Path(row['path']).parent
    for index in range(2):
        require((directory/f'compile-{index}.stdout').read_bytes()==original,'zero compiler outputs differ')
        require(not (directory/f'compile-{index}.stderr').read_bytes(),'zero compiler diagnostics present')
    require(not (directory/'undefined.stdout').read_bytes().strip(),'zero object has undefined symbols')
    require(not row['runtime_qualified'],'zero component claims runtime qualification')
    return row


def linked_bindings(payloads,linked):
    """Bind each whole input text, allowing only declared PC-relative calls."""
    require(len(payloads)==10,'component requires exactly ten objects')
    rows=coordinator.linked_object_bindings(payloads,linked)
    raw=Path(linked).read_bytes();parsed=elf(raw);text=parsed['sections']['.text']
    require(struct.unpack_from('<HHI',raw,16)==(3,62,1),'analysis link must be x86-64 ET_DYN')
    require(struct.unpack_from('<Q',raw,24)[0]==0,'analysis artifact unexpectedly has an entry address')
    for name in ('.rela.dyn','.rela.plt','.init','.fini','.init_array','.fini_array'):
        require(name not in parsed['sections'] or not parsed['sections'][name]['size'],
            'unexpected dynamic execution/relocation section: '+name)
    expected=set();spans=[]
    labels=[*('ordinary-'+str(i) for i in range(7)),'heap-publisher','original-zero','vm-coordinator']
    for index,(payload,row,label) in enumerate(zip(payloads,rows,labels)):
        original=elf(payload)
        exports={name:symbol for name,symbol in original['symbols'].items()
            if symbol['info']==18 and symbol['section']==1}
        require(exports and not expected.intersection(exports),'missing or duplicated public export')
        expected.update(exports)
        base,size=row['base'],row['text_bytes'];require(size>0,'empty object text')
        addresses={name:parsed['symbols'][name]['value'] for name in exports}
        require(all(base<=value<base+size for value in addresses.values()),'export outside own text')
        spans.append((base,base+size))
        row.update(index=index,component=label,exports=addresses)
        if index!=9:require(not row['relocations'],'internally resolved provider/terminal gained relocations')
    globals_seen={name for name,symbol in parsed['symbols'].items()
        if symbol['info']==18 and symbol['section']==parsed['sections']['.text']['index']}
    require(globals_seen==expected and len(expected)==13,'linked public function set differs')
    ordered=sorted(spans)
    require(all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:])),'object text spans overlap')
    require(text['address']<=ordered[0][0] and ordered[-1][1]<=text['address']+text['size'],
        'object text outside final section')
    padding=[];cursor=text['address']
    for first,last in ordered:
        if cursor<first:
            gap=text['data'][cursor-text['address']:first-text['address']]
            padding.append(dict(address=cursor,bytes=len(gap),sha256=sha(gap),hex=gap.hex()))
        cursor=last
    if cursor<text['address']+text['size']:
        gap=text['data'][cursor-text['address']:]
        padding.append(dict(address=cursor,bytes=len(gap),sha256=sha(gap),hex=gap.hex()))
    imports=coordinator.import_signatures()
    vm=vm_contract.linked_binding(payloads[-1],linked,imports=imports,exports=coordinator.EXPORT_SIGNATURES)
    require(len(rows)==10 and sum(len(row['relocations']) for row in rows)==18,'wrong bound relocation graph')
    return dict(objects=rows,vm_metadata=vm,object_spans=spans,
        complete_text_sha256=sha(text['data']),text_address=text['address'],text_bytes=text['size'],
        linker_padding=padding,only_declared_rel32_calls_changed=True,
        mixed_profile_native_prelink_proved=False),parsed


def component_bounds(parsed,binding,decoder,policy):
    text=parsed['sections']['.text'];instructions=stack.decode(text['data'],text['address'],decoder)
    symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    names={value:name for row in binding['objects'] for name,value in row['exports'].items()}
    def label(address):
        if address in names:return names[address]
        owners=[row for row in binding['objects'] if row['base']<=address<row['base']+row['text_bytes']]
        require(len(owners)==1,'unowned function address')
        return owners[0]['component']+'+'+hex(address-owners[0]['base'])
    capacities=dict(boot=BOOT_BYTES,syscall=SYSCALL_BYTES)
    require(policy['separate_stack_bytes']['syscall']==SYSCALL_BYTES,'syscall budget changed')
    results={}
    for key,export in coordinator.EXPORTS.items():
        intended=ENTRY_STACKS[key];limit=capacities[intended]
        analyzer=stack.Analyzer(instructions,binding['object_spans'],symbols,-1,limit)
        measured=analyzer.function(symbols[export])
        require(measured['return_sites']>0 and not analyzer.handoff_sites,
            'component lacks ordinary return or unexpectedly hands off its stack')
        inclusive=measured['bytes']+8
        required=inclusive*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
        comparisons={name:dict(capacity_bytes=capacity,raw_component_fits=inclusive<=capacity,
            policy_required_bytes=required,policy_fits=required<=capacity,
            remaining_after_policy_bytes=capacity-required)
            for name,capacity in capacities.items()}
        functions=[{**row,'name':label(address)} for (address,mode),row in sorted(analyzer.functions.items())]
        results[key]=dict(export=export,address=symbols[export],intended_stack=intended,
            analyzer_limit_bytes=limit,function_stack_bytes=measured['bytes'],
            external_call_return_bytes=8,with_one_call_return_bytes=inclusive,
            required_stack_bytes=required,minimum_capacity_multiple=policy['minimum_capacity_multiple'],
            additional_reserve_bytes=policy['additional_reserve_bytes'],
            comparisons=comparisons,intended_budget_fits=comparisons[intended]['policy_fits'],
            critical_chain_addresses=measured['chain'],critical_chain=[label(a) for a in measured['chain']],
            reachable_functions=len(functions),reachable_instructions=len(analyzer.decoded_reachable),
            synchronous_trap_sites=sorted(analyzer.trap_sites),functions=functions,
            all_reachable_direct_calls_analyzed=True,return_addresses_included=True,
            indirect_calls=0,recursive_calls=0,unknown_stack_mutations=0,
            actual_caller_debt_included=False,
            future_caller_composition='caller_debt + 8 + function_stack_bytes')
    return results


def check(coordinator_report,publisher_report,output):
    caller_path,caller_raw,caller=read_receipt(coordinator_report)
    publication_path,publication_raw,publication=read_receipt(publisher_report)
    output=Path(output).resolve()
    for data in (caller,publication):
        require(not output.is_relative_to(Path(data['output']).resolve()),
            'analysis output must not change an input build directory')
    output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='CHECKING',output=str(output),
        scope='static composed component stack only',
        coordinator_report=identity(caller_path),publisher_report=identity(publication_path),
        subject_native_calls=0,coordinator_entries=0,publisher_entries=0,zero_entries=0,
        privileged_executions=0,guest_executions=0,native_libraries_loaded=0,
        modified_runtime_images=0,runtime_qualified=False,runtime_route_installed=False,
        full_runtime_stack_proved=False,architectural_return_proved=False,
        physical_zeroing_qualified=False,physical_publication_qualified=False,
        mixed_profile_native_prelink_proved=False,full_linux_acceptance='HOLD')
    try:
        contract,readers=verify_inputs(caller,publication)
        policy=stack.load_policy()
        result.update(policy=identity(stack.POLICY),policy_contract=policy,
            analyzer=identity(Path(stack.__file__)),zero_source_binding=contract,
            zero_reader_binding=readers)
        inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        result['source_inputs']=inputs
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();require(sha(raw)==row['sha256'],'input changed during retention')
            target.write_bytes(raw)
        tools={name:Path(caller['tools'][name]['path']) for name in ('ld','nm','objcopy','objdump')}
        result['tools']={name:identity(path) for name,path in tools.items()}
        compiler=Path(caller['kernel_compiler']['path'])
        require(native.kernel.validate_compiler(compiler.parent)==caller['kernel_compiler_qualification'],
            'zero compiler qualification changed')
        zero=native._compile_standalone(output/'zero',ZERO_SOURCE.read_bytes(),compiler,ZERO_EXPORT,tools)
        zero.update(original_source=identity(ZERO_SOURCE),
            original_source_relative=str(ZERO_SOURCE.relative_to(ROOT)),
            source_body_unchanged=True,runtime_qualified=False)
        result['zero']=verify_zero(zero,caller)
        result.update(newly_compiled_objects=1,newly_compiled_source=str(ZERO_SOURCE.relative_to(ROOT)),
            zero_identical_native_compiler_invocations=2)
        paths=[*caller['ordinary_object_paths'],publication['caller']['path'],
            zero['path'],caller['coordinator']['path']]
        hashes=[*caller['ordinary_object_sha256'],publication['caller']['object_sha256'],
            zero['object_sha256'],caller['coordinator']['object_sha256']]
        require(len(paths)==len(set(paths))==len(hashes)==10,'wrong or duplicated input objects')
        result.update(object_paths=paths,object_sha256=hashes,
            objects=[identity(path) for path in paths],selected_ordinary_objects=7,
            real_publisher_objects=1,original_zero_objects=1,vm_caller_objects=1,native_object_count=10,
            arithmetic_terminal_objects=0)
        artifact=output/'component-stack.elf'
        with sealed_objects(paths,hashes) as snapshot:
            require(snapshot['sha256']==hashes,'sealed identities changed')
            require([path.read_bytes() for path in snapshot['paths']]==snapshot['payloads'],
                'sealed payload readback differs')
            command=[str(tools['ld']),'-shared','--no-undefined','-Bsymbolic',
                '-z','noexecstack','--build-id=none','-e','0','-o',str(artifact),
                *map(str,snapshot['paths'])]
            run=subprocess.run(command,capture_output=True,timeout=60,pass_fds=snapshot['descriptors'])
            (output/'link.stdout').write_bytes(run.stdout);(output/'link.stderr').write_bytes(run.stderr)
            result['link']=dict(command=command,returncode=run.returncode)
            require(run.returncode==0 and not run.stderr.strip(),'static component link failed')
            artifact.chmod(0o644)
            artifact_id=identity(artifact)
            binding,parsed=linked_bindings(snapshot['payloads'],artifact)
            result.update(linked_artifact=artifact_id,complete_text_binding=binding,
                sealed_snapshot=dict(object_sha256=snapshot['sha256'],seal_mask=snapshot['seals'],
                    immutable_inputs_read_back=True,linker_consumed_same_sealed_objects=True))
            result['entries']=component_bounds(parsed,binding,tools['objdump'],policy)
            verify_originals(paths,snapshot['payloads'])
            require(identity(artifact)==artifact_id,'analysis artifact changed')
        verify_zero(zero,caller)
        verify_inputs(caller,publication)
        require(caller_path.read_bytes()==caller_raw and publication_path.read_bytes()==publication_raw,
            'input build receipt changed')
        require({str(path.relative_to(ROOT)) for path in source_paths()}==set(inputs),
            'source closure changed')
        for name,row in inputs.items():
            require(identity(ROOT/name)==row,'current source input changed: '+name)
            require((output/'inputs'/name).read_bytes()==(ROOT/name).read_bytes(),
                'retained source input differs: '+name)
        for name,row in result['tools'].items():
            require(identity(row['path'])==row,'analysis tool changed: '+name)
        require([identity(path) for path in paths]==result['objects'],'native input object changed')
        require(identity(stack.POLICY)==result['policy'] and
            identity(Path(stack.__file__))==result['analyzer'],'stack policy or analyzer changed')
        result['artifacts']={str(path.relative_to(output)):identity(path)
            for path in sorted(output.rglob('*')) if path.is_file() and path!=output/'report.json'}
        result.update(every_source_tool_and_object_reread=True,
            complete_original_object_text_bound=True,complete_vm_metadata_and_relocations_bound=True,
            boot_capacity_bytes=BOOT_BYTES,syscall_capacity_bytes=SYSCALL_BYTES,
            caller_stack_debt_proved=False,call_inclusive_component_bounds=True,
            exception_or_interrupt_stack_proved=False)
        require(all(row['intended_budget_fits'] for row in result['entries'].values()),
            'an intended component stack lacks the unchanged required margin')
        result['status']='PASS'
    except BaseException as error:
        result.update(status='FAIL',error=repr(error))
        raise
    finally:
        native.write_json(output/'report.json',result)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--coordinator-report',required=True,type=Path)
    parser.add_argument('--publisher-report',required=True,type=Path)
    parser.add_argument('--output',required=True,type=Path)
    args=parser.parse_args()
    result=check(args.coordinator_report,args.publisher_report,args.output)
    print(json.dumps(dict(status=result['status'],native_object_count=result['native_object_count'],
        entries={name:dict(function_stack_bytes=row['function_stack_bytes'],
            with_one_call_return_bytes=row['with_one_call_return_bytes'],
            required_stack_bytes=row['required_stack_bytes'],intended_stack=row['intended_stack'],
            intended_budget_fits=row['intended_budget_fits']) for name,row in result['entries'].items()},
        subject_native_calls=0,full_runtime_stack_proved=False),sort_keys=True))

if __name__=='__main__':main()
