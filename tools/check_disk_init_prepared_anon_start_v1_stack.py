#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the real prepared cold component and measure every reachable native call.

The linked ELF is a nonexecuted analysis artifact. Its ordinary providers go
through the unchanged contract-one native gate; privileged contracts retain
their distinct metadata and are never presented to that gate.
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
    raise SystemExit('prepared cold component analysis requires assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_prepared_anon_start_v1_build_support as cold
import disk_init_shared_vm_coordinator_build_support as base
import disk_init_brk_prepare_v1_build_support as prepare
import disk_init_brk_policy_v1_build_support as policy_provider
import disk_init_brk_publish_build_support as publisher
import check_disk_init_shared_vm_component_stack as original_stack
from hia_object_snapshot import sealed_objects,verify_originals
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records

vm,boot,prior=cold.vm,cold.ordinary,prepare.prior
stack=prior.stack
identity,sha,write_json=vm.identity,vm.sha,vm.write_json
SCHEMA='heptakernel.prepared-anon-start-component-stack.v1'
RECEIPTS={'cold':cold,'base':base,'prepare':prepare,'publisher':publisher}
CAPTURE=ROOT/'src/disk_init_brk_prepare_capture_v1.hepta'
ZERO=original_stack.ZERO_SOURCE
ENTRY_CAPACITIES={cold.author.EXPORT:65536,
    vm.EXPORTS['init']:65536,vm.EXPORTS['anonymous_syscall']:262144,
    vm.EXPORTS['brk_syscall']:262144}

def source_paths():
    paths={Path(__file__).resolve(),CAPTURE,ZERO,
        ROOT/'docs/native-disk-init-prepared-anon-start-v1.md'}
    for module in (cold,base,prepare,policy_provider,publisher,original_stack):
        paths.update(module.source_paths())
    pending=[path for path in paths if path.suffix=='.py'];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file() and not path.is_symlink()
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

def read_reports(paths):
    assert set(paths)==set(RECEIPTS)
    reports={}
    for name,module in RECEIPTS.items():
        path=Path(paths[name]).resolve();report=json.loads(path.read_bytes())
        assert path==Path(report['output'])/'report.json'
        module.verify(report);reports[name]=report
    reports['vm']=json.loads(Path(reports['cold']['vm_build_report']['path']).read_bytes())
    reports['boot']=json.loads(Path(reports['cold']['boot_build_report']['path']).read_bytes())
    vm.verify(reports['vm']);boot.verify(reports['boot'])
    assert reports['base']['kernel_compiler']==reports['publisher']['compiler']
    assert reports['base']['core_compiler']==reports['prepare']['core']
    assert reports['base']['kernel_compiler_qualification']==reports['publisher']['compiler_qualification']
    for name in ('ld','nm','objcopy','objdump'):
        assert reports['base']['tools'][name]==reports['publisher']['tools'][name]
        assert base.identity(reports['base']['tools'][name]['path'])==reports['base']['tools'][name]
    return reports

def verify_capture(row,compiler):
    policy_provider.source_binding()
    assert row['source_sha256']==sha(CAPTURE.read_bytes())
    assert row['compiler_sha256']==sha(Path(compiler).read_bytes())
    policy_provider.inspect('capture',row,CAPTURE.read_bytes())
    return row

def ordinary_paths(reports,capture):
    existing,hashes=base.ordinary_objects(reports['base']['providers'])
    # Compare both complete native plan providers before selecting one copy.
    plan=reports['prepare']['objects']['plan']
    matches=[path for path in existing if any(record['kind']==2 and
        record['name']=='native_disk_init_brk_plan' for record in abi_records(path))]
    assert len(matches)==1 and Path(matches[0]).read_bytes()==Path(plan['path']).read_bytes()
    rows=[reports['prepare']['objects'][name] for name in ('prepare','admission','scalar')]
    rows.append(capture)
    rows.extend(reports['boot']['modules']['correct']['objects'][name] for name in ('adapter','provider'))
    paths=[*existing,*(row['path'] for row in rows)]
    hashes=[*hashes,*(row['object_sha256'] for row in rows)]
    assert len(paths)==len(set(paths))==len(hashes)==13
    records=[record for path in paths for record in abi_records(path)]
    assert len(records)==18 and all(row['contract']==1 and not row['effects']&16 for row in records)
    exports=[row['name'] for row in records if row['kind']==2]
    assert len(exports)==len(set(exports))==14
    for row in records:
        if row['kind']==1:
            targets=[other for other in records if other['kind']==2 and other['name']==row['name']]
            assert len(targets)==1
            for key in ('parameters','result','effects','register_words'):assert targets[0][key]==row[key]
    assert sum(row['calls'] for row in records if row['kind']==1)==4
    return paths,hashes,records

def whole_bindings(paths,payloads,linked):
    assert len(paths)==len(payloads)==17
    raw=Path(linked).read_bytes();final=elf(raw);section=final['sections']['.text']
    assert struct.unpack_from('<HHI',raw,16)==(3,62,1) and struct.unpack_from('<Q',raw,24)[0]==0
    for name in ('.rela.dyn','.rela.plt','.init','.fini','.init_array','.fini_array'):
        assert name not in final['sections'] or final['sections'][name]['size']==0
    bound=base.linked_object_bindings(payloads,linked)
    all_exports=set();spans=[]
    labels=[*('ordinary-'+str(index) for index in range(13)),
        'real-heap-publisher','original-zero','prepared-vm-coordinator','prepared-cold-caller']
    for index,(path,payload,row,label) in enumerate(zip(paths,payloads,bound,labels,strict=True)):
        obj=elf(payload)
        exports={name:symbol for name,symbol in obj['symbols'].items() if symbol['info']==18 and symbol['section']==1}
        assert exports and not all_exports.intersection(exports)
        all_exports.update(exports)
        assert row['object_sha256']==sha(payload)
        base_at,size=row['base'],row['text_bytes'];assert size>0
        addresses={name:final['symbols'][name]['value'] for name in exports}
        assert all(base_at<=value<base_at+size for value in addresses.values())
        offset=base_at-section['address']
        assert boot.executable_bytes(raw,base_at,size)==section['data'][offset:offset+size]
        spans.append([base_at,base_at+size])
        row.update(index=index,component=label,object=identity(path),exports=addresses,
                   actual_RX_segment_checked=True)
    assert len(all_exports)==20
    actual_exports={name for name,symbol in final['symbols'].items()
        if symbol['info']==18 and symbol['section']==section['index']}
    assert actual_exports==all_exports
    ordered=sorted(spans);assert all(left[1]<=right[0] for left,right in zip(ordered,ordered[1:]))
    assert section['address']<=ordered[0][0] and ordered[-1][1]<=section['address']+section['size']
    assert sum(len(row['relocations']) for row in bound)==25
    assert final['sections']['.hia.abi']['data']==b''.join(elf(item)['sections']['.hia.abi']['data'] for item in payloads[:13])
    vm_binding=vm.vm_contract.linked_binding(payloads[-2],linked,
        imports=vm.IMPORT_SIGNATURES,exports=vm.EXPORT_SIGNATURES)
    cold_binding=cold.contract.linked_binding(payloads[-1],linked,
        imports=cold.IMPORTS,exports=cold.EXPORTS)
    return dict(objects=bound,object_spans=spans,text_bytes=section['size'],
        complete_text_sha256=sha(section['data']),vm_metadata=vm_binding,cold_metadata=cold_binding,
        complete_ordinary_metadata_preserved=True,relocations=25,
        mixed_profile_native_prelink_proved=False),final

def measure(parsed,binding,decoder):
    section=parsed['sections']['.text'];policy=stack.load_policy()
    instructions=stack.decode(section['data'],section['address'],decoder)
    symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    names={value:name for row in binding['objects'] for name,value in row['exports'].items()}
    def label(address):
        if address in names:return names[address]
        owners=[row for row in binding['objects'] if row['base']<=address<row['base']+row['text_bytes']]
        assert len(owners)==1
        return owners[0]['component']+'+'+hex(address-owners[0]['base'])
    assert policy['separate_stack_bytes']['syscall']==262144
    results={}
    for export,limit in ENTRY_CAPACITIES.items():
        analyzer=stack.Analyzer(instructions,binding['object_spans'],symbols,-1,limit)
        bound=analyzer.function(symbols[export])
        assert bound['return_sites']>0 and not analyzer.handoff_sites
        inclusive=bound['bytes']+8
        required=inclusive*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
        results[export]=dict(export=export,address=symbols[export],function_bytes=bound['bytes'],
            external_call_return_bytes=8,with_one_call_return_bytes=inclusive,
            required_stack_bytes=required,capacity_bytes=limit,policy_fits=required<=limit,
            minimum_capacity_multiple=policy['minimum_capacity_multiple'],
            additional_reserve_bytes=policy['additional_reserve_bytes'],
            remaining_after_policy_bytes=limit-required,critical_chain=[label(at) for at in bound['chain']],
            critical_chain_addresses=bound['chain'],reachable_functions=len(analyzer.functions),
            reachable_instructions=len(analyzer.decoded_reachable),
            synchronous_trap_sites=sorted(analyzer.trap_sites),
            functions=[{**row,'name':label(at)} for (at,mode),row in sorted(analyzer.functions.items())],
            indirect_calls=0,recursive_calls=0,unknown_stack_mutations=0,
            actual_outer_boot_or_syscall_caller_included=False,
            surrounding_caller_composition='outer caller debt + 8 + function_bytes')
    return results

def check(paths,output):
    reports=read_reports(paths);output=Path(output).resolve()
    assert all(not output.is_relative_to(Path(row['output']).resolve()) for row in reports.values())
    output.mkdir(parents=True,exist_ok=False);report_path=output/'report.json'
    result=dict(schema=SCHEMA,status='CHECKING',output=str(output),
        reports={name:identity(path) for name,path in paths.items()},
        subject_native_calls=0,privileged_executions=0,guest_executions=0,privileged_subject_libraries_loaded=0,
        ordinary_gate_returned=False,ordinary_library_loaded_by_existing_gate=False,
        modified_runtime_images=0,unified_mixed_profile_native_gate=False,
        complete_outer_runtime_stack_proved=False,runtime_route_installed=False,
        default_runtime_adopted=False,full_linux_acceptance='HOLD')
    try:
        result['source_inputs']={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in result['source_inputs'].items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw);target.chmod(row['mode'])
        result['policy']=identity(stack.POLICY);result['analyzer']=identity(stack.__file__)
        tools={name:Path(reports['base']['tools'][name]['path']) for name in ('ld','nm','objcopy','objdump')}
        result['tools']={name:identity(path) for name,path in tools.items()}
        compiler=Path(reports['prepare']['compiler']['path'])
        policy_provider.source_binding()
        capture=prior.compile_source(output/'capture',compiler,CAPTURE.read_bytes(),name='brk-prepare-capture')
        result['capture']=verify_capture(capture,compiler)
        zero=original_stack.native._compile_standalone(output/'zero',ZERO.read_bytes(),
            Path(reports['base']['kernel_compiler']['path']),original_stack.ZERO_EXPORT,tools)
        zero.update(original_source=base.identity(ZERO),original_source_relative=str(ZERO.relative_to(ROOT)),
            source_body_unchanged=True,runtime_qualified=False)
        result['zero']=original_stack.verify_zero(zero,reports['base'])
        result['new_object_compiler_invocations']=4
        ordinary,hashes,records=ordinary_paths(reports,capture)
        admission=output/'ordinary-admission';admission.mkdir()
        gate=prior.unified.admit_and_link(Path(reports['prepare']['core']['path']),admission,
            list(map(Path,ordinary)),exported=cold.author.PREPARE,expected_object_sha256=hashes)
        pre=gate['prelink'];assert (pre['code'],pre['objects'],pre['records'],pre['relocations'])==(0,13,18,4)
        assert not gate['linked']['native_observations']
        result['ordinary_gate']=gate
        result['ordinary_gate_returned']=True
        result['ordinary_library_loaded_by_existing_gate']=True
        provider=reports['vm']['caller']['contract']
        result['vm_ordinary_bindings']=vm.vm_contract.bind_ordinary_providers(provider,records)
        assert len(result['vm_ordinary_bindings'])==9
        public=reports['publisher']['caller'];vm_object=reports['vm']['caller']['object'];cold_object=reports['cold']['object']
        objects=[*ordinary,public['path'],zero['path'],vm_object['path'],cold_object['path']]
        hashes=[*hashes,public['object_sha256'],zero['object_sha256'],vm_object['sha256'],cold_object['sha256']]
        assert len(objects)==len(set(objects))==len(hashes)==17
        result.update(objects=[identity(path) for path in objects],native_object_count=17,
            ordinary_objects=13,real_privileged_terminal_objects=2,vm_objects=1,cold_objects=1)
        linked=output/'prepared-cold-component.elf'
        with sealed_objects(objects,hashes) as snapshot:
            assert [path.read_bytes() for path in snapshot['paths']]==snapshot['payloads']
            command=[str(tools['ld']),'-shared','--no-undefined','-Bsymbolic','-z','noexecstack',
                '--build-id=none','-e','0','-o',str(linked),*map(str,snapshot['paths'])]
            result['link']=dict(argv=command,attempted=True,known_return=False);write_json(report_path,result)
            run=subprocess.run(command,capture_output=True,timeout=60,pass_fds=snapshot['descriptors'])
            stdout=output/'link.stdout';stderr=output/'link.stderr'
            stdout.write_bytes(run.stdout);stderr.write_bytes(run.stderr)
            result['link'].update(known_return=True,exit_code=run.returncode,stdout=identity(stdout),stderr=identity(stderr))
            assert run.returncode==0 and not run.stderr.strip()
            linked.chmod(0o644);binding,parsed=whole_bindings(objects,snapshot['payloads'],linked)
            result['linked']=identity(linked);result['binding']=binding
            result['sealed_snapshot']=dict(object_sha256=hashes,seal_mask=snapshot['seals'],
                immutable_inputs_read_back=True,linker_consumed_same_sealed_objects=True)
            result['entries']=measure(parsed,binding,tools['objdump'])
            verify_originals(objects,snapshot['payloads'])
        assert all(row['policy_fits'] for row in result['entries'].values()),'component exceeds unchanged stack policy'
        result['status']='PASS'
        result['artifacts']={name:row for name,row in vm.tree_inventory(output).items() if name!='report.json'}
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:write_json(report_path,result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='PASS'
    output=Path(result['output'])
    paths={name:row['path'] for name,row in result['reports'].items()};reports=read_reports(paths)
    assert {name:identity(path) for name,path in paths.items()}==result['reports']
    assert set(result['source_inputs'])=={str(path.relative_to(ROOT)) for path in source_paths()}
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row and vm.relative_identity(identity(output/'inputs'/name))==vm.relative_identity(row)
    assert identity(stack.POLICY)==result['policy'] and identity(stack.__file__)==result['analyzer']
    for row in result['tools'].values():assert identity(row['path'])==row
    verify_capture(result['capture'],reports['prepare']['compiler']['path'])
    original_stack.verify_zero(result['zero'],reports['base'])
    ordinary,hashes,records=ordinary_paths(reports,result['capture'])
    gate=result['ordinary_gate'];pre=gate['prelink'];admission=output/'ordinary-admission'
    assert (pre['code'],pre['objects'],pre['records'],pre['relocations'],pre['object_capacity'])==(0,13,18,4,24)
    assert pre['admitted_object_sha256']==hashes and not gate['linked']['native_observations']
    for name,key in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        assert sha((admission/name).read_bytes())==pre[key]
    assert sha(Path(gate['linked']['path']).read_bytes())==gate['linked']['shared_sha256']
    base.linked_object_bindings([Path(path).read_bytes() for path in ordinary],gate['linked']['path'])
    assert vm.vm_contract.bind_ordinary_providers(reports['vm']['caller']['contract'],records)==result['vm_ordinary_bindings']
    objects=[*ordinary,reports['publisher']['caller']['path'],result['zero']['path'],
        reports['vm']['caller']['object']['path'],reports['cold']['object']['path']]
    assert [identity(path) for path in objects]==result['objects']
    assert result['sealed_snapshot']==dict(object_sha256=[sha(Path(path).read_bytes()) for path in objects],
        seal_mask=15,immutable_inputs_read_back=True,linker_consumed_same_sealed_objects=True)
    assert identity(result['linked']['path'])==result['linked']
    binding,parsed=whole_bindings(objects,[Path(path).read_bytes() for path in objects],result['linked']['path'])
    assert binding==result['binding']
    assert measure(parsed,binding,Path(result['tools']['objdump']['path']))==result['entries']
    assert all(row['policy_fits'] for row in result['entries'].values())
    assert result['new_object_compiler_invocations']==4
    assert (result['native_object_count'],result['ordinary_objects'],result['real_privileged_terminal_objects'],
        result['vm_objects'],result['cold_objects'])==(17,13,2,1,1)
    assert result['link']['attempted'] and result['link']['known_return'] and result['link']['exit_code']==0
    for key in ('stdout','stderr'):assert identity(result['link'][key]['path'])==result['link'][key]
    assert result['link']['stderr']['bytes']==0
    assert {name:row for name,row in vm.tree_inventory(output).items() if name!='report.json'}==result['artifacts']
    assert result['subject_native_calls']==result['privileged_executions']==result['guest_executions']==0
    assert result['privileged_subject_libraries_loaded']==result['modified_runtime_images']==0
    assert result['ordinary_gate_returned'] and result['ordinary_library_loaded_by_existing_gate']
    assert not any(result[key] for key in ('unified_mixed_profile_native_gate','complete_outer_runtime_stack_proved',
        'runtime_route_installed','default_runtime_adopted')) and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-report',type=Path)
    for name in RECEIPTS:parser.add_argument('--'+name+'-report',type=Path)
    parser.add_argument('--output',type=Path);args=parser.parse_args()
    if args.verify_report:result=verify(json.loads(args.verify_report.read_bytes()))
    else:
        paths={name:getattr(args,name+'_report') for name in RECEIPTS}
        assert args.output and all(paths.values());result=check(paths,args.output)
    print(json.dumps(dict(status=result['status'],objects=result['native_object_count'],relocations=result['binding']['relocations'],
        entries={name:row['required_stack_bytes'] for name,row in result['entries'].items()},
        subject_native_calls=0,privileged_executions=0,complete_outer_runtime_stack_proved=False)))

if __name__=='__main__':main()
