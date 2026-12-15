#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the default-frame current/continuation caller while preserving both wait objects.

This produces a sealed ordinary library and standalone stack measurements.
It does not execute any exported subject or qualify architectural ownership.
"""
from __future__ import annotations
import argparse,json,re,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_wait4_plan_build_support as raw_wait
owner=raw_wait.owner
sha,identity,elf=owner.sha,owner.identity,owner.elf
disjoint,stack,unified=owner.disjoint,owner.stack,owner.unified
abi_records=owner.abi_records
SOURCE=ROOT/'src/default_task_authority.hepta'
ABI=ROOT/'compatibility/default-task-authority-abi.json'
DOC=ROOT/'docs/native-default-task-authority.md'
SCHEMA='heptakernel.default-task-authority-native.v1'
SOURCE_SHA256='9573ec05b5c91be4af07dea718eb27f0a1758a39d17587117dc822e83bf68f4a'
ABI_SHA256='bf8658291288cbf01017383c4b063e88deadfc5314f9da780fe863e5069b22c9'
RAW_OBJECT_SHA256='f557704e5670b4948b1383f26308d6e42bf80cb60e1c2918e82f83b0d7e68450'
CALLER_EXPORTS=('native_default_task_init','native_default_task_capture','native_default_task_dispatch','native_default_task_cleanup_finish','native_default_task_wake','native_default_task_selected_frame','native_default_task_legacy_finish',)
IMPORTS=('native_task_wait4_plan','native_task_normal_terminal_publish','native_task_wait_consume')
EXPORTS=CALLER_EXPORTS+raw_wait.EXPORTS
RECORDS=[
 [CALLER_EXPORTS[0],2,[6,6,7],1,14,6,0,1],
 [CALLER_EXPORTS[1],2,[6,6,7],1,14,6,0,1],
 [CALLER_EXPORTS[2],2,[7,7],1,14,4,0,1],
 [CALLER_EXPORTS[3],2,[6,7,3],1,14,5,0,1],
 [CALLER_EXPORTS[4],2,[7,7],1,14,4,0,1],
 [CALLER_EXPORTS[5],2,[7],1,10,2,0,1],
 [CALLER_EXPORTS[6],2,[6,7,3],1,14,5,0,1],
 [IMPORTS[0],1,[6,6,7],1,14,6,1,1],
 [IMPORTS[1],1,[6,7,7],1,14,6,1,1],
 [IMPORTS[2],1,[6,7,7],1,14,6,1,1]]
LINK_ORDER=('caller','raw_wait','terminal')

def source_paths():
    return sorted(set(raw_wait.source_paths())|{SOURCE,ABI,DOC,Path(__file__).resolve(),
        ROOT/'src/task_pair_authority.hepta',ROOT/'compatibility/task-pair-authority-abi.json'})

def source_binding():
    source=SOURCE.read_bytes();abi=ABI.read_bytes();contract=json.loads(abi)
    assert sha(source)==SOURCE_SHA256 and sha(abi)==ABI_SHA256
    assert contract['schema']=='heptakernel.default-task-authority-abi.v1' and contract['version']==1
    assert contract['source']==str(SOURCE.relative_to(ROOT)) and contract['source_sha256']==SOURCE_SHA256
    assert contract['profile']=='hepta.hia.program.disjoint.v1'
    assert [r['name'] for r in contract['exports']]==list(CALLER_EXPORTS)
    parameters=[['readbuf','readbuf','mutbuf'],['readbuf','readbuf','mutbuf'],['mutbuf','mutbuf'],
        ['readbuf','mutbuf','u32'],['mutbuf','mutbuf'],['mutbuf'],['readbuf','mutbuf','u32']]
    roots=[[256,320,1408],[160,112,1408],[1408,4096],[32,1408,None],[1408,4096],[1408],[160,1408,None]]
    assert [r['parameters'] for r in contract['exports']]==parameters
    assert [r['root_bytes'] for r in contract['exports']]==roots
    assert all(r['result']=='u64' and r['effects']==(['read','trap'] if i==5 else ['read','write','trap'])
        for i,r in enumerate(contract['exports']))
    assert [r['name'] for r in contract['imports']]==list(IMPORTS)
    assert [r['parameters'] for r in contract['imports']]==[['readbuf','readbuf','mutbuf'],['readbuf','mutbuf','mutbuf'],['readbuf','mutbuf','mutbuf']]
    assert [r['root_bytes'] for r in contract['imports']]==[[64,128,352],[64,128,32],[288,128,32]]
    assert all(r['result']=='u64' and r['effects']==['read','write','trap'] for r in contract['imports'])
    graph=contract['planned_graph']
    assert (graph['objects'],graph['records'],graph['external_relocations'],graph['object_capacity'])==(3,16,4,24)
    assert (graph['caller_records'],graph['caller_import_relocations'],graph['exports'],graph['preserved_original_exports'])==(10,3,12,5)
    assert graph['preserved_complete_objects'][0]['object_sha256']==RAW_OBJECT_SHA256
    assert graph['preserved_complete_objects'][1]['object_sha256']==raw_wait.PROVIDER_OBJECT_SHA256
    assert graph['preserved_complete_objects'][0]['exports']==[raw_wait.EXPORT]
    assert graph['preserved_complete_objects'][1]['exports']==list(owner.EXPORTS)
    expected=[['base_config',64,128],['parent_record',192,64],['child_record',256,64],
        ['parent_continuation',320,160],['child_continuation',480,160],['terminal_ledger',640,128],
        ['raw_wait_request',768,64],['raw_wait_workspace',832,352],['terminal_request',1184,64],
        ['terminal_reply',1248,32],['resource_bindings',1280,128]]
    assert contract['authority']['regions']==expected and contract['authority']['bytes']==1408
    assert all(a+b==c for (_,a,b),(_,c,_) in zip(expected,expected[1:])) and expected[-1][1]+expected[-1][2]==1408
    assert contract['config']['bytes']==256 and contract['hardware_witness']['bytes']==112
    assert contract['frame']['register_word_order']==['r15','r14','r13','r12','r11','r10','r9','r8','rbp','rdi','rsi','rdx','rcx','rbx','rax','rip','cs','rflags','rsp','ss']
    assert (contract['frame']['cs'],contract['frame']['ss'])==(0x43,0x3b)
    assert (contract['frame']['required_flags'],contract['frame']['allowed_flags'])==(514,2428887)
    policy=contract['stack_policy']
    assert [policy[n] for n in ('boot_bytes','fault_bytes','syscall_bytes','irq_bytes')]==[65536,16384,262144,262144]
    assert policy['component_reservation_bytes']==65536 and policy['maximum_export_bound_if_policy_passes']==20472
    assert policy['formula']=='3 * (8 + measured_export_transitive_bound) + 4096' and policy['measure_every_export'] is True
    assert policy['reuse_old_standalone_bound'] is policy['reuse_old_whole_image_bound'] is False
    assert contract['hardware_witness']['ordinary_success_authenticates_hardware'] is False
    assert contract['hardware_witness']['pit_entry_supported'] is False
    assert source.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(CALLER_EXPORTS).encode()+b')\n')
    assert re.findall(rb'^import ([A-Za-z_0-9]+)\(',source,re.M)==[name.encode() for name in IMPORTS]
    assert all(source.count(b'"function":"'+name.encode()+b'"')==1 for name in IMPORTS)
    assert all(token not in source for token in (b'x86.',b'buffer.address',b'borrow.address',b'mmio.',b'atomic.'))
    prior=ROOT/'src/task_pair_authority.hepta';prior_raw=prior.read_bytes()
    original_abi=ROOT/'compatibility/task-pair-authority-abi.json'
    assert sha(prior_raw)==contract['derivation']['sha256']=='e1a020f99ca0ec2204828738672fb8044891f4e9e038a20d171674f79804b193'
    assert json.loads(original_abi.read_bytes())['source_sha256']==sha(prior_raw)
    def functions(raw):
        return {m.group(1).decode():m.group(0) for m in re.finditer(rb'^fn ([A-Za-z0-9_]+)\([\s\S]*?^end$',raw,re.M)}
    old_functions=functions(prior_raw);new_functions=functions(source)
    rows=contract['derivation']['functions'];assert len(rows)==19
    assert len({r['function'] for r in rows})==len({r['original_function'] for r in rows})==19
    for row in rows:
        original=old_functions[row['original_function']]
        renamed=re.sub(rb'\btp_',b'dt_',original).replace(b'native_task_pair_init',b'dt_base_init')
        candidate=new_functions[row['function']]
        assert (sha(original),sha(renamed),sha(candidate))==(row['original_sha256'],row['renamed_original_sha256'],row['candidate_sha256'])
        assert row['rename_only'] is (renamed==candidate)
    assert sum(r['rename_only'] for r in rows)==12 and len(new_functions)==36
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=contract,original_graph=raw_wait.source_binding(),
        qualified_pair_source=identity(prior),qualified_pair_abi=identity(original_abi),
        explicit_derived_private_functions=19,rename_only_private_functions=12)

def inspect_caller(row):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items() if value['info']==18 and value['section']==section['index']}
    assert set(exports)==set(CALLER_EXPORTS)
    for symbol in exports.values():assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)==set(IMPORTS) and all(r['info']==18 for r in undefined.values())
    records=abi_records(Path(row['path']));assert records==row['abi']
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],r['register_words'],r['calls'],r['contract']] for r in records]==RECORDS
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,3232)
    assert metadata['data'][:8]==b'HIALVW01'
    relocation=parsed['sections']['.rela.text'];assert relocation['size']==72
    assert all(not r['size'] or name=='.rela.text' for name,r in parsed['sections'].items() if r['type'] in (4,9))
    names=[];sites=[]
    for at in range(0,72,24):
        offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
        assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=section['size']
        assert section['data'][offset-1]==0xe8 and section['data'][offset:offset+4]==bytes(4)
        symbol=parsed['records'][info>>32];assert symbol['section']==0 and symbol['name'] in IMPORTS
        names.append(symbol['name']);sites.append(offset)
    assert sorted(names)==sorted(IMPORTS) and len(set(sites))==3
    return raw,parsed,exports,records

def text_bindings(caller,raw_caller,terminal,library):
    inspected=[inspect_caller(caller),raw_wait.inspect_caller(raw_caller),owner.inspect_object(terminal)]
    assert raw_caller['object_sha256']==RAW_OBJECT_SHA256
    assert terminal['object_sha256']==raw_wait.PROVIDER_OBJECT_SHA256 and terminal['text_sha256']==raw_wait.PROVIDER_TEXT_SHA256
    linked_raw=Path(library).read_bytes();assert linked_raw[:6]==b'\x7fELF\x02\x01'
    assert struct.unpack_from('<HHI',linked_raw,16)==(3,62,1)
    final=elf(linked_raw);results={};intervals=[];metadata=[]
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    assert not {name for name,row in final['symbols'].items() if name and row['section']==0}
    assert {name for name,row in final['symbols'].items() if row['info']==18 and row['section']==final['sections']['.text']['index']}==set(EXPORTS)
    permitted=[set(IMPORTS),{raw_wait.PROVIDER},set()]
    for role,row,(raw,parsed,exports,records),wanted,count in zip(LINK_ORDER,(caller,raw_caller,terminal),inspected,permitted,(3,1,0),strict=True):
        section=parsed['sections']['.text'];bases={final['symbols'][name]['value']-s['value'] for name,s in exports.items()}
        assert len(bases)==1;base=bases.pop();expected=bytearray(section['data']);calls=[];names=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''));assert relocation['size']==24*count
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
            target=parsed['records'][info>>32]['name'];assert target in wanted
            destination=final['symbols'][target]['value'];displacement=destination+addend-base-offset
            assert -(1<<31)<=displacement<(1<<31);struct.pack_into('<i',expected,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=destination,displacement=displacement));names.append(target)
        assert set(names)==wanted and len(names)==count
        assert owner.prior.fetch.disk.block.section_bytes_at(final,base,len(expected))==expected
        for name,symbol in exports.items():
            linked=final['symbols'][name];assert linked['info']==18 and linked['size']==symbol['size']
        intervals.append((base,base+len(expected)))
        raw_meta=parsed['sections']['.hia.abi'];assert raw_meta['size']%8==0;metadata.append(raw_meta['data'])
        results[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(expected),
            original_text_sha256=sha(section['data']),linked_text_sha256=sha(expected),relocations=calls,
            exports={name:dict(address=final['symbols'][name]['value'],object_offset=s['value'],bytes=s['size']) for name,s in exports.items()},abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    section=final['sections']['.hia.abi'];assert (section['type'],section['flags'],section['alignment'],section['size'])==(1,0,8,5216)
    assert section['data']==b''.join(metadata)
    assert results['terminal']['original_text_sha256']==results['terminal']['linked_text_sha256']==raw_wait.PROVIDER_TEXT_SHA256
    return dict(objects=results,nonoverlapping_whole_texts=True,both_original_whole_objects_preserved=True,
        all_five_original_exports_preserved=True,only_declared_rel32_changed=True,
        metadata=dict(bytes=5216,sha256=sha(section['data']),alignment=8,explicit_link_order=list(LINK_ORDER),
            record_counts=[10,2,4],complete_original_sections_concatenated=True,extra_padding_bytes=0),
        linked_file_bytes_only=True,subject_library_loaded=False,
        ordinary_contract=1,mixed_privileged_prelink_claim=False)

def admit_and_link_static(core_compiler,output,rows):
    """Run the unchanged cap24 gate, then link subject bytes without loading them.

    The published gate retains its existing native loader and execution. Only
    the three subject objects use this static-only link; no CDLL is constructed
    for their library and no subject export is exposed to a host caller.
    """
    output=Path(output).resolve();paths=[Path(row['path']) for row in rows]
    hashes=[row['object_sha256'] for row in rows];assert len(paths)==3
    tools={}
    for name in ('ld','nm'):
        executable=shutil.which(name);assert executable,name
        tools[name]=identity(Path(executable).resolve())
    attempt=dict(schema='heptakernel.default-task-authority-static-link.v1',status='FAIL',
        tools=tools,commands=[],subject_library_loaded=False,subject_entry_calls=0)
    def command(label,arguments,*,pass_fds=()):
        stdout=output/(label+'.stdout');stderr=output/(label+'.stderr')
        with stdout.open('xb') as out,stderr.open('xb') as err:
            result=subprocess.run(arguments,stdout=out,stderr=err,timeout=60,pass_fds=pass_fds)
        row=dict(label=label,arguments=arguments,returncode=result.returncode,
            stdout=identity(stdout),stderr=identity(stderr))
        attempt['commands'].append(row)
        owner.write_json(output/'static-link-report.json',attempt)
        assert result.returncode==0,row
        return stdout.read_bytes()
    try:
        with unified.sealed_objects(paths,hashes) as snapshot:
            gate_library,gate,receipt=unified.load_unified_gate(output,core_compiler)
            assert (receipt['object_capacity'],receipt['output_bytes'])==(24,256)
            payload=unified.bundle(snapshot['payloads']);(output/'bundle.bin').write_bytes(payload)
            code,answer,workspace=unified.gate_call(gate,payload)
            (output/'gate-output.bin').write_bytes(answer);(output/'gate-workspace.bin').write_bytes(workspace)
            assert code==0 and answer[:8]==b'HIALVO01',(code,answer.hex())
            records=[record for path in snapshot['paths'] for record in abi_records(path)]
            relocations=sum(elf(raw)['sections']['.rela.text']['size']//24 for raw in snapshot['payloads'])
            assert struct.unpack_from('<3Q',answer,8)==(3,len(records),relocations)==(3,16,4)
            order=list(struct.unpack_from('<3Q',answer,32));assert sorted(order)==[0,1,2]
            assert len(answer)==256 and answer[56:]==bytes(200)
            assert all(row['contract']==1 and row['register_words']<=6 for row in records)
            unified.verify_originals(paths,snapshot['payloads'])
            linked_dir=output/'linked';linked_dir.mkdir()
            shared=linked_dir/(CALLER_EXPORTS[2]+'.so')
            command('subject-link',[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic',
                '-z','noexecstack','-o',str(shared),*map(str,snapshot['paths'])],
                pass_fds=snapshot['descriptors'])
            assert command('subject-undefined-symbols',[tools['nm']['path'],'-u',str(shared)]).strip()==b''
            raw=shared.read_bytes();assert raw[:6]==b'\x7fELF\x02\x01'
            assert struct.unpack_from('<HHI',raw,16)==(3,62,1)
            final=elf(raw);assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
            binding=text_bindings(*rows,shared)
            unified.verify_originals(paths,snapshot['payloads'])
            for row in tools.values():assert identity(row['path'])==row
            linked=dict(path=str(shared),shared_sha256=sha(raw),
                admitted_objects_match_linked_objects=True,complete_linked_text_unchanged=True,
                subject_library_loaded=False,subject_entry_calls=0,undefined_symbols=[],
                bindings=[binding['objects'][name] for name in LINK_ORDER])
            prelink=dict(code=code,objects=3,records=16,relocations=4,order=order,native_gate=receipt,
                profile=receipt['profile'],object_capacity=24,output_bytes=256,selected_by_object_count=True,
                input_sha256=sha(payload),output_sha256=sha(answer),workspace_sha256=sha(workspace),
                complete_readonly_input_unchanged=True,immutable_link_inputs=True,
                admitted_object_sha256=snapshot['sha256'],linux_memfd_seals=snapshot['seals'])
        attempt.update(status='STATIC_LINKED',prelink=prelink,linked=linked)
        return dict(prelink=prelink,linked=linked)
    except BaseException as error:
        attempt['error']=repr(error);raise
    finally:owner.write_json(output/'static-link-report.json',attempt)

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes());section=parsed['sections']['.text']
    symbols={name:r['value'] for name,r in parsed['symbols'].items()};decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy();assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    instructions=stack.decode(section['data'],section['address'],decoder);bounds={}
    for name in EXPORTS:
        analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
        bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
        complete=bound['bytes']+8;required=3*complete+4096;assert required<=65536,(name,required)
        bounds[name]=dict(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,required_stack_bytes=required,
            reachable_functions=len(analyzer.functions),critical_chain=bound['chain'])
    worst=max(EXPORTS,key=lambda name:bounds[name]['required_stack_bytes'])
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,exports=bounds,
        maximum_export=worst,required_stack_bytes=bounds[worst]['required_stack_bytes'],fixed_stack_bytes=65536,
        minimum_capacity_multiple=3,additional_reserve_bytes=4096,all_twelve_complete_export_graphs_analyzed=True,
        standalone_only=True,full_image_four_stack_proofs_required=True,actual_task_transfer_stack_not_proved_here=True)

def compile_source(output,compiler,source,*,name='default-task-authority'):
    return owner.compile_source(output,compiler,source,name=name)

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,default_wait4_qualified=False,
        fork_qualified=False,resource_reclamation_qualified=False,component_entry_calls=0,original_owner_entry_calls=0,
        actual_task_terminations=0,actual_wait_syscalls=0,privileged_operations_executed=0,guest_executions=0,
        subject_library_loaded=False,subject_entry_calls=0,full_linux_acceptance='HOLD')
    owner.write_json(output/'report.json',result)
    try:
        binding=source_binding();inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            destination=output/'inputs'/name;destination.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];destination.write_bytes(raw)
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        qualification=disjoint.validate_compiler(directory);compilers=dict(core=identity(core),disjoint=identity(directory/'compiler-rebuilt-2'))
        tool_paths=dict(python=Path(sys.executable).resolve())
        for name in ('ld','nm','objdump'):
            executable=shutil.which(name);assert executable,name;tool_paths[name]=Path(executable).resolve()
        tools={name:identity(path) for name,path in tool_paths.items()}
        result.update(binding=binding,source_inputs=inputs,compilers=compilers,compiler_qualification=qualification,tools=tools)
        owner.write_json(output/'report.json',result)
        objects=output/'objects';objects.mkdir();rows=[]
        for name,source in [('default-task-authority',SOURCE),('raw-wait4-original',raw_wait.SOURCE),('terminal-wait-original',owner.SOURCE)]:
            rows.append(compile_source(objects,directory/'compiler-rebuilt-2',source.read_bytes(),name=name))
            result['completed_object_compiles']=list(rows);owner.write_json(output/'report.json',result)
        caller,raw_caller,terminal=rows;inspect_caller(caller);raw_wait.inspect_caller(raw_caller);owner.inspect_object(terminal)
        assert raw_caller['object_sha256']==RAW_OBJECT_SHA256 and terminal['object_sha256']==raw_wait.PROVIDER_OBJECT_SHA256
        admission=output/'admission';admission.mkdir();paths=[Path(row['path']) for row in rows];hashes=[row['object_sha256'] for row in rows]
        graph=admit_and_link_static(core,admission,rows)
        result.update(status='COMPILED',binding=binding,source_inputs=inputs,compilers=compilers,compiler_qualification=qualification,
            caller=caller,raw_wait=raw_caller,terminal=terminal,graph=dict(object_paths=list(map(str,paths)),object_sha256=hashes,**graph),
            native_object_count=3,preserved_original_objects=2,new_caller_count=1,ordinary_export_count=12,preserved_original_exports=5,
            shared_library=identity(graph['linked']['path']),
            compile_files={path.name:identity(path) for path in sorted(objects.iterdir()) if path.is_file()},
            gate_files={name:identity(admission/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            admission_files={str(path.relative_to(admission)):identity(path) for path in sorted(admission.rglob('*')) if path.is_file()},
            native_text_binding=text_bindings(caller,raw_caller,terminal,graph['linked']['path']))
        result['stack']=measure_stack(graph['linked']['path'])
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:owner.write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED' and result['binding']==source_binding()
    assert {str(path.relative_to(ROOT)) for path in source_paths()}==set(result['source_inputs'])
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row;raw=(Path(result['output'])/'inputs'/name).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert set(result['tools'])=={'python','ld','nm','objdump'}
    for row in result['tools'].values():assert identity(row['path'])==row
    assert result['compilers']['core']['sha256']==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    assert result['compiler_qualification']==disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    rows=[result[name] for name in LINK_ORDER];caller,raw_caller,terminal=rows
    inspect_caller(caller);raw_wait.inspect_caller(raw_caller);owner.inspect_object(terminal)
    assert raw_caller['object_sha256']==RAW_OBJECT_SHA256 and terminal['object_sha256']==raw_wait.PROVIDER_OBJECT_SHA256
    parent=Path(caller['path']).parent
    for row,source in zip(rows,(SOURCE,raw_wait.SOURCE,owner.SOURCE),strict=True):
        path=Path(row['path']);raw=path.read_bytes();assert path.parent==parent
        assert row['source_sha256']==sha(source.read_bytes()) and path.with_suffix('.hepta').read_bytes()==source.read_bytes()
        assert row['compiler_sha256']==result['compilers']['disjoint']['sha256'] and row['empty_PATH_identical_compiles']==2
        for generation in range(2):
            assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==raw
            assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
    assert set(result['compile_files'])=={path.name for path in parent.iterdir() if path.is_file()}
    for row in result['compile_files'].values():assert identity(row['path'])==row
    graph=result['graph'];assert graph['object_paths']==[row['path'] for row in rows] and graph['object_sha256']==[row['object_sha256'] for row in rows]
    gate=graph['prelink'];assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(3,16,4,24,0)
    assert gate['profile']=='heptakernel.hia-view-prelink24.v1' and gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15 and gate['output_bytes']==256
    assert set(result['gate_files'])=={'bundle.bin','gate-output.bin','gate-workspace.bin'}
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=result['gate_files'][name];assert identity(row['path'])==row and row['sha256']==gate[field]
    admission=parent.parent/'admission';gate_lock=json.loads(unified.UNIFIED_GATE_LOCK.read_bytes())
    native_gate=gate['native_gate']
    assert native_gate['lock_sha256']==sha(unified.UNIFIED_GATE_LOCK.read_bytes())
    assert native_gate['profile']==gate_lock['profile']==gate['profile']
    assert (native_gate['object_capacity'],native_gate['abi_record_capacity'],native_gate['output_bytes'],native_gate['workspace_bytes'])==(24,1024,256,65536)
    assert native_gate['original_16_object_gate_and_locks_unchanged'] is native_gate['loaded_complete_text_unchanged'] is True
    assert native_gate['compiler_sha256']==result['compilers']['core']['sha256']==gate_lock['compiler_sha256']
    assert (admission/'gate.hepta').read_bytes()==unified.UNIFIED_GATE_SOURCE.read_bytes()
    assert sha((admission/'gate.hepta').read_bytes())==native_gate['source_sha256']==gate_lock['source_sha256']
    gate_object=(admission/'gate.o').read_bytes();assert (admission/'gate.stdout').read_bytes()==gate_object
    assert sha(gate_object)==native_gate['object_sha256']==gate_lock['object_sha256']
    gate_text=elf(gate_object)['sections']['.text']['data']
    assert elf((admission/'gate.so').read_bytes())['sections']['.text']['data']==gate_text
    assert sha(gate_text)==native_gate['loaded_complete_text_sha256']==gate_lock['text_sha256']
    assert (admission/'bundle.bin').read_bytes()==unified.bundle([Path(row['path']).read_bytes() for row in rows])
    answer=(admission/'gate-output.bin').read_bytes()
    assert len(answer)==256 and answer[:8]==b'HIALVO01' and struct.unpack_from('<3Q',answer,8)==(3,16,4)
    assert list(struct.unpack_from('<3Q',answer,32))==gate['order'] and sorted(gate['order'])==[0,1,2]
    assert answer[56:]==bytes(200) and (admission/'gate-workspace.bin').stat().st_size==65536
    assert set(result['admission_files'])=={str(path.relative_to(admission)) for path in admission.rglob('*') if path.is_file()}
    for row in result['admission_files'].values():assert identity(row['path'])==row
    attempt=json.loads((admission/'static-link-report.json').read_bytes())
    assert attempt['schema']=='heptakernel.default-task-authority-static-link.v1' and attempt['status']=='STATIC_LINKED'
    assert attempt['prelink']==graph['prelink'] and attempt['linked']==graph['linked']
    assert attempt['subject_library_loaded'] is False and attempt['subject_entry_calls']==0
    assert [row['label'] for row in attempt['commands']]==['subject-link','subject-undefined-symbols']
    for row in attempt['commands']:
        assert row['returncode']==0 and identity(row['stdout']['path'])==row['stdout'] and identity(row['stderr']['path'])==row['stderr']
    assert attempt['tools']=={name:result['tools'][name] for name in ('ld','nm')}
    linked=graph['linked'];assert linked['admitted_objects_match_linked_objects'] is linked['complete_linked_text_unchanged'] is True
    assert linked['subject_library_loaded'] is False and linked['subject_entry_calls']==0 and linked['undefined_symbols']==[]
    assert result['shared_library']==identity(linked['path']) and result['shared_library']['sha256']==linked['shared_sha256']
    assert result['native_text_binding']==text_bindings(*rows,linked['path']) and result['stack']==measure_stack(linked['path'])
    assert linked['bindings']==[result['native_text_binding']['objects'][name] for name in LINK_ORDER]
    assert result['native_text_binding']['linked_file_bytes_only'] is True and result['native_text_binding']['subject_library_loaded'] is False
    assert set(result['stack']['exports'])==set(EXPORTS) and result['stack']['required_stack_bytes']<=65536
    assert (result['native_object_count'],result['preserved_original_objects'],result['new_caller_count'],result['ordinary_export_count'],result['preserved_original_exports'])==(3,2,1,12,5)
    for name in ('runtime_qualified','default_wait4_qualified','fork_qualified','resource_reclamation_qualified'):assert result[name] is False
    for name in ('component_entry_calls','original_owner_entry_calls','actual_task_terminations','actual_wait_syscalls','privileged_operations_executed','guest_executions'):assert result[name]==0
    assert result['subject_library_loaded'] is False and result['subject_entry_calls']==0
    assert result['full_linux_acceptance']=='HOLD'
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output');p.add_argument('--core-compiler');p.add_argument('--disjoint-compiler-dir');p.add_argument('--verify')
    a=p.parse_args()
    if a.verify:r=verify(json.loads(Path(a.verify).read_bytes()))
    else:
        assert a.output and a.core_compiler and a.disjoint_compiler_dir
        r=build(a.output,core_compiler=a.core_compiler,disjoint_compiler_dir=a.disjoint_compiler_dir)
    print(json.dumps(dict(schema=r['schema'],status=r['status'],native_objects=r['native_object_count'],preserved_objects=r['preserved_original_objects'],required_stack_bytes=r['stack']['required_stack_bytes'],subject_entry_calls=0,guest_executions=0,runtime_qualified=False)))
if __name__=='__main__':main()
