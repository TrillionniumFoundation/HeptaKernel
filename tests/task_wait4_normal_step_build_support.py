#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fresh three-object qualification of the owned-buffer wait4 staged-consumption step."""
from __future__ import annotations
import argparse, ast, hashlib, json, re, shutil, struct, sys
from functools import lru_cache
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Wait4 step qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_wait4_plan_build_support as planner
owner=planner.owner
sha,identity,elf=owner.sha,owner.identity,owner.elf
disjoint,stack,unified=owner.disjoint,owner.stack,owner.unified
abi_records=owner.abi_records
SOURCE=ROOT/'src/task_wait4_normal_step.hepta'
ABI=ROOT/'compatibility/task-wait4-normal-step-abi.json'
AUTHOR=ROOT/'tools/author_task_wait4_normal_step.py'
DOC=ROOT/'docs/native-task-wait4-normal-step.md'
EXPORT='native_task_wait4_normal_step'
IMPORTS=(planner.EXPORT,'native_task_wait_consume')
EXPORTS=(EXPORT,planner.EXPORT)+owner.EXPORTS
ROLES=('caller','planner','owner')
SCHEMA='heptakernel.task-wait4-normal-step-native.v1'
SOURCE_SHA256='fbaa919f58f8082b17c2be0478920ba78f453b999b1a4ebf7af1e7ddc949694c'
ABI_SHA256='4c2499ab7df7661c32d7d1134508c8868baca785e45609bade495592169d0cdb'
PUBLISHED_COMPONENT_COMMIT='04db41aede3905e95a590604064942d36fc92082'
PUBLISHED_COMPONENT_TREE='467c1490cf2a9f70aef77b5c6e2fd0e8690b5348'
FUNCTIONS=(EXPORT,'w4s_publish','w4s_read64','w4s_write64','w4s_copy')
RECORDS=[
    [EXPORT,2,[6,7,7],1,14,6,0,1],
    [planner.EXPORT,1,[6,6,7],1,14,6,1,1],
    ['native_task_wait_consume',1,[6,7,7],1,14,6,1,1]]
PINS={
    'src/task_wait4_normal_step.hepta':SOURCE_SHA256,
    'compatibility/task-wait4-normal-step-abi.json':ABI_SHA256,
    'tools/author_task_wait4_normal_step.py':'dcbd852898bd386f5f6e96ebf5b44a1d5a069fe9641b0b60927da9c1d9814c93',
    'docs/native-task-wait4-normal-step.md':'9e3cb3355727f94119ba4001ea6a323c8ad95223a7ec5b8dcfc176ca425ed85e',
    'tests/task_wait4_plan_build_support.py':'fef9558e29b5b08f7e7b60b0d3e52691cc50d6344ff381d50292b51b4283b50e',
    'tests/task_terminal_wait_build_support.py':'2d5143c2513e737b1e3e730c598613805c03d168a29181b19ba3972f82064b3e'}

@lru_cache(maxsize=256)
def _dependency_import_names(raw):
    """Cache only a pure immutable parse of complete newly read Python bytes."""
    assert type(raw) is bytes
    names=[]
    for node in ast.walk(ast.parse(raw)):
        if isinstance(node,ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node,ast.ImportFrom) and node.module:
            names.extend((node.module,*(node.module+'.'+alias.name for alias in node.names)))
    return tuple(names)

def _fresh_owner_source_paths():
    """Recompute all path membership; caller freshly guards the original AST."""
    paths=owner.own_source_paths()|set(owner.disjoint.input_paths())|set(owner.unified.prelink_input_paths())
    pending=[Path(owner.__file__).resolve()];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        raw=path.read_bytes()
        for name in _dependency_import_names(raw):
            suffix=Path(*name.split('.')).with_suffix('.py')
            for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                if candidate.is_file():pending.append(candidate)
    return sorted(paths|seen)

def source_paths():
    """Fresh paths and byte checks; only immutable import parsing can be reused."""
    assert planner.ROOT==owner.ROOT==ROOT
    assert planner.owner is owner
    providers=(
        (planner,'tests/task_wait4_plan_build_support.py','7ba0eed7b43055b00c26922626976f80ad0f335314f638a23ef65af14878e4a0'),
        (owner,'tests/task_terminal_wait_build_support.py','7d84c2af3ac156f79ceeb25eea05997ce348fd874c17dc44fc946b283228635c'))
    # Re-read and parse these functions every time. A provider dependency edit
    # requires an explicit review of this union too.
    for module,relative,expected_ast in providers:
        path=Path(module.__file__).resolve();assert path==ROOT/relative
        parsed=ast.parse(path.read_bytes(),filename=str(path))
        definitions=[node for node in parsed.body if
            isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and node.name=='source_paths']
        if len(definitions)!=1 or not isinstance(definitions[0],ast.FunctionDef):
            raise AssertionError('provider source_paths AST shape changed: '+relative)
        if sha(ast.dump(definitions[0],include_attributes=False).encode())!=expected_ast:
            raise AssertionError('provider source_paths AST shape changed: '+relative)
    paths=set(_fresh_owner_source_paths())
    paths.update({planner.SOURCE,planner.ABI,planner.DOC,Path(planner.__file__).resolve()})
    paths.update({SOURCE,ABI,AUTHOR,DOC,Path(__file__).resolve(),
        ROOT/'tests/test_task_wait4_normal_step.py'})
    return sorted(paths)

def source_binding():
    assert planner.ROOT==owner.ROOT==ROOT
    assert Path(planner.__file__).resolve()==ROOT/'tests/task_wait4_plan_build_support.py'
    assert Path(owner.__file__).resolve()==ROOT/'tests/task_terminal_wait_build_support.py'
    for name,digest in PINS.items():assert sha((ROOT/name).read_bytes())==digest,name
    raw=SOURCE.read_bytes();contract=json.loads(ABI.read_bytes())
    assert contract['schema']=='heptakernel.task-wait4-normal-step-abi.v1'
    assert contract['version']==1 and contract['profile']=='hepta.hia.program.disjoint.v1'
    assert contract['source']==str(SOURCE.relative_to(ROOT)) and contract['source_sha256']==SOURCE_SHA256
    assert contract['source_origin']['commit']=='031b4e0ba33bcf355f05dbdd4ddbcc6fa313ff00'
    assert contract['exports']==[dict(name=EXPORT,parameters=['readbuf','mutbuf','mutbuf'],
        root_bytes=[64,128,640],machine_argument_words=6,result='u64',effects=['read','write','trap'])]
    assert contract['imports']==[
        dict(name=planner.EXPORT,parameters=['readbuf','readbuf','mutbuf'],root_bytes=[64,128,352],
            result='u64',effects=['read','write','trap']),
        dict(name='native_task_wait_consume',parameters=['readbuf','mutbuf','mutbuf'],root_bytes=[288,128,32],
            result='u64',effects=['read','write','trap'])]
    assert contract['expected_graph']==dict(status='SOURCE_DERIVED_EXPECTATION_NOT_MEASURED',
        objects=3,abi_records=10,external_relocations=3,exports=7,object_capacity=24,new_caller_objects=1,
        preserved_complete_provider_objects=2,actual_object_hashes=None,actual_text_hashes=None,
        actual_metadata_bytes=None,actual_stack_bounds=None)
    work=contract['workspace']
    assert work==dict(bytes=640,range_convention='[offset,length] in bytes; every root/view has its complete extent',
        public_result=[0,128],private_ledger=[128,128],raw_planner_workspace=[256,352],
        nested_canonical_request=[256,64],nested_original_plan=[320,288],private_consume_reply=[608,32],
        no_implicit_buffer_allocation=True)
    result=contract['result']
    assert (result['bytes'],result['word_bytes'],result['byte_order'],result['ready_ascii'],result['ready_u64'])==(
        128,8,'little','HIAW4S01',3544424391007881544)
    assert result['reserved_range']==[96,32] and result['words'][-4:]==['reserved_0']*4
    assert result['zero_status_is_not_a_blocking_syscall_completion'] is True
    dispositions=result['dispositions'];assert [row['value'] for row in dispositions]==[0,1,2,3]
    assert [row['return_result_present'] for row in dispositions]==[0,1,1,1]
    assert [row['wait_status_present'] for row in dispositions]==[0,0,0,1]
    assert [row['consumed_normal_event'] for row in dispositions]==[0,0,0,1]
    assert dispositions[0]['completed_syscall'] is False
    assert contract['check_order']==[
        'all_three_exact_shapes','original_raw_planner_preflight_and_plan','first_actual_full_u64_status',
        'copy_live_to_private_ledger','original_consume_validation_and_private_update','second_actual_full_u64_status',
        'public_payload','live_ledger','public_READY_last']
    policy=contract['stack_policy']
    assert (policy['standalone_stack_reservation'],policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(65536,3,4096)
    positive={'complete_owned_ordinary_buffers_only','normal_terminal_events_only','private_ledger_consumption_composed'}
    for name,value in contract['scope'].items():
        if name in positive:assert value is True
        elif name=='actual_wait_syscalls':assert type(value) is int and value==0
        elif name=='full_linux_acceptance':assert value=='HOLD'
        else:assert value is False,(name,value)
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n')
    assert raw.endswith(b'end\n') and b'\n\n' not in raw
    assert tuple(x.decode() for x in re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M))==FUNCTIONS
    assert tuple(x.decode() for x in re.findall(rb'^import ([A-Za-z_0-9]+)\(',raw,re.M))==IMPORTS
    for name in IMPORTS:assert raw.count(b'"function":"'+name.encode()+b'"')==1
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address',b'mmio.'))
    original=planner.source_binding()
    assert contract['raw_request']==original['contract']['raw_request']
    assert contract['normalization']==original['contract']['normalization']
    modules=(planner,owner);assert len(contract['providers'])==len(modules)
    for entry,module in zip(contract['providers'],modules,strict=True):
        assert entry['source']==str(module.SOURCE.relative_to(ROOT)) and entry['abi']==str(module.ABI.relative_to(ROOT))
        for key in ('source','abi'):
            data=(ROOT/entry[key]).read_bytes();pin=entry[key+'_identity']
            assert pin==dict(bytes=len(data),sha256=sha(data),
                git_blob=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest())
        expected=[planner.EXPORT] if module is planner else list(owner.EXPORTS)
        assert entry['complete_exports']==expected and entry['preserve_complete_object'] is True
        assert entry['changed_provider_bytes']==0 and entry['fresh_composition_qualification_required'] is True
    return dict(source=identity(SOURCE),abi=identity(ABI),author=identity(AUTHOR),document=identity(DOC),
        contract=contract,original_planner=original,frozen_support_sha256=PINS,all_component_roots_equal=True,
        published_component_commit=PUBLISHED_COMPONENT_COMMIT,published_component_tree=PUBLISHED_COMPONENT_TREE,
        whole_source_root_commit_not_claimed=True)

def inspect_rows(rows):
    assert set(rows)==set(ROLES)
    return dict(caller=inspect_caller(rows['caller']),planner=planner.inspect_caller(rows['planner']),
        owner=owner.inspect_object(rows['owner']))

def compile_source(output,compiler,source,*,name='wait4-normal-step'):
    return owner.compile_source(output,compiler,source,name=name)

def scope():
    return dict(runtime_qualified=False,default_wait4_qualified=False,default_waitid_qualified=False,
        default_x32_waitid_qualified=False,concurrent_atomicity=False,hard_fault_rollback=False,
        actual_user_copyout=False,component_entry_calls=0,direct_provider_entry_calls=0,
        actual_task_terminations=0,actual_wait_syscalls=0,privileged_operations_executed=0,
        guest_executions=0,full_linux_acceptance='HOLD')


def inspect_caller(row):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items()
        if value['info']==18 and value['section']==section['index']}
    assert set(exports)=={EXPORT}
    symbol=exports[EXPORT]
    assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)==set(IMPORTS) and all(value['info']==18 for value in undefined.values())
    records=abi_records(Path(row['path']));assert records==row['abi']
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],
        r['register_words'],r['calls'],r['contract']] for r in records]==RECORDS
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,992)
    assert metadata['data'][:8]==b'HIALVW01'
    relocation=parsed['sections']['.rela.text'];assert relocation['size']==48
    assert all(not value['size'] or name=='.rela.text'
        for name,value in parsed['sections'].items() if value['type'] in (4,9))
    targets=[];offsets=[]
    for at in range(0,relocation['size'],24):
        offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
        assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=section['size']
        assert section['data'][offset-1]==0xe8 and section['data'][offset:offset+4]==bytes(4)
        target=parsed['records'][info>>32]
        assert target['name'] in IMPORTS and target['section']==0 and target['info']==18
        targets.append(target['name']);offsets.append(offset)
    assert Counter(targets)==Counter(IMPORTS) and len(set(offsets))==2
    assert all(a+4<=b for a,b in zip(sorted(offsets),sorted(offsets)[1:]))
    return raw,parsed,exports,records


def text_bindings(rows,library):
    """Compare all three complete object texts, adjusting only three declared rel32 slots."""
    inspected=inspect_rows(rows);final=elf(Path(library).read_bytes())
    whole=final['sections']['.text'];results={};intervals=[];metadata=[];all_exports=set()
    for role in ROLES:
        raw,parsed,exports,records=inspected[role];section=parsed['sections']['.text']
        bases={final['symbols'][name]['value']-symbol['value'] for name,symbol in exports.items()}
        assert len(bases)==1;base=bases.pop()
        assert whole['address']<=base<base+section['size']<=whole['address']+whole['size']
        expected=bytearray(section['data']);calls=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
        allowed=IMPORTS if role=='caller' else ((planner.PROVIDER,) if role=='planner' else ())
        assert relocation['size']==24*len(allowed)
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and expected[offset-1]==0xe8
            assert expected[offset:offset+4]==bytes(4)
            target=parsed['records'][info>>32]['name'];assert target in allowed
            destination=final['symbols'][target]['value']
            displacement=destination+addend-base-offset;assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',expected,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=destination,displacement=displacement))
        assert Counter(row['target'] for row in calls)==Counter(allowed)
        assert owner.prior.fetch.disk.block.section_bytes_at(final,base,len(expected))==expected
        assert not all_exports.intersection(exports);all_exports.update(exports)
        for name,symbol in exports.items():
            linked=final['symbols'][name]
            assert linked['info']==18 and linked['size']==symbol['size']
        intervals.append((base,base+len(expected)));metadata.append(parsed['sections']['.hia.abi']['data'])
        results[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(expected),
            original_text_sha256=sha(section['data']),loaded_text_sha256=sha(expected),
            relocations=calls,exports={name:dict(address=final['symbols'][name]['value'],
                object_offset=symbol['value'],bytes=symbol['size']) for name,symbol in exports.items()},
            abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    assert all_exports==set(EXPORTS) and len(all_exports)==7
    assert {name for name,row in final['symbols'].items()
        if row['info']==18 and row['section']==whole['index']}==set(EXPORTS)
    section=final['sections']['.hia.abi']
    assert (section['type'],section['flags'],section['alignment'],section['size'])==(1,0,8,3296)
    assert section['data']==b''.join(metadata)
    assert [len(inspected[role][3]) for role in ROLES]==[3,2,5]
    assert sum(len(row['relocations']) for row in results.values())==3
    return dict(objects=results,nonoverlapping_whole_texts=True,complete_provider_texts_preserved=True,
        all_seven_exports_preserved=True,only_three_declared_rel32_changed=True,
        linked_complete_text=dict(address=whole['address'],bytes=whole['size'],sha256=sha(whole['data'])),
        metadata=dict(bytes=3296,sha256=sha(section['data']),alignment=8,
            explicit_link_order=list(ROLES),record_counts=[3,2,5],
            complete_original_sections_concatenated=True,extra_padding_bytes=0),
        ordinary_contract=1,mixed_privileged_prelink_claim=False)


def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed['sections']['.text'];symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy()
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    instructions=stack.decode(section['data'],section['address'],decoder);bounds={}
    for name in EXPORTS:
        analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
        bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
        complete=bound['bytes']+8;required=3*complete+4096;assert required<=65536,(name,required)
        bounds[name]=dict(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
            required_stack_bytes=required,reachable_functions=len(analyzer.functions),critical_chain=bound['chain'])
    worst=max(EXPORTS,key=lambda name:bounds[name]['required_stack_bytes'])
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),
        decoder=decoder_id,exports=bounds,maximum_export=worst,
        required_stack_bytes=bounds[worst]['required_stack_bytes'],
        caller_required_stack_bytes=bounds[EXPORT]['required_stack_bytes'],fixed_stack_bytes=65536,
        minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        all_seven_complete_export_graphs_analyzed=True,standalone_only=True,
        full_runtime_stack_proof_required=True,actual_syscall_stack_not_proved_here=True)


def verify_gate(graph,gate_files,rows,output):
    ordered=[rows[role] for role in ROLES]
    assert graph['object_paths']==[row['path'] for row in ordered]
    assert graph['object_sha256']==[row['object_sha256'] for row in ordered]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(3,10,3,24,0)
    assert gate['profile']=='heptakernel.hia-view-prelink24.v1'
    assert gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15 and gate['output_bytes']==256
    assert set(gate_files)=={'bundle.bin','gate-output.bin','gate-workspace.bin'}
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        row=gate_files[name];assert row==identity(Path(output)/'admission'/name) and row['sha256']==gate[field]
    linked=graph['linked']
    assert linked['admitted_objects_match_linked_objects'] is linked['complete_loaded_text_unchanged'] is True
    assert linked['ctypes_result_bits']==64 and linked['undefined_symbols']==[] and linked['native_observations']==[]
    return gate


def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),source_root=str(ROOT),objects={},
        completed_component_source_pairs=0,completed_component_source_compiler_invocations=0,
        compile_pair_attempts=[],
        compiler_count_scope='completed two-generation component source pairs; a failed pair may contain additional raw compiler attempts; admission and linking are separate',
        **scope())
    owner.write_json(output/'report.json',result)
    try:
        binding=source_binding();inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            destination=output/'inputs'/name;destination.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
            destination.write_bytes(raw);assert destination.read_bytes()==raw
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        qualification=disjoint.validate_compiler(directory)
        compilers=dict(core=identity(core),disjoint=identity(directory/'compiler-rebuilt-2'))
        result.update(binding=binding,source_inputs=inputs,compilers=compilers,compiler_qualification=qualification,
            required_tool_source_snapshot={name:row for name,row in inputs.items() if name.startswith('tools/')})
        owner.write_json(output/'report.json',result)
        objects=output/'objects';objects.mkdir()
        source_files=dict(caller=SOURCE,planner=planner.SOURCE,owner=owner.SOURCE);rows={}
        for role in ROLES:
            source=source_files[role];attempt=dict(role=role,source=identity(source),status='ENTERING_PAIR')
            result['compile_pair_attempts'].append(attempt);owner.write_json(output/'report.json',result)
            assert identity(directory/'compiler-rebuilt-2')==compilers['disjoint']
            row=compile_source(objects,directory/'compiler-rebuilt-2',source.read_bytes(),name='wait4-step-'+role)
            result['completed_component_source_pairs']+=1
            result['completed_component_source_compiler_invocations']+=2
            attempt['status']='PAIR_RETURNED';rows[role]=row;result['objects']=dict(rows)
            owner.write_json(output/'report.json',result)
        inspect_rows(rows)
        assert rows['owner']['object_sha256']==planner.PROVIDER_OBJECT_SHA256
        assert rows['owner']['text_sha256']==planner.PROVIDER_TEXT_SHA256
        paths=[Path(rows[role]['path']) for role in ROLES];hashes=[rows[role]['object_sha256'] for role in ROLES]
        gate_dir=output/'admission';gate_dir.mkdir();assert identity(core)==compilers['core']
        graph=unified.admit_and_link(core,gate_dir,paths,exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',graph=dict(object_paths=list(map(str,paths)),object_sha256=hashes,**graph),
            native_object_count=3,complete_provider_object_count=2,new_caller_count=1,ordinary_export_count=7,
            shared_library=identity(graph['linked']['path']),
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            gate_files={name:identity(gate_dir/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            native_text_binding=text_bindings(rows,graph['linked']['path']),stack=measure_stack(graph['linked']['path']),
            native_graph_measured=True,fresh_provider_compilation=True,old_report_rebased=False)
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error))
        try:owner.write_json(output/'report.json',result)
        except BaseException as save_error:
            if hasattr(error,'add_note'):error.add_note('Failure report save also failed: '+repr(save_error))
        raise
    owner.write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    output=Path(result['output']);assert output.is_absolute()
    assert result['source_root']==str(ROOT)
    assert result['binding']==source_binding()
    assert set(result['source_inputs'])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        raw=(output/'inputs'/name).read_bytes();assert raw==(ROOT/name).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
    assert result['required_tool_source_snapshot']=={
        name:row for name,row in result['source_inputs'].items() if name.startswith('tools/')}
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert result['compilers']['core']['sha256']==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    assert result['compiler_qualification']==disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    rows=result['objects'];inspect_rows(rows);sources=dict(caller=SOURCE,planner=planner.SOURCE,owner=owner.SOURCE)
    for role in ROLES:
        row=rows[role];path=Path(row['path']);raw=path.read_bytes()
        assert path.parent==(output/'objects').resolve()
        assert row['source_sha256']==sha(sources[role].read_bytes())
        assert path.with_suffix('.hepta').read_bytes()==sources[role].read_bytes()
        assert row['compiler_sha256']==result['compilers']['disjoint']['sha256']
        assert row['empty_PATH_identical_compiles']==2
        for generation in range(2):
            assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==raw
            assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
    assert rows['owner']['object_sha256']==planner.PROVIDER_OBJECT_SHA256
    assert rows['owner']['text_sha256']==planner.PROVIDER_TEXT_SHA256
    assert result['compile_pair_attempts']==[
        dict(role=role,source=identity(sources[role]),status='PAIR_RETURNED') for role in ROLES]
    files=result['compile_files'];parent=output/'objects'
    assert set(files)=={p.name for p in parent.iterdir() if p.is_file()}
    for row in files.values():assert identity(row['path'])==row
    graph=result['graph'];verify_gate(graph,result['gate_files'],rows,output)
    assert result['shared_library']==identity(graph['linked']['path'])
    assert result['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert result['native_text_binding']==text_bindings(rows,graph['linked']['path'])
    assert result['stack']==measure_stack(graph['linked']['path'])
    assert set(result['stack']['exports'])==set(EXPORTS)
    assert result['stack']['required_stack_bytes']<=result['stack']['fixed_stack_bytes']==65536
    assert (result['native_object_count'],result['complete_provider_object_count'],result['new_caller_count'],
        result['ordinary_export_count'])==(3,2,1,7)
    assert result['completed_component_source_pairs']==3
    assert result['completed_component_source_compiler_invocations']==6
    assert result['native_graph_measured'] is result['fresh_provider_compilation'] is True
    assert result['old_report_rebased'] is False
    for name,value in scope().items():assert result[name]==value
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-compiler',type=Path)
    parser.add_argument('--disjoint-compiler-dir',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-only',type=Path)
    args=parser.parse_args()
    if args.verify_only is not None:
        if any(value is not None for value in (args.core_compiler,args.disjoint_compiler_dir,args.output)):
            parser.error('--verify-only cannot be combined with build arguments')
        original=identity(args.verify_only);result=json.loads(args.verify_only.read_bytes());verify(result)
        assert identity(args.verify_only)==original
        print(json.dumps(dict(status='NATIVE_REPORT_VERIFIED',objects=3,records=10,relocations=3,
            exports=7,component_entries_added=0,compiler_invocations_added=0,full_linux_acceptance='HOLD'),sort_keys=True))
        return
    if any(value is None for value in (args.core_compiler,args.disjoint_compiler_dir,args.output)):
        parser.error('--core-compiler, --disjoint-compiler-dir and --output are required for a fresh build')
    result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],objects=result['native_object_count'],
        records=result['graph']['prelink']['records'],relocations=result['graph']['prelink']['relocations'],
        exports=result['ordinary_export_count'],metadata_bytes=result['native_text_binding']['metadata']['bytes'],
        caller_required_stack_bytes=result['stack']['caller_required_stack_bytes'],
        required_stack_bytes=result['stack']['required_stack_bytes'],component_entry_calls=0,
        runtime_qualified=False,full_linux_acceptance='HOLD'),sort_keys=True))


if __name__=='__main__':main()
