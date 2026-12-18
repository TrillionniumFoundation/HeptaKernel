#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fresh five-object qualification for the ordinary owned-buffer waitid composition."""
from __future__ import annotations
import argparse, ast, json, re, shutil, struct, sys
from functools import lru_cache
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Waitid composition qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_waitid_normal_step_build_support as normal
import task_waitid_siginfo_normal_build_support as formatter
owner=normal.owner
sha,identity,elf=owner.sha,owner.identity,owner.elf
disjoint,stack,unified=owner.disjoint,owner.stack,owner.unified
abi_records=owner.abi_records
SOURCE=ROOT/'src/task_waitid_normal_siginfo_step.hepta'
ABI=ROOT/'compatibility/task-waitid-normal-siginfo-step-abi.json'
AUTHOR=ROOT/'tools/author_task_waitid_normal_siginfo_step.py'
DOC=ROOT/'docs/native-task-waitid-normal-siginfo-step.md'
EXPORT='native_task_waitid_normal_siginfo_step'
IMPORTS=(normal.EXPORT,formatter.EXPORT)
EXPORTS=(EXPORT,)+normal.EXPORTS+formatter.EXPORTS
ROLES=('caller','normal','admission','owner','formatter')
SCHEMA='heptakernel.task-waitid-normal-siginfo-step-native.v1'
SOURCE_SHA256='7f1871c0871e00458e8bcf3cd2356d0d4531864a008b039c4348cb940abf0809'
ABI_SHA256='a37ad9961f8426d9e9aa1ebdbc3ed3293f2795bd2d079d67e4e71f510e31464f'
FUNCTIONS=(EXPORT,'wic_request_valid','wic_stage','wic_publish','wic_read64','wic_write64','wic_copy')
RECORDS=[
    [EXPORT,2,[6,7,7],1,14,6,0,1],
    [normal.EXPORT,1,[6,7,7],1,14,6,1,1],
    [formatter.EXPORT,1,[6,6,7],1,14,6,1,1]]
PINS={
    'src/task_waitid_normal_siginfo_step.hepta':SOURCE_SHA256,
    'compatibility/task-waitid-normal-siginfo-step-abi.json':ABI_SHA256,
    'tools/author_task_waitid_normal_siginfo_step.py':'d7566f84252b20de0f84b6e877fcbe101fb88d36dea84767907527b13473d465',
    'docs/native-task-waitid-normal-siginfo-step.md':'e7373bc23b4cca9a56e129e0b4fb767f6641de5b824aaf7844fe89d903f410f3',
    'tests/task_waitid_normal_step_build_support.py':'a0fb6cb5caaa1a140776a3d4761d38cdf32fce392f3b05eb70d80fc0effca5c6',
    'tests/test_task_waitid_normal_step.py':'c96d3a67e677e1f468c7ed8c372ff097886b9d589aa0482caf20cf79db17f6a3',
    'tests/task_waitid_siginfo_normal_build_support.py':'ce6f092feba68731536c623fa13d78a78ff0feeb4f6d40896bd856ac4d10ff3b',
    'tests/test_task_waitid_siginfo_normal.py':'469d32110fc2a58c42d04a9884c825910cf6cb5e28e95485a5b19539c82af912'}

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
    assert normal.ROOT==normal.admission.ROOT==formatter.ROOT==owner.ROOT==ROOT
    assert normal.owner is normal.admission.owner is formatter.owner is owner
    providers=(
        (normal,'tests/task_waitid_normal_step_build_support.py','f215616b9c871c87d576b78bc1ebefc880660f688be5b194df85bf7caceade30'),
        (normal.admission,'tests/task_waitid_admit_build_support.py','53df73e00887203ae16430c46fa095b85d8532a1ca057b35f8b66e9f0b272e53'),
        (formatter,'tests/task_waitid_siginfo_normal_build_support.py','7c6be2684207fcf9eac98412c63cfbc98a708a43baf236374b6512c5ed0c4cfa'),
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
    # All providers share this owner. Recompute its paths now, then use
    # every additional member from its actual original module values.
    paths=set(_fresh_owner_source_paths())
    paths.update({normal.SOURCE,normal.ABI,normal.DOC,normal.AUTHOR,Path(normal.__file__).resolve(),
        normal.ROOT/'tests/test_task_waitid_normal_step.py',
        normal.ROOT/'tests/test_task_wait_observe.py',normal.ROOT/'tests/test_task_waitid_admit.py'})
    admission=normal.admission
    paths.update({admission.SOURCE,admission.ABI,admission.DOC,Path(admission.__file__).resolve(),
        admission.ROOT/'tests/test_task_waitid_admit.py'})
    paths.update({formatter.SOURCE,formatter.ABI,formatter.AUTHOR,formatter.DOC,
        formatter.STEP_SOURCE,formatter.STEP_ABI,Path(formatter.__file__).resolve(),
        formatter.ROOT/'tests/test_task_waitid_siginfo_normal.py'})
    paths.update({SOURCE,ABI,AUTHOR,DOC,Path(__file__).resolve(),
        ROOT/'tests/test_task_waitid_normal_siginfo_step.py'})
    return sorted(paths)

def source_binding():
    assert normal.ROOT==formatter.ROOT==ROOT
    for name,digest in PINS.items():assert sha((ROOT/name).read_bytes())==digest,name
    raw=SOURCE.read_bytes();contract=json.loads(ABI.read_bytes())
    assert contract['schema']=='heptakernel.task-waitid-normal-siginfo-step-abi.v1'
    assert contract['version']==1 and contract['profile']=='hepta.hia.program.disjoint.v1'
    assert contract['source']==str(SOURCE.relative_to(ROOT))
    assert contract['source_sha256']==SOURCE_SHA256
    assert contract['source_author']==str(AUTHOR.relative_to(ROOT))
    assert contract['exports']==[dict(name=EXPORT,parameters=['readbuf','mutbuf','mutbuf'],
        root_bytes=[96,128,1088],register_words=6,result='u64',effects=['read','write','trap'])]
    assert contract['imports']==[
        dict(name=normal.EXPORT,parameters=['readbuf','mutbuf','mutbuf'],root_bytes=[64,128,544],
            result='u64',effects=['read','write','trap'],direct_call_sites=1),
        dict(name=formatter.EXPORT,parameters=['readbuf','readbuf','mutbuf'],root_bytes=[32,128,128],
            result='u64',effects=['read','write','trap'],direct_call_sites=1)]
    assert contract['functions']==list(FUNCTIONS) and contract['blocks']==23
    assert contract['graph']==dict(expected_objects=5,expected_abi_records=15,
        expected_external_relocations=6,expected_complete_exports=9,expected_metadata_bytes=4960,
        caller_abi_records=3,caller_metadata_bytes=992,object_capacity=24,
        source_derived_expectations_only=True,native_graph_measured=False)
    request=contract['request'];work=contract['workspace'];sig=contract['siginfo']
    assert (request['bytes'],request['word_bytes'],request['byte_order'])==(96,8,'little')
    assert request['normal_request_range']==[0,64]
    assert request['composition_tail']==dict(version_1=64,child_uid_u64=72,reserved0=80,reserved1=88)
    assert request['child_uid_full_u64_range']==[0,0xffffffff]
    assert request['prior_component_status_supplied_by_caller'] is False
    assert work==dict(bytes=1088,public_normal_result=[0,128],public_siginfo=[128,128],
        public_bytes=256,private_staged_ledger=[256,128],private_normal_work=[384,544],
        private_formatter_context=[928,32],private_staged_siginfo=[960,128],private_bytes=832,
        private_normal_public_result=[384,128],private_actual_step_status=[936,8],
        private_ranges_are_scratch=True,stale_scratch_grants_authority=False)
    assert (sig['bytes'],sig['word_write_bytes'],sig['public_offset_in_work'])==(128,4,128)
    assert [row['offset'] for row in sig['fields']]==[0,4,8,16,20,24]
    assert (sig['written_byte_count_on_success'],sig['preserved_byte_count_on_success'],
        sig['preserved_byte_count_on_nonzero_return'])==(24,104,128)
    assert sig['publication_uses_six_4_byte_copies'] is sig['all_other104_public_bytes_unchanged'] is True
    assert contract['component_status']['return_is_linux_waitid_result'] is False
    assert contract['component_status']['valid_BLOCK_pending']==-11
    positive={'ordinary_typed_buffer_component','normal_terminal_events_only',
        'normal_step_actual_status_bound_inside_call','logical_ledger_commit_after_format',
        'public_siginfo_six_field_update'}
    limits=dict(standalone_stack_reservation=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096)
    for name,value in contract['scope'].items():
        if name in positive:assert value is True
        elif name in limits:assert value==limits[name]
        elif name=='full_linux_acceptance':assert value=='HOLD'
        else:assert value is False,(name,value)
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n')
    assert raw.endswith(b'end\n') and b'\n\n' not in raw
    assert tuple(x.decode() for x in re.findall(rb'^fn ([A-Za-z_0-9]+)\(',raw,re.M))==FUNCTIONS
    assert tuple(x.decode() for x in re.findall(rb'^import ([A-Za-z_0-9]+)\(',raw,re.M))==IMPORTS
    for name in IMPORTS:assert raw.count(b'"function":"'+name.encode()+b'"')==1
    assert all(token not in raw for token in (b'x86.',b'buffer.address',b'borrow.address',b'mmio.'))
    bindings=dict(normal=normal.source_binding(),formatter=formatter.source_binding())
    for row in contract['provider_pins'].values():
        path=ROOT/row['path'];data=path.read_bytes()
        assert len(data)==row['bytes'] and sha(data)==row['sha256']
    prior=bindings['normal']['contract']
    assert request['normal_request_words']==prior['raw_request']['words']
    assert request['normal_request_offsets']==prior['raw_request']['offsets']
    for key in ('bytes','word_bytes','byte_order','magic_ascii','magic_hex','words','offsets','dispositions'):
        assert contract['normal_result'][key]==prior['public_result'][key]
    for role,module in (('admission',normal.admission),('owner',owner)):
        pin=contract['transitive_provider_pins'][role]
        assert pin['source']==str(module.SOURCE.relative_to(ROOT))
        assert pin['abi']==str(module.ABI.relative_to(ROOT))
        assert identity(module.SOURCE)['sha256']==pin['source_sha256']
        assert identity(module.ABI)['sha256']==pin['abi_sha256']
        assert pin['complete_exports']==list(module.EXPORTS)
        assert pin['exported_record_count']==normal.PROVIDERS[role]['records']
        assert pin['metadata_bytes']==normal.PROVIDERS[role]['metadata_bytes']
    return dict(source=identity(SOURCE),abi=identity(ABI),author=identity(AUTHOR),
        document=identity(DOC),contract=contract,providers=bindings,
        frozen_support_sha256=PINS,all_component_roots_equal=True)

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

def inspect_rows(rows):
    assert set(rows)==set(ROLES)
    return dict(caller=inspect_caller(rows['caller']),normal=normal.inspect_caller(rows['normal']),
        admission=normal.inspect_provider('admission',rows['admission']),
        owner=normal.inspect_provider('owner',rows['owner']),formatter=formatter.inspect_object(rows['formatter']))

def text_bindings(rows,library):
    """Compare all five complete object texts, adjusting only six declared rel32 slots."""
    inspected=inspect_rows(rows);final=elf(Path(library).read_bytes())
    whole=final['sections']['.text'];results={};intervals=[];metadata=[];all_exports=set()
    for role in ROLES:
        raw,parsed,exports,records=inspected[role];section=parsed['sections']['.text']
        bases={final['symbols'][name]['value']-symbol['value'] for name,symbol in exports.items()}
        assert len(bases)==1;base=bases.pop()
        assert whole['address']<=base<base+section['size']<=whole['address']+whole['size']
        expected=bytearray(section['data']);calls=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
        allowed=IMPORTS if role=='caller' else (normal.IMPORTS if role=='normal' else ())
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
    assert all_exports==set(EXPORTS) and len(all_exports)==9
    assert {name for name,row in final['symbols'].items()
        if row['info']==18 and row['section']==whole['index']}==set(EXPORTS)
    section=final['sections']['.hia.abi']
    assert (section['type'],section['flags'],section['alignment'],section['size'])==(1,0,8,4960)
    assert section['data']==b''.join(metadata)
    assert [len(inspected[role][3]) for role in ROLES]==[3,5,1,5,1]
    assert sum(len(row['relocations']) for row in results.values())==6
    return dict(objects=results,nonoverlapping_whole_texts=True,complete_provider_texts_preserved=True,
        all_nine_exports_preserved=True,only_six_declared_rel32_changed=True,
        linked_complete_text=dict(address=whole['address'],bytes=whole['size'],sha256=sha(whole['data'])),
        metadata=dict(bytes=4960,sha256=sha(section['data']),alignment=8,
            explicit_link_order=list(ROLES),record_counts=[3,5,1,5,1],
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
        all_nine_complete_export_graphs_analyzed=True,standalone_only=True,
        full_runtime_stack_proof_required=True,actual_syscall_stack_not_proved_here=True)

def compile_source(output,compiler,source,*,name='waitid-normal-siginfo-step'):
    return owner.compile_source(output,compiler,source,name=name)

def verify_gate(graph,gate_files,rows,output):
    ordered=[rows[role] for role in ROLES]
    assert graph['object_paths']==[row['path'] for row in ordered]
    assert graph['object_sha256']==[row['object_sha256'] for row in ordered]
    gate=graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(5,15,6,24,0)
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

def scope():
    return dict(runtime_qualified=False,default_waitid_qualified=False,default_x32_waitid_qualified=False,
        concurrent_atomicity=False,hard_fault_rollback=False,actual_user_copyout=False,
        component_entry_calls=0,direct_provider_entry_calls=0,actual_task_terminations=0,
        actual_wait_syscalls=0,privileged_operations_executed=0,guest_executions=0,full_linux_acceptance='HOLD')

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),provider_reports={},
        completed_component_source_pairs=0,completed_component_source_compiler_invocations=0,
        compiler_count_scope='completed two-generation component object pairs; failed pair attempts remain in raw subreports',
        **scope())
    try:
        binding=source_binding();inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            destination=output/'inputs'/name;destination.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256'];destination.write_bytes(raw)
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        qualification=disjoint.validate_compiler(directory)
        compilers=dict(core=identity(core),disjoint=identity(directory/'compiler-rebuilt-2'))
        result.update(binding=binding,source_inputs=inputs,compilers=compilers,compiler_qualification=qualification)
        owner.write_json(output/'report.json',result)
        providers={}
        for role,module,count in (('normal',normal,3),('formatter',formatter,1)):
            fresh=module.build(output/'fresh-providers'/role,core_compiler=core,disjoint_compiler_dir=directory)
            module.verify(fresh);assert fresh['compilers']==compilers and fresh['binding']==binding['providers'][role]
            report_path=output/'fresh-providers'/role/'report.json'
            assert json.loads(report_path.read_bytes())==fresh
            result['provider_reports'][role]=identity(report_path);providers[role]=fresh
            result['completed_component_source_pairs']+=count
            result['completed_component_source_compiler_invocations']+=2*count
            owner.write_json(output/'report.json',result)
        objects=output/'objects';objects.mkdir()
        caller=compile_source(objects,directory/'compiler-rebuilt-2',SOURCE.read_bytes())
        inspect_caller(caller)
        result['completed_component_source_pairs']+=1;result['completed_component_source_compiler_invocations']+=2
        rows=dict(caller=caller,normal=providers['normal']['caller'],
            admission=providers['normal']['providers']['admission'],owner=providers['normal']['providers']['owner'],
            formatter=providers['formatter']['caller'])
        inspect_rows(rows);result['objects']=rows;owner.write_json(output/'report.json',result)
        paths=[Path(rows[role]['path']) for role in ROLES];hashes=[rows[role]['object_sha256'] for role in ROLES]
        gate_dir=output/'admission';gate_dir.mkdir()
        graph=unified.admit_and_link(core,gate_dir,paths,exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',graph=dict(object_paths=list(map(str,paths)),object_sha256=hashes,**graph),
            native_object_count=5,complete_provider_object_count=4,new_caller_count=1,ordinary_export_count=9,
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

def verify_provider_reports(result):
    output=Path(result['output']);rows=result['objects']
    assert set(result['provider_reports'])=={'normal','formatter'}
    reports={}
    for role,module in (('normal',normal),('formatter',formatter)):
        path=(output/'fresh-providers'/role/'report.json').resolve();record=result['provider_reports'][role]
        assert record==identity(path) and Path(record['path'])==path
        fresh=json.loads(path.read_bytes());module.verify(fresh);assert identity(path)==record
        assert fresh['compilers']==result['compilers'] and fresh['binding']==result['binding']['providers'][role]
        assert fresh['component_entry_calls']==0 and Path(fresh['output'])==path.parent
        assert rows[role]==fresh['caller'];reports[role]=fresh
    assert reports['normal']['native_object_count']==3 and reports['formatter']['native_object_count']==1
    assert rows['admission']==reports['normal']['providers']['admission']
    assert rows['owner']==reports['normal']['providers']['owner']
    return reports

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    output=Path(result['output']);assert output.is_absolute()
    assert result['binding']==source_binding()
    assert set(result['source_inputs'])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        raw=(output/'inputs'/name).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert result['compilers']['core']['sha256']==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    assert result['compiler_qualification']==disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    verify_provider_reports(result);rows=result['objects'];inspect_rows(rows)
    sources=dict(caller=SOURCE,normal=normal.SOURCE,admission=normal.admission.SOURCE,
        owner=owner.SOURCE,formatter=formatter.SOURCE)
    for role in ROLES:
        row=rows[role];path=Path(row['path']);raw=path.read_bytes()
        assert path.resolve().is_relative_to(output.resolve())
        assert row['source_sha256']==sha(sources[role].read_bytes())
        assert path.with_suffix('.hepta').read_bytes()==sources[role].read_bytes()
        assert row['compiler_sha256']==result['compilers']['disjoint']['sha256']
        assert row['empty_PATH_identical_compiles']==2
        for generation in range(2):
            assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==raw
            assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
    files=result['compile_files'];parent=Path(rows['caller']['path']).parent
    assert parent==(output/'objects').resolve()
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
        result['ordinary_export_count'])==(5,4,1,9)
    assert result['completed_component_source_pairs']==5
    assert result['completed_component_source_compiler_invocations']==10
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
        print(json.dumps(dict(status='NATIVE_REPORT_VERIFIED',objects=5,records=15,relocations=6,
            exports=9,component_entries_added=0,compiler_invocations_added=0,full_linux_acceptance='HOLD'),sort_keys=True))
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
