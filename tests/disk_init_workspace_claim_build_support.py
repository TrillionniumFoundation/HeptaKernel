#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build a separate four-object physical-workspace claim composition.

The original RAM graph and its strict validator remain unchanged. Eight
generic whole-object, static-link and stack algorithms are copied byte for
byte from the pinned RAM builder and use the explicit four-object metadata
below. No original module globals or frozen reports are patched.
This stage compiles and statically binds, without entering subject code.
"""
from __future__ import annotations
import argparse, json, re, shutil, struct, subprocess, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Workspace claim qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import default_task_workspace_memory_build_support as ram
from hia_link_views_support import abi_records
sha, identity, elf = ram.sha, ram.identity, ram.elf
views, disjoint, stack, unified = ram.views, ram.disjoint, ram.stack, ram.unified
write_json = ram.write_json
SOURCE = ROOT / "src/disk_init_workspace_claim.hepta"
ABI = ROOT / "compatibility/disk-init-workspace-claim-abi.json"
EXPORT = "native_disk_init_workspace_claim"
SOURCE_SHA256 = "3799876670c77450730976724b07264edb9110936febd35b51e2bc5ddaf39f7a"
ABI_SHA256 = "22238b75864ec525124a2ffbfe339d5ec9c4618b6fe2c2baaffd1634dd5bd7dd"
RAM_BUILDER_SHA256 = "5fda48a82177d31e222dc5dcd755e4a08e0365d72764381eb29a11f49c6ac9a6"
CLAIM_OBJECT_SHA256 = "c6f9d030f48cff0d48b63907ce07bbfc98623b8d4dcb048c9911f85b0511ae4f"
SCHEMA = "heptakernel.disk-init-workspace-claim-native.v1"
LINK_SCHEMA = "heptakernel.disk-init-workspace-claim-static-link.v1"
LINK_ORDER = ("claim", *ram.LINK_ORDER)
ROLE_EXPORTS = dict(claim=(EXPORT,), **ram.ROLE_EXPORTS)
ROLE_IMPORT_SITES = dict(claim=[ram.CALLER_EXPORTS[0]], **ram.ROLE_IMPORT_SITES)
ROLE_RECORDS = dict(claim=[
    [EXPORT, 2, [6,7,7], 1, 14, 6, 0, 1],
    [ram.CALLER_EXPORTS[0], 1, [6,7], 1, 14, 4, 1, 1]], **ram.ROLE_RECORDS)
ROLE_COMPILERS = dict(claim="disjoint", **ram.ROLE_COMPILERS)
COPIED_ALGORITHMS = ("inspect_object", "compile_source", "text_bindings",
    "admit_and_link_static", "measure_stack", "verify_compiles", "bind_graph", "verify_graph")


def composition(roles):
    roles = tuple(roles)
    assert roles == LINK_ORDER
    exports = tuple(name for role in roles for name in ROLE_EXPORTS[role])
    assert len(roles) == 4 and len(exports) == len(set(exports)) == 5
    assert sum(len(ROLE_RECORDS[role]) for role in roles) == 8
    assert sum(len(ROLE_IMPORT_SITES[role]) for role in roles) == 3
    assert sum(32 + 320*len(ROLE_RECORDS[role]) for role in roles) == 2688
    return dict(roles=roles, exports=exports, objects=4, records=8,
        relocations=3, export_count=5, metadata_bytes=2688)


def role_source(role):
    assert role in LINK_ORDER
    return SOURCE.read_bytes() if role == "claim" else ram.role_source(role)


def source_paths():
    return sorted(set(ram.source_paths()) | {SOURCE, ABI, Path(__file__).resolve()})


def source_binding():
    original = Path(ram.__file__).resolve()
    assert original == ROOT / "tests/default_task_workspace_memory_build_support.py"
    original_raw = original.read_bytes()
    assert sha(original_raw) == RAM_BUILDER_SHA256
    before, own = original_raw, Path(__file__).read_bytes()
    algorithms = {}
    for name in COPIED_ALGORITHMS:
        old = ram.python_function_bytes(before, name)
        new = ram.python_function_bytes(own, name)
        assert new == old, name
        algorithms[name] = ram.bytes_identity(old)
    raw, abi = SOURCE.read_bytes(), ABI.read_bytes()
    assert sha(raw) == SOURCE_SHA256 and sha(abi) == ABI_SHA256
    c = json.loads(abi)
    assert c["schema"] == "heptakernel.disk-init-workspace-claim-abi.v1"
    assert c["source"] == str(SOURCE.relative_to(ROOT)) and c["source_sha256"] == SOURCE_SHA256
    assert c["status"] == "SPECIFICATION_ONLY"
    assert c["export"] == EXPORT and c["parameters"] == ["readbuf", "mutbuf", "mutbuf"]
    assert c["exact_root_bytes"] == [16384, 24640, 1048576]
    assert c["admission_record"] == [64, 24576]
    assert c["control_words"] == dict(phase=0, generation=8, admit_calls=16,
        admit_status=24, zeroed_bytes=32, physical_base=40, physical_bytes=48, retained=56)
    assert c["phases"] == dict(FRESH=0, ADMITTING=1, ZEROING=2, RETAINED=3, FAILED=4)
    assert c["closed_graph"] == dict(objects=4, abi_records=8, rel32_calls=3,
        exports=5, metadata_bytes=2688, native_gate_capacity=24, unchanged_provider_objects=3)
    assert c["physical_layout"] == dict(payload=[6422528,7471104],
        left_guard=[6418432,6422528], right_guard=[7471104,7475200])
    assert re.findall(rb"(?m)^import (\w+)\(", raw) == [b"native_default_task_workspace_admit"]
    assert re.findall(rb"(?m)^fn (\w+)\(", raw) == [EXPORT.encode(),
        b"workspace_claim_fresh", b"workspace_claim_zero", b"workspace_claim_write_word"]
    assert all(token not in raw for token in (b"x86.", b"buffer.address", b"borrow.address"))
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=c,
        unchanged_ram_binding=ram.source_binding(), original_builder=identity(original),
        identical_generic_algorithms=algorithms, original_ram_globals_not_modified=True,
        original_three_object_qualification_preserved=True,
        physical_root_authority_not_inferred_from_ordinary_view=True)

def inspect_object(row,role):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items() if value['info']==18 and value['section']==section['index']}
    assert role in LINK_ORDER
    wanted_exports=ROLE_EXPORTS[role]
    sites_wanted=ROLE_IMPORT_SITES[role];wanted_imports=set(sites_wanted)
    assert set(exports)==set(wanted_exports)
    for symbol in exports.values():assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)==wanted_imports and all(r['info']==18 for r in undefined.values())
    records=abi_records(Path(row['path']));assert records==row['abi']
    expected=ROLE_RECORDS[role]
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],r['register_words'],r['calls'],r['contract']] for r in records]==expected
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,32+320*len(expected))
    assert metadata['data'][:8]==b'HIALVW01'
    relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
    assert relocation['size']==24*len(sites_wanted)
    assert all(not r['size'] or name=='.rela.text' for name,r in parsed['sections'].items() if r['type'] in (4,9))
    names=[];sites=[]
    for at in range(0,relocation['size'],24):
        offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
        assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=section['size']
        assert section['data'][offset-1]==0xe8 and section['data'][offset:offset+4]==bytes(4)
        symbol=parsed['records'][info>>32];assert symbol['section']==0 and symbol['name'] in wanted_imports
        names.append(symbol['name']);sites.append(offset)
    assert sorted(names)==sorted(sites_wanted) and len(set(sites))==len(sites_wanted)
    assert row['source_sha256']==sha(role_source(role))
    return raw,parsed,exports,records

def compile_source(output,compiler,source,*,name='default-task-workspace-memory'):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    compiler=Path(compiler).resolve()
    assert isinstance(source,bytes) and re.fullmatch(r'[a-z0-9][a-z0-9-]*',name)
    return unified.strict.compile_twice(compiler,output,name,source)

def text_bindings(rows,library,*,roles=LINK_ORDER):
    spec=composition(roles);roles=spec['roles'];assert len(rows)==spec['objects']
    inspected=[inspect_object(row,role) for role,row in zip(roles,rows,strict=True)]
    linked_raw=Path(library).read_bytes();assert linked_raw[:6]==b'\x7fELF\x02\x01'
    assert struct.unpack_from('<HHI',linked_raw,16)==(3,62,1)
    final=elf(linked_raw);results={};intervals=[];metadata=[]
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    assert not {name for name,row in final['symbols'].items() if name and row['section']==0}
    assert {name for name,row in final['symbols'].items() if row['info']==18 and row['section']==final['sections']['.text']['index']}==set(spec['exports'])
    for role,row,(raw,parsed,exports,records) in zip(roles,rows,inspected,strict=True):
        wanted=ROLE_IMPORT_SITES[role];count=len(wanted)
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
        assert sorted(names)==sorted(wanted)
        final_text=final['sections']['.text'];at=base-final_text['address']
        assert 0<=at and at+len(expected)<=final_text['size']
        assert final_text['data'][at:at+len(expected)]==expected
        for name,symbol in exports.items():
            linked=final['symbols'][name];assert linked['info']==18 and linked['size']==symbol['size']
        intervals.append((base,base+len(expected)))
        raw_meta=parsed['sections']['.hia.abi'];assert raw_meta['size']%8==0;metadata.append(raw_meta['data'])
        results[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(expected),
            original_text_sha256=sha(section['data']),linked_text_sha256=sha(expected),relocations=calls,
            exports={name:dict(address=final['symbols'][name]['value'],object_offset=s['value'],bytes=s['size']) for name,s in exports.items()},abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    section=final['sections']['.hia.abi'];assert (section['type'],section['flags'],section['alignment'],section['size'])==(1,0,8,spec['metadata_bytes'])
    assert section['data']==b''.join(metadata)
    for role in set(roles)&{'e820','reservation'}:
        assert results[role]['original_text_sha256']==results[role]['linked_text_sha256']
    assert sum(len(row['relocations']) for row in results.values())==spec['relocations']
    return dict(objects=results,nonoverlapping_whole_texts=True,complete_original_provider_objects_preserved=True,
        all_declared_exports_preserved=True,complete_export_count=spec['export_count'],only_declared_rel32_changed=True,
        metadata=dict(bytes=spec['metadata_bytes'],sha256=sha(section['data']),alignment=8,explicit_link_order=list(roles),
            record_counts=[len(ROLE_RECORDS[role]) for role in roles],complete_original_sections_concatenated=True,extra_padding_bytes=0),
        linked_file_bytes_only=True,subject_library_loaded=False,
        ordinary_contract=1,mixed_privileged_prelink_claim=False)

def admit_and_link_static(core_compiler,output,rows,*,roles=LINK_ORDER):
    """Run the unchanged cap24 gate, then link subject bytes without loading them.

    The published gate retains its existing native loader and execution. Only
    the explicitly enumerated one- or three-object subjects use this static-only link; no CDLL is constructed
    for their library and no subject export is exposed to a host caller.
    """
    spec=composition(roles);roles=spec['roles']
    output=Path(output).resolve();paths=[Path(row['path']) for row in rows]
    hashes=[row['object_sha256'] for row in rows];assert len(paths)==spec['objects']
    tools={}
    for name in ('ld','nm'):
        executable=shutil.which(name);assert executable,name
        tools[name]=identity(Path(executable).resolve())
    attempt=dict(schema=LINK_SCHEMA,status='FAIL',
        tools=tools,commands=[],subject_library_loaded=False,subject_entry_calls=0)
    def command(label,arguments,*,pass_fds=()):
        stdout=output/(label+'.stdout');stderr=output/(label+'.stderr')
        with stdout.open('xb') as out,stderr.open('xb') as err:
            result=subprocess.run(arguments,stdout=out,stderr=err,timeout=60,pass_fds=pass_fds)
        row=dict(label=label,arguments=arguments,returncode=result.returncode,
            stdout=identity(stdout),stderr=identity(stderr))
        attempt['commands'].append(row)
        write_json(output/'static-link-report.json',attempt)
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
            relocations=sum(elf(raw)['sections'].get('.rela.text',dict(size=0))['size']//24 for raw in snapshot['payloads'])
            assert struct.unpack_from('<3Q',answer,8)==(len(rows),len(records),relocations)==(spec['objects'],spec['records'],spec['relocations'])
            order=list(struct.unpack_from('<'+str(len(rows))+'Q',answer,32));assert sorted(order)==list(range(len(rows)))
            assert len(answer)==256 and answer[32+8*len(rows):]==bytes(224-8*len(rows))
            assert all(row['contract']==1 and row['register_words']<=6 for row in records)
            unified.verify_originals(paths,snapshot['payloads'])
            linked_dir=output/'linked';linked_dir.mkdir()
            shared=linked_dir/(spec['exports'][0]+'.so')
            command('subject-link',[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic',
                '-z','noexecstack','-o',str(shared),*map(str,snapshot['paths'])],
                pass_fds=snapshot['descriptors'])
            assert command('subject-undefined-symbols',[tools['nm']['path'],'-u',str(shared)]).strip()==b''
            raw=shared.read_bytes();assert raw[:6]==b'\x7fELF\x02\x01'
            assert struct.unpack_from('<HHI',raw,16)==(3,62,1)
            final=elf(raw);assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
            binding=text_bindings(rows,shared,roles=roles)
            unified.verify_originals(paths,snapshot['payloads'])
            for row in tools.values():assert identity(row['path'])==row
            linked=dict(path=str(shared),shared_sha256=sha(raw),
                admitted_objects_match_linked_objects=True,complete_linked_text_unchanged=True,
                subject_library_loaded=False,subject_entry_calls=0,undefined_symbols=[],
                bindings=[binding['objects'][name] for name in roles])
            prelink=dict(code=code,objects=spec['objects'],records=spec['records'],relocations=spec['relocations'],order=order,native_gate=receipt,
                profile=receipt['profile'],object_capacity=24,output_bytes=256,selected_by_object_count=True,
                input_sha256=sha(payload),output_sha256=sha(answer),workspace_sha256=sha(workspace),
                complete_readonly_input_unchanged=True,immutable_link_inputs=True,
                admitted_object_sha256=snapshot['sha256'],linux_memfd_seals=snapshot['seals'])
        attempt.update(status='STATIC_LINKED',prelink=prelink,linked=linked)
        return dict(prelink=prelink,linked=linked)
    except BaseException as error:
        attempt['error']=repr(error);raise
    finally:write_json(output/'static-link-report.json',attempt)

def measure_stack(library,*,roles=LINK_ORDER,receipt_path=None):
    """Attempt every declared complete export before rejecting any export bound."""
    spec=composition(roles);library=Path(library).resolve();before=identity(library)
    result=dict(schema='heptakernel.default-task-workspace-memory-stack.v1',status='FAIL',library=before,exports={},
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,external_call_return_bytes=8,
        standalone_only=True,full_image_four_stack_proofs_required=True,
        physical_bootstrap_stack_not_proved_here=True,resident_fit_proved=False,subject_entry_calls=0,
        declared_export_count=spec['export_count'],export_analysis_attempts=0,complete_export_count=0,
        all_declared_export_analyses_attempted=False,all_declared_complete_export_graphs_analyzed=False)
    try:
        parsed=elf(library.read_bytes());section=parsed['sections']['.text']
        symbols={name:r['value'] for name,r in parsed['symbols'].items()}
        decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
        decoder_id=identity(decoder);policy=stack.load_policy()
        assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
        result.update(checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id)
        instructions=stack.decode(section['data'],section['address'],decoder)
        for name in spec['exports']:
            row=dict(status='FAIL',complete_graph_analyzed=False,policy_passed=False)
            result['exports'][name]=row;result['export_analysis_attempts']+=1;analyzer=None
            try:
                analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
                bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
                complete=bound['bytes']+8;required=3*complete+4096
                row.update(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
                    required_stack_bytes=required,reachable_functions=len(analyzer.functions),
                    critical_chain=bound['chain'],complete_graph_analyzed=True,policy_passed=required<=65536,
                    status='PASS' if required<=65536 else 'FAIL')
                result['complete_export_count']+=1
            except Exception as error:
                row.update(analysis_error=repr(error),analysis_error_type=type(error).__name__)
                if analyzer is not None:
                    row['partial_function_addresses']=sorted(analyzer.functions)
                    row['partial_function_count']=len(analyzer.functions)
            finally:
                if receipt_path is not None:write_json(receipt_path,result)
        analyzed={name:row for name,row in result['exports'].items() if row['complete_graph_analyzed']}
        analysis_failures={name:row for name,row in result['exports'].items() if not row['complete_graph_analyzed']}
        policy_failures={name:row for name,row in analyzed.items() if not row['policy_passed']}
        worst=max(analyzed,key=lambda name:analyzed[name]['required_stack_bytes']) if analyzed else None
        result.update(maximum_export=worst,required_stack_bytes=analyzed[worst]['required_stack_bytes'] if worst else None,
            all_declared_export_analyses_attempted=result['export_analysis_attempts']==spec['export_count'],
            all_declared_complete_export_graphs_analyzed=len(analyzed)==spec['export_count'],
            analysis_failures=analysis_failures,policy_failures=policy_failures,
            aggregate_rejection_after_all_export_attempts=True)
        assert identity(library)==before and identity(decoder)==decoder_id
        assert result['all_declared_export_analyses_attempted']
        assert not analysis_failures and not policy_failures,dict(fixed_stack_bytes=65536,
            minimum_capacity_multiple=3,additional_reserve_bytes=4096,external_call_return_bytes=8,
            analysis_failures=analysis_failures,failing_complete_export_bounds=policy_failures)
        assert result['all_declared_complete_export_graphs_analyzed']
        result['status']='PASS';return result
    except BaseException as error:
        result['error']=repr(error);raise
    finally:
        if receipt_path is not None:write_json(receipt_path,result)

def verify_compiles(rows,roles,compilers):
    spec=composition(roles);assert len(rows)==spec['objects']
    parent=Path(rows[0]['path']).parent
    for role,row in zip(spec['roles'],rows,strict=True):
        inspect_object(row,role)
        expected=role_source(role);path=Path(row['path']);raw=path.read_bytes()
        assert path.parent==parent and row['source_sha256']==sha(expected)
        assert path.with_suffix('.hepta').read_bytes()==expected
        assert row['compiler_sha256']==compilers[ROLE_COMPILERS[role]]['sha256']
        assert row['empty_PATH_identical_compiles']==2
        for generation in range(2):
            assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==raw
            assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
    return parent

def bind_graph(result,output,rows,roles,core):
    spec=composition(roles);output=Path(output).resolve()
    admission=output/'admission';admission.mkdir()
    graph=admit_and_link_static(core,admission,rows,roles=roles)
    objects=Path(rows[0]['path']).parent
    result.update(graph=dict(object_paths=[row['path'] for row in rows],
        object_sha256=[row['object_sha256'] for row in rows],**graph),
        shared_library=identity(graph['linked']['path']),
        compile_files={path.name:identity(path) for path in sorted(objects.iterdir()) if path.is_file()},
        gate_files={name:identity(admission/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
        admission_files={str(path.relative_to(admission)):identity(path) for path in sorted(admission.rglob('*')) if path.is_file()},
        native_text_binding=text_bindings(rows,graph['linked']['path'],roles=roles))
    write_json(output/'report.json',result)
    try:
        result['stack']=measure_stack(graph['linked']['path'],roles=roles,receipt_path=output/'standalone-stack.json')
    finally:
        if (output/'standalone-stack.json').is_file():
            result['stack']=json.loads((output/'standalone-stack.json').read_bytes())
            write_json(output/'report.json',result)
    result['declared_composition']=dict(roles=list(spec['roles']),objects=spec['objects'],
        records=spec['records'],relocations=spec['relocations'],exports=spec['export_count'],metadata_bytes=spec['metadata_bytes'])

def verify_graph(result,rows,roles):
    spec=composition(roles);roles=spec['roles']
    parent=verify_compiles(rows,roles,result['compilers'])
    assert result['completed_object_compiles']==rows
    assert set(result['compile_files'])=={path.name for path in parent.iterdir() if path.is_file()}
    for row in result['compile_files'].values():assert identity(row['path'])==row
    graph=result['graph'];assert graph['object_paths']==[row['path'] for row in rows] and graph['object_sha256']==[row['object_sha256'] for row in rows]
    gate=graph['prelink'];assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(spec['objects'],spec['records'],spec['relocations'],24,0)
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
    assert len(answer)==256 and answer[:8]==b'HIALVO01' and struct.unpack_from('<3Q',answer,8)==(spec['objects'],spec['records'],spec['relocations'])
    assert list(struct.unpack_from('<'+'Q'*spec['objects'],answer,32))==gate['order'] and sorted(gate['order'])==list(range(spec['objects']))
    assert answer[32+8*spec['objects']:]==bytes(256-32-8*spec['objects']) and (admission/'gate-workspace.bin').stat().st_size==65536
    assert set(result['admission_files'])=={str(path.relative_to(admission)) for path in admission.rglob('*') if path.is_file()}
    for row in result['admission_files'].values():assert identity(row['path'])==row
    attempt=json.loads((admission/'static-link-report.json').read_bytes())
    assert attempt['schema']==LINK_SCHEMA and attempt['status']=='STATIC_LINKED'
    assert attempt['prelink']==graph['prelink'] and attempt['linked']==graph['linked']
    assert attempt['subject_library_loaded'] is False and attempt['subject_entry_calls']==0
    assert [row['label'] for row in attempt['commands']]==['subject-link','subject-undefined-symbols']
    for row in attempt['commands']:
        assert row['returncode']==0 and identity(row['stdout']['path'])==row['stdout'] and identity(row['stderr']['path'])==row['stderr']
    assert attempt['tools']=={name:result['tools'][name] for name in ('ld','nm')}
    linked=graph['linked'];assert linked['admitted_objects_match_linked_objects'] is linked['complete_linked_text_unchanged'] is True
    assert linked['subject_library_loaded'] is False and linked['subject_entry_calls']==0 and linked['undefined_symbols']==[]
    assert result['shared_library']==identity(linked['path']) and result['shared_library']['sha256']==linked['shared_sha256']
    assert result['native_text_binding']==text_bindings(rows,linked['path'],roles=roles) and result['stack']==measure_stack(linked['path'],roles=roles)
    assert linked['bindings']==[result['native_text_binding']['objects'][name] for name in spec['roles']]
    assert result['native_text_binding']['linked_file_bytes_only'] is True and result['native_text_binding']['subject_library_loaded'] is False
    assert set(result['stack']['exports'])==set(spec['exports']) and result['stack']['required_stack_bytes']<=65536
    assert result['stack']['all_declared_complete_export_graphs_analyzed'] is True
    assert result['stack']['complete_export_count']==result['stack']['export_analysis_attempts']==spec['export_count']
    assert result['stack']['all_declared_export_analyses_attempted'] is True
    assert result['stack']['aggregate_rejection_after_all_export_attempts'] is True
    assert result['stack']['analysis_failures']==result['stack']['policy_failures']=={}
    assert result['stack']['external_call_return_bytes']==8
    assert all(row['status']=='PASS' and row['complete_graph_analyzed'] is True and row['policy_passed'] is True
        for row in result['stack']['exports'].values())
    assert result['declared_composition']==dict(roles=list(roles),objects=spec['objects'],
        records=spec['records'],relocations=spec['relocations'],exports=spec['export_count'],metadata_bytes=spec['metadata_bytes'])
    assert json.loads((parent.parent/'standalone-stack.json').read_bytes())==result['stack']
    return result

def snapshot_sources(output):
    rows = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
    for name, row in rows.items():
        raw = (ROOT / name).read_bytes()
        assert sha(raw) == row["sha256"] and len(raw) == row["bytes"]
        path = output / "inputs" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    return rows


def build(output, *, core_compiler, disjoint_compiler_dir, views_compiler_dir):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = ram.static_report(SCHEMA, output)
    write_json(output / "report.json", result)
    try:
        binding = source_binding()
        source_inputs = snapshot_sources(output)
        original = ram.build(output / "ram-reference", core_compiler=core_compiler,
            disjoint_compiler_dir=disjoint_compiler_dir, views_compiler_dir=views_compiler_dir)
        ram.verify(original)
        result.update(binding=binding, source_inputs=source_inputs,
            original_ram_report=identity(output / "ram-reference" / "report.json"),
            compilers=original["compilers"], compiler_qualifications=original["compiler_qualifications"],
            tools=original["tools"])
        objects = output / "objects"
        objects.mkdir()
        rows = []
        for role in LINK_ORDER:
            row = compile_source(objects, Path(result["compilers"][ROLE_COMPILERS[role]]["path"]),
                role_source(role), name="workspace-claim-" + role)
            inspect_object(row, role)
            if role == "claim":
                assert row["object_sha256"] == CLAIM_OBJECT_SHA256
            else:
                assert Path(row["path"]).read_bytes() == Path(original[role]["path"]).read_bytes()
            rows.append(row)
            result[role] = row
            result["completed_object_compiles"] = list(rows)
            write_json(output / "report.json", result)
        bind_graph(result, output, rows, LINK_ORDER, Path(result["compilers"]["core"]["path"]))
        result.update(status="COMPILED", native_object_count=4,
            preserved_original_objects=3, new_caller_count=1,
            ordinary_export_count=5, preserved_original_exports=4,
            component_empty_PATH_compiles=8, reference_empty_PATH_compiles=10,
            total_subject_object_compiles=18, original_native_gate_calls_with_subject_inputs=4)
        result["output_files"] = ram.output_files(output)
        verify(result)
    except BaseException as error:
        result.update(status="FAIL", error=repr(error))
        raise
    finally:
        result["output_files"] = ram.output_files(output)
        write_json(output / "report.json", result)
    return result


def verify(result):
    assert result["schema"] == SCHEMA and result["status"] == "COMPILED"
    assert result["binding"] == source_binding()
    output = Path(result["output"]).resolve()
    assert set(result["source_inputs"]) == {str(p.relative_to(ROOT)) for p in source_paths()}
    for name, row in result["source_inputs"].items():
        assert identity(ROOT / name) == row
        raw = (output / "inputs" / name).read_bytes()
        assert sha(raw) == row["sha256"] and len(raw) == row["bytes"]
    ram.verify_scope(result)
    ram.verify_environment(result, ("core", "views", "disjoint"))
    ref = result["original_ram_report"]
    assert identity(ref["path"]) == ref
    assert Path(ref["path"]) == output / "ram-reference" / "report.json"
    original = ram.verify(json.loads(Path(ref["path"]).read_bytes()))
    assert result["compilers"] == original["compilers"]
    assert result["compiler_qualifications"] == original["compiler_qualifications"]
    assert result["tools"] == original["tools"]
    for role in ram.LINK_ORDER:
        assert Path(result[role]["path"]).read_bytes() == Path(original[role]["path"]).read_bytes()
    assert result["claim"]["object_sha256"] == CLAIM_OBJECT_SHA256
    verify_graph(result, [result[role] for role in LINK_ORDER], LINK_ORDER)
    assert (result["native_object_count"], result["preserved_original_objects"],
        result["new_caller_count"], result["ordinary_export_count"],
        result["preserved_original_exports"]) == (4,3,1,5,4)
    assert (result["component_empty_PATH_compiles"], result["reference_empty_PATH_compiles"],
        result["total_subject_object_compiles"],
        result["original_native_gate_calls_with_subject_inputs"]) == (8,10,18,4)
    assert original["total_subject_object_compiles"] == 10
    assert original["original_native_gate_calls_with_subject_inputs"] == 3
    ram.verify_outputs(result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-report", type=Path)
    for name in ("output", "core-compiler", "views-compiler-dir", "disjoint-compiler-dir"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    if args.verify_report:
        assert all(getattr(args, name) is None for name in
            ("output", "core_compiler", "views_compiler_dir", "disjoint_compiler_dir"))
        result = verify(json.loads(args.verify_report.read_bytes()))
    else:
        assert all(getattr(args, name) is not None for name in
            ("output", "core_compiler", "views_compiler_dir", "disjoint_compiler_dir"))
        result = build(args.output, core_compiler=args.core_compiler,
            views_compiler_dir=args.views_compiler_dir, disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result["status"], native_objects=4,
        complete_exports=5, subject_object_compiles=18, native_gate_calls=4,
        subject_entry_calls=0, required_stack_bytes=result["stack"]["required_stack_bytes"])))


if __name__ == "__main__":
    main()
