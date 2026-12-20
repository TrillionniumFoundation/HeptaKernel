#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Generated cached-observers.v1; predecessor: tests/task_getrusage_mapped_copyout_build_support.py
"""Fresh complete-object qualification of HIA getrusage mapped copyout.

The ordinary graph observer preserves the existing wait4/rusage verification
structure, extended to three complete objects and two declared relocations.
"""
from __future__ import annotations
import argparse, ast, hashlib, json, re, shutil, struct, sys
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Assertions required')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools')]
import task_getrusage_values_step_build_support_cached_v1 as provider
usage = provider.usage
import author_task_getrusage_mapped_copyout as author
import check_stack_unsigned_core_arithmetic as stack
import build_hia_linux_vfs_dispatch as linking
import bootstrap_hia_link_disjoint as disjoint
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records
import hia_import_heads_cache_v1 as import_cache
sha, identity, write_json = usage.sha, usage.identity, usage.write_json
SOURCE = ROOT/'src/task_getrusage_mapped_copyout.hepta'
ABI = ROOT/'compatibility/task-getrusage-mapped-copyout-abi.json'
EXPORT, IMPORTS = author.EXPORT, (author.PROVIDER,)
ROLES = ('caller','values','rusage')
EXPORTS = (EXPORT,) + provider.EXPORTS
SOURCES = dict(caller=SOURCE,values=provider.SOURCE,rusage=usage.SOURCE)
ALLOWED = dict(caller=IMPORTS,values=provider.IMPORTS,rusage=())
RECORDS = [[EXPORT,2,[6,7,7],1,14,6,0,1], [IMPORTS[0],1,[1,6,7],1,14,5,1,1]]
SCHEMA = 'heptakernel.task-getrusage-mapped-copyout-native.cached-observers.v1'
CONTROLS = {'provider-high':('values',IMPORTS[0])}


def source_paths():
    paths = set(provider.source_paths()) | set(stack.source_paths())
    paths.update({SOURCE, ABI, Path(__file__).resolve(), ROOT/'tools/author_task_getrusage_mapped_copyout.py',
                  ROOT/'tests/task_getrusage_mapped_copyout_oracle.py', ROOT/'tests/test_task_getrusage_mapped_copyout.py',
                  ROOT/'tests/test_task_getrusage_mapped_linux_reference.py',
                  ROOT/'docs/native-task-getrusage-mapped-copyout.md', ROOT/'tools/task_getrusage_mapped_copyout.mk'})
    paths.update(import_cache.provenance_paths(ROOT,Path(__file__)))
    pending, seen = list(paths), set()
    while pending:
        path = pending.pop()
        assert not path.is_symlink(), path
        path = path.resolve()
        assert path.is_relative_to(ROOT) and path.is_file() and not path.is_symlink(), path
        if path in seen:continue
        seen.add(path)
        if path.suffix != '.py':continue
        names = import_cache.import_heads(path,path.read_bytes())
        for name in names:
            for directory in (ROOT,ROOT/'tools',ROOT/'tests'):
                candidate=directory/(name+'.py')
                if candidate.is_file():pending.append(candidate)
    return sorted(seen)

def source_binding():
    contract = json.loads(ABI.read_bytes())
    assert contract['schema'] == 'heptakernel.task-getrusage-mapped-copyout-abi.v1'
    assert contract['profile'] == 'hepta.hia.program.disjoint.v1'
    assert SOURCE.read_bytes() == author.source()
    assert EXPORT == 'native_task_getrusage_mapped_copyout'
    assert IMPORTS == (provider.EXPORT,)
    rows = [contract['source'], contract['author'], *contract['primary_sources']]
    rows += [row[key] for row in contract['providers'] for key in ('source', 'abi')]
    assert len(rows) == 9
    for row in rows:
        path = ROOT / row['path']
        assert path.resolve().is_relative_to(ROOT) and not path.is_symlink()
        raw = path.read_bytes()
        assert len(raw) == row['bytes'] and sha(raw) == row['sha256']
        assert hashlib.sha1(('blob ' + str(len(raw))).encode() + b'\0' + raw).hexdigest() == row['git_blob']
    assert contract['source']['path'] == str(SOURCE.relative_to(ROOT))
    assert contract['author']['path'] == str(Path(author.__file__).relative_to(ROOT))
    assert [row['export'] for row in contract['providers']] == [provider.EXPORT, usage.EXPORTS[2]]
    assert [row['source']['path'] for row in contract['providers']] == [str(provider.SOURCE.relative_to(ROOT)), str(usage.SOURCE.relative_to(ROOT))]
    assert [row['abi']['path'] for row in contract['providers']] == [str(provider.ABI.relative_to(ROOT)), str(usage.ABI.relative_to(ROOT))]
    for row in contract['primary_sources']:
        assert row['repository'] == 'gregkh/linux' and row['commit'] == '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert contract['primary_sources'] == json.loads(provider.ABI.read_bytes())['primary_sources']
    assert contract['exports'] == [dict(name=EXPORT, parameters=['readbuf','mutbuf','mutbuf'],
        root_bytes=[296,288,4096], result='u64', effects=['read','write','trap'], sysv_argument_words=6)]
    request = contract['request']
    assert (request['bytes'], request['readonly'], request['encoding']) == (296, True, 'little-endian u64 words')
    assert [(row['name'], row['offset']) for row in request['header']] == [
        ('version',0), ('which',8), ('destination_user_address',16), ('admitted_page_base',24)]
    assert request['header'][0]['value'] == 1
    assert request['values'] == dict(bytes=264, offset=32, order=['self','children','thread'],
        record_bytes=88, record_offsets=[32,120,208])
    assert contract['work'] == dict(bytes=288, snapshot_offset=0, snapshot_bytes=144,
        provider_staging_offset=144, provider_staging_bytes=144, provider_layout_unchanged=True,
        visibility='private caller scratch', may_change_on_provider_or_destination_refusal=True)
    assert contract['page'] == dict(bytes=4096, written_bytes=144, minimum_destination_offset=0,
        maximum_destination_offset=3952, base_alignment=4096, base_nonzero=True,
        maximum_base=(1<<47)-4096, arbitrary_byte_alignment_supported=True,
        base_validation_scope='component mapping descriptor, not universal Linux address policy',
        entire_page_preserved_on_normal_nonzero_return=True, bytes_outside_destination_preserved=True)
    assert contract['status'] == dict(success=0, invalid_shape_version_or_mapping_u64=(1<<64)-22,
        destination_outside_admitted_page_u64=(1<<64)-14, invalid_selector_precedes_destination_refusal=True,
        no_partial_page_writes_on_normal_error=True, provider_errors_are_component_dispositions=True,
        provider_full_u64_forwarded=True)
    assert contract['graph'] == dict(objects=3, abi_records=7, exports=5, external_relocations=2,
        metadata_bytes=2336, object_capacity=24, actual_bounds_require_fresh_native_measurement=True)
    assert contract['stack_policy'] == dict(fixed_stack_bytes=65536, minimum_capacity_multiple=3,
        additional_reserve_bytes=4096, all_complete_export_graphs_required=True)
    assert contract['scope'] == dict(current_task_authority_authenticated=False,
        default_syscalls_qualified=False, faultable_usercopy=False, full_linux_acceptance='HOLD',
        guest_executions=0, ordinary_mapped_page_copyout=True, real_scheduler_samples=0)
    return dict(cached_observer=import_cache.generation_binding(ROOT,Path(__file__)),source=identity(SOURCE), abi=identity(ABI), author=identity(Path(author.__file__)),
        contract=contract, providers=dict(values=provider.source_binding()))


def save_inputs(output):
    rows={}
    for path in source_paths():
        name=str(path.relative_to(ROOT));raw=path.read_bytes();rows[name]=identity(path)
        dest=Path(output)/'inputs'/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
    return rows

def verify_inputs(output, rows):
    assert {str(p.relative_to(ROOT)) for p in source_paths()}==set(rows)
    for name,row in rows.items():
        current=(ROOT/name).read_bytes();saved=(Path(output)/'inputs'/name).read_bytes()
        assert current==saved and len(current)==row['bytes'] and sha(current)==row['sha256']
    critical={name:sha(ast.dump(ast.parse((ROOT/name).read_bytes()),include_attributes=False).encode())
              for name in ('tests/test_task_getrusage_mapped_copyout.py','tests/task_getrusage_mapped_copyout_build_support.py','tests/task_getrusage_mapped_copyout_build_support_cached_v1.py','tests/test_task_getrusage_mapped_copyout_cached_v1.py')}
    return dict(source_count=len(rows),current_and_saved_equal=True,critical_ast=critical)

def inspect_caller(row):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    parsed=elf(raw);text=parsed['sections']['.text']
    assert (text['size'],sha(text['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:r for name,r in parsed['symbols'].items() if r['info']==18 and r['section']==text['index']}
    assert set(exports)=={EXPORT}
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)==set(IMPORTS) and all(r['info']==18 for r in undefined.values())
    records=abi_records(Path(row['path']));assert records==row['abi']
    assert [[r[k] for k in ('name','kind','parameters','result','effects','register_words','calls','contract')]
            for r in records]==RECORDS
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,672)
    assert metadata['data'][:8]==b'HIALVW01' and struct.unpack_from('<3Q',metadata['data'],8)==(1,2,320)
    reloc=parsed['sections']['.rela.text'];assert reloc['size']==24
    assert all(not r['size'] or name=='.rela.text' for name,r in parsed['sections'].items() if r['type'] in (4,9))
    return raw,parsed,exports,records

def inspect_rows(rows):
    assert set(rows)==set(ROLES)
    return dict(caller=inspect_caller(rows['caller']),values=provider.inspect_caller(rows['values']),rusage=usage.inspect_object(rows['rusage']))


def text_binding(rows, library):
    inspected=inspect_rows(rows);final=elf(Path(library).read_bytes());text=final['sections']['.text']
    results={};intervals=[];metadata=[];exports_seen=set()
    for role in ROLES:
        raw,parsed,exports,records=inspected[role];section=parsed['sections']['.text']
        bases={final['symbols'][name]['value']-value['value'] for name,value in exports.items()}
        assert len(bases)==1;base=bases.pop();offset=base-text['address']
        assert 0<=offset and offset+section['size']<=text['size']
        expected=bytearray(section['data']);calls=[];slots=[]
        reloc=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
        assert reloc['size']==24*len(ALLOWED[role])
        for at in range(0,reloc['size'],24):
            slot,info,addend=struct.unpack_from('<QQq',reloc['data'],at)
            assert info&0xffffffff==4 and addend==-4 and 1<=slot and slot+4<=len(expected)
            assert expected[slot-1]==0xe8 and expected[slot:slot+4]==bytes(4)
            symbol=parsed['records'][info>>32];target=symbol['name']
            assert target in ALLOWED[role] and symbol['section']==0 and symbol['info']==18
            address=final['symbols'][target]['value'];delta=address+addend-base-slot
            assert -(1<<31)<=delta<(1<<31);struct.pack_into('<i',expected,slot,delta)
            slots.append(slot);calls.append(dict(offset=slot,target=target,address=address,displacement=delta))
        assert len(slots)==len(set(slots)) and all(a+4<=b for a,b in zip(sorted(slots),sorted(slots)[1:]))
        assert Counter(r['target'] for r in calls)==Counter(ALLOWED[role])
        assert text['data'][offset:offset+len(expected)]==expected
        assert not exports_seen.intersection(exports);exports_seen.update(exports)
        for name,symbol in exports.items():
            assert final['symbols'][name]['info']==18 and final['symbols'][name]['size']==symbol['size']
        intervals.append((base,base+len(expected)));metadata.append(parsed['sections']['.hia.abi']['data'])
        results[role]=dict(object_sha256=sha(raw),original_text_sha256=sha(section['data']),
            text_base=base,text_bytes=len(expected),loaded_text_sha256=sha(expected),relocations=calls,
            exports={name:dict(address=final['symbols'][name]['value'],bytes=symbol['size']) for name,symbol in exports.items()},
            abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    assert exports_seen==set(EXPORTS) and len(exports_seen)==5
    assert {name for name,r in final['symbols'].items() if r['info']==18 and r['section']==text['index']}==set(EXPORTS)
    meta=final['sections']['.hia.abi']
    assert (meta['type'],meta['flags'],meta['alignment'],meta['size'])==(1,0,8,2336)
    assert meta['data']==b''.join(metadata) and [len(inspected[role][3]) for role in ROLES]==[2,2,3]
    assert not {name for name,r in final['symbols'].items() if name and r['section']==0}
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    return dict(objects=results,complete_texts_preserved=True,only_two_declared_rel32_changed=True,
        linked_text=dict(address=text['address'],bytes=text['size'],sha256=sha(text['data'])),
        metadata=dict(bytes=2336,sha256=sha(meta['data']),record_counts=[2,2,3],role_order=list(ROLES),extra_padding_bytes=0))

def measure_stack(library):
    path=Path(library);before=identity(path);parsed=elf(path.read_bytes());text=parsed['sections']['.text']
    symbols={name:r['value'] for name,r in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy()
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    instructions=stack.decode(text['data'],text['address'],decoder);measured={}
    for name in EXPORTS:
        analyzer=stack.Analyzer(instructions,[(text['address'],text['address']+text['size'])],symbols,-1,65536)
        bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
        required=3*(bound['bytes']+8)+4096;assert 0<required<=65536,(name,required)
        measured[name]=dict(export_stack_bytes=bound['bytes'],required_stack_bytes=required,
            critical_chain=bound['chain'],reachable_functions=len(analyzer.functions),
            explicit_trap_sites=sorted(analyzer.trap_sites),possible_divide_exception_sites=sorted(analyzer.arithmetic_trap_sites))
    worst=max(EXPORTS,key=lambda n:measured[n]['required_stack_bytes'])
    assert identity(path)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
        exports=measured,maximum_export=worst,required_stack_bytes=measured[worst]['required_stack_bytes'],
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        complete_export_graphs_analyzed=True,standalone_only=True,actual_syscall_stack_proved=False)

def controlled_sources(control):
    sources={role:path.read_bytes() for role,path in SOURCES.items()}
    if control is None:return sources
    assert control=='provider-high'
    text=sources['values'].decode('ascii');export=IMPORTS[0]
    start=text.index('fn '+export+'(');finish=text.index('\nend\n',start)+5
    function=text[start:finish];counter=[0]
    def change(match):
        name='controlled_status_'+str(counter[0]);counter[0]+=1
        return '  '+name+':u64 = const() {"value":4294967296}\n  ret('+name+')'
    changed=re.sub(r'^  ret\([^\n]+\)$',change,function,flags=re.M)
    assert counter[0]==4 and changed!=function
    sources['values']=(text[:start]+changed+text[finish:]).encode('ascii')
    return sources


def compile_source(output, compiler, source, *, name):
    output=Path(output);output.mkdir(parents=True,exist_ok=True)
    return linking.strict.compile_twice(Path(compiler).resolve(),output,name,source)


def artifacts(output):
    root=Path(output)
    return {str(p.relative_to(root)):identity(p) for p in sorted(root.rglob('*'))
            if p.is_file() and p!=root/'report.json' and not p.is_relative_to(root/'inputs')}

def build(output, *, core_compiler, disjoint_compiler_dir, control=None):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    assert control is None or control in CONTROLS
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),control=control,
        subject_entry_calls=0,guest_executions=0,actual_getrusage_calls=0,real_scheduler_samples=0,
        default_syscalls_qualified=False,full_linux_acceptance='HOLD',completed_source_pairs=0,
        completed_source_compiles=0,compiler_invocation_total=None,objects={})
    try:
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        result.update(binding=source_binding(),source_inputs=save_inputs(output),tools=usage.tools_binding(),
            compiler_qualification=disjoint.validate_compiler(directory),
            compilers=dict(core=identity(core),disjoint=identity(directory/'compiler-rebuilt-2')))
        sources=controlled_sources(control);result['source_check']=verify_inputs(output,result['source_inputs'])
        result['compiled_source_sha256']={role:sha(raw) for role,raw in sources.items()}
        write_json(output/'report.json',result)
        for role in ROLES:
            row=compile_source(output/'objects',directory/'compiler-rebuilt-2',sources[role],name='getrusage-mapped-'+role)
            result['objects'][role]=row;result['completed_source_pairs']+=1;result['completed_source_compiles']+=2
            write_json(output/'report.json',result)
        rows=result['objects'];inspect_rows(rows)
        admission=output/'admission';admission.mkdir()
        paths=[Path(rows[role]['path']) for role in ROLES];hashes=[rows[role]['object_sha256'] for role in ROLES]
        graph=linking.admit_and_link(core,admission,paths,exported=EXPORT,expected_object_sha256=hashes)
        result.update(status='COMPILED',graph=dict(object_paths=list(map(str,paths)),object_sha256=hashes,**graph),
            shared_library=identity(graph['linked']['path']),native_text_binding=text_binding(rows,graph['linked']['path']),
            stack=measure_stack(graph['linked']['path']),object_count=3,record_count=7,export_count=5,
            external_relocations=2,metadata_bytes=2336,all_artifacts=artifacts(output))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),all_artifacts=artifacts(output))
        raise
    finally:write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    assert result['source_check']==verify_inputs(result['output'],result['source_inputs'])
    assert result['tools']==usage.tools_binding()
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert result['compilers']['core']['sha256']==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    assert result['compiler_qualification']==disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    output=Path(result['output']);assert output==output.resolve()
    sources=controlled_sources(result['control']);rows=result['objects'];inspect_rows(rows)
    assert result['compiled_source_sha256']=={role:sha(raw) for role,raw in sources.items()}
    for role in ROLES:
        row=rows[role];path=Path(row['path']);raw=path.read_bytes()
        assert path==output/'objects'/('getrusage-mapped-'+role+'.o')
        assert row['source_sha256']==sha(sources[role]) and path.with_suffix('.hepta').read_bytes()==sources[role]
        assert row['compiler_sha256']==result['compilers']['disjoint']['sha256']
        assert row['empty_PATH_identical_compiles']==2
        for index in range(2):
            assert path.with_name(path.stem+f'.compile-{index}.stdout').read_bytes()==raw
            assert path.with_name(path.stem+f'.compile-{index}.stderr').read_bytes()==b''
    graph=result['graph'];gate=graph['prelink'];admission=output/'admission'
    assert graph['object_paths']==[rows[role]['path'] for role in ROLES]
    assert graph['object_sha256']==[rows[role]['object_sha256'] for role in ROLES]
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(3,7,2,24,0)
    assert gate['profile']=='heptakernel.hia-view-prelink24.v1' and gate['admitted_object_sha256']==graph['object_sha256']
    order=gate['order'];assert len(order)==3 and set(order)==set(range(3))
    assert order==[2,1,0]
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15 and gate['output_bytes']==256
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        assert sha((admission/name).read_bytes())==gate[field]
    answer=(admission/'gate-output.bin').read_bytes()
    assert answer[:8]==b'HIALVO01' and struct.unpack_from('<3Q',answer,8)==(3,7,2)
    assert list(struct.unpack_from('<3Q',answer,32))==order and answer[56:]==bytes(200)
    assert (admission/'bundle.bin').read_bytes()==linking.bundle([Path(rows[role]['path']).read_bytes() for role in ROLES])
    lockpath=ROOT/'compatibility/hia-view-prelink24-lock.json';lock=json.loads(lockpath.read_bytes());tool=gate['native_gate']
    gate_object=(admission/'gate.o').read_bytes();gate_text=elf(gate_object)['sections']['.text']['data']
    assert (admission/'gate.stdout').read_bytes()==gate_object and (admission/'gate.stderr').read_bytes()==b''
    assert (admission/'gate.hepta').read_bytes()==(ROOT/lock['source']).read_bytes()
    assert tool['compiler_sha256']==lock['compiler_sha256']==result['compilers']['core']['sha256']
    assert tool['source_sha256']==lock['source_sha256']==sha((admission/'gate.hepta').read_bytes())
    assert tool['object_sha256']==lock['object_sha256']==sha(gate_object)
    assert tool['loaded_complete_text_sha256']==lock['text_sha256']==sha(gate_text)
    assert elf((admission/'gate.so').read_bytes())['sections']['.text']['data']==gate_text
    assert tool['loaded_complete_text_unchanged'] is tool['original_16_object_gate_and_locks_unchanged'] is True
    assert tool['undefined_symbols']==[] and tool['lock_sha256']==sha(lockpath.read_bytes())
    assert (tool['object_capacity'],tool['abi_record_capacity'],tool['output_bytes'],tool['workspace_bytes'])==(24,1024,256,65536)
    assert len((admission/'gate-workspace.bin').read_bytes())==65536
    linked=graph['linked'];assert Path(linked['path'])==admission/'linked'/(EXPORT+'.so')
    assert linked['admitted_objects_match_linked_objects'] is linked['complete_loaded_text_unchanged'] is True
    assert linked['ctypes_result_bits']==64 and linked['undefined_symbols']==[] and linked['native_observations']==[]
    assert result['shared_library']==identity(linked['path']) and result['shared_library']['sha256']==linked['shared_sha256']
    assert result['native_text_binding']==text_binding(rows,linked['path'])
    assert result['stack']==measure_stack(linked['path']) and set(result['stack']['exports'])==set(EXPORTS)
    assert (result['object_count'],result['record_count'],result['export_count'],result['external_relocations'],result['metadata_bytes'])==(3,7,5,2,2336)
    assert result['completed_source_pairs']==3 and result['completed_source_compiles']==6
    assert result['all_artifacts']==artifacts(output)
    assert result['subject_entry_calls']==result['guest_executions']==result['actual_getrusage_calls']==result['real_scheduler_samples']==0
    assert result['default_syscalls_qualified'] is False and result['full_linux_acceptance']=='HOLD'
    return result

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output','verify-only'):parser.add_argument('--'+name,type=Path)
    parser.add_argument('--control',choices=sorted(CONTROLS))
    args=parser.parse_args()
    if args.verify_only:
        assert args.output is args.core_compiler is args.disjoint_compiler_dir is args.control is None
        raw=args.verify_only.read_bytes();result=verify(json.loads(raw));assert args.verify_only.read_bytes()==raw
    else:
        assert args.output and args.core_compiler and args.disjoint_compiler_dir
        result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir,control=args.control)
    print(json.dumps(dict(status=result['status'],objects=3,records=7,exports=5,relocations=2,
        required_stack_bytes=result['stack']['required_stack_bytes'],subject_entries=0),sort_keys=True))
