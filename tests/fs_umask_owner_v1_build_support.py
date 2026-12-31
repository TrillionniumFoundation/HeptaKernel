#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and bind the unchanged private fs-mask owner and semantic controls."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('fs umask native qualification requires assertions')
sys.dont_write_bytecode = True
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_brk_plan_build_support as prior
import author_fs_umask_owner_v1 as author
from hia_link_views_support import abi_records
sha,identity,elf=prior.sha,prior.identity,prior.elf
EXPORT='native_fs_umask_owner_exchange_v1'
SOURCE=ROOT/'src/fs_umask_owner_v1.hepta'
ABI=ROOT/'compatibility/native-fs-umask-owner-v1-abi.json'
SCHEMA='heptakernel.fs-umask-owner-native-build.v1'


def controls():
    """Single-source semantic changes with exact, unique replacement anchors."""
    return {
        'mask-eight-bits': (
            b'permission_bits:u64 = const() {"value":511}',
            b'permission_bits:u64 = const() {"value":255}'),
        'ignore-context': (
            b'context_matches:bool = compare.eq(binding_context,expected_context)',
            b'context_matches:bool = compare.eq(binding_context,binding_context)'),
        'ignore-revision': (
            b'revision_matches:bool = compare.eq(binding_revision,expected_revision)',
            b'revision_matches:bool = compare.eq(binding_revision,binding_revision)'),
        'revision-step-two': (
            b'revision_one:u64 = const() {"value":1}',
            b'revision_one:u64 = const() {"value":2}'),
        'return-new-mask': (
            b'old_result_store:u32 = call(publish_output,publish_old_at,publish_old)',
            b'old_result_store:u32 = call(publish_output,publish_old_at,publish_mask)'),
        'always-change-revision': (
            b'unchanged_mask:bool = compare.eq(normalized_mask,mask_old)',
            b'unchanged_mask:bool = compare.ne(normalized_mask,normalized_mask)'),
    }


def sources():
    correct=SOURCE.read_bytes(); result={'correct':correct}
    for name,(old,new) in controls().items():
        assert correct.count(old)==1 and old!=new
        result[name]=correct.replace(old,new)
    assert len(result)==7
    return result


def source_paths():
    paths=set(author.source_paths()) | set(prior.disjoint.input_paths()) | set(prior.unified.prelink_input_paths())
    paths |= set(prior.stack.source_paths()) | {Path(__file__).resolve(),
        ROOT/'tests/test_fs_umask_owner_v1.py',ROOT/'tests/fs_umask_owner_v1_reference.py',
        ROOT/'tests/fs_umask_owner_v1_cases.json',ROOT/'compatibility/hia-toolchain-lock.json'}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,'__file__',None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file(): paths.add(path)
    return sorted(paths)


def source_binding():
    checked=author.check(ROOT)
    contract=json.loads(ABI.read_bytes())
    assert sha(SOURCE.read_bytes())==contract['source_sha256']=='83f8d07f01ca7375e8f4c59212ee5f25c011aba2630741c3fe8497c4e2356c0c'
    assert contract['profile']=='hepta.hia.program.disjoint.v1'
    assert len(contract['exports'])==1
    export=contract['exports'][0]
    assert (export['name'],export['parameter_codes'],export['result_code'],export['effect_bits'],
            export['contract'],export['machine_argument_words'])==(EXPORT,[6,7,7],1,14,1,6)
    assert contract['shapes']['exact_lengths']==[64,64,16]
    assert not re.findall(rb'^import ',SOURCE.read_bytes(),re.M)
    return dict(original_source_check=checked,source=identity(SOURCE),abi=identity(ABI))


def inspect_caller(caller):
    raw=Path(caller['path']).read_bytes(); assert sha(raw)==caller['object_sha256']
    assert raw[:7]==b'\x7fELF\x02\x01\x01' and struct.unpack_from('<HH',raw,16)==(1,62)
    parsed=elf(raw); section=parsed['sections']['.text']
    exports={name:row for name,row in parsed['symbols'].items() if row['info']==18 and row['section']==section['index']}
    assert set(exports)=={EXPORT}
    assert all(0<=row['value']<row['value']+row['size']<=section['size'] for row in exports.values())
    assert all(row['size']==0 for row in parsed['sections'].values() if row['type'] in (4,9))
    records=abi_records(caller['path']); assert len(records)==1
    record=records[0]
    assert (record['name'],record['kind'],record['parameters'],record['result'],record['effects'],
            record['register_words'],record['calls'],record['contract'])==(EXPORT,2,[6,7,7],1,14,6,0,1)
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,352)
    return raw,parsed,exports,records


def text_binding(caller,library):
    raw,parsed,exports,records=inspect_caller(caller)
    final=elf(Path(library).read_bytes()); section=parsed['sections']['.text']
    start=final['symbols'][EXPORT]['value']-exports[EXPORT]['value']
    actual=prior.prior.fetch.disk.block.section_bytes_at(final,start,section['size'])
    assert actual==section['data']
    assert final['sections']['.hia.abi']['data']==parsed['sections']['.hia.abi']['data']
    return dict(object_sha256=sha(raw),text_base=start,text_bytes=section['size'],
        original_text_sha256=sha(section['data']),linked_text_sha256=sha(actual),
        export_address=final['symbols'][EXPORT]['value'],abi_records=records,
        relocation_sites=0,complete_original_object_text_bound=True)


def measure_stack(library):
    library=Path(library).resolve(); before=identity(library); parsed=elf(library.read_bytes())
    section=parsed['sections']['.text']; symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve(); assert decoder.is_file()
    decoder_identity=identity(decoder)
    instructions=prior.stack.decode(section['data'],section['address'],decoder)
    analyzer=prior.stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
    measured=analyzer.function(symbols[EXPORT]); policy=prior.stack.load_policy()
    with_return=measured['bytes']+8
    required=with_return*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    assert required<=65536 and identity(library)==before and identity(decoder)==decoder_identity
    return dict(library=before,checker=identity(prior.stack.__file__),policy=identity(prior.stack.POLICY),
        decoder=decoder_identity,export=EXPORT,export_stack_bytes=measured['bytes'],
        with_call_return_bytes=with_return,required_stack_bytes=required,fixed_stack_bytes=65536,
        critical_chain=measured['chain'],reachable_functions=len(analyzer.functions),
        standalone_only=True,actual_syscall_stack_qualified=False)


def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve(); output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),modules={},native_subject_calls=0,
                guest_executions=0,default_runtime_adopted=False,full_linux_acceptance='HOLD')
    try:
        result['binding']=source_binding()
        result['source_inputs']={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for relative,row in result['source_inputs'].items():
            target=output/'inputs'/relative; target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/relative).read_bytes(); assert sha(raw)==row['sha256']; target.write_bytes(raw)
        core=Path(core_compiler).resolve(); profile=Path(disjoint_compiler_dir).resolve()
        lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(core.read_bytes())==lock['compiler_sha256']
        result['compiler_qualification']=prior.disjoint.validate_compiler(profile)
        result['compilers']=dict(core=identity(core),disjoint=identity(profile/'compiler-rebuilt-2'))
        for name,source in sources().items():
            directory=output/name; directory.mkdir()
            caller=prior.compile_source(directory/'objects',profile/'compiler-rebuilt-2',source,name='fs-umask')
            inspect_caller(caller)
            admission=directory/'admission'; admission.mkdir()
            graph=prior.unified.admit_and_link(core,admission,[Path(caller['path'])],
                exported=EXPORT,expected_object_sha256=[caller['object_sha256']])
            result['modules'][name]=dict(caller=caller,graph=graph,library=identity(graph['linked']['path']),
                text_binding=text_binding(caller,graph['linked']['path']),stack=measure_stack(graph['linked']['path']),
                gate_files={p:identity(admission/p) for p in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
                compile_files={p.name:identity(p) for p in sorted((directory/'objects').iterdir()) if p.is_file()})
            prior.write_json(output/'report.json',result)
        result['status']='COMPILED'; verify(result)
    except BaseException as error: result.update(status='FAIL',error=repr(error)); raise
    finally: prior.write_json(output/'report.json',result)
    return result


def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    assert set(result['source_inputs'])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for relative,row in result['source_inputs'].items():
        assert identity(ROOT/relative)==row
        assert sha((Path(result['output'])/'inputs'/relative).read_bytes())==row['sha256']
    for row in result['compilers'].values(): assert identity(row['path'])==row
    assert result['compiler_qualification']==prior.disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    expected=sources(); assert set(result['modules'])==set(expected)
    for name,module in result['modules'].items():
        caller=module['caller']; raw,parsed,exports,records=inspect_caller(caller)
        assert caller['empty_PATH_identical_compiles']==2 and caller['abi']==records
        assert caller['source_sha256']==sha(expected[name])
        assert Path(caller['path']).with_suffix('.hepta').read_bytes()==expected[name]
        assert caller['compiler_sha256']==result['compilers']['disjoint']['sha256']
        for generation in range(2):
            assert Path(module['compile_files'][f'fs-umask.compile-{generation}.stdout']['path']).read_bytes()==raw
            assert module['compile_files'][f'fs-umask.compile-{generation}.stderr']['bytes']==0
        gate=module['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
        assert gate['admitted_object_sha256']==[caller['object_sha256']]
        for filename,field in [('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')]:
            row=module['gate_files'][filename]; assert identity(row['path'])==row and row['sha256']==gate[field]
        for row in module['compile_files'].values(): assert identity(row['path'])==row
        library=module['graph']['linked']['path']
        assert module['library']==identity(library)
        assert module['library']['sha256']==module['graph']['linked']['shared_sha256']
        assert module['text_binding']==text_binding(caller,library)
        assert module['stack']==measure_stack(library)
    assert result['native_subject_calls']==result['guest_executions']==0
    assert result['default_runtime_adopted'] is False and result['full_linux_acceptance']=='HOLD'
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output'): parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args(); result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],modules=len(result['modules']),
        maximum_stack=max(m['stack']['required_stack_bytes'] for m in result['modules'].values()))))


if __name__=='__main__': main()
