#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile, bind and qualify the once-only ordinary-buffer boot initializer."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('native initializer qualification requires assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import fs_umask_owner_v1_build_support as owner
import author_disk_init_fs_umask_boot_v1 as author
from hia_link_views_support import abi_records
prior=owner.prior
sha,identity,elf=prior.sha,prior.identity,prior.elf
EXPORT=author.EXPORT
SCHEMA='heptakernel.disk-init-fs-umask-boot-native-build.v1'
SOURCE_SHA='8ac5d8a3f57e482b5b7fe8ec6ee4ba7f1f398d8bd36868ffd1b709789e77283f'
ABI_SHA='61bbf2ea58d170cb0db66ed5caed5f48aa62d59bd10556d4f628e1fc54912f80'


def variants(raw):
    edits={
        'wrong-initial-mask':(b'value_4:u64 = const() {"value":18}',b'value_4:u64 = const() {"value":0}'),
        'wrong-busy-status':(b'initialized_or_dirty:u64 = const() {"value":18446744073709551600}',
                             b'initialized_or_dirty:u64 = const() {"value":18446744073709551594}'),
        'ignore-owner-dirty':(b'branch owner_zero adapter_empty(empty_owner,pending_adapter) busy()',
                              b'jump adapter_empty(empty_owner,pending_adapter)'),
        'ignore-adapter-dirty':(b'branch adapter_zero publish(pending_owner,empty_adapter) busy()',
                                b'jump publish(pending_owner,empty_adapter)'),
        'skip-first-byte':(b'first:usize = const() {"value":0}',b'first:usize = const() {"value":1}'),
    }
    result={'correct':raw}
    for name,(old,new) in edits.items():
        assert raw.count(old)==1 and old!=new
        result[name]=raw.replace(old,new)
    return result


def source_binding():
    source,contract=author.generated(ROOT)
    assert (ROOT/author.SOURCE).read_bytes()==source and sha(source)==SOURCE_SHA
    assert (ROOT/author.ABI).read_bytes()==contract and sha(contract)==ABI_SHA
    abi=json.loads(contract)
    assert (abi['export'],abi['parameters'],abi['root_bytes'],abi['result'],abi['machine_argument_words'])==(
        EXPORT,['mutbuf','mutbuf'],[64,112],'u64',4)
    assert abi['initialization']['owner_words']==['3544415702255487304','1','1','1','1','18','0','0']
    assert abi['initialization']['adapter_words']==['1']*4+['0']*10
    return dict(source=identity(ROOT/author.SOURCE),abi=identity(ROOT/author.ABI),
                author=identity(author.__file__),helper=identity(ROOT/author.HELPER))


def source_paths():
    return sorted(set(owner.source_paths())|{ROOT/p for p in
        (author.SOURCE,author.ABI,author.HELPER,Path('tools/author_disk_init_fs_umask_boot_v1.py'),
         Path('tests/disk_init_fs_umask_boot_v1_build_support.py'),Path('tests/test_disk_init_fs_umask_boot_v1.py'))})


def inspect(row,source):
    raw=Path(row['path']).read_bytes()
    assert sha(raw)==row['object_sha256'] and row['source_sha256']==sha(source)
    assert Path(row['path']).with_suffix('.hepta').read_bytes()==source
    assert row['empty_PATH_identical_compiles']==2
    assert raw[:7]==b'\x7fELF\x02\x01\x01' and struct.unpack_from('<HH',raw,16)==(1,62)
    obj=elf(raw);section=obj['sections']['.text']
    exports={name:s for name,s in obj['symbols'].items() if s['info']==18 and s['section']==section['index']}
    assert set(exports)=={EXPORT}
    assert all(0<=s['value']<s['value']+s['size']<=section['size'] for s in exports.values())
    assert all(s['size']==0 for s in obj['sections'].values() if s['type'] in (4,9))
    records=abi_records(row['path']);assert len(records)==1
    record=records[0]
    assert (record['name'],record['kind'],record['parameters'],record['result'],record['effects'],
            record['register_words'],record['calls'],record['contract'])==(EXPORT,2,[7,7],1,14,4,0,1)
    assert row['abi']==records
    return raw,obj,exports,records


def text_binding(row,source,library):
    raw,obj,exports,records=inspect(row,source);final_raw=Path(library).read_bytes();final=elf(final_raw)
    section=obj['sections']['.text'];base=final['symbols'][EXPORT]['value']-exports[EXPORT]['value']
    actual=prior.prior.fetch.disk.block.section_bytes_at(final,base,section['size'])
    assert actual==section['data']
    # Verify the same bytes through the actual executable load segment as well.
    phoff=struct.unpack_from('<Q',final_raw,32)[0];stride,count=struct.unpack_from('<HH',final_raw,54)
    assert stride==56 and count>0 and phoff+stride*count<=len(final_raw)
    loaded=[]
    for index in range(count):
        kind,flags,file_at,address,physical,file_size,memory_size,alignment=struct.unpack_from('<IIQQQQQQ',final_raw,phoff+index*stride)
        if kind==1 and flags==5 and address<=base and base+len(actual)<=address+file_size:
            assert file_at+file_size<=len(final_raw) and file_size<=memory_size
            start=file_at+base-address;loaded.append(final_raw[start:start+len(actual)])
    assert loaded==[actual]
    assert final['sections']['.hia.abi']['data']==obj['sections']['.hia.abi']['data']
    return dict(object_sha256=sha(raw),text_base=base,text_bytes=len(actual),original_text_sha256=sha(section['data']),
        linked_text_sha256=sha(actual),export_address=final['symbols'][EXPORT]['value'],abi_records=records,
        relocation_sites=0,complete_original_object_text_bound=True,executable_load_segment_bytes_bound=True)


def measure_stack(library):
    before=identity(library);obj=elf(Path(library).read_bytes());section=obj['sections']['.text']
    symbols={name:s['value'] for name,s in obj['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file();decoder_id=identity(decoder)
    decoded=prior.stack.decode(section['data'],section['address'],decoder)
    analyzer=prior.stack.Analyzer(decoded,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
    measured=analyzer.function(symbols[EXPORT]);policy=prior.stack.load_policy()
    required=(measured['bytes']+8)*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    assert required<=65536 and identity(library)==before and identity(decoder)==decoder_id
    return dict(exports={EXPORT:dict(function_bytes=measured['bytes'],entry_call_bytes=8,
                required_bytes=required,fixed_capacity=65536,critical_chain=measured['chain'])},
                policy=identity(prior.stack.POLICY),decoder=decoder_id,checker=identity(prior.stack.__file__),
                maximum_required_bytes=required,actual_syscall_stack_qualified=False,standalone_only=True)

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),modules={},subject_calls=0,
        guest_executions=0,route_calls=0,default_runtime_adopted=False,full_linux_acceptance='HOLD')
    try:
        result['binding']=source_binding()
        result['source_inputs']={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for relative,row in result['source_inputs'].items():
            target=output/'inputs'/relative;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/relative).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        core=Path(core_compiler).resolve();profile=Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        result['compiler_qualification']=prior.disjoint.validate_compiler(profile)
        compiler=profile/'compiler-rebuilt-2'
        result['compilers']=dict(core=identity(core),disjoint=identity(compiler))
        for name,source in variants((ROOT/author.SOURCE).read_bytes()).items():
            directory=output/name;directory.mkdir()
            row=prior.compile_source(directory/'objects',compiler,source,name='fs-umask-boot')
            inspect(row,source)
            admission=directory/'admission';admission.mkdir()
            graph=prior.unified.admit_and_link(core,admission,[Path(row['path'])],exported=EXPORT,
                expected_object_sha256=[row['object_sha256']])
            gate=graph['prelink'];assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
            library=graph['linked']['path']
            result['modules'][name]=dict(objects={'initializer':row},graph=graph,library=identity(library),
                text_bindings={'initializer':text_binding(row,source,library)},stack=measure_stack(library),
                gate_files={name:identity(admission/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
                compile_files={p.name:identity(p) for p in sorted((directory/'objects').iterdir()) if p.is_file()})
            prior.write_json(output/'report.json',result)
        result['native']=result['modules']['correct']['objects']['initializer']
        result['status']='COMPILED';verify(result)
    except BaseException as error:result.update(status='FAIL',error=repr(error));raise
    finally:prior.write_json(output/'report.json',result)
    return result


def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    for relative,row in result['source_inputs'].items():
        assert identity(ROOT/relative)==row
        assert sha((Path(result['output'])/'inputs'/relative).read_bytes())==row['sha256']
    for row in result['compilers'].values():assert identity(row['path'])==row
    assert result['compiler_qualification']==prior.disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    sources=variants((ROOT/author.SOURCE).read_bytes());assert set(result['modules'])==set(sources)
    for name,module in result['modules'].items():
        assert set(module['objects'])=={'initializer'}
        row=module['objects']['initializer'];raw,obj,exports,records=inspect(row,sources[name])
        assert row['compiler_sha256']==result['compilers']['disjoint']['sha256']
        for identity_row in module['compile_files'].values():assert identity(identity_row['path'])==identity_row
        for generation in range(2):
            assert Path(module['compile_files'][f'fs-umask-boot.compile-{generation}.stdout']['path']).read_bytes()==raw
            assert module['compile_files'][f'fs-umask-boot.compile-{generation}.stderr']['bytes']==0
        gate=module['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
        assert gate['admitted_object_sha256']==[row['object_sha256']]
        for filename,field in [('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')]:
            artifact=module['gate_files'][filename];assert identity(artifact['path'])==artifact and artifact['sha256']==gate[field]
        library=module['library'];assert identity(library['path'])==library
        assert library['sha256']==module['graph']['linked']['shared_sha256']
        assert module['text_bindings']=={'initializer':text_binding(row,sources[name],library['path'])}
        assert module['stack']==measure_stack(library['path'])
    assert result['native']==result['modules']['correct']['objects']['initializer']
    assert result['subject_calls']==result['route_calls']==result['guest_executions']==0
    assert result['default_runtime_adopted'] is False and result['full_linux_acceptance']=='HOLD'
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],modules=len(result['modules']),
        maximum_required_stack=max(m['stack']['maximum_required_bytes'] for m in result['modules'].values()))))


if __name__=='__main__':main()
