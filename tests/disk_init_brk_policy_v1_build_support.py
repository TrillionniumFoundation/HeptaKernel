#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind compiler-produced ordinary policy/capture objects and semantic controls."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('native policy qualification requires assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_brk_plan_build_support as prior
import author_disk_init_brk_policy_v1 as author
from hia_link_views_support import abi_records
sha,identity,elf=prior.sha,prior.identity,prior.elf
SCHEMA='heptakernel.disk-init-brk-policy-native-build.v1'
EXPORTS={'boot':author.BOOT_EXPORT,'capture':author.CAPTURE_EXPORT}
PARAMETERS={'boot':[6,7],'capture':[7]}
SOURCE={'boot':author.BOOT,'capture':author.CAPTURE}
BASE_IMPORTS=set()
for _name,_module in tuple(sys.modules.items()):
    _filename=getattr(_module,'__file__',None)
    if _name!='__main__' and _filename:
        _path=Path(_filename).resolve()
        if _path.is_relative_to(ROOT) and _path.is_file():BASE_IMPORTS.add(_path)

def variants(kind,raw):
    if kind=='boot':
        edits={
            'confuse-filesz-with-bss':(b'{"value":152}',b'{"value":160}'),
            'finite-limit':(b'{"value":18446744073709551615}',b'{"value":65536}'),
            'ignore-dirty-owner':(b'branch empty admission(vacant_image,vacant_policy) busy_error()',
                                  b'control_dirty_zero:u64 = const() {"value":0}\n  control_dirty_allow:bool = compare.eq(control_dirty_zero,control_dirty_zero)\n  branch control_dirty_allow admission(vacant_image,vacant_policy) busy_error()'),
        }
    else:
        request=raw[raw.index(b'block request('):raw.index(b'block policy(')]
        match=re.search(rb'  (v_\d+):bool = compare.eq\((v_\d+),(v_\d+)\)',request)
        assert match
        old=match[0];new=b'  '+match[1]+b':bool = compare.eq('+match[3]+b','+match[3]+b')'
        edits={
            'ignore-phase':(old,new),
            'ignore-start-brk-binding':(b'branch bound publish(bound_context) stale_error()',b'control_bound_zero:u64 = const() {"value":0}\n  control_bound_allow:bool = compare.eq(control_bound_zero,control_bound_zero)\n  branch control_bound_allow publish(bound_context) stale_error()'),
            'capture-other-argument':(b'{"value":400}',b'{"value":408}'),
            'drop-state-last-byte':(b'limit:usize = const() {"value":64}',b'limit:usize = const() {"value":63}'),
        }
    result={'correct':raw}
    for name,(old,new) in edits.items():
        assert raw.count(old)==1 and old!=new,(kind,name)
        result[name]=raw.replace(old,new)
    return result

def source_binding():
    result={}
    for path,raw in author.generated(ROOT).items():
        assert (ROOT/path).read_bytes()==raw,path
        result[str(path)]=identity(ROOT/path)
    for kind,path in SOURCE.items():
        assert not re.findall(rb'^import ',(ROOT/path).read_bytes(),re.M)
        variants(kind,(ROOT/path).read_bytes())
    return result

def source_paths():
    paths=set(BASE_IMPORTS)|set(prior.disjoint.input_paths())|set(prior.unified.prelink_input_paths())|set(prior.stack.source_paths())
    paths|={ROOT/p for p in (*author.PINNED,author.BOOT,author.CAPTURE,author.BOOT_ABI,author.CAPTURE_ABI,
        'tools/author_disk_init_brk_policy_v1.py','tests/disk_init_brk_policy_v1_build_support.py',
        'tests/disk_init_brk_policy_v1_reference.py','tests/test_disk_init_brk_policy_v1.py',
        'compatibility/hia-toolchain-lock.json')}
    return sorted(paths)

def inspect(kind,row,source):
    raw=Path(row['path']).read_bytes()
    assert sha(raw)==row['object_sha256'] and row['source_sha256']==sha(source)
    assert Path(row['path']).with_suffix('.hepta').read_bytes()==source
    assert row['empty_PATH_identical_compiles']==2
    assert raw[:7]==b'\x7fELF\x02\x01\x01' and struct.unpack_from('<HH',raw,16)==(1,62)
    obj=elf(raw);section=obj['sections']['.text']
    exports={n:s for n,s in obj['symbols'].items() if s['info']==18 and s['section']==section['index']}
    assert set(exports)=={EXPORTS[kind]}
    assert all(0<=s['value']<s['value']+s['size']<=section['size'] for s in exports.values())
    assert all(s['size']==0 for s in obj['sections'].values() if s['type'] in (4,9))
    records=abi_records(row['path']);assert len(records)==1
    record=records[0]
    assert (record['name'],record['kind'],record['parameters'],record['result'],record['effects'],
        record['register_words'],record['calls'],record['contract'])==(EXPORTS[kind],2,PARAMETERS[kind],1,14,len(PARAMETERS[kind])*2,0,1)
    assert row['abi']==records
    return raw,obj,exports,records

def text_binding(kind,row,source,library):
    raw,obj,exports,records=inspect(kind,row,source)
    final_raw=Path(library).read_bytes();final=elf(final_raw);export=EXPORTS[kind]
    section=obj['sections']['.text'];base=final['symbols'][export]['value']-exports[export]['value']
    actual=prior.prior.fetch.disk.block.section_bytes_at(final,base,section['size'])
    assert actual==section['data']
    phoff=struct.unpack_from('<Q',final_raw,32)[0];stride,count=struct.unpack_from('<HH',final_raw,54)
    assert stride==56 and count>0 and phoff+stride*count<=len(final_raw)
    loaded=[]
    for index in range(count):
        typ,flags,offset,address,physical,filesz,memsz,alignment=struct.unpack_from('<IIQQQQQQ',final_raw,phoff+index*stride)
        if typ==1 and flags==5 and address<=base and base+len(actual)<=address+filesz:
            assert offset+filesz<=len(final_raw) and filesz<=memsz
            at=offset+base-address;loaded.append(final_raw[at:at+len(actual)])
    assert loaded==[actual]
    assert final['sections']['.hia.abi']['data']==obj['sections']['.hia.abi']['data']
    return dict(object_sha256=sha(raw),text_base=base,text_bytes=len(actual),original_text_sha256=sha(section['data']),
        linked_text_sha256=sha(actual),export_address=final['symbols'][export]['value'],abi_records=records,
        relocation_sites=0,complete_original_object_text_bound=True,executable_load_segment_bytes_bound=True)

def measure_stack(kind,library):
    before=identity(library);obj=elf(Path(library).read_bytes());section=obj['sections']['.text']
    symbols={name:s['value'] for name,s in obj['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file();decoder_id=identity(decoder)
    decoded=prior.stack.decode(section['data'],section['address'],decoder)
    analyzer=prior.stack.Analyzer(decoded,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
    measured=analyzer.function(symbols[EXPORTS[kind]]);policy=prior.stack.load_policy()
    required=(measured['bytes']+8)*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    assert required<=65536 and identity(library)==before and identity(decoder)==decoder_id
    return dict(export=EXPORTS[kind],function_bytes=measured['bytes'],entry_call_bytes=8,required_bytes=required,
        fixed_capacity=65536,critical_chain=measured['chain'],policy=identity(prior.stack.POLICY),
        decoder=decoder_id,checker=identity(prior.stack.__file__),actual_syscall_stack_qualified=False,standalone_only=True)

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),modules={},subject_calls=0,
        guest_executions=0,physical_brk_campaigns=0,runtime_adopted=False,full_linux_acceptance='HOLD')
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
        for kind,path in SOURCE.items():
            result['modules'][kind]={}
            for name,source in variants(kind,(ROOT/path).read_bytes()).items():
                directory=output/kind/name;directory.mkdir(parents=True)
                row=prior.compile_source(directory/'objects',compiler,source,name='brk-policy-'+kind)
                inspect(kind,row,source)
                admission=directory/'admission';admission.mkdir()
                graph=prior.unified.admit_and_link(core,admission,[Path(row['path'])],exported=EXPORTS[kind],
                    expected_object_sha256=[row['object_sha256']])
                gate=graph['prelink']
                assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
                library=graph['linked']['path']
                result['modules'][kind][name]=dict(objects={kind:row},graph=graph,library=identity(library),
                    text_binding=text_binding(kind,row,source,library),stack=measure_stack(kind,library),
                    gate_files={n:identity(admission/n) for n in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
                    compile_files={p.name:identity(p) for p in sorted((directory/'objects').iterdir()) if p.is_file()})
                prior.write_json(output/'report.json',result)
        result['native']={kind:modules['correct']['objects'][kind] for kind,modules in result['modules'].items()}
        result['identical_native_compiles']=sum(len(v) for v in result['modules'].values())*2
        result['status']='COMPILED';verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        prior.write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    assert set(result['source_inputs'])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for relative,row in result['source_inputs'].items():
        assert identity(ROOT/relative)==row
        assert sha((Path(result['output'])/'inputs'/relative).read_bytes())==row['sha256']
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert result['compilers']['core']['sha256']==lock['compiler_sha256']
    assert result['compiler_qualification']==prior.disjoint.validate_compiler(Path(result['compilers']['disjoint']['path']).parent)
    assert set(result['modules'])==set(SOURCE)
    for kind,path in SOURCE.items():
        sources=variants(kind,(ROOT/path).read_bytes())
        assert set(result['modules'][kind])==set(sources)
        for name,module in result['modules'][kind].items():
            assert set(module['objects'])=={kind}
            row=module['objects'][kind];raw,obj,exports,records=inspect(kind,row,sources[name])
            assert row['compiler_sha256']==result['compilers']['disjoint']['sha256']
            for artifact in module['compile_files'].values():assert identity(artifact['path'])==artifact
            for generation in range(2):
                stem=f'brk-policy-{kind}.compile-{generation}'
                assert Path(module['compile_files'][stem+'.stdout']['path']).read_bytes()==raw
                assert module['compile_files'][stem+'.stderr']['bytes']==0
            gate=module['graph']['prelink']
            assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
            assert gate['admitted_object_sha256']==[row['object_sha256']]
            for filename,field in [('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')]:
                artifact=module['gate_files'][filename]
                assert identity(artifact['path'])==artifact and artifact['sha256']==gate[field]
            library=module['library'];assert identity(library['path'])==library
            assert library['sha256']==module['graph']['linked']['shared_sha256']
            assert module['text_binding']==text_binding(kind,row,sources[name],library['path'])
            assert module['stack']==measure_stack(kind,library['path'])
        assert result['native'][kind]==result['modules'][kind]['correct']['objects'][kind]
    assert result['identical_native_compiles']==18
    assert result['subject_calls']==result['guest_executions']==result['physical_brk_campaigns']==0
    assert result['runtime_adopted'] is False and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],modules=sum(len(v) for v in result['modules'].values()),
        identical_native_compiles=result['identical_native_compiles'],
        maximum_required_stack=max(m['stack']['required_bytes'] for v in result['modules'].values() for m in v.values()))))

if __name__=='__main__':
    main()
