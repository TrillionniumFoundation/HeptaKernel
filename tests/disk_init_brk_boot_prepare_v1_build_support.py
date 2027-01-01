#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the two-object cold brk metadata graph and compiled semantic controls."""
from __future__ import annotations
import argparse
import ast
import json
from pathlib import Path
import re
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('native cold-boot qualification requires assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_brk_plan_build_support as prior
import author_disk_init_brk_boot_prepare_v1 as author
from hia_link_views_support import abi_records
sha,identity,elf=prior.sha,prior.identity,prior.elf
EXPORT,PROVIDER=author.EXPORT,author.PROVIDER
SCHEMA='heptakernel.disk-init-brk-boot-prepare-native-build.v1'
SOURCES={'adapter':author.SOURCE,'provider':Path(author.PROVIDER_SOURCE)}
RECORDS={'adapter':{EXPORT:(2,0),PROVIDER:(1,1)},'provider':{PROVIDER:(2,0)}}
EDITS={
    'data-filesz-for-memsz':('adapter',b'data_size_at:usize = const() {"value":160}',
                           b'data_size_at:usize = const() {"value":152}'),
    'heap-minimum-for-ceiling':('adapter',b'ceiling_at:usize = const() {"value":232}',
                              b'ceiling_at:usize = const() {"value":224}'),
    'ignore-cold-half':('adapter',b'entirely_cold:bool = bool.and(head_empty,tail_empty)',
                       b'entirely_cold:bool = bool.or(head_empty,tail_empty)'),
    'ignore-final-config-word':('adapter',b'w31_matches:bool = compare.eq(w31_actual,w31_expected)',
                               b'w31_matches:bool = compare.eq(w31_expected,w31_expected)'),
    'truncate-private-status':('adapter',b'block refused(status:u64)\n  ret(status)',
        b'block refused(status:u64)\n  low:u32 = int.cast(status) {"mode":"wrap"}\n  wide:u64 = int.cast(low) {"mode":"wrap"}\n  ret(wide)'),
    'full-width-provider-probe':('provider',b'bad_image:u64 = const() {"value":18446744073709551608}',
                                b'bad_image:u64 = const() {"value":4294967296}'),
}

def compile_inputs(variant):
    sources={role:(ROOT/path).read_bytes() for role,path in SOURCES.items()}
    if variant!='correct':
        role,old,new=EDITS[variant]
        assert sources[role].count(old)==1 and old!=new
        sources[role]=sources[role].replace(old,new)
    return sources

def source_binding():
    result={}
    for path,raw in author.generated(ROOT).items():
        assert (ROOT/path).read_bytes()==raw,path
        result[str(path)]=identity(ROOT/path)
    assert sha((ROOT/author.PROVIDER_SOURCE).read_bytes())==author.PINNED[author.PROVIDER_SOURCE]
    result[author.PROVIDER_SOURCE]=identity(ROOT/author.PROVIDER_SOURCE)
    for variant in ('correct',*EDITS):compile_inputs(variant)
    return result

def source_paths():
    paths=set(prior.disjoint.input_paths())|set(prior.unified.prelink_input_paths())|set(prior.stack.source_paths())
    paths|={ROOT/p for p in (*author.PINNED,author.SOURCE,author.ABI,
        'tools/author_disk_init_brk_boot_prepare_v1.py','tests/test_disk_init_brk_boot_prepare_v1.py',
        'tests/disk_init_brk_boot_prepare_v1_build_support.py',
        'compatibility/hia-toolchain-lock.json')}
    pending=[p for p in paths if p.suffix=='.py'];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file()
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

def inspect(role,row,source):
    raw=Path(row['path']).read_bytes()
    assert sha(raw)==row['object_sha256'] and row['source_sha256']==sha(source)
    assert Path(row['path']).with_suffix('.hepta').read_bytes()==source
    assert row['empty_PATH_identical_compiles']==2
    assert raw[:7]==b'\x7fELF\x02\x01\x01' and struct.unpack_from('<HH',raw,16)==(1,62)
    obj=elf(raw);records=abi_records(row['path']);found={r['name']:r for r in records}
    assert len(found)==len(records)==len(RECORDS[role]) and set(found)==set(RECORDS[role])
    for name,(kind,calls) in RECORDS[role].items():
        r=found[name]
        assert (r['kind'],r['parameters'],r['result'],r['effects'],r['register_words'],r['calls'],r['contract'])==(kind,[6,7],1,14,4,calls,1)
    assert row['abi']==records
    text=obj['sections']['.text']
    exports={name:s for name,s in obj['symbols'].items() if s['info']==18 and s['section']==text['index']}
    assert set(exports)==({EXPORT} if role=='adapter' else {PROVIDER})
    assert all(0<=s['value']<s['value']+s['size']<=text['size'] for s in exports.values())
    assert all(not s['size'] or name=='.rela.text' for name,s in obj['sections'].items() if s['type'] in (4,9))
    assert obj['sections'].get('.rela.text',{'size':0})['size']==(24 if role=='adapter' else 0)
    return obj,exports,records

def executable_bytes(raw,address,size):
    """Bind every byte through the actual ELF64 RX load segment."""
    assert len(raw)>=64 and raw[:7]==b'\x7fELF\x02\x01\x01' and size>0
    offset=struct.unpack_from('<Q',raw,32)[0]
    stride,count=struct.unpack_from('<HH',raw,54)
    assert stride==56 and count>0 and offset+stride*count<=len(raw)
    matches=[]
    for index in range(count):
        kind,flags,file_at,virtual,physical,file_size,memory_size,alignment=struct.unpack_from(
            '<IIQQQQQQ',raw,offset+index*stride)
        if kind!=1 or flags!=5:continue
        assert file_size<=memory_size and file_at+file_size<=len(raw)
        if virtual<=address and address+size<=virtual+file_size:
            start=file_at+address-virtual;matches.append(raw[start:start+size])
    assert len(matches)==1 and len(matches[0])==size
    return matches[0]

def text_bindings(rows,sources,library):
    raw=Path(library).read_bytes();final=elf(raw);text=final['sections']['.text']
    result={};intervals=[]
    for role in SOURCES:
        obj,exports,records=inspect(role,rows[role],sources[role]);section=obj['sections']['.text']
        bases={final['symbols'][name]['value']-row['value'] for name,row in exports.items()}
        assert len(bases)==1
        base=bases.pop();wanted=bytearray(section['data']);calls=[]
        rela=obj['sections'].get('.rela.text',{'data':b''})['data']
        for index in range(0,len(rela),24):
            at,info,addend=struct.unpack_from('<QQq',rela,index)
            assert info&0xffffffff==4 and addend==-4 and 1<=at and at+4<=len(wanted)
            assert wanted[at-1]==0xe8 and wanted[at:at+4]==bytes(4)
            name=obj['records'][info>>32]['name']
            assert role=='adapter' and name==PROVIDER
            destination=final['symbols'][name]['value'];delta=destination+addend-base-at
            assert -(1<<31)<=delta<(1<<31)
            struct.pack_into('<i',wanted,at,delta)
            calls.append(dict(at=at,target=name,address=destination,delta=delta))
        assert [row['target'] for row in calls]==([PROVIDER] if role=='adapter' else [])
        offset=base-text['address']
        assert 0<=offset and text['data'][offset:offset+len(wanted)]==wanted
        assert executable_bytes(raw,base,len(wanted))==wanted
        intervals.append((base,base+len(wanted)))
        result[role]=dict(object_sha256=rows[role]['object_sha256'],text_base=base,
            text_bytes=len(wanted),original_text_sha256=sha(section['data']),loaded_text_sha256=sha(wanted),
            relocations=calls,abi_records=records,actual_RX_segment_checked=True,
            exports={name:dict(address=final['symbols'][name]['value'],object_offset=row['value'],
                bytes=row['size']) for name,row in exports.items()})
    intervals.sort()
    assert all(left[1]<=right[0] for left,right in zip(intervals,intervals[1:]))
    assert final['sections']['.hia.abi']['data']==b''.join(
        elf(Path(rows[role]['path']).read_bytes())['sections']['.hia.abi']['data'] for role in SOURCES)
    return result

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    text=parsed['sections']['.text'];symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    decoder_id=identity(decoder)
    instructions=prior.stack.decode(text['data'],text['address'],decoder)
    analyzer=prior.stack.Analyzer(instructions,[(text['address'],text['address']+text['size'])],symbols,-1,65536)
    policy=prior.stack.load_policy();proof={}
    for name in (EXPORT,PROVIDER):
        row=analyzer.function(symbols[name]);peak=row['bytes']+8
        required=peak*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
        assert required<=65536,(name,required)
        proof[name]=dict(function_bytes=row['bytes'],entry_call_bytes=8,required_bytes=required,
            fixed_capacity=65536,critical_chain=row['chain'])
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(exports=proof,policy=identity(prior.stack.POLICY),decoder=decoder_id,
        maximum_required_bytes=max(row['required_bytes'] for row in proof.values()),
        ordinary_exports_only=True,actual_boot_stack_qualified=False,actual_syscall_stack_qualified=False)

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),modules={},
        native_target_calls=0,guest_executions=0,physical_backend_calls=0,
        boot_coupling=False,accepted_ELF_final_caller_custody=False,full_linux_acceptance='HOLD')
    try:
        result['binding']=source_binding()
        result['source_inputs']={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in result['source_inputs'].items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        core=Path(core_compiler).resolve();profile=Path(disjoint_compiler_dir).resolve()
        lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(core.read_bytes())==lock['compiler_sha256']
        result['compiler_qualification']=prior.disjoint.validate_compiler(profile)
        compiler=profile/'compiler-rebuilt-2'
        result['compilers']={'core':identity(core),'disjoint':identity(compiler)}
        for variant in ('correct',*EDITS):
            directory=output/variant;directory.mkdir();sources=compile_inputs(variant)
            rows={role:prior.compile_source(directory/'objects',compiler,source,name='brk-boot-prepare-'+role)
                  for role,source in sources.items()}
            for role in SOURCES:inspect(role,rows[role],sources[role])
            admission=directory/'admission';admission.mkdir()
            graph=prior.unified.admit_and_link(core,admission,[Path(rows[role]['path']) for role in SOURCES],
                exported=EXPORT,expected_object_sha256=[rows[role]['object_sha256'] for role in SOURCES])
            gate=graph['prelink']
            assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,3,1,24,0)
            library=graph['linked']['path']
            result['modules'][variant]=dict(objects=rows,graph=graph,library=identity(library),
                text_bindings=text_bindings(rows,sources,library),stack=measure_stack(library),
                gate_files={name:identity(admission/name) for name in
                            ('bundle.bin','gate-output.bin','gate-workspace.bin')},
                compile_files={path.name:identity(path) for path in sorted((directory/'objects').iterdir()) if path.is_file()})
            prior.write_json(output/'report.json',result)
        result.update(status='COMPILED',subject_object_compiler_invocations=4*(1+len(EDITS)))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:prior.write_json(output/'report.json',result)
    return result

def verify(result):
    assert result['schema']==SCHEMA and result['status']=='COMPILED'
    assert result['binding']==source_binding()
    output=Path(result['output'])
    assert set(result['source_inputs'])=={str(path.relative_to(ROOT)) for path in source_paths()}
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row and sha((output/'inputs'/name).read_bytes())==row['sha256']
    assert set(result['compilers'])=={'core','disjoint'}
    for row in result['compilers'].values():assert identity(row['path'])==row
    lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert result['compilers']['core']['sha256']==lock['compiler_sha256']
    profile=Path(result['compilers']['disjoint']['path']).parent
    assert result['compiler_qualification']==prior.disjoint.validate_compiler(profile)
    assert set(result['modules'])=={'correct',*EDITS}
    for variant,module in result['modules'].items():
        sources=compile_inputs(variant);rows=module['objects'];graph=module['graph']
        assert set(rows)==set(SOURCES)
        for role in SOURCES:
            obj,exports,records=inspect(role,rows[role],sources[role])
            raw=Path(rows[role]['path']).read_bytes();section=obj['sections']['.text']
            assert rows[role]['compiler_sha256']==result['compilers']['disjoint']['sha256']
            assert (rows[role]['text_bytes'],rows[role]['text_sha256'])==(section['size'],sha(section['data']))
            for generation in range(2):
                prefix=f'brk-boot-prepare-{role}.compile-{generation}'
                stdout=module['compile_files'][prefix+'.stdout'];stderr=module['compile_files'][prefix+'.stderr']
                assert Path(stdout['path']).read_bytes()==raw and stderr['bytes']==0
        gate=graph['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,3,1,24,0)
        assert gate['admitted_object_sha256']==[rows[role]['object_sha256'] for role in SOURCES]
        assert set(module['gate_files'])=={'bundle.bin','gate-output.bin','gate-workspace.bin'}
        for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
            row=module['gate_files'][name]
            assert identity(row['path'])==row and row['sha256']==gate[field]
        expected_files={path.name for path in (output/variant/'objects').iterdir() if path.is_file()}
        assert set(module['compile_files'])==expected_files
        for row in module['compile_files'].values():assert identity(row['path'])==row
        assert module['library']==identity(graph['linked']['path'])
        assert module['library']['sha256']==graph['linked']['shared_sha256']
        assert module['text_bindings']==text_bindings(rows,sources,module['library']['path'])
        assert module['stack']==measure_stack(module['library']['path'])
    assert result['subject_object_compiler_invocations']==4*(1+len(EDITS))
    assert result['native_target_calls']==result['guest_executions']==result['physical_backend_calls']==0
    assert result['boot_coupling'] is False and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result['status'],modules=len(result['modules']),
        subject_object_compiler_invocations=result['subject_object_compiler_invocations'],
        maximum_required_stack=max(row['stack']['maximum_required_bytes'] for row in result['modules'].values()))))

if __name__=='__main__':main()
