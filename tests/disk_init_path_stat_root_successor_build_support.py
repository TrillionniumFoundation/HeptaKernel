#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Double-compile the two root-stat successor objects with unchanged compilers."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
from types import ModuleType

if sys.flags.optimize or not __debug__:
    raise SystemExit('Successor build verification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_path_stat_root_successor as author
import vfs_frame_path_stat_root_build_support as ordinary_base
import disk_init_getcwd_owned_frame_build_support as owned_base
import disk_init_vm_frame_build_support as vm_base
import bootstrap_hia_link_disjoint as disjoint
import bootstrap_hia_user_views as user_views
import hia_link_scalar_support as elf_support
import hia_link_views_support as abi_support
import userviews_contract

SCHEMA='heptakernel.disk-init-path-stat-root-successor-native-build.v1'
KINDS=('ordinary','owned')
require=author.require
sha=lambda raw:hashlib.sha256(raw).hexdigest()


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))


def write_json(path,value):
    path=Path(path);temporary=path.with_suffix(path.suffix+'.new')
    temporary.write_bytes(author.encoded(value));temporary.replace(path)


def module_paths():
    # Follow imports/defined callables from this explicit module graph, never
    # unrelated modules that happen to be present in a verifier's sys.modules.
    pending=[author,ordinary_base,owned_base,vm_base,disjoint,user_views,
             elf_support,abi_support,userviews_contract]
    seen=set();paths=set()
    while pending:
        module=pending.pop()
        if id(module) in seen:continue
        seen.add(id(module))
        name=getattr(module,'__file__',None)
        if not name:continue
        path=Path(name).resolve()
        if not path.is_relative_to(ROOT):continue
        paths.add(path)
        for value in vars(module).values():
            if isinstance(value,ModuleType):pending.append(value)
            elif callable(value):
                owner=sys.modules.get(getattr(value,'__module__',''))
                if owner is not None:pending.append(owner)
    return paths


def source_paths():
    paths=set(ordinary_base.source_paths())|set(owned_base.source_paths())|set(vm_base.source_paths())
    paths|=module_paths()|{Path(__file__).resolve(),*author.SOURCES.values(),*author.ABIS.values()}
    paths.update(ROOT/name for name in author.PINS)
    paths.add(ROOT/'compatibility/linux-source-lock.json')
    paths.add(ROOT/'tests/test_disk_init_path_stat_root_successor_author.py')
    return sorted(paths)


def inspect_path(kind,path,contract):
    raw=Path(path).read_bytes()
    signatures={key:{name:(list(value[0]),*value[1:]) for name,value in contract[key].items()}
                for key in ('imports','exports')}
    if kind=='owned':
        observed=userviews_contract.inspect_object(raw,**signatures)
        require(len(observed['records'])==21 and len(observed['relocations'])==38,
                'Owned native record/call inventory differs')
        return observed
    require(kind=='ordinary','Unknown successor profile')
    parsed=elf_support.elf(raw);sections=parsed['sections'];text=sections['.text']['data']
    require(struct.unpack_from('<HHI',raw,16)==(1,62,1) and
            set(sections)=={'','.text','.symtab','.strtab','.shstrtab','.note.GNU-stack','.rela.text','.hia.abi'},
            'Ordinary native ELF inventory differs')
    metadata=sections['.hia.abi'];data=metadata['data'];expected={**signatures['imports'],**signatures['exports']}
    require((metadata['type'],metadata['flags'],metadata['alignment'])==(1,0,8) and
            data[:8]==b'HIALVW01' and struct.unpack_from('<3Q',data,8)==(1,6,320) and
            len(data)==32+6*320 and len(parsed['records'])==8,'Ordinary metadata geometry differs')
    rows=abi_support.abi_records(Path(path))
    require(len(rows)==6 and {row['name'] for row in rows}==set(expected),'Ordinary native record set differs')
    for index,row in enumerate(rows):
        at=32+index*320;kind_value,length,arity,result,effects=struct.unpack_from('<5Q',data,at)
        require(0<length<=128 and arity<=6,'Ordinary metadata arity/name differs')
        slots=struct.unpack_from('<16Q',data,at+40);name_bytes=data[at+168:at+296]
        require(not any(slots[arity:]) and not any(name_bytes[length:]),'Ordinary metadata padding differs')
        p,r,e,c=expected[row['name']]
        require(row['kind']==(2 if row['name'] in signatures['exports'] else 1) and
                (row['parameters'],row['result'],row['effects'],row['calls'])==(p,r,e,c) and
                row['contract']==1 and row['register_words']<=6,'Ordinary native signature differs')
        require(0<=row['symbol']<len(parsed['records']),'Ordinary metadata symbol index differs')
        symbol=parsed['records'][row['symbol']]
        require((symbol['name'],symbol['info'],symbol['other'])==(row['name'],18,0),
                'Ordinary metadata symbol differs')
        if row['kind']==2:
            require(symbol['section']==1 and 0<=symbol['value']<symbol['value']+symbol['size']<=len(text),
                    'Ordinary export text extent differs')
        else:
            require(symbol['section']==symbol['value']==symbol['size']==0,'Ordinary import is not undefined')
    require({name for name,row in parsed['symbols'].items() if row['info']==18}==set(expected),
            'Ordinary global symbol inventory differs')
    rel=sections['.rela.text']
    require(rel['type']==4 and rel['size']==144 and rel['stride']==24,'Ordinary rel32 geometry differs')
    relocations=[]
    for at in range(0,rel['size'],24):
        offset,info,addend=struct.unpack_from('<QQq',rel['data'],at)
        require(info>>32<len(parsed['records']),'Ordinary relocation symbol index differs')
        symbol=parsed['records'][info>>32];target=symbol['name']
        require(info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(text) and
                text[offset-1]==0xe8 and text[offset:offset+4]==bytes(4) and
                target in signatures['imports'] and symbol['section']==0,'Ordinary relocation differs')
        relocations.append(dict(offset=offset,target=target,addend=addend))
    require(len({row['offset'] for row in relocations})==6 and
            all(sum(row['target']==name for row in relocations)==spec[3]
                for name,spec in signatures['imports'].items()),'Ordinary import call inventory differs')
    return dict(object_sha256=sha(raw),text_sha256=sha(text),text_bytes=len(text),
                metadata_section='.hia.abi',metadata_magic='HIALVW01',contract=1,
                records=rows,relocations=relocations,ordinary_abi_present=True,native_prelink_gate=False)


def compile_object(kind,directory,compiler,contract,qualification):
    directory.mkdir(parents=True,exist_ok=False)
    source=author.SOURCES[kind].read_bytes();captured=directory/(kind+'.hepta');captured.write_bytes(source)
    runs=[];outputs=[]
    try:
        for index in range(2):
            started=time.monotonic()
            result=subprocess.run([str(compiler)],input=source,cwd=directory,env={'PATH':''},
                                  capture_output=True,timeout=90)
            streams={}
            for stream,raw in (('stdout',result.stdout),('stderr',result.stderr)):
                path=directory/('compile-%d.%s'%(index,stream));path.write_bytes(raw);streams[stream]=identity(path)
            runs.append(dict(command=[str(compiler)],cwd=str(directory),environment={'PATH':''},
                             exit_code=result.returncode,seconds=time.monotonic()-started,**streams))
            write_json(directory/'compile-runs.json',runs)
            require(result.returncode==0,'Native compiler failed: '+kind+' '+str(result.returncode))
            outputs.append(result.stdout)
        require(outputs[0]==outputs[1] and outputs[0].startswith(b'\x7fELF'),'Native compiles differ')
        object_path=directory/(kind+'.o');object_path.write_bytes(outputs[0])
        observed=inspect_path(kind,object_path,contract)
        require(source==author.SOURCES[kind].read_bytes(),'Source changed while compiling')
        return dict(object=identity(object_path),source=identity(author.SOURCES[kind]),abi=identity(author.ABIS[kind]),
                    captured_source=identity(captured),compiler=identity(compiler),compiler_qualification=qualification,
                    profile=contract['profile'],metadata_section=contract['metadata_section'],
                    imports=contract['imports'],exports=contract['exports'],records=observed['records'],
                    relocations=observed['relocations'],contract=observed,
                    text=dict(bytes=observed['text_bytes'],sha256=observed['text_sha256']),
                    compile_outputs=[row['stdout'] for row in runs],compile_runs=runs,
                    identical_native_compiles=2)
    finally:
        write_json(directory/'compile-runs.json',runs)


def verify(report):
    require(report['schema']==SCHEMA and report['status']=='COMPILED','Expected completed successor build')
    contracts=author.check()
    require(report['contracts']==contracts and tuple(report['objects'])==KINDS,'Successor contract/inventory differs')
    require(set(report['source_inputs'])==set(map(str,source_paths())),'Complete source inventory differs')
    output=Path(report['output'])
    for name,item in report['source_inputs'].items():
        require(identity(name)==item,'Source changed: '+name)
        captured=output/'inputs'/Path(name).relative_to(ROOT)
        require(captured.read_bytes()==Path(name).read_bytes(),'Captured source differs: '+name)
    for kind,support in (('ordinary',disjoint),('owned',user_views)):
        row=report['objects'][kind];compiler=Path(row['compiler']['path'])
        directory=output/'objects'/kind
        require(Path(row['object']['path'])==directory/(kind+'.o') and
                Path(row['captured_source']['path'])==directory/(kind+'.hepta'),
                'Native object/captured source location differs')
        require((directory/'compile-runs.json').read_bytes()==author.encoded(row['compile_runs']),
                'Native compiler journal differs')
        require(identity(compiler)==row['compiler'] and
                support.validate_compiler(compiler.parent)==row['compiler_qualification'],'Compiler qualification changed')
        require(row['source']==identity(author.SOURCES[kind]) and row['abi']==identity(author.ABIS[kind]),
                'Object source/ABI differs')
        raw=Path(row['object']['path']).read_bytes()
        require(identity(row['object']['path'])==row['object'] and row['identical_native_compiles']==2,
                'Object identity/compile count differs')
        require(identity(row['captured_source']['path'])==row['captured_source'] and
                Path(row['captured_source']['path']).read_bytes()==author.SOURCES[kind].read_bytes(),
                'Compiled source bytes differ')
        require(len(row['compile_outputs'])==len(row['compile_runs'])==2,'Missing native compilation run')
        for item,run in zip(row['compile_outputs'],row['compile_runs'],strict=True):
            require(identity(item['path'])==item and Path(item['path']).read_bytes()==raw and run['stdout']==item,
                    'Native compiler stdout differs')
            require(run['command']==[str(compiler)] and run['environment']=={'PATH':''} and run['exit_code']==0 and
                    run['cwd']==str(directory),
                    'Native compiler execution context differs')
            require(identity(run['stderr']['path'])==run['stderr'],'Native compiler stderr changed')
        require(inspect_path(kind,row['object']['path'],contracts[kind])==row['contract'],'Native typed object differs')
        require(row['records']==row['contract']['records'] and row['relocations']==row['contract']['relocations'] and
                row['text']==dict(bytes=row['contract']['text_bytes'],sha256=row['contract']['text_sha256']),
                'Native object projection differs')
        require(row['profile']==contracts[kind]['profile'] and row['metadata_section']==contracts[kind]['metadata_section']
                and row['imports']==contracts[kind]['imports'] and row['exports']==contracts[kind]['exports'],
                'Object interface differs')
    require(report['object_paths']==[report['objects'][kind]['object']['path'] for kind in KINDS] and
            report['object_sha256']==[report['objects'][kind]['object']['sha256'] for kind in KINDS],
            'Ordered successor native inventory differs')
    for key in ('runtime_qualified','native_prelink_gate','unified_mixed_profile_gate_claimed'):
        require(report[key] is False,'Unsupported qualification: '+key)
    for key in ('native_calls','guest_executions','actual_privileged_calls'):
        require(type(report[key]) is int and report[key]==0,'Unsupported execution: '+key)
    require(report['full_linux_acceptance']=='HOLD','Whole Linux scope changed')
    return report


def build(output,disjoint_directory,user_directory):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),objects={},source_inputs={},
                runtime_qualified=False,native_prelink_gate=False,unified_mixed_profile_gate_claimed=False,
                native_calls=0,guest_executions=0,actual_privileged_calls=0,full_linux_acceptance='HOLD')
    try:
        report['contracts']=author.check()
        for path in source_paths():
            row=identity(path);target=output/'inputs'/path.relative_to(ROOT)
            target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(path.read_bytes())
            require(identity(path)==row,'Source changed during capture')
            report['source_inputs'][str(path)]=row
        for kind,support,directory in (('ordinary',disjoint,disjoint_directory),('owned',user_views,user_directory)):
            directory=Path(directory).resolve();qualification=support.validate_compiler(directory)
            report['objects'][kind]=compile_object(kind,output/'objects'/kind,directory/'compiler-rebuilt-2',
                                                   report['contracts'][kind],qualification)
        report.update(status='COMPILED',object_paths=[report['objects'][k]['object']['path'] for k in KINDS],
                      object_sha256=[report['objects'][k]['object']['sha256'] for k in KINDS])
        verify(report);report['all_sources_compilers_objects_reread']=True
        return report
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        write_json(output/'report.json',report)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disjoint-compiler-dir',type=Path)
    parser.add_argument('--user-views-compiler-dir',type=Path)
    parser.add_argument('--output',type=Path);parser.add_argument('--verify-only',type=Path)
    args=parser.parse_args()
    if args.verify_only:
        require(not any((args.disjoint_compiler_dir,args.user_views_compiler_dir,args.output)),
                '--verify-only cannot be combined with build arguments')
        raw=args.verify_only.read_bytes();report=json.loads(raw);verify(report)
        require(args.verify_only.read_bytes()==raw,'Saved report changed during verification')
    else:
        require(all((args.disjoint_compiler_dir,args.user_views_compiler_dir,args.output)),'All build arguments required')
        report=build(args.output,args.disjoint_compiler_dir,args.user_views_compiler_dir)
    print(json.dumps(dict(status=report['status'],report=identity(Path(report['output'])/'report.json'),
        objects={kind:dict(object=row['object'],text=row['text'],records=len(row['records']),
        relocations=len(row['relocations']),metadata_section=row['metadata_section'])
        for kind,row in report['objects'].items()},new_native_calls=0,new_guest_executions=0),sort_keys=True))


if __name__=='__main__':
    main()
