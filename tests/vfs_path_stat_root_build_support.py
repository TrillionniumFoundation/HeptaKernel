#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind and compile an ordinary resident pathname-stat component."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Path-stat binding requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'),str(ROOT/'tools')]
import author_x86_vfs_path_stat_root as author
import bootstrap_hia_link_views as views
import build_hia_linux_vfs_dispatch as native
import hia_link_scalar_support as object_support
import hia_link_views_support as view_support
import vfs_fstat_support as fstat
import vfs_open_syscall_support as opened

SOURCE,ABI,EXPORT = author.SOURCE,author.ABI,author.EXPORT
AUTHOR = Path(author.__file__).resolve()
sha = lambda data: hashlib.sha256(data).hexdigest()


def identity(path):
    path=Path(path).resolve();data=path.read_bytes()
    return dict(path=str(path),bytes=len(data),sha256=sha(data))


def write_json(path,value):
    path=Path(path);temporary=path.with_suffix(path.suffix+'.new')
    temporary.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
    temporary.replace(path)


def source_paths():
    import vfs_path_stat_support as predecessor
    paths=set(predecessor.source_paths()) | {SOURCE, ABI, AUTHOR, Path(__file__).resolve()}
    paths.update(ROOT / path for path in author.PINS)
    return sorted(paths)


def binding():
    contract=author.check()
    source=SOURCE.read_bytes()
    assert contract['schema']=='heptakernel.native-vfs-path-stat-root-abi.v1'
    assert contract['export']==EXPORT and contract['profile']=='hepta.hia.program.link-views.v1'
    assert contract['arguments']==['q:readbuf','user:mutbuf','state:readbuf']
    assert contract['root_bytes']==[224,4096,9024] and contract['result']=='u64'
    assert contract['effect_mask']==14 and contract['scalar_register_words']==6
    assert contract['syscalls']==[4,6] and contract['syscall_number_low32']
    assert contract['register_offsets']==dict(number=0,pathname=24,output=32)
    assert contract['closed_graph']==dict(objects=1,abi_records=1,rel32_calls=0,imports=0,ordinary_contract=1)
    assert author.undo(source)==author.prior.SOURCE.read_bytes()
    assert len(author.functions(source))==28
    return dict(source=identity(SOURCE),abi=identity(ABI),author=identity(AUTHOR),contract=contract,
        complete_recomposition_byte_identical=True,complete_inverse_restores_original=True)


def closure(paths):
    assert len(paths)==1
    records=view_support.abi_records(Path(paths[0]));assert len(records)==1
    row=records[0]
    assert row['kind']==2 and row['name']==EXPORT and row['parameters']==[6,7,6]
    assert row['result']==1 and row['effects']==14 and row['register_words']==6
    assert row['calls']==0 and row['contract']==1
    raw=Path(paths[0]).read_bytes();obj=object_support.elf(raw)
    assert obj['sections']['.rela.text']['size']==0
    return dict(exports=[EXPORT],imports=[],closed=True,contract=1,register_words=6)


def linked_binding(raw,linked):
    original=object_support.elf(raw);final=object_support.elf(Path(linked).read_bytes())
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    assert original['sections']['.rela.text']['size']==0
    exports={name:row for name,row in original['symbols'].items() if row['info']==18 and row['section']==1}
    assert set(exports)=={EXPORT}
    base=final['symbols'][EXPORT]['value']-exports[EXPORT]['value']
    text=original['sections']['.text']['data'];target=final['sections']['.text']
    start=base-target['address'];assert start>=0
    assert target['data'][start:start+len(text)]==text
    return dict(object_sha256=sha(raw),original_text_sha256=sha(text),linked_text_sha256=sha(text),
        only_declared_rel32_changed=True,relocations=[])


def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    built=dict(schema='heptakernel.native-vfs-path-stat-root-build.v1',status='COMPILING',output=str(output),
        runtime_qualified=False,actual_runtime_graph=False,path_stat_root_native_entries=0,
        privileged_executions=0,physical_memory_access=False,full_linux_acceptance='HOLD')
    try:
        built['binding']=binding()
        built['source_inputs']={str(path):identity(path) for path in source_paths()}
        core=Path(args.core_compiler).resolve()
        compiler=Path(args.views_compiler_dir).resolve()/'compiler-rebuilt-2'
        built['toolchains']=dict(views=views.validate_compiler(compiler.parent))
        lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(core.read_bytes())==lock['compiler_sha256']
        built['compiler_identities']=dict(core=identity(core),views=identity(compiler))
        built['tools']={name:identity(Path(shutil.which(name)).resolve()) for name in ('ld','nm')}
        objects=output/'objects';objects.mkdir()
        row=native.strict.compile_twice(compiler,objects,'path-stat-root',SOURCE.read_bytes())
        row.update(original_source=identity(SOURCE),source=identity(objects/'path-stat-root.hepta'),
            complete_source_unchanged=True,
            compile_outputs=[identity(objects/f'path-stat-root.compile-{i}.stdout') for i in range(2)])
        built['objects']=dict(path_stat_root=row)
        paths=[row['path']];hashes=[row['object_sha256']]
        admission=output/'admission';admission.mkdir()
        admitted=native.admit_and_link(core,admission,list(map(Path,paths)),
                                       exported=EXPORT,expected_object_sha256=hashes)
        built['graph']=dict(object_paths=paths,object_sha256=hashes,**admitted)
        built['closure']=closure(paths)
        built['gate_files']={name:identity(admission/name) for name in
                             ('bundle.bin','gate-output.bin','gate-workspace.bin')}
        built['shared_library']=identity(admitted['linked']['path'])
        built['linked_object_binding']=linked_binding(Path(row['path']).read_bytes(),admitted['linked']['path'])
        for name,item in built['source_inputs'].items():
            target=output/'inputs'/Path(name).relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            data=Path(name).read_bytes();assert sha(data)==item['sha256'];target.write_bytes(data)
        verify(built)
        built.update(status='COMPILED',native_prelink_pass=True,complete_native_text_bound=True,
                     every_source_and_tool_reread=True,closed_ordinary_component=True)
    except BaseException as error:
        built.update(status='FAIL',error=repr(error));raise
    finally:
        write_json(output/'report.json',built)
    return built


def verify(built):
    assert built['schema']=='heptakernel.native-vfs-path-stat-root-build.v1'
    assert built['status'] in ('COMPILING','COMPILED')
    assert built['binding']==binding()
    assert set(built['source_inputs'])==set(map(str,source_paths()))
    for group in ('source_inputs','compiler_identities','tools'):
        for item in built[group].values():
            assert identity(item['path'])==item
    core_lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert built['compiler_identities']['core']['sha256']==core_lock['compiler_sha256']
    compiler=Path(built['compiler_identities']['views']['path'])
    assert views.validate_compiler(compiler.parent)==built['toolchains']['views']
    row=built['objects']['path_stat_root'];assert set(built['objects'])=={'path_stat_root'}
    assert row['compiler_sha256']==built['compiler_identities']['views']['sha256']
    assert row['original_source']==identity(SOURCE)
    assert row['source_sha256']==sha(SOURCE.read_bytes())
    assert identity(row['source']['path'])==row['source']
    assert Path(row['source']['path']).read_bytes()==SOURCE.read_bytes()
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    text=object_support.elf(raw)['sections']['.text']['data']
    assert (len(text),sha(text))==(row['text_bytes'],row['text_sha256'])
    assert view_support.abi_records(Path(row['path']))==row['abi']
    for item in row['compile_outputs']:
        assert identity(item['path'])==item and Path(item['path']).read_bytes()==raw
    graph=built['graph'];gate=graph['prelink']
    assert graph['object_paths']==[row['path']] and graph['object_sha256']==[row['object_sha256']]
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] and gate['complete_readonly_input_unchanged']
    assert closure(graph['object_paths'])==built['closure']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),
                       ('gate-workspace.bin','workspace_sha256')):
        item=built['gate_files'][name]
        assert identity(item['path'])==item and item['sha256']==gate[field]
    assert identity(built['shared_library']['path'])==built['shared_library']
    assert built['shared_library']['path']==graph['linked']['path']
    assert built['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert graph['linked']['complete_loaded_text_unchanged']
    assert graph['linked']['native_observations']==[]
    assert linked_binding(raw,built['shared_library']['path'])==built['linked_object_binding']
    assert graph['linked']['bindings']==[built['linked_object_binding']]
    for name,item in built['source_inputs'].items():
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==item['sha256']
    assert not built['runtime_qualified'] and not built['actual_runtime_graph']
    assert not built['physical_memory_access']
    assert built['path_stat_root_native_entries']==built['privileged_executions']==0
    return built


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-compiler',type=Path,required=True)
    parser.add_argument('--views-compiler-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();built=build(args.output,args)
    print(json.dumps(dict(status=built['status'],report=str(Path(built['output'])/'report.json'),
        objects=1,records=1,relocations=0,path_stat_root_native_entries=0)))


if __name__=='__main__':
    main()
