#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Admit unchanged VFS/fstat providers and the owned-buffer planner in gate24."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Usercopy provider binding requires Python assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import usercopy_vfs_support as vfs
import disk_init_usercopy_plan_build_support as planner
import build_hia_linux_vfs_dispatch as gate_support
import build_hia_vfs_linked_io as compile_support
import bootstrap_hia_link_views as fstat_compiler
import vfs_fstat_support as fstat_owner
import vfs_scalar_syscall_support as fstat_body
from hia_link_views_support import abi_records,bundle
from disk_init_anon_coordinator_build_support import linked_object_bindings
EXPORT='native_disk_init_usercopy_plan'
EXPORTS=tuple(vfs.EXPORTS)+('native_disk_init_anon_ownership',EXPORT,'native_vfs_fstat')
EXPECTED={
 'vfs_write_preflight':([6,7],1,10),'vfs_read_preflight':([6,7],1,10),
 'vfs_read_stage':([6,7,7],1,14),'vfs_read_commit':([7,7,7],1,14),
 'native_vfs_write_commit':([7,7,7],1,14),'vfs_exec_io_syscalls':([6,7,7],3,14),
 'native_disk_init_anon_ownership':([6,6,6],1,10),EXPORT:([6,6,7],1,14),
 'native_vfs_fstat':([6,7,6],1,14)}
sha=lambda raw:hashlib.sha256(raw).hexdigest()
identity=planner.identity
write_json=planner.write_json

def source_paths():
    paths=set(planner.source_paths())|{Path(__file__).resolve(),Path(vfs.__file__).resolve(),
        Path(gate_support.__file__).resolve(),Path(vfs.write_build.__file__).resolve(),
        Path(vfs.read_build.__file__).resolve(),*vfs.write_build.REFERENCE.iterdir(),
        Path(fstat_owner.__file__).resolve(),Path(fstat_body.__file__).resolve(),
        Path(compile_support.__file__).resolve(),Path(fstat_compiler.__file__).resolve(),
        fstat_compiler.LOCK_PATH,fstat_owner.SOURCE,fstat_owner.OWNER,fstat_owner.EXEC}
    paths.update(fstat_compiler.input_paths())
    for module in (vfs.write_build,vfs.read_build,vfs.write_build.owner,vfs.write_build.preflight,
                   vfs.read_build.source,vfs.read_build.source.preflight):
        paths.add(Path(module.__file__).resolve())
        paths.update(value.resolve() for value in vars(module).values()
            if isinstance(value,Path) and value.is_file() and value.resolve().is_relative_to(ROOT))
    return sorted(paths)

def _sources(vfs_report,plan_report):
    result={str(path):identity(path) for path in source_paths()}
    for items in (vfs_report['write']['inputs'],vfs_report['read']['source_inputs']):
        for name,digest in items.items():
            path=(ROOT/name).resolve();assert path.is_relative_to(ROOT)
            row=identity(path);assert row['sha256']==digest
            if str(path) in result:assert result[str(path)]==row
            result[str(path)]=row
    for name,row in plan_report['source_inputs'].items():
        assert identity(name)==row
        if name in result:assert result[name]==row
        result[name]=row
    return dict(sorted(result.items()))

def closure(paths):
    records=[row for path in paths for row in abi_records(Path(path))]
    exports=[row for row in records if row['kind']==2];imports=[row for row in records if row['kind']==1]
    assert len(records)==15 and len(exports)==9 and len(imports)==6
    assert {row['name'] for row in exports}==set(EXPORTS)
    for row in records:
        assert row['contract']==1 and row['name'] in EXPECTED
        assert (row['parameters'],row['result'],row['effects'])==EXPECTED[row['name']]
        assert row['effects']&16==0 and row['register_words']<=6
    imported=[row['name'] for row in imports]
    assert sorted(imported)==sorted(['vfs_write_preflight','vfs_exec_io_syscalls',
        'vfs_read_preflight','vfs_read_preflight','vfs_exec_io_syscalls','native_disk_init_anon_ownership'])
    return dict(exports=sorted(EXPORTS),imports=sorted(imported),closed=True,
        ordinary_contract=1,native_gate_capacity=24,objects=9,records=15,relocations=6)

def _build_fstat(output,args):
    """Compile the existing owner without source adaptation or host execution."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    directory=Path(args.views_compiler_dir).resolve();compiler=directory/'compiler-rebuilt-2'
    qualification=fstat_compiler.validate_compiler(directory)
    source_binding=fstat_owner.binding()
    native=compile_support.compile_twice(compiler,output,'fstat',fstat_owner.SOURCE.read_bytes())
    result=dict(native=native,source_binding=source_binding,original_source=identity(fstat_owner.SOURCE),
        source=identity(output/'fstat.hepta'),compiler=identity(compiler),compiler_qualification=qualification,
        compile_outputs={path.name:identity(path) for path in sorted(output.iterdir()) if path.is_file()},
        source_unchanged=True,actual_host_executions=0)
    _verify_fstat(result)
    return result

def _verify_fstat(built):
    assert built['source_binding']==fstat_owner.binding()
    assert built['original_source']==identity(fstat_owner.SOURCE)
    assert identity(built['source']['path'])==built['source']
    assert Path(built['source']['path']).read_bytes()==fstat_owner.SOURCE.read_bytes()
    compiler=built['compiler'];assert identity(compiler['path'])==compiler
    assert built['compiler_qualification']==fstat_compiler.validate_compiler(Path(compiler['path']).parent)
    row=built['native'];raw=Path(row['path']).read_bytes()
    assert sha(raw)==row['object_sha256'] and row['source_sha256']==built['original_source']['sha256']
    assert row['compiler_sha256']==compiler['sha256'] and row['empty_PATH_identical_compiles']==2
    records=abi_records(Path(row['path']));assert records==row['abi'] and len(records)==1
    exported=records[0]
    assert exported['name']=='native_vfs_fstat' and exported['kind']==2 and exported['contract']==1
    assert (exported['parameters'],exported['result'],exported['effects'])==EXPECTED['native_vfs_fstat']
    assert exported['register_words']==6
    parsed=compile_support.elf(raw);text=parsed['sections']['.text']['data']
    assert parsed['sections']['.rela.text']['size']==0
    assert row['text_bytes']==len(text) and row['text_sha256']==sha(text)
    names={'fstat.hepta','fstat.o'}|{f'fstat.compile-{i}.{stream}' for i in range(2) for stream in ('stdout','stderr')}
    assert set(built['compile_outputs'])==names
    for name,item in built['compile_outputs'].items():
        assert identity(item['path'])==item
        if name.endswith('.stdout'):assert Path(item['path']).read_bytes()==raw
    assert built['source_unchanged'] and built['actual_host_executions']==0
    return built

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-usercopy-providers-build.v1',status='FAIL',
        output=str(output),runtime_qualified=False,actual_privileged_calls=0,guest_executions=0,
        full_linux_acceptance='HOLD')
    try:
        original=vfs.build_bundle(Path(args.subviews_compiler_dir)/'compiler-rebuilt-2',
            Path(args.views_compiler_dir)/'compiler-rebuilt-2',args.core_compiler,output/'vfs')
        planned=planner.build(output/'planner',args)
        metadata=_build_fstat(output/'fstat',args)
        assert metadata['compiler_qualification']==original['write']['qualification']['views']
        paths=original['object_paths']+planned['graph']['object_paths']+[metadata['native']['path']]
        hashes=original['object_sha256']+planned['graph']['object_sha256']+[metadata['native']['object_sha256']]
        assert len(paths)==len(set(paths))==9
        admission=output/'admission';admission.mkdir()
        graph=gate_support.admit_and_link(Path(args.core_compiler).resolve(),admission,list(map(Path,paths)),
            exported=EXPORT,expected_object_sha256=hashes)
        graph.update(object_paths=paths,object_sha256=hashes);sources=_sources(original,planned)
        report.update(status='COMPILED',vfs=original,planner=planned,fstat=metadata,
            vfs_report=identity(output/'vfs/report.json'),planner_report=identity(output/'planner/report.json'),
            object_paths=paths,object_sha256=hashes,source_inputs=sources,graph=graph,
            closure=closure(paths),exports=list(EXPORTS),
            gate_files={name:identity(admission/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            ordinary_providers_unchanged=True,shared_library=identity(graph['linked']['path']),
            linked_text_bindings=linked_object_bindings([Path(path).read_bytes() for path in paths],graph['linked']['path']),
            toolchains=dict(planned['toolchains'],subviews=original['write']['qualification']['subviews'],
                            views=original['write']['qualification']['views']),
            no_privileged_object_promoted_to_ordinary=True)
        for name,row in sources.items():
            target=output/'inputs'/Path(name).relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        verify(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report

def _verify_vfs(built):
    assert built['schema']=='heptakernel.usercopy-vfs-build.v1' and built['status']=='PASS'
    assert built['production'] and built['abi']==vfs.abi() and built['exports']==list(vfs.EXPORTS)
    assert built['source_helper_sha256']==sha(Path(vfs.__file__).read_bytes()) and built['identical_owner_deduplicated']
    write,read=built['write'],built['read']
    assert write['production'] and read['production'] and write['status']==read['status']=='PASS'
    assert write['source_binding']==vfs.write_build.binding()
    assert read['source_binding']==vfs.read_build.source.binding()
    for row in (write,read):
        for tool in row['tools'].values():assert sha(Path(tool['path']).read_bytes())==tool['sha256']
        for item in row['objects'].values():assert sha(Path(item['path']).read_bytes())==item['object_sha256']
    expected=[write['objects']['preflight'],write['objects']['owner'],write['objects']['commit'],
        read['objects']['preflight'],read['objects']['stage'],read['objects']['commit']]
    assert built['object_paths']==[row['path'] for row in expected]
    assert built['object_sha256']==[row['object_sha256'] for row in expected]
    assert Path(write['objects']['owner']['path']).read_bytes()==Path(read['objects']['owner']['path']).read_bytes()
    assert tuple(built['prelink'][name] for name in ('objects','records','relocations','object_capacity','code'))==(6,11,5,24,0)
    for child,field in ((write,'inputs'),(read,'source_inputs')):
        for name,digest in child[field].items():assert sha((ROOT/name).read_bytes())==digest
    qualification=dict(subviews=vfs.write_build.subviews.validate_compiler(Path(write['tools']['subviews']['path']).parent),
                       views=vfs.write_build.views.validate_compiler(Path(write['tools']['views']['path']).parent))
    assert write['qualification']==read['compiler_qualifications']==qualification

def verify(built):
    assert built['schema']=='heptakernel.disk-init-usercopy-providers-build.v1' and built['status']=='COMPILED'
    original,planned=built['vfs'],built['planner'];_verify_vfs(original);planner.verify(planned)
    metadata=built['fstat'];_verify_fstat(metadata)
    assert metadata['compiler_qualification']==original['write']['qualification']['views']
    for field,content in (('vfs_report',original),('planner_report',planned)):
        assert identity(built[field]['path'])==built[field]
        assert json.loads(Path(built[field]['path']).read_bytes())==content
    paths=original['object_paths']+planned['graph']['object_paths']+[metadata['native']['path']]
    hashes=original['object_sha256']+planned['graph']['object_sha256']+[metadata['native']['object_sha256']]
    assert built['object_paths']==paths and built['object_sha256']==hashes
    assert len(paths)==len(set(paths))==9 and built['exports']==list(EXPORTS)
    assert built['source_inputs']==_sources(original,planned)
    for name,row in built['source_inputs'].items():
        assert identity(name)==row
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    assert built['closure']==closure(paths)
    graph=built['graph'];gate=graph['prelink']
    assert graph['object_paths']==paths and graph['object_sha256']==hashes
    assert tuple(gate[name] for name in ('objects','records','relocations','object_capacity','code'))==(9,15,6,24,0)
    assert gate['admitted_object_sha256']==hashes and gate['immutable_link_inputs']
    payloads=[Path(path).read_bytes() for path in paths];assert list(map(sha,payloads))==hashes
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        item=built['gate_files'][name];assert identity(item['path'])==item and item['sha256']==gate[field]
    assert Path(built['gate_files']['bundle.bin']['path']).read_bytes()==bundle(payloads)
    answer=Path(built['gate_files']['gate-output.bin']['path']).read_bytes()
    assert len(answer)==256 and answer[:8]==b'HIALVO01' and struct.unpack_from('<3Q',answer,8)==(9,15,6)
    assert sorted(struct.unpack_from('<9Q',answer,32))==list(range(9)) and answer[104:]==bytes(152)
    assert built['shared_library']==identity(graph['linked']['path'])
    assert built['linked_text_bindings']==linked_object_bindings(payloads,graph['linked']['path'])
    assert built['toolchains']==dict(planned['toolchains'],subviews=original['write']['qualification']['subviews'],views=original['write']['qualification']['views'])
    assert built['ordinary_providers_unchanged'] and built['no_privileged_object_promoted_to_ordinary']
    assert not built['runtime_qualified'] and built['actual_privileged_calls']==built['guest_executions']==0
    assert built['full_linux_acceptance']=='HOLD'
    return built

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','views-compiler-dir','subviews-compiler-dir','disjoint-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();result=build(args.output,args)
    print(json.dumps(dict(status=result['status'],report=str(args.output/'report.json'),
        closure=result['closure'],runtime_qualified=False)))
