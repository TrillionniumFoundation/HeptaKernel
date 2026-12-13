#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Admit VFS/fstat/positional providers and the owned-buffer planner in gate24."""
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
import vfs_pio_preflight_support as pio_preflight
import author_disk_init_pio as pio_author
import vfs_newfstatat_support as path_metadata_owner
import vfs_open_syscall_support as open_owner
import disk_init_rwf_providers_build_support as rwf
import vfs_fionread_support as fionread_owner
import vfs_dupfd_syscall_support as cloexec_owner
from hia_link_views_support import abi_records,bundle
from disk_init_anon_coordinator_build_support import linked_object_bindings
EXPORT='native_disk_init_usercopy_plan'
PIO_EXPORTS=('vfs_pio_preflight','vfs_exec_pio_syscalls','vfs_pread_stage','vfs_pio_commit')
PATH_METADATA={'packet':ROOT/'src/x86_vfs_open_packet.hepta',
               'newfstatat':path_metadata_owner.SOURCE}
PATH_METADATA_EXPORTS=('native_vfs_open_packet','native_vfs_newfstatat')
OPEN_SOURCES={'openat':open_owner.SOURCE,'legacy':ROOT/'src/x86_vfs_legacy_open.hepta'}
OPEN_EXPORTS=('vfs_open_syscalls','native_vfs_legacy_open')
EXPORTS=tuple(vfs.EXPORTS)+('native_disk_init_anon_ownership',EXPORT,'native_vfs_fstat')+PIO_EXPORTS+PATH_METADATA_EXPORTS+OPEN_EXPORTS+rwf.EXPORTS+('vfs_fionread_syscalls','vfs_dupfd_syscalls')
EXPECTED={
 'vfs_write_preflight':([6,7],1,10),'vfs_read_preflight':([6,7],1,10),
 'vfs_read_stage':([6,7,7],1,14),'vfs_read_commit':([7,7,7],1,14),
 'native_vfs_write_commit':([7,7,7],1,14),'vfs_exec_io_syscalls':([6,7,7],3,14),
 'native_disk_init_anon_ownership':([6,6,6],1,10),EXPORT:([6,6,7],1,14),
 'native_vfs_fstat':([6,7,6],1,14),
 'vfs_pio_preflight':([6,7],1,10),'vfs_exec_pio_syscalls':([6,7,7],3,14),
 'vfs_pread_stage':([6,7,7],1,14),'vfs_pio_commit':([7,7,7],1,14),
 'native_vfs_open_packet':([6,6,7],3,14),'native_vfs_newfstatat':([6,7,6],1,14),
 'vfs_open_syscalls':([6,7,7],3,14),'native_vfs_legacy_open':([7,7,7],3,14),
 'open_owner_rwf':([6,7,7],3,14),'ram_file_positional':([6,7,7],3,14),
 'vfs_fionread_syscalls':([6,7,7],3,14),'vfs_dupfd_syscalls':([6,7,7],3,14)}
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
    # The read-stage builder freezes these imported control inputs as well as
    # its explicit makefile.  Include them before any native compilation so a
    # source-only reconstruction does not depend on incidental checkout files.
    paths.update(ROOT/name for name in (
        'tools/vfs_read_stage.mk','compatibility/linux-shmem-reference-lock.json',
        'src/x86_vfs_write_user.hepta','src/x86_virtio_blk_legacy.hepta',
        'tests/fixtures/x86_ext2_exec.S','tests/fixtures/x86_ext2_readonly.S',
        'tests/fixtures/x86_virtio_blk_legacy.S','tests/fixtures/x86_virtio_blk_legacy.ld',
        'tests/linux_reference/io_matrix_init.c','tests/linux_reference/shmem_exec.config',
        'tests/linux_reference/shmem_exec_init.c'))
    paths.update(fstat_compiler.input_paths())
    paths.update(pio_author.source_paths())
    paths.update(path_metadata_owner.source_paths())
    paths.update(PATH_METADATA.values())
    paths.update(OPEN_SOURCES.values())
    paths.update(rwf.source_paths())
    paths.update((Path(fionread_owner.__file__).resolve(),fionread_owner.SOURCE,fionread_owner.ORIGINAL))
    paths.update(ROOT/name for name in (
        'tests/vfs_dupfd_syscall_support.py','tests/vfs_fcntl_syscall_support.py',
        'tests/vfs_scalar_syscall_support.py','tests/vfs_lifecycle_syscall_support.py',
        'src/x86_vfs_dupfd_syscalls.hepta','src/x86_vfs_fcntl_syscalls.hepta',
        'src/x86_vfs_scalar_syscalls.hepta','src/x86_vfs_lifecycle_syscalls.hepta',
        'src/vfs_open_owner.hepta','src/vfs_fd_flags_sidecar.hepta'))
    paths.update({Path(open_owner.__file__).resolve(),ROOT/'src/vfs_open_owner.hepta',
                  ROOT/'src/vfs_open_existing_path.hepta',ROOT/'src/vfs_exec_image.hepta'})
    paths.add(Path(pio_preflight.__file__).resolve())
    paths.update((pio_preflight.SOURCE,compile_support.positional.SOURCE,compile_support.positional.ADMIT,
                  Path(compile_support.positional.__file__).resolve()))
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
    assert len(records)==31 and len(exports)==21 and len(imports)==10
    assert {row['name'] for row in exports}==set(EXPORTS)
    for row in records:
        assert row['contract']==1 and row['name'] in EXPECTED
        assert (row['parameters'],row['result'],row['effects'])==EXPECTED[row['name']]
        assert row['effects']&16==0 and row['register_words']<=6
    imported=[row['name'] for row in imports]
    assert sorted(imported)==sorted(['vfs_write_preflight','vfs_exec_io_syscalls',
        'vfs_read_preflight','vfs_read_preflight','vfs_exec_io_syscalls','native_disk_init_anon_ownership',
        'vfs_pio_preflight','vfs_pio_preflight','vfs_exec_pio_syscalls','vfs_open_syscalls'])
    return dict(exports=sorted(EXPORTS),imports=sorted(imported),closed=True,
        ordinary_contract=1,native_gate_capacity=24,objects=21,records=31,relocations=10)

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

def _pio_sources():
    """Bind new staging/commit source and preserve both existing PIO providers."""
    stage,commit,declared=pio_author.compose()
    assert pio_author.STAGE.read_bytes()==stage and pio_author.COMMIT.read_bytes()==commit
    original=compile_support.positional.SOURCE.read_bytes()
    adapted=compile_support.provider_source(original,'vfs_exec_pio_syscalls')
    assert adapted.split(b'\n',2)[2]==original.split(b'\n',1)[1]
    sources=dict(preflight=pio_preflight.SOURCE.read_bytes(),owner=adapted,
                 stage=stage,commit=commit)
    binding=dict(authored=declared,preflight=pio_preflight.binding(),
        owner=compile_support.positional.binding(),
        source_files={name:identity(path) for name,path in (
            ('preflight',pio_preflight.SOURCE),('owner',compile_support.positional.SOURCE),
            ('stage',pio_author.STAGE),('commit',pio_author.COMMIT))},
        preflight_source_unchanged=True,owner_profile_and_export_only=True,
        owner_body_sha256=sha(original.split(b'\n',1)[1]),complete_recomposition_byte_identical=True)
    return sources,binding

def _build_pio(output,args):
    """Compile four ordinary objects; admission occurs in the complete gate24 graph."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    built=dict(schema='heptakernel.disk-init-owned-pio-providers-build.v1',status='FAIL',
        output=str(output),objects={},actual_host_executions=0,runtime_qualified=False,
        full_linux_acceptance='HOLD')
    try:
        sources,binding=_pio_sources()
        compilers=dict(views=Path(args.views_compiler_dir).resolve()/'compiler-rebuilt-2',
                       subviews=Path(args.subviews_compiler_dir).resolve()/'compiler-rebuilt-2')
        qualifications=dict(views=fstat_compiler.validate_compiler(compilers['views'].parent),
            subviews=vfs.write_build.subviews.validate_compiler(compilers['subviews'].parent))
        built.update(source_binding=binding,compilers={name:identity(path) for name,path in compilers.items()},
            compiler_qualifications=qualifications)
        for name in ('preflight','owner','stage','commit'):
            compiler=compilers['subviews' if name=='commit' else 'views']
            built['objects'][name]=compile_support.compile_twice(compiler,output,name,sources[name])
        rows=list(built['objects'].values())
        built.update(status='COMPILED',object_paths=[row['path'] for row in rows],
            object_sha256=[row['object_sha256'] for row in rows],
            compile_outputs={path.name:identity(path) for path in sorted(output.iterdir()) if path.is_file()})
        _verify_pio(built)
    except BaseException as error:built.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',built)
    return built

def _verify_pio(built):
    assert built['schema']=='heptakernel.disk-init-owned-pio-providers-build.v1' and built['status']=='COMPILED'
    sources,binding=_pio_sources();assert built['source_binding']==binding
    assert set(built['compilers'])=={'views','subviews'}
    for compiler in built['compilers'].values():assert identity(compiler['path'])==compiler
    qualification=dict(views=fstat_compiler.validate_compiler(Path(built['compilers']['views']['path']).parent),
        subviews=vfs.write_build.subviews.validate_compiler(Path(built['compilers']['subviews']['path']).parent))
    assert built['compiler_qualifications']==qualification
    names=('preflight','owner','stage','commit');assert set(built['objects'])==set(names)
    expected_imports=dict(preflight=[],owner=[],stage=['vfs_pio_preflight'],
                         commit=['vfs_pio_preflight','vfs_exec_pio_syscalls'])
    for name,export in zip(names,PIO_EXPORTS,strict=True):
        row=built['objects'][name];raw=Path(row['path']).read_bytes()
        compiler=built['compilers']['subviews' if name=='commit' else 'views']
        assert sha(raw)==row['object_sha256'] and row['source_sha256']==sha(sources[name])
        assert row['compiler_sha256']==compiler['sha256'] and row['empty_PATH_identical_compiles']==2
        assert (Path(built['output'])/(name+'.hepta')).read_bytes()==sources[name]
        records=abi_records(Path(row['path']));assert records==row['abi']
        exports=[item for item in records if item['kind']==2]
        imports=[item for item in records if item['kind']==1]
        assert len(records)==len(exports)+len(imports) and len(exports)==1 and exports[0]['name']==export
        assert sorted(item['name'] for item in imports)==sorted(expected_imports[name])
        for item in records:
            assert item['contract']==1 and item['name'] in EXPECTED
            assert (item['parameters'],item['result'],item['effects'])==EXPECTED[item['name']]
            assert item['effects']&16==0 and item['register_words']<=6
        assert all(item['calls']==1 for item in imports)
        parsed=compile_support.elf(raw);text=parsed['sections']['.text']['data']
        assert parsed['sections']['.rela.text']['size']==24*len(expected_imports[name])
        assert row['text_bytes']==len(text) and row['text_sha256']==sha(text)
    rows=[built['objects'][name] for name in names]
    assert built['object_paths']==[row['path'] for row in rows]
    assert built['object_sha256']==[row['object_sha256'] for row in rows]
    expected_files={name+extension for name in names for extension in
        ('.hepta','.o','.compile-0.stdout','.compile-0.stderr','.compile-1.stdout','.compile-1.stderr')}
    assert set(built['compile_outputs'])==expected_files
    for name,item in built['compile_outputs'].items():
        assert identity(item['path'])==item
        if name.endswith('.stdout'):
            assert Path(item['path']).read_bytes()==Path(built['objects'][name.split('.',1)[0]]['path']).read_bytes()
    assert built['actual_host_executions']==0 and not built['runtime_qualified']
    assert built['full_linux_acceptance']=='HOLD'
    return built

def _build_path_metadata(output,args):
    """Preserve the packet constructor and newfstatat owner's complete sources."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    directory=Path(args.views_compiler_dir).resolve();compiler=directory/'compiler-rebuilt-2'
    built=dict(schema='heptakernel.disk-init-owned-path-metadata-providers.v1',status='FAIL',
        output=str(output),objects={},actual_host_executions=0,runtime_qualified=False,
        full_linux_acceptance='HOLD')
    try:
        built.update(compiler=identity(compiler),compiler_qualification=fstat_compiler.validate_compiler(directory),
            newfstatat_binding=path_metadata_owner.binding(),
            original_sources={name:identity(path) for name,path in PATH_METADATA.items()})
        for name,path in PATH_METADATA.items():
            built['objects'][name]=compile_support.compile_twice(compiler,output,name,path.read_bytes())
        rows=list(built['objects'].values())
        built.update(status='COMPILED',object_paths=[row['path'] for row in rows],
            object_sha256=[row['object_sha256'] for row in rows],
            compile_outputs={path.name:identity(path) for path in sorted(output.iterdir()) if path.is_file()},
            complete_original_sources_unchanged=True)
        _verify_path_metadata(built)
    except BaseException as error:built.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',built)
    return built

def _verify_path_metadata(built):
    assert built['schema']=='heptakernel.disk-init-owned-path-metadata-providers.v1' and built['status']=='COMPILED'
    assert built['newfstatat_binding']==path_metadata_owner.binding()
    compiler=built['compiler'];assert identity(compiler['path'])==compiler
    assert built['compiler_qualification']==fstat_compiler.validate_compiler(Path(compiler['path']).parent)
    assert built['original_sources']=={name:identity(path) for name,path in PATH_METADATA.items()}
    assert set(built['objects'])==set(PATH_METADATA)
    for (name,path),export in zip(PATH_METADATA.items(),PATH_METADATA_EXPORTS,strict=True):
        row=built['objects'][name];raw=Path(row['path']).read_bytes();source=path.read_bytes()
        assert sha(raw)==row['object_sha256'] and row['source_sha256']==sha(source)
        assert row['compiler_sha256']==compiler['sha256'] and row['empty_PATH_identical_compiles']==2
        assert (Path(built['output'])/(name+'.hepta')).read_bytes()==source
        records=abi_records(Path(row['path']));assert records==row['abi'] and len(records)==1
        item=records[0];assert item['name']==export and item['kind']==2 and item['contract']==1
        assert (item['parameters'],item['result'],item['effects'])==EXPECTED[export]
        assert item['register_words']==6
        parsed=compile_support.elf(raw);text=parsed['sections']['.text']['data']
        assert parsed['sections']['.rela.text']['size']==0
        assert row['text_bytes']==len(text) and row['text_sha256']==sha(text)
    rows=[built['objects'][name] for name in PATH_METADATA]
    assert built['object_paths']==[row['path'] for row in rows]
    assert built['object_sha256']==[row['object_sha256'] for row in rows]
    expected_files={name+extension for name in PATH_METADATA for extension in
        ('.hepta','.o','.compile-0.stdout','.compile-0.stderr','.compile-1.stdout','.compile-1.stderr')}
    assert set(built['compile_outputs'])==expected_files
    for name,item in built['compile_outputs'].items():
        assert identity(item['path'])==item
        if name.endswith('.stdout'):
            assert Path(item['path']).read_bytes()==Path(built['objects'][name.split('.',1)[0]]['path']).read_bytes()
    assert built['complete_original_sources_unchanged'] and built['actual_host_executions']==0
    assert not built['runtime_qualified'] and built['full_linux_acceptance']=='HOLD'
    return built


def _open_sources():
    originals={name:path.read_bytes() for name,path in OPEN_SOURCES.items()}
    sources=dict(openat=compile_support.provider_source(originals['openat'],'vfs_open_syscalls'),
                 legacy=originals['legacy'])
    assert sources['openat'].split(b'\n',2)[2]==originals['openat'].split(b'\n',1)[1]
    return sources,dict(owner=open_owner.binding(),
        original_sources={name:identity(path) for name,path in OPEN_SOURCES.items()},
        openat_profile_and_export_only=True,legacy_complete_source_unchanged=True)


def _build_open(output,args):
    """Compile the existing open/openat owners without changing their policy."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    built=dict(schema='heptakernel.disk-init-owned-open-providers-build.v1',status='FAIL',
        output=str(output),objects={},actual_host_executions=0,runtime_qualified=False,
        full_linux_acceptance='HOLD')
    try:
        sources,binding=_open_sources()
        compilers=dict(views=Path(args.views_compiler_dir).resolve()/'compiler-rebuilt-2',
                       subviews=Path(args.subviews_compiler_dir).resolve()/'compiler-rebuilt-2')
        qualifications=dict(views=fstat_compiler.validate_compiler(compilers['views'].parent),
            subviews=vfs.write_build.subviews.validate_compiler(compilers['subviews'].parent))
        built.update(source_binding=binding,compilers={name:identity(path) for name,path in compilers.items()},
            compiler_qualifications=qualifications)
        for name in ('openat','legacy'):
            compiler=compilers['subviews' if name=='legacy' else 'views']
            built['objects'][name]=compile_support.compile_twice(compiler,output,name,sources[name])
        rows=list(built['objects'].values())
        built.update(status='COMPILED',object_paths=[row['path'] for row in rows],
            object_sha256=[row['object_sha256'] for row in rows],
            compile_outputs={path.name:identity(path) for path in sorted(output.iterdir()) if path.is_file()})
        _verify_open(built)
    except BaseException as error:built.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',built)
    return built


def _verify_open(built):
    assert built['schema']=='heptakernel.disk-init-owned-open-providers-build.v1' and built['status']=='COMPILED'
    sources,binding=_open_sources();assert built['source_binding']==binding
    assert set(built['compilers'])=={'views','subviews'}
    for compiler in built['compilers'].values():assert identity(compiler['path'])==compiler
    qualifications=dict(views=fstat_compiler.validate_compiler(Path(built['compilers']['views']['path']).parent),
        subviews=vfs.write_build.subviews.validate_compiler(Path(built['compilers']['subviews']['path']).parent))
    assert built['compiler_qualifications']==qualifications
    expected_imports=dict(openat=[],legacy=['vfs_open_syscalls'])
    for name,export in zip(('openat','legacy'),OPEN_EXPORTS,strict=True):
        row=built['objects'][name];raw=Path(row['path']).read_bytes()
        compiler=built['compilers']['subviews' if name=='legacy' else 'views']
        assert sha(raw)==row['object_sha256'] and row['source_sha256']==sha(sources[name])
        assert row['compiler_sha256']==compiler['sha256'] and row['empty_PATH_identical_compiles']==2
        assert (Path(built['output'])/(name+'.hepta')).read_bytes()==sources[name]
        records=abi_records(Path(row['path']));assert records==row['abi']
        exports=[item for item in records if item['kind']==2];imports=[item for item in records if item['kind']==1]
        assert len(exports)==1 and exports[0]['name']==export
        assert sorted(item['name'] for item in imports)==expected_imports[name]
        for item in records:
            assert item['contract']==1 and item['name'] in EXPECTED
            assert (item['parameters'],item['result'],item['effects'])==EXPECTED[item['name']]
            assert item['effects']&16==0 and item['register_words']<=6
        assert all(item['calls']==1 for item in imports)
        parsed=compile_support.elf(raw);text=parsed['sections']['.text']['data']
        assert parsed['sections']['.rela.text']['size']==24*len(expected_imports[name])
        assert row['text_bytes']==len(text) and row['text_sha256']==sha(text)
    rows=[built['objects'][name] for name in ('openat','legacy')]
    assert built['object_paths']==[row['path'] for row in rows]
    assert built['object_sha256']==[row['object_sha256'] for row in rows]
    expected_files={name+extension for name in ('openat','legacy') for extension in
        ('.hepta','.o','.compile-0.stdout','.compile-0.stderr','.compile-1.stdout','.compile-1.stderr')}
    assert set(built['compile_outputs'])==expected_files
    for name,item in built['compile_outputs'].items():
        assert identity(item['path'])==item
        if name.endswith('.stdout'):
            assert Path(item['path']).read_bytes()==Path(built['objects'][name.split('.',1)[0]]['path']).read_bytes()
    assert built['actual_host_executions']==0 and not built['runtime_qualified']
    assert built['full_linux_acceptance']=='HOLD'
    return built


def _fionread_source():
    original=fionread_owner.SOURCE.read_bytes()
    adapted=compile_support.provider_source(original,'vfs_fionread_syscalls')
    assert adapted.split(b'\n',2)[2]==original.split(b'\n',1)[1]
    return adapted

def _build_fionread(output,args):
    """Keep the existing FIONREAD body and add its ordinary export profile."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    compiler=Path(args.views_compiler_dir).resolve()/'compiler-rebuilt-2'
    built=dict(schema='heptakernel.disk-init-owned-fionread-provider.v1',status='FAIL',
        output=str(output),actual_host_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        source=_fionread_source()
        built.update(source_binding=fionread_owner.binding(),original_source=identity(fionread_owner.SOURCE),
            compiler=identity(compiler),compiler_qualification=fstat_compiler.validate_compiler(compiler.parent),
            original_body_sha256=sha(fionread_owner.SOURCE.read_bytes().split(b'\n',1)[1]),
            profile_and_export_only=True)
        built['native']=compile_support.compile_twice(compiler,output,'fionread',source)
        built.update(status='COMPILED',source=identity(output/'fionread.hepta'),
            compile_outputs={path.name:identity(path) for path in sorted(output.iterdir()) if path.is_file()})
        _verify_fionread(built)
    except BaseException as error:built.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',built)
    return built

def _verify_fionread(built):
    assert built['schema']=='heptakernel.disk-init-owned-fionread-provider.v1' and built['status']=='COMPILED'
    source=_fionread_source();original=fionread_owner.SOURCE.read_bytes()
    assert built['source_binding']==fionread_owner.binding()
    assert built['original_source']==identity(fionread_owner.SOURCE)
    assert built['source']==identity(built['source']['path'])
    assert Path(built['source']['path']).read_bytes()==source
    assert built['original_body_sha256']==sha(original.split(b'\n',1)[1]) and built['profile_and_export_only']
    compiler=built['compiler'];assert identity(compiler['path'])==compiler
    assert built['compiler_qualification']==fstat_compiler.validate_compiler(Path(compiler['path']).parent)
    row=built['native'];raw=Path(row['path']).read_bytes()
    assert sha(raw)==row['object_sha256'] and row['source_sha256']==sha(source)
    assert row['compiler_sha256']==compiler['sha256'] and row['empty_PATH_identical_compiles']==2
    records=abi_records(Path(row['path']));assert records==row['abi'] and len(records)==1
    exported=records[0]
    assert exported['name']=='vfs_fionread_syscalls' and exported['kind']==2 and exported['contract']==1
    assert (exported['parameters'],exported['result'],exported['effects'])==EXPECTED['vfs_fionread_syscalls']
    assert exported['register_words']==6
    parsed=compile_support.elf(raw);text=parsed['sections']['.text']['data']
    assert parsed['sections']['.rela.text']['size']==0
    assert row['text_bytes']==len(text) and row['text_sha256']==sha(text)
    names={'fionread.hepta','fionread.o'}|{f'fionread.compile-{i}.{stream}' for i in range(2) for stream in ('stdout','stderr')}
    assert set(built['compile_outputs'])==names
    for name,item in built['compile_outputs'].items():
        assert identity(item['path'])==item
        if name.endswith('.stdout'):assert Path(item['path']).read_bytes()==raw
    assert built['actual_host_executions']==0 and not built['runtime_qualified']
    assert built['full_linux_acceptance']=='HOLD'
    return built

def _cloexec_source():
    original=cloexec_owner.SOURCE.read_bytes()
    adapted=compile_support.provider_source(original,'vfs_dupfd_syscalls')
    assert adapted.split(b'\n',2)[2]==original.split(b'\n',1)[1]
    return adapted

def _build_cloexec(output,args):
    """Keep the existing descriptor owner body and add its ordinary export profile."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    compiler=Path(args.views_compiler_dir).resolve()/'compiler-rebuilt-2'
    built=dict(schema='heptakernel.disk-init-ioctl-cloexec-provider.v1',status='FAIL',
        output=str(output),actual_host_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        source=_cloexec_source()
        built.update(source_binding=cloexec_owner.binding(),original_source=identity(cloexec_owner.SOURCE),
            compiler=identity(compiler),compiler_qualification=fstat_compiler.validate_compiler(compiler.parent),
            original_body_sha256=sha(cloexec_owner.SOURCE.read_bytes().split(b'\n',1)[1]),
            profile_and_export_only=True)
        built['native']=compile_support.compile_twice(compiler,output,'cloexec',source)
        built.update(status='COMPILED',source=identity(output/'cloexec.hepta'),
            compile_outputs={path.name:identity(path) for path in sorted(output.iterdir()) if path.is_file()})
        _verify_cloexec(built)
    except BaseException as error:built.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',built)
    return built

def _verify_cloexec(built):
    assert built['schema']=='heptakernel.disk-init-ioctl-cloexec-provider.v1' and built['status']=='COMPILED'
    source=_cloexec_source();original=cloexec_owner.SOURCE.read_bytes()
    assert built['source_binding']==cloexec_owner.binding()
    assert built['original_source']==identity(cloexec_owner.SOURCE)
    assert built['source']==identity(built['source']['path'])
    assert Path(built['source']['path']).read_bytes()==source
    assert built['original_body_sha256']==sha(original.split(b'\n',1)[1]) and built['profile_and_export_only']
    compiler=built['compiler'];assert identity(compiler['path'])==compiler
    assert built['compiler_qualification']==fstat_compiler.validate_compiler(Path(compiler['path']).parent)
    row=built['native'];raw=Path(row['path']).read_bytes()
    assert sha(raw)==row['object_sha256'] and row['source_sha256']==sha(source)
    assert row['compiler_sha256']==compiler['sha256'] and row['empty_PATH_identical_compiles']==2
    records=abi_records(Path(row['path']));assert records==row['abi'] and len(records)==1
    exported=records[0]
    assert exported['name']=='vfs_dupfd_syscalls' and exported['kind']==2 and exported['contract']==1
    assert (exported['parameters'],exported['result'],exported['effects'])==EXPECTED['vfs_dupfd_syscalls']
    assert exported['register_words']==6
    parsed=compile_support.elf(raw);text=parsed['sections']['.text']['data']
    assert parsed['sections']['.rela.text']['size']==0
    assert row['text_bytes']==len(text) and row['text_sha256']==sha(text)
    names={'cloexec.hepta','cloexec.o'}|{f'cloexec.compile-{i}.{stream}' for i in range(2) for stream in ('stdout','stderr')}
    assert set(built['compile_outputs'])==names
    for name,item in built['compile_outputs'].items():
        assert identity(item['path'])==item
        if name.endswith('.stdout'):assert Path(item['path']).read_bytes()==raw
    assert built['actual_host_executions']==0 and not built['runtime_qualified']
    assert built['full_linux_acceptance']=='HOLD'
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
        positional=_build_pio(output/'positional',args)
        path_metadata=_build_path_metadata(output/'path-metadata',args)
        opening=_build_open(output/'opening',args)
        per_call=rwf.build(output/'rwf',args)
        readable=_build_fionread(output/'fionread',args)
        descriptor_flags=_build_cloexec(output/'cloexec',args)
        assert descriptor_flags['compiler_qualification']==original['write']['qualification']['views']
        assert readable['compiler_qualification']==original['write']['qualification']['views']
        assert metadata['compiler_qualification']==original['write']['qualification']['views']
        assert positional['compiler_qualifications']==original['write']['qualification']
        assert path_metadata['compiler_qualification']==original['write']['qualification']['views']
        assert opening['compiler_qualifications']==original['write']['qualification']
        paths=original['object_paths']+planned['graph']['object_paths']+[metadata['native']['path']]+positional['object_paths']+path_metadata['object_paths']+opening['object_paths']+per_call['object_paths']+[readable['native']['path'],descriptor_flags['native']['path']]
        hashes=original['object_sha256']+planned['graph']['object_sha256']+[metadata['native']['object_sha256']]+positional['object_sha256']+path_metadata['object_sha256']+opening['object_sha256']+per_call['object_sha256']+[readable['native']['object_sha256'],descriptor_flags['native']['object_sha256']]
        assert len(paths)==len(set(paths))==21
        admission=output/'admission';admission.mkdir()
        graph=gate_support.admit_and_link(Path(args.core_compiler).resolve(),admission,list(map(Path,paths)),
            exported=EXPORT,expected_object_sha256=hashes)
        graph.update(object_paths=paths,object_sha256=hashes);sources=_sources(original,planned)
        report.update(status='COMPILED',vfs=original,planner=planned,fstat=metadata,positional=positional,path_metadata=path_metadata,opening=opening,rwf=per_call,fionread=readable,cloexec=descriptor_flags,
            vfs_report=identity(output/'vfs/report.json'),planner_report=identity(output/'planner/report.json'),
            positional_report=identity(output/'positional/report.json'),
            path_metadata_report=identity(output/'path-metadata/report.json'),
            opening_report=identity(output/'opening/report.json'),
            rwf_report=identity(output/'rwf/report.json'),
            fionread_report=identity(output/'fionread/report.json'),
            cloexec_report=identity(output/'cloexec/report.json'),
            object_paths=paths,object_sha256=hashes,source_inputs=sources,graph=graph,
            closure=closure(paths),exports=list(EXPORTS),
            gate_files={name:identity(admission/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            ordinary_providers_unchanged=True,positional_preflight_source_unchanged=True,
            positional_owner_body_unchanged=True,owned_pio_stage_and_commit_authored_in_hia=True,
            original_openat_and_legacy_open_providers_unchanged=True,
            shared_library=identity(graph['linked']['path']),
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
    positional=built['positional'];_verify_pio(positional)
    path_metadata=built['path_metadata'];_verify_path_metadata(path_metadata)
    opening=built['opening'];_verify_open(opening)
    per_call=built['rwf'];rwf.verify(per_call)
    readable=built['fionread'];_verify_fionread(readable)
    descriptor_flags=built['cloexec'];_verify_cloexec(descriptor_flags)
    assert readable['compiler_qualification']==original['write']['qualification']['views']
    assert metadata['compiler_qualification']==original['write']['qualification']['views']
    assert positional['compiler_qualifications']==original['write']['qualification']
    assert path_metadata['compiler_qualification']==original['write']['qualification']['views']
    assert opening['compiler_qualifications']==original['write']['qualification']
    for field,content in (('vfs_report',original),('planner_report',planned),('positional_report',positional),('path_metadata_report',path_metadata),('opening_report',opening),('rwf_report',per_call),('fionread_report',readable),('cloexec_report',descriptor_flags)):
        assert identity(built[field]['path'])==built[field]
        assert json.loads(Path(built[field]['path']).read_bytes())==content
    paths=original['object_paths']+planned['graph']['object_paths']+[metadata['native']['path']]+positional['object_paths']+path_metadata['object_paths']+opening['object_paths']+per_call['object_paths']+[readable['native']['path'],descriptor_flags['native']['path']]
    hashes=original['object_sha256']+planned['graph']['object_sha256']+[metadata['native']['object_sha256']]+positional['object_sha256']+path_metadata['object_sha256']+opening['object_sha256']+per_call['object_sha256']+[readable['native']['object_sha256'],descriptor_flags['native']['object_sha256']]
    assert built['object_paths']==paths and built['object_sha256']==hashes
    assert len(paths)==len(set(paths))==21 and built['exports']==list(EXPORTS)
    assert built['source_inputs']==_sources(original,planned)
    for name,row in built['source_inputs'].items():
        assert identity(name)==row
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    assert built['closure']==closure(paths)
    graph=built['graph'];gate=graph['prelink']
    assert graph['object_paths']==paths and graph['object_sha256']==hashes
    assert tuple(gate[name] for name in ('objects','records','relocations','object_capacity','code'))==(21,31,10,24,0)
    assert gate['admitted_object_sha256']==hashes and gate['immutable_link_inputs']
    payloads=[Path(path).read_bytes() for path in paths];assert list(map(sha,payloads))==hashes
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        item=built['gate_files'][name];assert identity(item['path'])==item and item['sha256']==gate[field]
    assert Path(built['gate_files']['bundle.bin']['path']).read_bytes()==bundle(payloads)
    answer=Path(built['gate_files']['gate-output.bin']['path']).read_bytes()
    assert len(answer)==256 and answer[:8]==b'HIALVO01' and struct.unpack_from('<3Q',answer,8)==(21,31,10)
    assert sorted(struct.unpack_from('<21Q',answer,32))==list(range(21)) and answer[200:]==bytes(56)
    assert built['shared_library']==identity(graph['linked']['path'])
    assert built['linked_text_bindings']==linked_object_bindings(payloads,graph['linked']['path'])
    assert built['toolchains']==dict(planned['toolchains'],subviews=original['write']['qualification']['subviews'],views=original['write']['qualification']['views'])
    assert built['ordinary_providers_unchanged'] and built['no_privileged_object_promoted_to_ordinary']
    assert built['positional_preflight_source_unchanged'] and built['positional_owner_body_unchanged']
    assert built['owned_pio_stage_and_commit_authored_in_hia']
    assert built['original_openat_and_legacy_open_providers_unchanged']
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
