#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and seal the owned-page copy terminal without host execution."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import shutil
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Native owned-page transfer binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_usercopy_transfer as author
import ext2_vfs_syscall_build_support as standalone
SOURCE,ABI,EXPORT=author.SOURCE,author.ABI,author.EXPORT
EXPORTS={'usercopy_transfer':EXPORT}
sha,identity,write_json=standalone.sha,standalone.identity,standalone.write_json


def source_paths():
    return sorted({SOURCE,ABI,author.ORIGINAL,author.PLANNER,
        Path(__file__).resolve(),Path(author.__file__).resolve(),
        Path(standalone.__file__).resolve(),Path(standalone.disk.__file__).resolve(),
        Path(standalone.disk.block.__file__).resolve(),Path(standalone.kernel.__file__).resolve(),
        standalone.kernel.LOCK,ROOT/'tools/hia_object_snapshot.py'})


def binding():
    source,contract=author.compose()
    assert SOURCE.read_bytes()==source
    assert ABI.read_bytes()==(json.dumps(contract,indent=2,sort_keys=True)+'\n').encode()
    assert contract['schema']=='heptakernel.disk-init-usercopy-transfer-abi.v1'
    assert contract['source_sha256']==sha(source) and contract['profile']==author.PROFILE
    assert contract['native_export']=='f0' and contract['linked_export']==EXPORT
    assert contract['argument']==author.ARGUMENTS and contract['root_bytes']==[192,65600,4096]
    assert contract['root_alignments']==[8,4096,4] and contract['effect_mask']==30
    assert contract['statuses']==dict(copied_prefix=[0,4096],invalid_geometry_or_plan=-22,
        stale_owner_mapping_or_mode=-5,interrupts_or_direction_flag=-16)
    assert not contract['full_pmm_graph_revalidation'] and not contract['runtime_qualified']
    assert not contract['privileged_success_executed_on_host']
    assert not contract['mixed_profile_prelink_claimed'] and contract['full_linux_acceptance']=='HOLD'
    assert source.startswith(('hia-asm.v1 '+author.PROFILE+' selfhost_elf\nexports(f0)\n').encode())
    assert not re.findall(rb'^import ',source,re.M)
    functions=author.functions(source);original=author.functions(author.ORIGINAL.read_bytes())
    assert all(functions[name]==original[name] for name in author.RETAINED)
    assert source.count(b'x86.mmio.write32(')==1
    assert b'x86.mmio.write32(' in functions['ut_store_byte']
    assert source.count(b'"function":"ut_store_byte"')==1
    assert b'"function":"ut_store_byte"' in functions['ut_copy_bytes']
    for name in ('ut_plan','ut_zero_records','ut_context','ut_identity','ut_segment','ut_initial_index'):
        assert b'write,trap' not in functions[name]
        assert b'"function":"ut_store_byte"' not in functions[name]
    assert {name.decode() for name in re.findall(rb'"function":"([^"]+)"',source)}<=set(functions)
    return dict(source=identity(SOURCE),abi=identity(ABI),author=identity(Path(author.__file__).resolve()),
        contract=contract,complete_recomposition_byte_identical=True,
        retained_function_bodies_identical=True,all_calls_internal=True,
        explicit_store_sites=1,privileged_imports=0)


source_binding=binding


def build(output,args,original=None):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-usercopy-transfer-build.v1',status='COMPILING',
        output=str(output),runtime_qualified=False,actual_guest_executions=0,
        privileged_success_executed_on_host=False,mixed_profile_prelink_claimed=False,
        full_linux_acceptance='HOLD',exports=EXPORTS,standalone={})
    try:
        compiler_dir=Path(args.kernel_compiler_dir).resolve()
        compiler=compiler_dir/'compiler-rebuilt-2'
        qualification=standalone.kernel.validate_compiler(compiler_dir)
        tools={name:Path(shutil.which(name)).resolve() for name in ('ld','nm','objcopy')}
        if original is not None:
            assert qualification==original['toolchains']['kernel']
            assert identity(compiler)==original['compiler_identities']['kernel']
            assert {name:identity(path) for name,path in tools.items()}=={
                name:original['tools'][name] for name in tools}
        report.update(binding=binding(),compiler=identity(compiler),
            compiler_qualification=qualification,tools={name:identity(path) for name,path in tools.items()},
            source_inputs={str(path):identity(path) for path in source_paths()})
        for name,row in report['source_inputs'].items():
            path=Path(name);target=output/'inputs'/path.relative_to(ROOT)
            target.parent.mkdir(parents=True,exist_ok=True)
            data=path.read_bytes();assert sha(data)==row['sha256'];target.write_bytes(data)
        row=standalone._compile_standalone(output/'transfer',SOURCE.read_bytes(),compiler,EXPORT,tools)
        row.update(original_source=identity(SOURCE),original_source_relative=str(SOURCE.relative_to(ROOT)),
            source_body_unchanged=True,runtime_qualified=False,compiler_profile=author.PROFILE)
        report['standalone']['usercopy_transfer']=row
        paths=[Path(row['path'])];hashes=[row['object_sha256']]
        with standalone.sealed_objects(paths,hashes) as snapshot:
            assert snapshot['sha256']==hashes
            assert [path.read_bytes() for path in snapshot['paths']]==snapshot['payloads']
            standalone.verify_originals(paths,snapshot['payloads'])
            seal=dict(object_sha256=hashes,seal_mask=snapshot['seals'],
                immutable_memfd_readback_verified=True,
                lifetime='this verification scope; final linker must seal its complete graph')
        report.update(object_paths=list(map(str,paths)),object_sha256=hashes,
            standalone_object_count=1,sealed_snapshot=seal)
        report['artifacts']={str(path.relative_to(output)):identity(path)
            for path in sorted(output.rglob('*')) if path.is_file()}
        verify(report,original)
        report.update(status='COMPILED',complete_source_and_native_text_bound=True,
            every_original_source_reread=True,ordinary_gate_execution_claimed=False)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        write_json(output/'report.json',report)
    return report


def verify(report,original=None):
    assert report['schema']=='heptakernel.disk-init-usercopy-transfer-build.v1'
    assert report['status'] in ('COMPILING','COMPILED')
    assert report['binding']==binding() and report['exports']==EXPORTS
    assert set(report['standalone'])=={'usercopy_transfer'}
    compiler=report['compiler'];assert identity(compiler['path'])==compiler
    qualification=standalone.kernel.validate_compiler(Path(compiler['path']).parent)
    assert qualification==report['compiler_qualification']
    if original is not None:
        assert compiler==original['compiler_identities']['kernel']
        assert qualification==original['toolchains']['kernel']
    for name,row in report['tools'].items():
        assert identity(row['path'])==row
        if original is not None: assert row==original['tools'][name]
    output=Path(report['output'])
    assert set(report['source_inputs'])=={str(path) for path in source_paths()}
    for name,row in report['source_inputs'].items():
        assert identity(name)==row
        assert sha((output/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    row=report['standalone']['usercopy_transfer']
    assert identity(SOURCE)==row['original_source']
    assert row['original_source_relative']==str(SOURCE.relative_to(ROOT))
    assert Path(row['source']['path']).read_bytes()==SOURCE.read_bytes()
    for key in ('source','native','compiler'):assert identity(row[key]['path'])==row[key]
    assert row['compiler']==compiler and row['export']==EXPORT
    assert row['empty_path_identical_compiles']==2
    assert row['adaptation']=='public ELF symbol name only' and row['source_body_unchanged']
    assert row['compiler_profile']==author.PROFILE and not row['runtime_qualified']
    raw=Path(row['native']['path']).read_bytes();named=Path(row['path']).read_bytes()
    assert sha(named)==row['object_sha256']
    assert standalone.disk.native_binding(raw,named,EXPORT)==row['native_binding']
    for ordinal in range(2):assert (Path(row['path']).parent/f'compile-{ordinal}.stdout').read_bytes()==raw
    assert report['object_paths']==[row['path']]
    assert report['object_sha256']==[row['object_sha256']] and report['standalone_object_count']==1
    with standalone.sealed_objects(report['object_paths'],report['object_sha256']) as snapshot:
        assert report['sealed_snapshot']['object_sha256']==snapshot['sha256']
        assert report['sealed_snapshot']['seal_mask']==snapshot['seals']
        assert report['sealed_snapshot']['immutable_memfd_readback_verified']
        standalone.verify_originals(report['object_paths'],snapshot['payloads'])
    for name,row in report['artifacts'].items():
        assert Path(row['path'])==output/name and identity(row['path'])==row
    assert not report['runtime_qualified'] and report['actual_guest_executions']==0
    assert not report['privileged_success_executed_on_host'] and not report['mixed_profile_prelink_claimed']
    assert report['full_linux_acceptance']=='HOLD'
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel-compiler-dir',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--original-report',type=Path)
    args=p.parse_args();original=None if args.original_report is None else json.loads(args.original_report.read_bytes())
    built=build(args.output,args,original)
    print(json.dumps(dict(status=built['status'],object_sha256=built['object_sha256'],output=built['output']),sort_keys=True))


if __name__=='__main__':main()
