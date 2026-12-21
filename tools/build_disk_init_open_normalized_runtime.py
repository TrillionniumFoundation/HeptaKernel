#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build a separately selected runtime101 with one normalized shared open owner."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Normalized runtime qualification requires Python assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import build_disk_init_runtime as retained
import disk_init_open_normalized_runtime_selection as selection
identity=selection.normalized.identity
SCHEMA='heptakernel.disk-init-normalized-open-runtime-build.v1'


def write_json(path,value):
    Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')


def selected_objects(runtime):
    native=runtime['native'];paths=native['object_paths'];hashes=native['object_sha256']
    assert len(paths)==len(hashes)==101
    found=[]
    for index,(path,digest) in enumerate(zip(paths,hashes,strict=True)):
        raw=Path(path).read_bytes()
        assert selection.author.sha(raw)==digest
        parsed=retained.native.object_elf(raw);text=parsed['sections']['.text']
        exports={name for name,row in parsed['symbols'].items()
                 if row['info']==18 and row['section']==text['index']}
        if 'vfs_open_syscalls' in exports:found.append((index,identity(path)))
    assert len(found)==1,found
    opening=native['usercopy_providers']['opening']['objects']['openat']
    assert found[0][1]['sha256']==opening['object_sha256']==selection.normalized.OBJECT_SHA256
    assert opening['source_sha256']==selection.author.check()['linked_source_sha256']
    assert opening['empty_PATH_identical_compiles']==2
    shared=[row for row in native['shared_usercopy_providers'] if 'vfs_open_syscalls' in row['exports']]
    assert len(shared)==1 and shared[0]['complete_object_bytes_identical']
    assert shared[0]['retained_path']==found[0][1]['path']
    ordinary=native['ordinary_graph']
    assert ordinary['object_sha256'].count(opening['object_sha256'])==1
    assert native['usercopy_shared_provider_object_count']==10
    return dict(index=found[0][0],object=found[0][1],
        owned_open_object=identity(opening['path']),same_object_bytes=True,
        ordinary_and_owned_graphs_share_one_selected_owner=True,
        shared_provider_receipt=shared[0])


def verify(report_or_path):
    path=Path(report_or_path).resolve();report=json.loads(path.read_bytes())
    assert report['schema']==SCHEMA and report['status']=='BUILT'
    assert path.parent==Path(report['output']).resolve()
    assert report['selection']==selection.binding()
    assert report['default_runtime_selected'] is False
    for row in report['inputs'].values():assert identity(row['path'])==row
    receipt=report['runtime_report'];assert identity(receipt['path'])==receipt
    with selection.selected():runtime=retained.verify_runtime(receipt['path'])
    assert report['selected_open']==selected_objects(runtime)
    assert report['image']==runtime['executable']['image']
    assert identity(report['baseline_report']['path'])==report['baseline_report']
    assert report['baseline_verified_in_its_original_source_context'] is True
    assert report['prior_guest_credit_transferred'] is False and report['guest_executions']==0
    return report,runtime


def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),
        default_runtime_selected=False,prior_guest_credit_transferred=False,
        guest_executions=0,full_linux_acceptance='HOLD',
        baseline_receipts_rewritten=False,existing_provider_sources_rewritten=False,
        historical_open_semantics_preserved=False)
    try:
        selection.prepare()
        baseline=Path(args.baseline_report).resolve()
        baseline_raw=json.loads(baseline.read_bytes())
        old_builder=baseline_raw['source_inputs']['tools/build_disk_init_runtime.py']
        assert identity(old_builder['path'])==old_builder
        assert old_builder['sha256']==identity(Path(retained.__file__))['sha256']
        command=[sys.executable,'-I','-S','-B',old_builder['path'],'--verify-only',str(baseline)]
        process=subprocess.run(command,capture_output=True,timeout=1800)
        (output/'baseline-verify.stdout').write_bytes(process.stdout)
        (output/'baseline-verify.stderr').write_bytes(process.stderr)
        assert process.returncode==0 and not process.stderr,process.stderr.decode()
        report.update(baseline_report=identity(baseline),
            baseline_verified_in_its_original_source_context=True,
            baseline_verification=dict(argv=command,returncode=process.returncode,
                stdout=identity(output/'baseline-verify.stdout'),stderr=identity(output/'baseline-verify.stderr')),
            selection=selection.binding(),
            inputs={str(p.relative_to(ROOT)):identity(p) for p in (
                Path(__file__).resolve(),Path(selection.__file__).resolve(),
                Path(selection.normalized.__file__).resolve(),selection.author.SOURCE,
                selection.author.ABI,selection.author.PREDECESSOR)})
        write_json(output/'report.json',report)
        with selection.selected():runtime=retained.build(output/'runtime',args)
        report.update(status='BUILT',runtime_report=identity(output/'runtime/report.json'),
            selected_open=selected_objects(runtime),image=runtime['executable']['image'],
            native_linked_object_count=runtime['native_linked_object_count'],
            original_selection_restored=True)
        write_json(output/'report.json',report)
        verify(output/'report.json')
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in retained.COMPILERS:parser.add_argument('--'+name,type=Path)
    parser.add_argument('--baseline-report',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-only',type=Path)
    args=parser.parse_args()
    if args.verify_only:
        report,_=verify(args.verify_only)
        print(json.dumps(dict(status='VERIFIED',image=report['image'],guest_executions=0)))
        return
    if not args.output or not args.baseline_report or any(getattr(args,n.replace('-','_')) is None for n in retained.COMPILERS):
        parser.error('building requires baseline report, output and all qualified compiler arguments')
    report=build(args.output,args)
    print(json.dumps(dict(status=report['status'],image=report['image'],guest_executions=0)))


if __name__=='__main__':
    main()
