#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Publish immutable normalized-open runtime revisions with a retained baseline.

Each fresh revision invokes the unchanged full runtime builder through the
qualified selection adapter. A saved report and a cache hit undergo that same
adapter's complete readback before any stable link is published. Failed and
superseded attempts remain available. This command grants no guest credit.
"""
from __future__ import annotations
import argparse
from datetime import datetime,timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import uuid4
if sys.flags.optimize or not __debug__:
    raise SystemExit('Normalized runtime cache requires Python assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools')]
import ensure_disk_init_runtime as frozen_cache
BUILDER=ROOT/'tools/build_disk_init_open_normalized_runtime.py'
FROZEN_BUILDER=ROOT/'tools/build_disk_init_runtime.py'
SCHEMA='heptakernel.disk-init-normalized-open-build-cache.v1'
COMPILER_ARGUMENTS=frozen_cache.COMPILER_ARGUMENTS
write_json=frozen_cache.write_json
switch_symlink=frozen_cache.switch_symlink
stable_link=frozen_cache.stable_link


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def unique_name():
    return datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid4().hex[:12]


def run_logged(argv,directory,stem,timeout=5400):
    write_json(directory/(stem+'.command.json'),argv)
    with (directory/(stem+'.stdout')).open('xb') as stdout,(directory/(stem+'.stderr')).open('xb') as stderr:
        try:status=subprocess.run(argv,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,timeout=timeout).returncode
        except subprocess.TimeoutExpired:status=124
        except OSError as error:stderr.write((str(error)+'\n').encode());status=127
    write_json(directory/(stem+'.status.json'),dict(exit_code=status))
    return status


def require_report(path,runtime_path=None):
    path=Path(path).resolve();report=json.loads(path.read_bytes())
    assert report['schema']=='heptakernel.disk-init-normalized-open-runtime-build.v1'
    assert report['status']=='BUILT' and report['default_runtime_selected'] is False
    assert report['guest_executions']==0 and report['prior_guest_credit_transferred'] is False
    assert path.parent==Path(report['output']).resolve()
    inner=report['runtime_report'];assert identity(inner['path'])==inner
    if runtime_path is not None:assert Path(runtime_path).resolve()==Path(inner['path']).resolve()
    built=json.loads(Path(inner['path']).read_bytes())
    assert built['schema']=='heptakernel.disk-init-runtime-build.v1'
    assert built['status']=='BUILT' and built['runtime_qualified'] is False
    assert built['native_linked_object_count']==built['native']['linked_object_count']==101
    assert built['executable']['image']==report['image']
    return report


def exposed_links(output):
    stable_link(output/'profile-report.json','current/report.json')
    stable_link(output/'report.json','current/runtime/report.json')
    stable_link(output/'kernel-multiboot.elf','current/runtime/guest32.elf')
    stable_link(output/'kernel.elf','current/runtime/guest.elf')


def verify_saved(profile_report,runtime_report):
    profile_report=Path(profile_report).resolve()
    before=identity(profile_report)
    require_report(profile_report,runtime_report)
    argv=[sys.executable,'-I','-S','-B',str(BUILDER),'--verify-only',str(profile_report)]
    status=subprocess.run(argv,cwd=ROOT,stdin=subprocess.DEVNULL,timeout=1800).returncode
    assert status==0,('saved normalized runtime verification failed',status)
    assert identity(profile_report)==before
    require_report(profile_report,runtime_report)
    print(json.dumps(dict(status='VERIFIED',profile='normalized-open',
        profile_report=before,runtime_report=identity(runtime_report),guest_credit=0)))
    return profile_report


def ensure(args):
    arguments=frozen_cache.resolve_arguments(args)
    request=dict(schema=SCHEMA,repository=str(ROOT),compiler_arguments=arguments,
        wrapper=identity(Path(__file__).resolve()),builder=identity(BUILDER),
        frozen_builder=identity(FROZEN_BUILDER),
        explicit_baseline_report=identity(args.baseline_report) if args.baseline_report else None)
    output=Path(args.output).resolve();output.mkdir(parents=True,exist_ok=True)
    with (output/'.build.lock').open('a+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        marker=output/'cache-format.json'
        if marker.exists():
            assert json.loads(marker.read_bytes())==dict(schema=SCHEMA),'cache belongs to another runtime profile'
        else:
            assert all(p.name=='.build.lock' for p in output.iterdir()),'unmanaged output; use a new normalized runtime cache'
            write_json(marker,dict(schema=SCHEMA))
        revisions=output/'revisions';revisions.mkdir(exist_ok=True)
        current=output/'current'
        if current.exists() or current.is_symlink():
            assert current.is_symlink(),'current revision is not a managed link'
            selected=current.resolve()
            assert selected.is_relative_to(revisions.resolve()),'current revision leaves its cache'
            old_request=selected.parent/'request.json';report_path=selected/'report.json'
            if not args.force_rebuild and old_request.is_file() and json.loads(old_request.read_bytes())==request:
                attempt=output/'verification'/unique_name();attempt.mkdir(parents=True)
                status=run_logged([sys.executable,'-I','-S','-B',str(BUILDER),'--verify-only',str(report_path)],attempt,'verify',1800)
                if status==0:
                    require_report(report_path);exposed_links(output)
                    print(json.dumps(dict(status='VERIFIED',profile_report=str(report_path),guest_credit=0)),flush=True)
                    return report_path
                frozen_cache.report_failed_command(attempt,'verify')
        attempt=revisions/unique_name();attempt.mkdir();write_json(attempt/'request.json',request)
        baseline=Path(args.baseline_report).resolve() if args.baseline_report else None
        if baseline is None:
            baseline=attempt/'baseline/report.json'
            status=run_logged([sys.executable,'-I','-S','-B',str(FROZEN_BUILDER),*arguments,'--output',str(baseline.parent)],attempt,'baseline-build')
            if status:
                frozen_cache.report_failed_command(attempt,'baseline-build')
                raise ValueError(('retained baseline build failed',status,str(attempt)))
            status=run_logged([sys.executable,'-I','-S','-B',str(FROZEN_BUILDER),'--verify-only',str(baseline)],attempt,'baseline-verify',1800)
            if status:
                frozen_cache.report_failed_command(attempt,'baseline-verify')
                raise ValueError(('retained baseline readback failed',status,str(attempt)))
        build=attempt/'build'
        argv=[sys.executable,'-I','-S','-B',str(BUILDER),*arguments,
            '--baseline-report',str(baseline),'--output',str(build)]
        status=run_logged(argv,attempt,'build')
        if status:
            frozen_cache.report_failed_command(attempt,'build')
            raise ValueError(('normalized runtime build failed',status,str(attempt)))
        report_path=build/'report.json';require_report(report_path)
        status=run_logged([sys.executable,'-I','-S','-B',str(BUILDER),'--verify-only',str(report_path)],attempt,'verify',1800)
        if status:
            frozen_cache.report_failed_command(attempt,'verify')
            raise ValueError(('normalized runtime readback failed',status,str(attempt)))
        require_report(report_path)
        exposed_links(output)
        switch_symlink(current,str(build.relative_to(output)))
        print(json.dumps(dict(status='BUILT',profile_report=str(report_path),
            runtime_report=str(build/'runtime/report.json'),guest_credit=0)),flush=True)
        return report_path


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in COMPILER_ARGUMENTS:parser.add_argument('--'+name.replace('_','-'))
    parser.add_argument('--output',type=Path)
    parser.add_argument('--runtime-report',type=Path)
    parser.add_argument('--profile-report',type=Path)
    parser.add_argument('--baseline-report',type=Path)
    parser.add_argument('--force-rebuild',action='store_true')
    args=parser.parse_args()
    saved=args.runtime_report is not None or args.profile_report is not None
    if saved:
        if not args.runtime_report or not args.profile_report or args.output or args.baseline_report or args.force_rebuild or any(getattr(args,n) is not None for n in COMPILER_ARGUMENTS):
            parser.error('saved selection requires both --runtime-report and --profile-report, without build arguments')
        verify_saved(args.profile_report,args.runtime_report)
    else:
        if not args.output or any(getattr(args,n) is None for n in COMPILER_ARGUMENTS):
            parser.error('building requires --output and all thirteen compiler arguments')
        ensure(args)


if __name__=='__main__':main()
