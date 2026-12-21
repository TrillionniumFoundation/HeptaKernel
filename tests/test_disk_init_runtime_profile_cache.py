#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reverify a real normalized runtime cache without rebuilding its revision.

All retained build files are hashed before and after the actual cache hit.
Private foreign-cache and escaping-link controls must reject before any native
build directory is created. These are cache controls, not guest qualification.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time
if sys.flags.optimize or not __debug__:
    raise SystemExit('Runtime profile cache checks require Python assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import ensure_disk_init_open_normalized_runtime as cache
import build_disk_init_open_normalized_runtime as candidate


def snapshot(root):
    files={}
    for path in sorted(Path(root).rglob('*')):
        if path.is_file():
            raw=path.read_bytes();stat=path.stat()
            files[str(path.relative_to(root))]=dict(bytes=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(),mtime_ns=stat.st_mtime_ns)
    return files


def refused(output,args,kind):
    output.mkdir()
    marker=output/'cache-format.json'
    if kind=='foreign-format':
        marker.write_text(json.dumps(dict(schema=cache.frozen_cache.SCHEMA)))
    else:
        assert kind=='escaping-current'
        marker.write_text(json.dumps(dict(schema=cache.SCHEMA)))
        (output/'revisions').mkdir()
        (output/'current').symlink_to(output.parent)
    before=marker.read_bytes()
    changed=argparse.Namespace(**vars(args));changed.output=output
    try:cache.ensure(changed)
    except AssertionError as error:message=str(error)
    else:raise AssertionError(('unsafe cache accepted',kind))
    assert marker.read_bytes()==before
    assert not (output/'profile-report.json').exists()
    if (output/'revisions').exists():assert not any((output/'revisions').iterdir())
    return dict(case=kind,status='PASS',error=message,native_builds=0)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in cache.COMPILER_ARGUMENTS:parser.add_argument('--'+name.replace('_','-'),required=True)
    parser.add_argument('--baseline-report',type=Path)
    parser.add_argument('--runtime-cache',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();start=time.monotonic()
    runtime_cache=args.runtime_cache.resolve();output=args.output.resolve()
    assert not output.is_relative_to(runtime_cache)
    assert json.loads((runtime_cache/'cache-format.json').read_bytes())==dict(schema=cache.SCHEMA)
    current=runtime_cache/'current';assert current.is_symlink()
    selected=current.resolve();before_link=os.readlink(current)
    assert selected.is_relative_to((runtime_cache/'revisions').resolve())
    wrapper,built=candidate.verify(selected/'report.json')
    request=json.loads((selected.parent/'request.json').read_bytes())
    invoke=argparse.Namespace(**{name:getattr(args,name) for name in cache.COMPILER_ARGUMENTS},
        output=runtime_cache,baseline_report=args.baseline_report,force_rebuild=False)
    assert cache.frozen_cache.resolve_arguments(invoke)==request['compiler_arguments']
    expected_baseline=cache.identity(args.baseline_report) if args.baseline_report else None
    assert request['explicit_baseline_report']==expected_baseline,'cache replay requires the original baseline selection'
    before=snapshot(selected)
    revisions=sorted(p.name for p in (runtime_cache/'revisions').iterdir())
    report=dict(schema='heptakernel.disk-init-normalized-open-cache-qualification.v1',status='FAIL',
        runtime_qualified=False,guest_executions=0,full_linux_acceptance='HOLD',
        profile_report=cache.identity(selected/'report.json'),runtime_image=built['executable']['image'],
        source_inputs={str(path.relative_to(ROOT)):cache.identity(path) for path in
            (Path(__file__).resolve(),Path(cache.__file__).resolve(),Path(candidate.__file__).resolve(),
             Path(cache.frozen_cache.__file__).resolve())},
        selected_revision=str(selected),current_link=before_link,results=[])
    output.mkdir(parents=True,exist_ok=False)
    try:
        selected_again=cache.ensure(invoke)
        assert selected_again==selected/'report.json'
        assert os.readlink(current)==before_link
        assert sorted(p.name for p in (runtime_cache/'revisions').iterdir())==revisions
        assert snapshot(selected)==before
        for name,target in (('profile-report.json','current/report.json'),
            ('report.json','current/runtime/report.json'),('kernel-multiboot.elf','current/runtime/guest32.elf'),
            ('kernel.elf','current/runtime/guest.elf')):
            path=runtime_cache/name
            assert path.is_symlink() and os.readlink(path)==target
        report['results'].append(dict(case='verified-cache-hit',status='PASS',
            artifacts_unchanged=len(before),artifact_bytes=sum(row['bytes'] for row in before.values()),
            new_native_builds=0,selected_revision_unchanged=True))
        for kind in ('foreign-format','escaping-current'):
            report['results'].append(refused(output/kind,invoke,kind))
        candidate.verify(selected/'report.json')
        for row in report['source_inputs'].values():assert cache.identity(row['path'])==row
        assert cache.identity(selected/'report.json')==report['profile_report']
        report.update(status='PASS',all_artifacts_bytes_and_mtimes_unchanged=True,
            cache_format_and_escape_controls_refused=True,full_selected_runtime_verified=True,
            elapsed_seconds=time.monotonic()-start)
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:cache.write_json(output/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','runtime_qualified','guest_executions','elapsed_seconds')}))


if __name__=='__main__':main()
