#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify and replay the complete archived host campaign without native calls."""
from __future__ import annotations
import argparse
import ctypes
import gzip
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

if sys.flags.optimize or not __debug__:
    raise SystemExit('Evidence replay requires assertions')


def digest(path):
    value=hashlib.sha256()
    with Path(path).open('rb') as stream:
        while block:=stream.read(1024*1024):
            value.update(block)
    return value.hexdigest()


def require(value,message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)


def verify(bundle):
    bundle=Path(bundle).resolve()
    original_loads=json.loads
    manifest=original_loads((bundle/'manifest.json').read_bytes())
    require(manifest['schema']=='heptakernel.native-vfs-frame-root-evidence.v1','Wrong archive manifest')
    require(manifest['new_native_calls']==manifest['new_guest_executions']==0,'Wrong archive scope')
    files=manifest['files']
    require(type(files) is dict and files,'Empty file inventory')
    for name,item in files.items():
        relative=Path(name)
        require(not relative.is_absolute() and '..' not in relative.parts,'Unsafe archive member')
        path=bundle/relative
        require(path.is_file() and not path.is_symlink(),'Missing regular archive member: '+name)
        require(path.stat().st_size==item['bytes'] and digest(path)==item['sha256'],
                'Archived bytes changed: '+name)
    trace=manifest['trace']
    original=trace['original_gzip']
    recovered=bundle/'payload'/original['path'].lstrip('/')
    expected=set(files)|{'manifest.json'}
    present={str(path.relative_to(bundle)) for path in bundle.rglob('*') if path.is_file()}
    require(present-expected<= {str(recovered.relative_to(bundle))},'Unexpected archive files')
    require(expected<=present,'Incomplete archive inventory')
    require(not any(path.is_symlink() for path in bundle.rglob('*')),'Archive contains a symlink')
    encoded_trace=bundle/trace['xz_path']
    require(digest(encoded_trace)==trace['xz_sha256'],'Compressed trace changed')
    if not recovered.exists():
        recovered.parent.mkdir(parents=True,exist_ok=True)
        raw_digest=hashlib.sha256();raw_bytes=0
        with recovered.open('xb') as raw,gzip.GzipFile(filename='calls.jsonl.gz',fileobj=raw,mode='wb',mtime=0) as out:
            with lzma.open(encoded_trace,'rb') as inp:
                while block:=inp.read(1024*1024):
                    raw_digest.update(block);raw_bytes+=len(block);out.write(block)
        require(raw_bytes==trace['raw_bytes'] and raw_digest.hexdigest()==trace['raw_sha256'],
                'Complete decoded trace changed')
    require(recovered.stat().st_size==original['bytes'] and digest(recovered)==original['sha256'],
            'Restored gzip differs from the original native receipt; use the recorded zlib runtime')

    original_root=manifest['repository']
    restored_root=bundle/'payload'/original_root.lstrip('/')
    source_files={str(restored_root/name) for name in manifest['source_relative_paths']}
    sys.path[:0]=[str(restored_root/'tests'),str(restored_root/'tools')]
    sys.dont_write_bytecode=True
    import test_vfs_frame_path_stat_root as subject
    import vfs_frame_path_stat_root_build_support as build
    require(subject.ROOT==restored_root and build.ROOT==restored_root,'Imported another source tree')

    # Only declared filesystem locations are relocated in memory. Report bytes,
    # hashes, source bytes and original verifier functions remain unchanged.
    workspace=manifest['workspace']
    exact={item['original_path']:str(bundle/name) for name,item in files.items()
           if item.get('original_path')}
    def relocated(value):
        if isinstance(value,dict):
            return {relocated(k):relocated(v) for k,v in value.items()}
        if isinstance(value,list):
            return [relocated(v) for v in value]
        if type(value) is str:
            if value in exact:
                return exact[value]
            if value==workspace or value.startswith(workspace+'/'):
                return str(bundle/'payload'/value.lstrip('/'))
        return value
    def loads(raw,*args,**kwargs):
        return relocated(original_loads(raw,*args,**kwargs))
    def forbidden(*args,**kwargs):
        raise AssertionError('Offline evidence replay cannot execute native code or subprocesses')
    def audit(event,args):
        if event=='open' and args and isinstance(args[0],(str,bytes)):
            raw=Path(args[0])
            if raw.is_absolute():
                resolved=raw.resolve()
                require(not (str(resolved)==workspace or str(resolved).startswith(workspace+'/')) or
                        resolved.is_relative_to(bundle),
                        'Replay attempted to read the original workspace')
    sys.addaudithook(audit)
    report_path=bundle/'payload'/manifest['host_report']['path'].lstrip('/')
    with patch.object(json,'loads',loads),patch.object(ctypes,'CDLL',forbidden),\
         patch.object(subprocess,'run',forbidden),patch.object(subprocess,'Popen',forbidden):
        replay=subject.verify_saved(report_path)
        for module in tuple(sys.modules.values()):
            filename=getattr(module,'__file__',None)
            if filename and Path(filename).resolve().is_relative_to(restored_root):
                require(str(Path(filename).resolve()) in source_files,
                        'Replay imported a source outside the archived oracle closure')
    require(replay['new_native_calls']==replay['new_guest_executions']==0,'Unexpected new execution')
    return dict(replay,schema='heptakernel.native-vfs-frame-root-evidence-replay.v1',status='PASS',
                archive_files_verified=len(files),original_reports_unmodified=True,
                original_gzip_exact_roundtrip=True,original_verifiers_unchanged=True,
                filesystem_path_relocation_only=True,complete_graph_verifier_rerun=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle',type=Path,default=Path(__file__).resolve().parent)
    args=parser.parse_args()
    print(json.dumps(verify(args.bundle),sort_keys=True))


if __name__=='__main__':
    main()
