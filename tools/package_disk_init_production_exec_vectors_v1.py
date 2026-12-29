#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Seal the compiled ordinary exec vector owner and actual native observations."""
from __future__ import annotations
import argparse,io,json,sys,tarfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_production_exec_vectors_v1_build_support as native
import test_disk_init_production_exec_vectors_v1 as reader
sha,identity,write_json=native.sha,native.identity,native.write_json

def package(build,observations,replay,output):
    build,observations,replay,output=(Path(p).resolve() for p in (build,observations,replay,output))
    assert output.parent==ROOT/'validation' and output.name.startswith('disk-init-production-exec-vectors-v1-')
    compiled=native.verify(json.loads((build/'report.json').read_bytes()))
    host=json.loads((observations/'report.json').read_bytes());saved=json.loads((replay/'report.json').read_bytes())
    assert host['schema']==reader.SCHEMA and host['status']=='PASS'
    assert host['native_report']==identity(build/'report.json')
    assert (host['native_calls'],host['control_native_calls'])==(123,2)
    assert host['error_counts']=={'0':71,'-7':8,'-14':26,'-22':18}
    assert saved['schema']==reader.SCHEMA+'.saved-replay' and saved['status']=='PASS'
    assert saved['source_report']==identity(observations/'report.json')
    assert saved['complete_guarded_buffer_records']==125 and saved['native_calls_reexecuted']==0 and saved['controls_replayed']==2
    assert host['default_runtime_adopted'] is saved['default_runtime_adopted'] is False
    output.mkdir(parents=True,exist_ok=False);files={}
    for prefix,root in [('native-build',build),('native-observations',observations),('saved-replay',replay)]:
        for path in sorted(root.rglob('*')):
            assert not path.is_symlink(),path
            if path.is_file():files[prefix+'/'+path.relative_to(root).as_posix()]=identity(path)
    archive=output/'production-exec-vectors-v1.tar.xz'
    with tarfile.open(archive,'w:xz',preset=6) as tar:
        for name,row in files.items():
            raw=Path(row['path']).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
            item=tarfile.TarInfo(name);item.size=len(raw);item.mode=0o644;item.mtime=0;item.uid=item.gid=0
            item.uname=item.gname='';tar.addfile(item,io.BytesIO(raw))
    observed={}
    with tarfile.open(archive,'r:xz') as tar:
        for item in tar:
            assert item.isfile() and item.name in files and item.name not in observed
            raw=tar.extractfile(item).read();row=files[item.name]
            assert len(raw)==item.size==row['bytes'] and sha(raw)==row['sha256']
            observed[item.name]=dict(bytes=len(raw),sha256=sha(raw))
    assert set(observed)==set(files)
    for name,root in [('native-build.json',build),('report.json',observations),('saved-replay.json',replay)]:
        (output/name).write_bytes((root/'report.json').read_bytes())
    manifest=dict(schema=reader.SCHEMA+'.capsule-manifest',files=observed,members=len(files),
        uncompressed_bytes=sum(row['bytes'] for row in files.values()),archive=identity(archive),
        original_roots=dict(native_build=str(build),native_observations=str(observations),saved_replay=str(replay)),
        external_qualified_toolchains_not_bundled=True,recorded_paths_preserved=True)
    write_json(output/'manifest.json',manifest)
    sources={name:identity(ROOT/name) for name in (
        'src/disk_init_production_exec_vectors_v1.hepta',
        'tools/author_disk_init_production_exec_vectors_v1.py',
        'tests/disk_init_production_exec_vectors_v1_build_support.py',
        'tests/test_disk_init_production_exec_vectors_v1.py',
        'docs/disk-init-production-exec-vectors-v1.md',
        'tools/package_disk_init_production_exec_vectors_v1.py')}
    receipt=dict(schema=reader.SCHEMA+'.capsule-receipt',status='PASS',sources=sources,
        native_build=identity(output/'native-build.json'),native_observations=identity(output/'report.json'),
        saved_replay=identity(output/'saved-replay.json'),manifest=identity(output/'manifest.json'),archive=identity(archive),
        roundtrip_members_compared=len(files),roundtrip_bytes_compared=manifest['uncompressed_bytes'],
        native_calls=123,control_native_calls=2,guest_executions=0,actual_image_replacements=0,
        default_runtime_adopted=False,full_linux_acceptance='HOLD')
    write_json(output/'receipt.json',receipt)
    (output/'README.md').write_text(f'''# Ordinary default-layout exec vector/stack evidence

This package records a new HIA prerequisite for default exec integration.
It does not change the current default syscall route or publish a live image.

The qualified native object has one ordinary ABI record and no imports or
external relocations. Its complete linked text and metadata were checked.
The measured export stack is {compiled['stack']['export_stack_bytes']} bytes;
the retained three-times-plus-reserve policy requires
{compiled['stack']['required_stack_bytes']} of 65536 standalone bytes.
A future runtime callback-stack proof remains required.

Actual native calls: 123, comprising 71 successes, eight E2BIG, 26 EFAULT and
18 EINVAL returns. Two separately recompiled controls returned zero with
incorrect output and were rejected. Saved replay re-derived all 125 complete
guarded-buffer records and executed no additional calls.

The capsule contains native-build/, native-observations/ and saved-replay/.
Its {len(files)} files ({manifest['uncompressed_bytes']} uncompressed bytes)
were each compared in full after compression. The manifest records every
member's size and SHA-256.

External original qualified compiler/toolchain dependencies are explicit in
native-build.json and are not bundled. Recorded absolute paths are preserved;
this capsule is not claimed to be independently relocatable.

See docs/disk-init-production-exec-vectors-v1.md for the contract and commands.
default_runtime_adopted=false, guest_executions=0, actual_image_replacements=0
and Linux acceptance remains HOLD.
''')
    native.verify(compiled)
    result=dict(status='PASS',output=str(output),archive=identity(archive),members=len(files),
        uncompressed_bytes=manifest['uncompressed_bytes'],roundtrip_all_members=True)
    print(json.dumps(result,sort_keys=True));return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('build','observations','replay','output'):p.add_argument('--'+name,required=True,type=Path)
    args=p.parse_args();package(args.build,args.observations,args.replay,args.output)
if __name__=='__main__':main()
