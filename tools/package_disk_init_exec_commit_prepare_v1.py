#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Seal the compiled ordinary exec plan owner and actual native observations."""
from __future__ import annotations
import argparse,io,json,sys,tarfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_exec_commit_prepare_v1_build_support as native
import test_disk_init_exec_commit_prepare_v1 as reader
sha,identity,write_json=native.sha,native.identity,native.write_json

def package(build,observations,replay,output):
    build,observations,replay,output=(Path(p).resolve() for p in (build,observations,replay,output))
    assert output.parent==ROOT/'validation' and output.name.startswith('disk-init-exec-commit-prepare-v1-')
    compiled=native.verify(json.loads((build/'report.json').read_bytes()))
    host=json.loads((observations/'report.json').read_bytes());saved=json.loads((replay/'report.json').read_bytes())
    assert host['schema']==reader.SCHEMA and host['status']=='PASS'
    assert host['native_report']==identity(build/'report.json')
    assert host['native_calls']==len(reader.planned(bytes.fromhex(host['seed'])))
    assert (host['provider_native_calls'],host['control_native_calls'])==(4,2)
    assert sum(host['error_counts'].values())==host['native_calls']
    assert saved['schema']==reader.SCHEMA+'.saved-replay' and saved['status']=='PASS'
    assert saved['source_report']==identity(observations/'report.json')
    assert saved['complete_guarded_buffer_records']==host['native_calls']+6
    assert saved['native_calls_reexecuted']==0 and saved['compiled_controls_replayed']==2
    assert saved['provider_outcomes_replayed']==4
    assert host['default_runtime_adopted'] is saved['default_runtime_adopted'] is False
    output.mkdir(parents=True,exist_ok=False);files={}
    for prefix,root in [('native-build',build),('native-observations',observations),('saved-replay',replay)]:
        for path in sorted(root.rglob('*')):
            assert not path.is_symlink(),path
            if path.is_file():files[prefix+'/'+path.relative_to(root).as_posix()]=identity(path)
    archive=output/'exec-commit-prepare-v1.tar.xz'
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
        external_qualified_toolchains_not_bundled=True,
        external_joint_build_report=compiled['joint_report'],recorded_paths_preserved=True)
    write_json(output/'manifest.json',manifest)
    sources={str(path.relative_to(ROOT)):identity(path) for path in native.NEW_FILES}
    receipt=dict(schema=reader.SCHEMA+'.capsule-receipt',status='PASS',sources=sources,
        native_build=identity(output/'native-build.json'),native_observations=identity(output/'report.json'),
        saved_replay=identity(output/'saved-replay.json'),manifest=identity(output/'manifest.json'),archive=identity(archive),
        roundtrip_members_compared=len(files),roundtrip_bytes_compared=manifest['uncompressed_bytes'],
        native_calls=host['native_calls'],provider_native_calls=4,control_native_calls=2,
        guest_executions=0,actual_image_replacements=0,
        default_runtime_adopted=False,full_linux_acceptance='HOLD')
    write_json(output/'receipt.json',receipt)
    (output/'README.md').write_text(f'''# Ordinary executable publication preparation evidence

The new owner prepares exact before/after context and return-frame snapshots,
private FD/CLOEXEC/pin changes, one stack plus five ELF pages, and the unchanged
NONBLOCK provider's exact armed/final sidecars. It writes no live page or state.

The graph has twelve whole ordinary objects, 30 ABI records and 17 native call
relocations. The original 24-object gate and toolchain remain unchanged.
Standalone measured required stack: {compiled['stack']['required_stack_bytes']}
of 65536 bytes. Actual syscall-stack or hardware-terminal admission is not
claimed by this component.

Original native calls: {host['native_calls']}; separately compiled provider
outcomes: four; separately compiled detected normal-return bad callers: two.
Saved replay compares all {host['native_calls']+6} complete guarded records
with zero additional native calls. Both actual read-only roots remain intact.

The capsule contains native-build/, native-observations/ and saved-replay/.
All {len(files)} regular members, totaling {manifest['uncompressed_bytes']}
uncompressed bytes, were compared completely after compression. Every member
has an exact size and SHA-256 in manifest.json. External original toolchains
and the retained joint-build report preserve their original absolute paths;
this capsule is not declared independently relocatable.

See docs/disk-init-exec-commit-prepare-v1.md and the ABI JSON for ownership,
failure semantics and reproduction. Hardware commit, actual capture linkage
and default callback adoption remain separate unfinished boundaries.

default_runtime_adopted=false, guest_executions=0,
actual_image_replacements=0; full Linux acceptance remains HOLD.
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
